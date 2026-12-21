"""Read-only UDP 38899 RPC helpers, concurrent backup polling, and LAN discovery."""

from __future__ import annotations

import errno
import ipaddress
import json
import selectors
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .backup import BACKUP_SCHEMA_VERSION, write_backup_atomic
from .errors import (
    WizError,
    WizIdentityError,
    WizMalformedReplyError,
    WizRpcRejectedError,
    WizTimeoutError,
    WizTransportError,
)
from .validation import (
    format_mac_label,
    normalize_mac,
    validate_broadcast_ipv4,
    validate_home_id,
    validate_local_cidr,
    validate_non_negative_finite,
    validate_positive_finite,
    validate_region,
    validate_unicast_ipv4,
)

WIZ_UDP_PORT = 38899
MAX_UDP_BYTES = 65535

# Positive read-only allowlist (blocks getTelemetry and all state/config mutations)
ALLOWED_UDP_GETTERS = frozenset(
    {
        "getSystemConfig",
        "getUserConfig",
        "getAcc",
        "getModelConfig",
    }
)

# Errnos commonly returned by UDP sendto/recvfrom on macOS/Linux when an on-link bulb is
# offline (ARP failure) or while the host is transiently rejoining the LAN.
_OFFLINE_ERRNOS = frozenset(
    {
        errno.EHOSTDOWN,
        errno.EHOSTUNREACH,
        errno.ENETUNREACH,
        errno.ENETDOWN,
        errno.EADDRNOTAVAIL,
    }
)


@dataclass(frozen=True)
class DiscoveredBulb:
    """Online WiZ bulb discovered via LAN UDP broadcast or bounded CIDR sweep."""

    ip: str
    mac: str
    fw_version: str
    home_id: int | None
    rgn: str | None
    module_name: str


@dataclass(frozen=True)
class BackupOutcome:
    """Per-target outcome of concurrent backup polling."""

    mac: str
    ip: str
    path: Path | None = None
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.path is not None and self.error is None


def _parse_udp_rpc_reply(raw: bytes, expected_method: str, ip: str) -> dict[str, Any]:
    if len(raw) >= MAX_UDP_BYTES:
        raise WizMalformedReplyError(
            f"UDP reply from {ip} reached {MAX_UDP_BYTES}-byte limit (truncated)"
        )
    try:
        resp = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WizMalformedReplyError(f"Invalid JSON UDP reply from {ip}") from exc
    if not isinstance(resp, dict):
        raise WizMalformedReplyError(f"Non-object JSON UDP reply from {ip}")
    if "error" in resp:
        err = resp["error"]
        code = err.get("code") if isinstance(err, dict) else None
        raise WizRpcRejectedError(f"Bulb at {ip} rejected {expected_method} (code={code})")
    if resp.get("method") != expected_method:
        raise WizMalformedReplyError(
            f"Unexpected method in UDP reply from {ip}: {resp.get('method')!r} != {expected_method!r}"
        )
    result = resp.get("result")
    if not isinstance(result, dict):
        raise WizMalformedReplyError(
            f"Missing or non-object 'result' in {expected_method} reply from {ip}"
        )
    return result


def parse_system_config_mac(cfg: dict[str, Any], expected_mac: str | None = None) -> str:
    """Validate and extract the MAC from a getSystemConfig reply, raising only WizError."""
    mac_raw = cfg.get("mac")
    if not isinstance(mac_raw, str):
        raise WizMalformedReplyError("getSystemConfig reply missing string 'mac'")
    try:
        seen = normalize_mac(mac_raw)
    except ValueError as exc:
        raise WizMalformedReplyError("getSystemConfig reply contained malformed 'mac'") from exc
    if expected_mac is not None:
        norm_expected = normalize_mac(expected_mac)
        if seen != norm_expected:
            raise WizIdentityError(
                f"Target IP answered with MAC {format_mac_label(seen)}, "
                f"expected {format_mac_label(norm_expected)}"
            )
    return seen


def wiz_udp_get(
    ip: str,
    method: str,
    params: dict[str, Any] | None = None,
    timeout: float = 1.5,
    retries: int = 2,
) -> dict[str, Any]:
    """Send an allowlisted read-only UDP 38899 getter to a single unicast IPv4 address."""
    if method not in ALLOWED_UDP_GETTERS:
        raise RuntimeError(f"Refusing non-allowlisted UDP method: {method!r}")
    target_ip = validate_unicast_ipv4(ip)
    payload = json.dumps({"method": method, "params": params or {}}).encode("utf-8")

    last_malformed: WizMalformedReplyError | None = None
    last_offline: OSError | None = None

    for _ in range(max(1, retries)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            deadline = time.monotonic() + timeout
            try:
                sock.sendto(payload, (target_ip, WIZ_UDP_PORT))
            except OSError as exc:
                if exc.errno in _OFFLINE_ERRNOS:
                    last_offline = exc
                    continue
                raise WizTransportError(
                    f"Local UDP send to {target_ip}:{WIZ_UDP_PORT} failed: {exc}"
                ) from exc

            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sock.settimeout(remaining)
                try:
                    raw, (src_ip, src_port) = sock.recvfrom(MAX_UDP_BYTES)
                except socket.timeout:
                    break
                except OSError as exc:
                    if exc.errno in _OFFLINE_ERRNOS:
                        last_offline = exc
                        break
                    raise WizTransportError(f"Local UDP receive error: {exc}") from exc

                if src_ip != target_ip or src_port != WIZ_UDP_PORT:
                    continue
                try:
                    return _parse_udp_rpc_reply(raw, method, target_ip)
                except WizMalformedReplyError as exc:
                    last_malformed = exc
                    continue
        finally:
            sock.close()

    if last_malformed is not None:
        raise last_malformed
    if last_offline is not None:
        raise WizTimeoutError(
            f"Target {target_ip}:{WIZ_UDP_PORT} unreachable/offline for {method} ({last_offline})"
        ) from last_offline
    raise WizTimeoutError(f"No valid UDP reply to {method} from {target_ip}:{WIZ_UDP_PORT}")


def get_system_config(
    ip: str,
    expected_mac: str | None = None,
    timeout: float = 1.5,
    retries: int = 2,
) -> dict[str, Any]:
    """Fetch getSystemConfig and validate its MAC, raising only WizError subclasses."""
    cfg = wiz_udp_get(ip, "getSystemConfig", timeout=timeout, retries=retries)
    parse_system_config_mac(cfg, expected_mac=expected_mac)
    return cfg


def check_firmware_affected(sys_cfg: dict[str, Any], allow_other_fw: bool = False) -> None:
    fw = str(sys_cfg.get("fwVersion") or "")
    if not fw.startswith("1.39."):
        if allow_other_fw:
            print(
                f"[!] Warning: bulb firmware is {fw!r} (not 1.39.x); proceeding due to --allow-other-fw."
            )
            return
        raise WizIdentityError(
            f"Bulb firmware is {fw!r}, not 1.39.x (the IPv6 drop bug only affects 1.39.x). "
            "Pass --allow-other-fw to override."
        )


def _collect_backup_payload(
    ip: str,
    sys_cfg: dict[str, Any],
    allow_partial: bool = False,
) -> tuple[str, dict[str, Any]]:
    """Collect backup payload via read-only UDP getters without publishing to disk yet."""
    target_ip = validate_unicast_ipv4(ip)
    mac = parse_system_config_mac(sys_cfg)
    validate_home_id(sys_cfg.get("homeId"))

    backup: dict[str, Any] = {
        "schemaVersion": BACKUP_SCHEMA_VERSION,
        "ip": target_ip,
        "mac": mac,
        "captured_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "getSystemConfig": sys_cfg,
    }

    for method in ("getUserConfig",):
        try:
            backup[method] = wiz_udp_get(target_ip, method, timeout=1.5, retries=2)
        except (WizTimeoutError, WizMalformedReplyError):
            if not allow_partial:
                raise
            backup[method] = {"_error": f"{method} timed out or malformed"}
        except WizError as exc:
            if not allow_partial:
                raise WizError(
                    f"Required backup getter {method} failed ({exc}). "
                    "Refusing to produce an incomplete backup (pass --allow-partial-backup to override)."
                ) from exc
            backup[method] = {"_error": str(exc)}

    missing_optional: list[str] = []
    for method in ("getAcc", "getModelConfig"):
        try:
            backup[method] = wiz_udp_get(target_ip, method, timeout=1.5, retries=2)
        except WizError as exc:
            missing_optional.append(method)
            backup[method] = {"_error": str(exc)}

    if missing_optional:
        print(
            f"[!] Note [{format_mac_label(mac)}]: optional backup getters unavailable: "
            f"{', '.join(missing_optional)}"
        )

    return mac, backup


def backup_bulb_config(
    ip: str,
    sys_cfg: dict[str, Any],
    backup_dir: Path,
    allow_partial: bool = False,
) -> tuple[Path, dict[str, Any]]:
    """Read local config via safe UDP getters and atomically publish a backup JSON."""
    mac, backup = _collect_backup_payload(ip, sys_cfg, allow_partial=allow_partial)
    path = write_backup_atomic(backup_dir, mac, backup)
    return path, backup


def wait_for_ip_and_backup(
    ip: str,
    backup_dir: Path,
    *,
    max_wait: float = 3900.0,
    poll_interval: float = 2.0,
    allow_other_fw: bool = False,
    allow_partial: bool = False,
) -> tuple[BackupOutcome, bool]:
    """
    Wait for a single bulb at `ip` to answer getSystemConfig (no MAC needed upfront),
    verify it is 1.39.x, and atomically save its local backup JSON.
    Returns `(outcome, was_already_online)` so callers know whether the bulb was awake
    at t=0 (candidate for healthy-skip check) or woke from sleep (already proven affected).
    """
    target_ip = validate_unicast_ipv4(ip)
    validate_non_negative_finite(max_wait, "max_wait")
    validate_positive_finite(poll_interval, "poll_interval")

    start = time.monotonic()
    deadline = start + max_wait
    next_progress = start + 30.0
    announced = False
    was_already_online = True

    while True:
        try:
            sys_cfg = get_system_config(target_ip, expected_mac=None, timeout=1.0, retries=1)
            mac = parse_system_config_mac(sys_cfg)
            check_firmware_affected(sys_cfg, allow_other_fw=allow_other_fw)
            path, _ = backup_bulb_config(target_ip, sys_cfg, backup_dir, allow_partial=allow_partial)
            return BackupOutcome(mac=mac, ip=target_ip, path=path), was_already_online
        except (WizTimeoutError, WizMalformedReplyError):
            was_already_online = False
            now = time.monotonic()
            if now >= deadline:
                raise WizTimeoutError(
                    f"Timed out after {int(max_wait)}s waiting for bulb at {target_ip} to wake up"
                )
            if not announced:
                print(
                    f"[*] Bulb at {target_ip} is currently offline (likely in 60-minute sleep). "
                    "Waiting for wakeup (or power-cycle it once to wake immediately)..."
                )
                announced = True
            elif now >= next_progress:
                print(f"    still waiting for {target_ip}... ({int(now - start)}s elapsed)")
                next_progress = now + 30.0
            time.sleep(min(poll_interval, max(0.0, deadline - time.monotonic())))


def _validate_target_pairs(targets: list[tuple[str, str]]) -> dict[str, str]:
    if not targets:
        raise ValueError("At least one (ip, mac) target is required")
    by_mac: dict[str, str] = {}
    by_ip: dict[str, str] = {}
    for raw_ip, raw_mac in targets:
        ip = validate_unicast_ipv4(raw_ip)
        mac = normalize_mac(raw_mac)
        if mac in by_mac and by_mac[mac] != ip:
            raise ValueError(f"Conflicting IPs supplied for {format_mac_label(mac)}")
        if ip in by_ip and by_ip[ip] != mac:
            raise ValueError(
                f"Conflicting MACs supplied for IP {ip}: "
                f"{format_mac_label(by_ip[ip])} vs {format_mac_label(mac)}"
            )
        by_mac[mac] = ip
        by_ip[ip] = mac
    return by_mac


def backup_targets(
    targets: list[tuple[str, str]],
    backup_dir: Path,
    max_wait: float = 3900.0,
    poll_interval: float = 2.0,
    allow_other_fw: bool = False,
    allow_partial: bool = False,
    max_workers: int = 8,
) -> dict[str, BackupOutcome]:
    """
    Unified single- and multi-target concurrent backup engine.
    Polls all pending targets in parallel so slow/offline bulbs never starve other
    bulbs' short online windows, and isolates per-target errors so one bad target
    never abandons the remaining bulbs.
    """
    validate_non_negative_finite(max_wait, "max_wait")
    validate_positive_finite(poll_interval, "poll_interval")
    pending = _validate_target_pairs(targets)
    outcomes: dict[str, BackupOutcome] = {}

    start = time.monotonic()
    deadline = start + max_wait
    next_progress = start + 30.0
    announced_wait = False
    workers = max(1, min(max_workers, len(pending)))

    def _probe_and_backup_one(mac: str, ip: str) -> tuple[str, Path | None, BaseException | None]:
        try:
            cfg = get_system_config(ip, expected_mac=mac, timeout=1.0, retries=1)
            check_firmware_affected(cfg, allow_other_fw=allow_other_fw)
            path, _ = backup_bulb_config(ip, cfg, backup_dir, allow_partial=allow_partial)
            return mac, path, None
        except BaseException as exc:
            return mac, None, exc

    with ThreadPoolExecutor(max_workers=workers) as pool:
        while pending:
            futures = [pool.submit(_probe_and_backup_one, mac, ip) for mac, ip in pending.items()]
            for fut in as_completed(futures):
                mac, path, exc = fut.result()
                ip = pending[mac]
                if exc is None and path is not None:
                    outcomes[mac] = BackupOutcome(mac=mac, ip=ip, path=path)
                    del pending[mac]
                    print(
                        f"[+] Backed up {format_mac_label(mac)} "
                        f"({sum(1 for o in outcomes.values() if o.ok)}/{len(outcomes) + len(pending)}): {path}"
                    )
                elif isinstance(exc, (WizTimeoutError, WizMalformedReplyError)):
                    continue
                elif isinstance(exc, (WizError, ValueError, OSError, RuntimeError)):
                    outcomes[mac] = BackupOutcome(mac=mac, ip=ip, error=str(exc))
                    del pending[mac]
                    print(f"[!] Backup failed for {format_mac_label(mac)}: {exc}")
                elif exc is not None:
                    raise exc

            if not pending:
                break

            now = time.monotonic()
            if now >= deadline:
                for mac, ip in list(pending.items()):
                    outcomes[mac] = BackupOutcome(
                        mac=mac,
                        ip=ip,
                        error=f"Timed out after {int(max_wait)}s waiting for wakeup",
                    )
                    del pending[mac]
                break

            if not announced_wait:
                print(
                    f"[*] Waiting for {len(pending)} offline bulb(s) to wake from 60-minute sleep "
                    "(or power-cycle to wake immediately)..."
                )
                announced_wait = True
            elif now >= next_progress:
                print(f"    still waiting for {len(pending)} bulb(s)... ({int(now - start)}s elapsed)")
                next_progress = now + 30.0
            time.sleep(min(poll_interval, max(0.0, deadline - time.monotonic())))

    return outcomes


def scan_lan_bulbs(
    cidr: str | None = None,
    broadcast_addr: str | None = None,
    timeout: float = 2.5,
) -> dict[str, DiscoveredBulb]:
    """
    Discover online WiZ bulbs via UDP 38899 getSystemConfig.
      - If `cidr` is given (e.g. '192.0.2.0/24'), sweeps all usable hosts (works across VLANs).
      - Otherwise broadcasts to `broadcast_addr` (default '255.255.255.255' for same-subnet Wi-Fi).
    """
    validate_positive_finite(timeout, "timeout")
    if cidr and broadcast_addr:
        raise ValueError("Specify at most one of --cidr or --broadcast")

    net: ipaddress.IPv4Network | None = validate_local_cidr(cidr) if cidr else None
    bcast = validate_broadcast_ipv4(broadcast_addr) if broadcast_addr else "255.255.255.255"

    payload = json.dumps({"method": "getSystemConfig", "params": {}}).encode("utf-8")
    found: dict[str, DiscoveredBulb] = {}

    def _drain_ready(sock: socket.socket) -> None:
        while True:
            try:
                raw, (src_ip, src_port) = sock.recvfrom(MAX_UDP_BYTES)
            except BlockingIOError:
                break
            except OSError:
                break
            if src_port != WIZ_UDP_PORT:
                continue
            try:
                res = _parse_udp_rpc_reply(raw, "getSystemConfig", src_ip)
                mac = parse_system_config_mac(res)
                ip = validate_unicast_ipv4(src_ip)
            except (WizError, ValueError):
                continue
            hid: int | None = None
            try:
                hid = validate_home_id(res.get("homeId"))
            except ValueError:
                hid = None
            rgn: str | None = None
            if res.get("rgn") is not None:
                try:
                    rgn = validate_region(res.get("rgn"))
                except ValueError:
                    rgn = None
            found[mac] = DiscoveredBulb(
                ip=ip,
                mac=mac,
                fw_version=str(res.get("fwVersion") or ""),
                home_id=hid,
                rgn=rgn,
                module_name=str(res.get("moduleName") or ""),
            )

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sel = selectors.DefaultSelector()
    try:
        sock.setblocking(False)
        sel.register(sock, selectors.EVENT_READ)

        if net is not None:
            hosts = [str(h) for h in net.hosts()]
            sent_any = False
            last_err: OSError | None = None
            for pass_num in range(2):
                replied_ips = {b.ip for b in found.values()}
                targets_pass = hosts if pass_num == 0 else [h for h in hosts if h not in replied_ips]
                for idx, host_ip in enumerate(targets_pass):
                    for attempt in range(3):
                        try:
                            sock.sendto(payload, (host_ip, WIZ_UDP_PORT))
                            sent_any = True
                            break
                        except OSError as exc:
                            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS) and attempt < 2:
                                _drain_ready(sock)
                                time.sleep(0.01)
                                continue
                            if exc.errno not in _OFFLINE_ERRNOS:
                                last_err = exc
                            break
                    if idx % 32 == 31:
                        _drain_ready(sock)
                        time.sleep(0.005)
                if pass_num == 0:
                    pass_end = time.monotonic() + min(0.6, timeout * 0.3)
                    while time.monotonic() < pass_end:
                        if not sel.select(timeout=max(0.0, pass_end - time.monotonic())):
                            break
                        _drain_ready(sock)
            if not sent_any and last_err is not None:
                raise WizTransportError(f"UDP sweep on {net} failed: {last_err}") from last_err
        else:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            for _ in range(2):
                try:
                    sock.sendto(payload, (bcast, WIZ_UDP_PORT))
                except OSError as exc:
                    raise WizTransportError(
                        f"UDP broadcast to {bcast}:{WIZ_UDP_PORT} failed: {exc}"
                    ) from exc
                time.sleep(0.05)

        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            events = sel.select(timeout=remaining)
            if not events:
                break
            _drain_ready(sock)
    finally:
        sel.close()
        sock.close()

    return found


def resolve_home_config(
    *,
    cidr: str | None = None,
    broadcast_addr: str | None = None,
    sample_ip: str | None = None,
    reg_override: str | None = None,
) -> tuple[int, str, int]:
    """
    Auto-detect (homeId, rgn, responder_count) from existing online WiZ bulb(s) on the LAN.
    Requires complete, consistent responses across all discovered bulbs (never mixes homeId
    from one bulb with rgn from another). Honors `reg_override` when explicitly supplied.
    """
    override_rgn = validate_region(reg_override) if reg_override is not None else None
    if sample_ip:
        cfg = get_system_config(validate_unicast_ipv4(sample_ip), timeout=2.0, retries=2)
        hid = validate_home_id(cfg.get("homeId"))
        if override_rgn is not None:
            return hid, override_rgn, 1
        raw_rgn = cfg.get("rgn")
        if not raw_rgn:
            raise WizMalformedReplyError(
                f"Bulb at {sample_ip} did not report a region ('rgn'); pass --reg explicitly."
            )
        return hid, validate_region(raw_rgn), 1

    bulbs = scan_lan_bulbs(cidr=cidr, broadcast_addr=broadcast_addr, timeout=2.5)
    if not bulbs:
        hint = (
            "Pass --cidr <IOT_SUBNET> (e.g. 192.0.2.0/24) if your bulbs are on another VLAN, "
            "or pass --home-id and --reg explicitly."
        )
        raise WizTimeoutError(f"No online WiZ bulbs found to auto-detect homeId/region. {hint}")

    if override_rgn is not None:
        complete_hids = {b.home_id for b in bulbs.values() if b.home_id is not None}
        if len(complete_hids) != 1:
            raise WizIdentityError(
                f"Auto-detection found {len(complete_hids)} distinct homeId values across {len(bulbs)} bulbs; "
                "pass --home-id explicitly to avoid ambiguity."
            )
        return next(iter(complete_hids)), override_rgn, len(bulbs)

    # Require every bulb contributing to auto-detection to report a complete (homeId, rgn) pair
    complete_pairs = {
        (b.home_id, b.rgn)
        for b in bulbs.values()
        if b.home_id is not None and b.rgn is not None
    }
    all_hids = {b.home_id for b in bulbs.values() if b.home_id is not None}
    all_rgns = {b.rgn for b in bulbs.values() if b.rgn is not None}
    if not complete_pairs:
        raise WizIdentityError(
            "Online bulbs did not report a complete (homeId, rgn) pair; pass --home-id and --reg explicitly."
        )
    if len(complete_pairs) != 1 or len(all_hids) != 1 or len(all_rgns) != 1:
        raise WizIdentityError(
            f"Auto-detection found inconsistent homeId/region values across {len(bulbs)} bulbs; "
            "pass --home-id and --reg explicitly to avoid ambiguity."
        )
    hid, rgn = next(iter(complete_pairs))
    return hid, rgn, len(bulbs)


def watch_and_backup_subnet(
    backup_dir: Path,
    *,
    cidr: str | None = None,
    broadcast_addr: str | None = None,
    watch_seconds: float = 0.0,
    scan_interval: float = 15.0,
    healthy_threshold: float = 150.0,
    include_healthy: bool = False,
    allow_other_fw: bool = False,
    allow_partial: bool = False,
    max_workers: int = 8,
) -> dict[str, BackupOutcome]:
    """
    Discover bulbs on a LAN/subnet and back up affected 1.39.x bulbs without requiring
    manual IP/MAC lists.
      - When watching (`watch_seconds >= healthy_threshold`) and `include_healthy=False`:
        bulbs already online at t=0 are snapshotted in memory; if they stay continuously
        online for `healthy_threshold`s (past both ~44s and ~123s drop windows), they are
        classified as healthy and skipped (no backup file written). Bulbs that drop before
        `healthy_threshold`s or wake up after t=0 are confirmed affected and written to disk.
      - Retains persistent per-bulb failures so incomplete watches never exit 0.
    """
    validate_non_negative_finite(watch_seconds, "watch_seconds")
    validate_positive_finite(scan_interval, "scan_interval")
    validate_non_negative_finite(healthy_threshold, "healthy_threshold")

    filter_healthy = (not include_healthy) and watch_seconds >= healthy_threshold and healthy_threshold > 0

    saved: dict[str, BackupOutcome] = {}
    failed: dict[str, BackupOutcome] = {}
    skipped_healthy: dict[str, str] = {}
    skipped_other_fw: dict[str, tuple[str, str]] = {}
    # Initial-online bulbs held in memory until proven healthy (stays up >= threshold) or affected (drops)
    staged: dict[str, tuple[str, dict[str, Any], float, int]] = {}  # mac -> (ip, payload, first_seen, consec_miss)
    start = time.monotonic()
    deadline = start + watch_seconds
    next_progress = start + 60.0
    any_scan_ok = False
    last_scan_err: WizError | None = None
    first_scan = True

    def _collect_one(bulb: DiscoveredBulb) -> tuple[str, str, dict[str, Any] | None, str | None]:
        try:
            sys_cfg = get_system_config(bulb.ip, expected_mac=bulb.mac, timeout=1.5, retries=2)
            _, payload = _collect_backup_payload(bulb.ip, sys_cfg, allow_partial=allow_partial)
            return bulb.mac, bulb.ip, payload, None
        except (WizError, ValueError, OSError, RuntimeError) as exc:
            return bulb.mac, bulb.ip, None, str(exc)

    while True:
        try:
            bulbs = scan_lan_bulbs(cidr=cidr, broadcast_addr=broadcast_addr, timeout=2.5)
            any_scan_ok = True
        except WizError as exc:
            last_scan_err = exc
            print(f"[!] Transient subnet scan error: {exc}")
            bulbs = {}

        now = time.monotonic()

        for b in bulbs.values():
            if not allow_other_fw and not b.fw_version.startswith("1.39."):
                skipped_other_fw[b.mac] = (b.ip, b.fw_version)

        # Check staged initial-online bulbs: dropped => confirmed affected (flush to disk!);
        # continuously online >= healthy_threshold => healthy (skip!).
        if filter_healthy and not first_scan and staged:
            for mac in list(staged):
                ip, payload, first_seen, consec_miss = staged[mac]
                if mac in bulbs:
                    if (now - first_seen) >= healthy_threshold:
                        del staged[mac]
                        skipped_healthy[mac] = ip
                        print(
                            f"[*] Skipping {format_mac_label(mac)} ({ip}): stayed online "
                            f"{int(now - first_seen)}s — already healthy."
                        )
                    else:
                        staged[mac] = (bulbs[mac].ip, payload, first_seen, 0)
                else:
                    consec_miss += 1
                    if consec_miss >= 2:
                        path = write_backup_atomic(backup_dir, mac, payload)
                        saved[mac] = BackupOutcome(mac=mac, ip=ip, path=path)
                        failed.pop(mac, None)
                        del staged[mac]
                        print(
                            f"[+] Confirmed affected (dropped after {int(now - first_seen)}s) — "
                            f"backed up {format_mac_label(mac)} ({ip}): {path}"
                        )
                    else:
                        staged[mac] = (ip, payload, first_seen, consec_miss)

        eligible = [
            b
            for b in bulbs.values()
            if b.mac not in saved
            and b.mac not in skipped_healthy
            and b.mac not in staged
            and (allow_other_fw or b.fw_version.startswith("1.39."))
        ]
        if eligible:
            workers = max(1, min(max_workers, len(eligible)))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                for fut in as_completed([pool.submit(_collect_one, b) for b in eligible]):
                    mac, ip, payload, err = fut.result()
                    if err is not None or payload is None:
                        failed[mac] = BackupOutcome(mac=mac, ip=ip, error=err or "backup failed")
                        print(f"[!] Backup attempt failed for {format_mac_label(mac)}: {err}")
                    elif filter_healthy and first_scan:
                        staged[mac] = (ip, payload, now, 0)
                        failed.pop(mac, None)
                        print(
                            f"[*] Monitoring {format_mac_label(mac)} ({ip}) for {int(healthy_threshold)}s "
                            "to verify whether it is healthy or drops..."
                        )
                    else:
                        path = write_backup_atomic(backup_dir, mac, payload)
                        saved[mac] = BackupOutcome(mac=mac, ip=ip, path=path)
                        failed.pop(mac, None)
                        reason = "woke from sleep" if filter_healthy else "online"
                        print(f"[+] Backed up {format_mac_label(mac)} ({ip}, {reason}): {path}")

        first_scan = False
        now = time.monotonic()
        if now >= deadline:
            break
        if now >= next_progress:
            print(
                f"    watching subnet... ({int(now - start)}s/{int(watch_seconds)}s elapsed, "
                f"{len(saved)} affected backed up, {len(skipped_healthy)} healthy skipped, "
                f"{len(staged)} monitoring, {len(failed)} retrying)"
            )
            next_progress = now + 60.0
        time.sleep(min(scan_interval, max(0.0, deadline - time.monotonic())))

    if not any_scan_ok and last_scan_err is not None:
        raise last_scan_err

    print("\n=== Subnet Backup Summary ===")
    for mac, out in saved.items():
        print(f"  {format_mac_label(mac)} ({out.ip}): backed up -> {out.path}")
    for mac, ip in skipped_healthy.items():
        print(f"  {format_mac_label(mac)} ({ip}): skipped (already healthy, stayed online >= {int(healthy_threshold)}s)")
    if skipped_other_fw:
        fw_counts: dict[str, int] = {}
        for _, fw in skipped_other_fw.values():
            fw_counts[fw or "unknown"] = fw_counts.get(fw or "unknown", 0) + 1
        summary_fw = ", ".join(f"{cnt}x {fw}" for fw, cnt in sorted(fw_counts.items()))
        print(f"  skipped ({len(skipped_other_fw)} non-1.39.x bulb(s), not affected): {summary_fw}")
    for mac, fail_out in failed.items():
        if mac not in saved and mac not in skipped_healthy:
            print(f"  {format_mac_label(mac)} ({fail_out.ip}): failed ({fail_out.error})")

    combined: dict[str, BackupOutcome] = dict(saved)
    for mac, fail_out in failed.items():
        if mac not in combined and mac not in skipped_healthy:
            combined[mac] = fail_out
    return combined


def discover_bulb_by_mac(
    expected_mac: str,
    candidate_ips: list[str],
    broadcast_addr: str | None = None,
    cidr: str | None = None,
    timeout: float = 90.0,
) -> tuple[str, dict[str, Any]]:
    """Find a bulb by exact MAC on the LAN using verified unicast first, CIDR/broadcast fallback second."""
    norm_mac = normalize_mac(expected_mac)
    validate_positive_finite(timeout, "timeout")
    valid_broadcast = validate_broadcast_ipv4(broadcast_addr) if broadcast_addr else None
    if cidr:
        validate_local_cidr(cidr)

    dedup_ips: list[str] = []
    for raw_ip in candidate_ips:
        if raw_ip:
            valid = validate_unicast_ipv4(raw_ip)
            if valid not in dedup_ips:
                dedup_ips.append(valid)

    deadline = time.monotonic() + timeout
    last_diag: str | None = None

    while time.monotonic() < deadline:
        for cand_ip in dedup_ips:
            try:
                cfg = get_system_config(cand_ip, expected_mac=norm_mac, timeout=1.0, retries=1)
                return cand_ip, cfg
            except WizError as exc:
                last_diag = str(exc)
                continue

        if cidr or valid_broadcast:
            try:
                scanned = scan_lan_bulbs(
                    cidr=cidr,
                    broadcast_addr=valid_broadcast,
                    timeout=min(2.0, max(0.5, deadline - time.monotonic())),
                )
                hit = scanned.get(norm_mac)
                if hit is not None:
                    cfg = get_system_config(hit.ip, expected_mac=norm_mac, timeout=1.5, retries=2)
                    return hit.ip, cfg
            except WizError as exc:
                last_diag = str(exc)

        time.sleep(min(1.5, max(0.0, deadline - time.monotonic())))

    detail = f" (last error: {last_diag})" if last_diag else ""
    raise WizTimeoutError(
        f"Timed out after {int(timeout)}s waiting for {format_mac_label(norm_mac)} on LAN{detail}"
    )
