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
    is_affected_fw_version,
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

# Per-host ARP/unreachable errnos returned when an on-link bulb is offline.
# Host-wide errors (ENETDOWN, ENETUNREACH, EADDRNOTAVAIL) remain transport errors so a
# local network outage is never mistaken for bulbs dropping offline.
_BULB_OFFLINE_ERRNOS = frozenset(
    {
        errno.EHOSTDOWN,
        errno.EHOSTUNREACH,
    }
)
_HOST_NETWORK_ERRNOS = frozenset(
    {
        errno.ENETDOWN,
        errno.ENETUNREACH,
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
class WatchBackupResult:
    """Aggregate result of watch_and_backup_subnet preserving healthy skips & inconclusive entries."""

    outcomes: dict[str, BackupOutcome]
    skipped_healthy: dict[str, str]
    skipped_other_fw: dict[str, tuple[str, str]]
    incomplete_macs: frozenset[str]
    saw_any_bulb: bool
    scan_errors: int = 0
    successful_scans: int = 0
    last_scan_failed: bool = False
    max_consecutive_scan_errors: int = 0
    max_outage_seconds: float = 0.0
    filtered_healthy: bool = False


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
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        except OSError as exc:
            raise WizTransportError(f"Failed to create UDP socket: {exc}") from exc
        try:
            deadline = time.monotonic() + timeout
            try:
                sock.sendto(payload, (target_ip, WIZ_UDP_PORT))
            except OSError as exc:
                if exc.errno in _BULB_OFFLINE_ERRNOS:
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
                    if exc.errno in _BULB_OFFLINE_ERRNOS:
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
    if not is_affected_fw_version(fw):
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
        except (WizTimeoutError, WizMalformedReplyError, WizTransportError) as exc:
            if not allow_partial:
                raise
            backup[method] = {"_error": f"{method} failed ({exc})"}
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


def wait_for_ip_and_collect_backup(
    ip: str,
    *,
    max_wait: float = 3900.0,
    poll_interval: float = 2.0,
    allow_other_fw: bool = False,
    allow_partial: bool = False,
) -> tuple[str, dict[str, Any]]:
    """
    Wait for a single bulb at `ip` to answer getSystemConfig (no MAC needed upfront),
    pin the first validated MAC across any getter retries, verify firmware eligibility,
    and collect its local backup payload in memory (published only if not skipped as healthy).
    """
    target_ip = validate_unicast_ipv4(ip)
    validate_non_negative_finite(max_wait, "max_wait")
    validate_positive_finite(poll_interval, "poll_interval")

    start = time.monotonic()
    deadline = start + max_wait
    next_progress = start + 30.0
    announced = False
    pinned_mac: str | None = None

    while True:
        try:
            sys_cfg = get_system_config(target_ip, expected_mac=pinned_mac, timeout=1.0, retries=1)
            mac = parse_system_config_mac(sys_cfg, expected_mac=pinned_mac)
            pinned_mac = mac
            check_firmware_affected(sys_cfg, allow_other_fw=allow_other_fw)
            _, payload = _collect_backup_payload(target_ip, sys_cfg, allow_partial=allow_partial)
            return mac, payload
        except (WizTimeoutError, WizMalformedReplyError, WizTransportError):
            now = time.monotonic()
            if now >= deadline:
                raise WizTimeoutError(
                    f"Timed out after {int(max_wait)}s waiting for bulb at {target_ip} to respond"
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
                elif isinstance(exc, (WizTimeoutError, WizMalformedReplyError, WizTransportError)):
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
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
                if exc.errno in _BULB_OFFLINE_ERRNOS or exc.errno == errno.ECONNREFUSED:
                    continue
                raise WizTransportError(f"LAN scan UDP receive failed: {exc}") from exc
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

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError as exc:
        raise WizTransportError(f"Failed to create LAN scan UDP socket: {exc}") from exc
    try:
        sel = selectors.DefaultSelector()
    except OSError as exc:
        try:
            sock.close()
        except OSError:
            pass
        raise WizTransportError(f"Failed to create LAN scan selector: {exc}") from exc
    try:
        try:
            sock.setblocking(False)
            sel.register(sock, selectors.EVENT_READ)
        except OSError as exc:
            raise WizTransportError(f"Failed to configure LAN scan UDP socket: {exc}") from exc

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
                            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
                                if attempt < 2:
                                    _drain_ready(sock)
                                    time.sleep(0.01)
                                    continue
                                raise WizTransportError(
                                    f"UDP sweep on {net} saturated host send buffer ({exc})"
                                ) from exc
                            if exc.errno in _HOST_NETWORK_ERRNOS:
                                raise WizTransportError(
                                    f"Host network error during UDP sweep on {net}: {exc}"
                                ) from exc
                            if exc.errno not in _BULB_OFFLINE_ERRNOS:
                                raise WizTransportError(
                                    f"Local UDP send error during sweep on {net}: {exc}"
                                ) from exc
                            last_err = exc
                            break
                    if idx % 32 == 31:
                        _drain_ready(sock)
                        time.sleep(0.005)
                if pass_num == 0:
                    pass_end = time.monotonic() + min(0.6, timeout * 0.3)
                    while time.monotonic() < pass_end:
                        try:
                            events = sel.select(timeout=max(0.0, pass_end - time.monotonic()))
                        except OSError as exc:
                            raise WizTransportError(f"LAN scan selector failed: {exc}") from exc
                        if not events:
                            break
                        _drain_ready(sock)
            if not sent_any:
                detail = str(last_err) if last_err is not None else "no hosts could be probed"
                raise WizTransportError(f"UDP sweep on {net} failed: {detail}") from last_err
        else:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            except OSError as exc:
                raise WizTransportError(f"Failed to enable UDP broadcast: {exc}") from exc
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
            try:
                events = sel.select(timeout=remaining)
            except OSError as exc:
                raise WizTransportError(f"LAN scan selector failed: {exc}") from exc
            if not events:
                break
            _drain_ready(sock)
    finally:
        cleanup_err: OSError | None = None
        try:
            sel.close()
        except OSError as exc:
            cleanup_err = exc
        try:
            sock.close()
        except OSError as exc:
            if cleanup_err is None:
                cleanup_err = exc
    if cleanup_err is not None:
        raise WizTransportError(f"LAN scan cleanup failed: {cleanup_err}") from cleanup_err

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
    if sample_ip is not None:
        cfg = get_system_config(validate_unicast_ipv4(sample_ip.strip()), timeout=2.0, retries=2)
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
) -> WatchBackupResult:
    """
    Discover bulbs on a LAN/subnet and back up affected 1.39.x bulbs without requiring
    manual IP/MAC lists.
      - When watching (`watch_seconds >= healthy_threshold`) and `include_healthy=False`:
        every newly observed 1.39.x bulb is staged in memory and monitored until either
        continuously online for `healthy_threshold`s (classified healthy & skipped) or
        dropped on 2 consecutive successful scans (confirmed affected & written to disk).
      - Failed scans never advance miss counters and reset monitoring windows so outages
        never manufacture false drops or false uptime.
      - Remaining staged bulbs at deadline (or on interrupt) are published to disk and
        reported as inconclusive so no collected backup is silently discarded.
    """
    validate_non_negative_finite(watch_seconds, "watch_seconds")
    validate_positive_finite(scan_interval, "scan_interval")
    validate_non_negative_finite(healthy_threshold, "healthy_threshold")

    filter_healthy = (not include_healthy) and watch_seconds >= healthy_threshold and healthy_threshold > 0

    saved: dict[str, BackupOutcome] = {}
    failed: dict[str, BackupOutcome] = {}
    skipped_healthy: dict[str, str] = {}
    skipped_other_fw: dict[str, tuple[str, str]] = {}
    incomplete_macs: set[str] = set()
    confirmed_affected: set[str] = set()
    # mac -> (ip, payload, window_start_or_none_after_outage, consec_miss)
    staged: dict[str, tuple[str, dict[str, Any], float | None, int]] = {}
    start = time.monotonic()
    deadline = start + watch_seconds
    next_progress = start + 60.0
    any_scan_ok = False
    saw_any_bulb = False
    scan_errors = 0
    successful_scans = 0
    last_scan_failed = False
    consec_scan_errors = 0
    max_consecutive_scan_errors = 0
    outage_start: float | None = None
    max_outage_seconds = 0.0
    last_scan_err: WizError | None = None

    def _publish(mac: str, ip: str, payload: dict[str, Any], label: str) -> bool:
        try:
            path = write_backup_atomic(backup_dir, mac, payload)
        except (OSError, ValueError, RuntimeError) as exc:
            failed[mac] = BackupOutcome(mac=mac, ip=ip, error=f"Backup write failed: {exc}")
            print(f"[!] Backup write failed for {format_mac_label(mac)} ({ip}): {exc}")
            return False
        saved[mac] = BackupOutcome(mac=mac, ip=ip, path=path)
        failed.pop(mac, None)
        print(f"[+] {label} — backed up {format_mac_label(mac)} ({ip}): {path}")
        return True

    def _collect_one(bulb: DiscoveredBulb) -> tuple[str, str, dict[str, Any] | None, str | None]:
        try:
            sys_cfg = get_system_config(bulb.ip, expected_mac=bulb.mac, timeout=1.5, retries=2)
            _, payload = _collect_backup_payload(bulb.ip, sys_cfg, allow_partial=allow_partial)
            return bulb.mac, bulb.ip, payload, None
        except (WizError, ValueError, OSError, RuntimeError) as exc:
            return bulb.mac, bulb.ip, None, str(exc)

    def _flush_remaining_staged(reason_label: str) -> None:
        interrupted = False
        for mac in list(staged):
            ip, payload, _, _ = staged[mac]
            incomplete_macs.add(mac)
            try:
                _publish(mac, ip, payload, reason_label)
            except KeyboardInterrupt:
                interrupted = True
                failed[mac] = BackupOutcome(mac=mac, ip=ip, error="Interrupted while writing backup")
            finally:
                staged.pop(mac, None)
        if interrupted:
            raise KeyboardInterrupt

    try:
        while True:
            scan_ok = False
            try:
                bulbs = scan_lan_bulbs(cidr=cidr, broadcast_addr=broadcast_addr, timeout=2.5)
                any_scan_ok = True
                successful_scans += 1
                scan_ok = True
                last_scan_failed = False
            except WizError as exc:
                scan_errors += 1
                last_scan_failed = True
                last_scan_err = exc
                print(f"[!] Transient subnet scan error: {exc}")
                bulbs = {}

            now = time.monotonic()

            if not scan_ok:
                consec_scan_errors += 1
                max_consecutive_scan_errors = max(max_consecutive_scan_errors, consec_scan_errors)
                if outage_start is None:
                    outage_start = now
                else:
                    max_outage_seconds = max(max_outage_seconds, now - outage_start)
                # Never advance miss counters on a failed scan; clear window_start so
                # monitoring restarts cleanly on the next successful observation.
                for mac in list(staged):
                    ip, payload, _, _ = staged[mac]
                    staged[mac] = (ip, payload, None, 0)
            else:
                if outage_start is not None:
                    max_outage_seconds = max(max_outage_seconds, now - outage_start)
                    outage_start = None
                consec_scan_errors = 0
                if bulbs:
                    saw_any_bulb = True
                for b in bulbs.values():
                    if not allow_other_fw and not is_affected_fw_version(b.fw_version):
                        skipped_other_fw[b.mac] = (b.ip, b.fw_version)

                if filter_healthy and staged:
                    for mac in list(staged):
                        ip, payload, window_start, consec_miss = staged[mac]
                        if mac in bulbs:
                            if window_start is None:
                                staged[mac] = (bulbs[mac].ip, payload, now, 0)
                            elif (now - window_start) >= healthy_threshold:
                                del staged[mac]
                                skipped_healthy[mac] = bulbs[mac].ip
                                print(
                                    f"[*] Skipping {format_mac_label(mac)} ({bulbs[mac].ip}): stayed online "
                                    f"{int(now - window_start)}s — already healthy."
                                )
                            else:
                                staged[mac] = (bulbs[mac].ip, payload, window_start, 0)
                        else:
                            consec_miss += 1
                            if consec_miss >= 2:
                                confirmed_affected.add(mac)
                                label = (
                                    f"Confirmed affected (dropped after {int(now - window_start)}s)"
                                    if window_start is not None
                                    else "Confirmed affected (dropped offline)"
                                )
                                _publish(mac, ip, payload, label)
                                staged.pop(mac, None)
                            else:
                                staged[mac] = (ip, payload, window_start, consec_miss)

                eligible = [
                    b
                    for b in bulbs.values()
                    if b.mac not in saved
                    and b.mac not in skipped_healthy
                    and b.mac not in staged
                    and (allow_other_fw or is_affected_fw_version(b.fw_version))
                ]
                if eligible:
                    workers = max(1, min(max_workers, len(eligible)))
                    with ThreadPoolExecutor(max_workers=workers) as pool:
                        for fut in as_completed([pool.submit(_collect_one, b) for b in eligible]):
                            mac, ip, payload, err = fut.result()
                            if err is not None or payload is None:
                                failed[mac] = BackupOutcome(mac=mac, ip=ip, error=err or "backup failed")
                                print(f"[!] Backup attempt failed for {format_mac_label(mac)}: {err}")
                            elif mac in confirmed_affected:
                                # Already confirmed affected earlier (e.g. previous write failed):
                                # retry publishing directly and never reclassify as healthy.
                                _publish(mac, ip, payload, "Confirmed affected (retry)")
                            elif filter_healthy:
                                staged[mac] = (ip, payload, now, 0)
                                failed.pop(mac, None)
                                print(
                                    f"[*] Monitoring {format_mac_label(mac)} ({ip}) for {int(healthy_threshold)}s "
                                    "to verify whether it is healthy or drops..."
                                )
                            else:
                                _publish(mac, ip, payload, "Online")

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

        if staged:
            _flush_remaining_staged("Watch deadline reached before health window ended (inconclusive)")
    except KeyboardInterrupt:
        if staged:
            _flush_remaining_staged("Interrupted before health window ended (inconclusive)")
        raise

    if not any_scan_ok and last_scan_err is not None:
        raise last_scan_err

    print("\n=== Subnet Backup Summary ===")
    for mac, out in saved.items():
        tag = "backed up (inconclusive)" if mac in incomplete_macs else "backed up"
        print(f"  {format_mac_label(mac)} ({out.ip}): {tag} -> {out.path}")
    for mac, ip in skipped_healthy.items():
        print(
            f"  {format_mac_label(mac)} ({ip}): skipped "
            f"(already healthy, stayed online >= {int(healthy_threshold)}s)"
        )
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

    if outage_start is not None:
        max_outage_seconds = max(max_outage_seconds, time.monotonic() - outage_start)

    return WatchBackupResult(
        outcomes=combined,
        skipped_healthy=skipped_healthy,
        skipped_other_fw=skipped_other_fw,
        incomplete_macs=frozenset(incomplete_macs),
        saw_any_bulb=saw_any_bulb,
        scan_errors=scan_errors,
        successful_scans=successful_scans,
        last_scan_failed=last_scan_failed,
        max_consecutive_scan_errors=max_consecutive_scan_errors,
        max_outage_seconds=max_outage_seconds,
        filtered_healthy=filter_healthy,
    )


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
