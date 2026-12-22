"""Fixed-host SoftAP HTTP client (192.168.56.1) and unified provisioning flows."""

from __future__ import annotations

import errno
import http.client
import ipaddress
import json
import socket
import sys
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from .backup import ProvisionTarget
from .crypto import build_softap_pairing_payload
from .errors import (
    WizError,
    WizHttpStatusError,
    WizIdentityError,
    WizJoinFailedError,
    WizMalformedReplyError,
    WizTimeoutError,
    WizTransportError,
)
from .validation import (
    format_mac_label,
    is_affected_fw_version,
    normalize_mac,
    validate_positive_finite,
    validate_unicast_ipv4,
)
from .wifi import (
    SOFTAP_NETWORK,
    WifiController,
    filter_candidate_wizconfig_ssids,
    is_softap_client_ip,
)

SOFTAP_HOST = "192.168.56.1"
SOFTAP_PORT = 80
MAX_HTTP_BODY_BYTES = 65536


class ProvisionStatus(str, Enum):
    """Explicit outcome states for SoftAP provisioning and post-rejoin verification."""

    PROVISIONED = "provisioned"
    COMMIT_UNCONFIRMED = "commit_unconfirmed"
    COMMITTED_NOT_FOUND = "committed_not_found"
    FAILED = "failed"
    NOT_FOUND = "not_found"
    NOT_ATTEMPTED = "not_attempted"
    VERIFY_FAILED = "verify_failed"


@dataclass(frozen=True)
class ProvisionOutcome:
    """Immutable per-bulb outcome produced by SoftAP provisioning and CLI stages."""

    mac: str
    status: ProvisionStatus
    ip: str | None = None
    error: str | None = None

    def with_update(
        self,
        *,
        status: ProvisionStatus | None = None,
        ip: str | None = None,
        error: str | None = None,
    ) -> ProvisionOutcome:
        return ProvisionOutcome(
            mac=self.mac,
            status=status if status is not None else self.status,
            ip=ip if ip is not None else self.ip,
            error=error if error is not None else self.error,
        )


@dataclass(frozen=True)
class SweepResult:
    """Aggregate result of an automatic SoftAP provisioning sweep."""

    outcomes: dict[str, ProvisionOutcome]
    sweep_error: str | None = None
    skipped: dict[str, str] | None = None


def check_softap_address_conflict() -> str | None:
    """Detect if 192.168.56.1 is already owned by a local interface (e.g., VirtualBox)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind((SOFTAP_HOST, 0))
        return (
            f"Local host interface owns {SOFTAP_HOST} (commonly VirtualBox host-only networking). "
            "Disable or renumber that adapter before joining WiZConfig_XXXX."
        )
    except OSError as exc:
        if exc.errno == errno.EADDRNOTAVAIL:
            return None
        return f"Unable to verify SoftAP address availability for {SOFTAP_HOST}: {exc}"
    finally:
        sock.close()


def _wiz_http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    timeout: float = 5.0,
    expect_json: bool = True,
) -> dict[str, Any]:
    """
    Direct HTTP/1.1 request to a single local bulb IP using http.client.HTTPConnection:
      - Never uses environment HTTP proxies.
      - Never follows 3xx redirects.
      - Bounds response read to MAX_HTTP_BODY_BYTES.
      - Normalizes all socket and HTTP errors into WizError subclasses.
    """
    if not path.startswith("/"):
        raise ValueError(f"SoftAP path must start with '/': {path!r}")
    payload = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Host": host, "Accept": "application/json", "Connection": "close"}
    if payload is not None:
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(payload))

    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    sent = False
    try:
        conn.request(method, path, body=payload, headers=headers)
        sent = True
        resp = conn.getresponse()
        status = resp.status
        raw = resp.read(MAX_HTTP_BODY_BYTES + 1)
    except (http.client.RemoteDisconnected, http.client.IncompleteRead, ConnectionResetError, BrokenPipeError) as exc:
        raise WizTransportError(
            f"SoftAP {method} {path} connection closed: {exc}",
            disconnected_after_send=sent,
        ) from exc
    except TimeoutError as exc:
        raise WizTimeoutError(f"SoftAP {method} {path} timed out: {exc}") from exc
    except (OSError, http.client.HTTPException) as exc:
        raise WizTransportError(
            f"SoftAP {method} {path} transport error: {exc}",
            disconnected_after_send=False,
        ) from exc
    finally:
        conn.close()

    if len(raw) > MAX_HTTP_BODY_BYTES:
        raise WizMalformedReplyError(f"SoftAP {path} response exceeded {MAX_HTTP_BODY_BYTES} bytes")
    if status != 200:
        raise WizHttpStatusError(method, path, status)

    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        if expect_json:
            raise WizMalformedReplyError(f"SoftAP {method} {path} returned empty body")
        return {}
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        if expect_json:
            raise WizMalformedReplyError(f"SoftAP {method} {path} returned non-JSON body") from exc
        return {}
    if not isinstance(parsed, dict):
        if expect_json:
            raise WizMalformedReplyError(f"SoftAP {method} {path} returned non-object JSON")
        return {}
    return parsed


def softap_http_request(
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    timeout: float = 5.0,
    expect_json: bool = True,
) -> dict[str, Any]:
    """Fixed-host HTTP/1.1 request to http://192.168.56.1:80."""
    return _wiz_http_request(
        SOFTAP_HOST,
        SOFTAP_PORT,
        method,
        path,
        body=body,
        timeout=timeout,
        expect_json=expect_json,
    )


def complete_provision_over_lan(
    ip: str,
    expected_mac: str,
    *,
    attempts: int = 4,
    retry_delay: float = 2.0,
) -> bool:
    """
    LAN fallback for bulbs whose SoftAP POST /complete timed out after joining LAN
    (status==5, e.g., due to ESP32-C3 STA+AP channel hopping).

    Verifies exact station MAC and status==5 on http://<lan-ip>/device before sending
    POST /complete. Retries transient post-Wi-Fi-restore transport/timeout failures so
    OS routing/ARP has time to settle. Returns True if /complete returned HTTP 200,
    False if the bulb already exited SoftAP HTTP mode. Raises WizIdentityError on MAC
    mismatch.
    """
    valid_ip = validate_unicast_ipv4(ip)
    addr = ipaddress.IPv4Address(valid_ip)
    if addr.is_global or not addr.is_private or addr in SOFTAP_NETWORK:
        raise ValueError(f"Refusing LAN /complete to non-local or SoftAP IP: {valid_ip!r}")
    norm_mac = normalize_mac(expected_mac)
    total_attempts = max(1, attempts)

    for attempt in range(total_attempts):
        try:
            info = _wiz_http_request(valid_ip, SOFTAP_PORT, "GET", "/device", timeout=4.0, expect_json=True)
        except (WizHttpStatusError, WizMalformedReplyError):
            return False
        except (WizTransportError, WizTimeoutError):
            if attempt + 1 < total_attempts:
                time.sleep(retry_delay)
                continue
            return False

        seen_mac = parse_softap_mac(info)
        if seen_mac != norm_mac:
            raise WizIdentityError(
                f"LAN HTTP /device at {valid_ip} reported MAC {format_mac_label(seen_mac)}, "
                f"expected {format_mac_label(norm_mac)}. Refusing to send /complete."
            )
        if info.get("status") != 5:
            return False

        try:
            _wiz_http_request(valid_ip, SOFTAP_PORT, "POST", "/complete", body={}, timeout=6.0, expect_json=False)
            return True
        except (WizHttpStatusError, WizMalformedReplyError):
            return False
        except (WizTransportError, WizTimeoutError):
            if attempt + 1 < total_attempts:
                time.sleep(retry_delay)
                continue
            return False
    return False


def parse_softap_mac(info: dict[str, Any]) -> str:
    mac_raw = info.get("mac")
    if not isinstance(mac_raw, str):
        raise WizMalformedReplyError("SoftAP /device response missing string 'mac'")
    try:
        return normalize_mac(mac_raw)
    except ValueError as exc:
        raise WizMalformedReplyError("SoftAP /device response contained malformed 'mac'") from exc


def _verify_softap_device_info(info: dict[str, Any], expected_mac: str) -> str:
    seen_mac = parse_softap_mac(info)
    if seen_mac != expected_mac:
        raise WizIdentityError(
            f"SoftAP at {SOFTAP_HOST} reported MAC {format_mac_label(seen_mac)}, "
            f"expected {format_mac_label(expected_mac)}. Refusing to provision wrong bulb."
        )
    return seen_mac


def _wait_softap_device(expected_mac: str | None, timeout: float) -> tuple[str, dict[str, Any]]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            info = softap_http_request("GET", "/device", timeout=2.0, expect_json=True)
            seen_mac = parse_softap_mac(info)
            if expected_mac is not None and seen_mac != expected_mac:
                raise WizIdentityError(
                    f"SoftAP at {SOFTAP_HOST} reported MAC {format_mac_label(seen_mac)}, "
                    f"expected {format_mac_label(expected_mac)}. Refusing to provision wrong bulb."
                )
            return seen_mac, info
        except WizIdentityError:
            raise
        except WizError:
            time.sleep(min(1.5, max(0.0, deadline - time.monotonic())))
    raise WizTimeoutError(f"Timed out waiting for SoftAP /device at {SOFTAP_HOST}")


def _assert_softap_binding(
    wifi: WifiController | None,
    softap_ssid: str | None,
    expected_mac: str,
    *,
    already_verified_device: bool = False,
) -> None:
    if wifi is not None and softap_ssid is not None:
        if not is_softap_client_ip(wifi.get_interface_ipv4()):
            raise WizTransportError(
                f"Lost SoftAP IP lease for '{softap_ssid}' before mutation; aborting to avoid stale identity."
            )
        cur_ssid = wifi.get_current_ssid()
        if cur_ssid is not None:
            if cur_ssid != softap_ssid:
                raise WizTransportError(
                    f"SoftAP association shifted from '{softap_ssid}' to another network before mutation."
                )
        elif not already_verified_device:
            # When OS redacts SSID and we have not just verified /device on this link,
            # re-verify exact station MAC on /device right before mutation.
            info = softap_http_request("GET", "/device", timeout=6.0, expect_json=True)
            _verify_softap_device_info(info, expected_mac)


def _send_and_confirm_complete(
    expected_mac: str,
    wifi: WifiController | None,
    softap_ssid: str | None,
    *,
    already_verified_device: bool = False,
) -> ProvisionStatus:
    """
    Send POST /complete.
      - HTTP 200 -> PROVISIONED.
      - Ambiguous disconnect or timeout -> probe /device once (rejoining if needed):
        * If the same MAC still answers /device, retry POST /complete once.
        * Any subsequent failure after an ambiguous first /complete returns COMMIT_UNCONFIRMED
          so mandatory LAN identity verification still runs.
    """
    _assert_softap_binding(
        wifi,
        softap_ssid,
        expected_mac,
        already_verified_device=already_verified_device,
    )
    try:
        softap_http_request("POST", "/complete", body={}, timeout=8.0, expect_json=False)
        print("[+] SoftAP /complete acknowledged (HTTP 200).")
        return ProvisionStatus.PROVISIONED
    except (WizTransportError, WizTimeoutError) as first_exc:
        print(f"[*] /complete outcome ambiguous ({first_exc}); checking whether SoftAP is still up...")

    try:
        if wifi is not None and softap_ssid is not None and not wifi.verify_softap_link(softap_ssid):
            wifi.connect_softap(softap_ssid, dhcp_timeout=10.0)
        info = softap_http_request("GET", "/device", timeout=6.0, expect_json=True)
        _verify_softap_device_info(info, expected_mac)
    except WizError:
        print("[*] SoftAP no longer confirmed for target MAC; treating commit as unconfirmed until LAN check.")
        return ProvisionStatus.COMMIT_UNCONFIRMED

    print("[*] SoftAP still active for target MAC; retrying POST /complete once...")
    try:
        _assert_softap_binding(wifi, softap_ssid, expected_mac, already_verified_device=True)
        softap_http_request("POST", "/complete", body={}, timeout=8.0, expect_json=False)
        print("[+] SoftAP /complete acknowledged on retry (HTTP 200).")
        return ProvisionStatus.PROVISIONED
    except WizError:
        return ProvisionStatus.COMMIT_UNCONFIRMED


def _is_non_five_status(status: Any) -> bool:
    return type(status) is int and status in (0, 1, 2, 3, 4)


def provision_connected_softap(
    target: ProvisionTarget,
    dev_info: dict[str, Any],
    ssid: str,
    password: str,
    env: str,
    open_network: bool = False,
    join_timeout: float = 120.0,
    wifi: WifiController | None = None,
    softap_ssid: str | None = None,
    allow_other_fw: bool = False,
) -> ProvisionOutcome:
    """
    Submit /pairing, wait for status==5 (verifying exact station MAC on every poll),
    and commit via /complete on an already-connected SoftAP.
    """
    _verify_softap_device_info(dev_info, target.mac)
    fw = str(dev_info.get("fw") or "")
    if not allow_other_fw and not is_affected_fw_version(fw):
        raise WizIdentityError(
            f"SoftAP bulb {format_mac_label(target.mac)} reports firmware {fw!r}, not 1.39.x "
            "(only 1.39.x is affected; pass --allow-other-fw to override)."
        )
    initial_status = dev_info.get("status")
    print(
        f"[+] Verified SoftAP target {format_mac_label(target.mac)} "
        f"(fw={fw}, initial_status={initial_status})."
    )

    payload = build_softap_pairing_payload(
        ssid=ssid,
        password=password,
        home_id=target.home_id,
        env=env,
        reg=target.reg,
        open_network=open_network,
    )
    _assert_softap_binding(wifi, softap_ssid, target.mac)
    print(
        f"[*] Submitting obfuscated Wi-Fi credentials (env={env!r}, reg={target.reg!r}) "
        f"to http://{SOFTAP_HOST}/pairing..."
    )
    try:
        softap_http_request("POST", "/pairing", body=payload, timeout=5.0, expect_json=False)
    except WizTimeoutError:
        print("[*] /pairing response timed out (possible radio channel shift); polling /device...")
    except WizTransportError as exc:
        if not exc.disconnected_after_send:
            raise
        print("[*] Connection closed reading /pairing response (radio channel shift); polling /device...")

    print(f"[*] Waiting up to {int(join_timeout)}s for bulb Wi-Fi verification (GET /device -> status==5).")
    if wifi is None:
        print("    If your OS auto-leaves the no-internet WiZConfig_XXXX AP, manually reconnect to it.")

    verify_deadline = time.monotonic() + join_timeout
    reported_ip: str | None = None
    consecutive_join_fail = 0
    last_status: Any = None
    saw_non_five = _is_non_five_status(initial_status)
    connected = False
    rejoin_attempts = 0

    while time.monotonic() < verify_deadline:
        time.sleep(min(2.0, max(0.0, verify_deadline - time.monotonic())))
        try:
            info = softap_http_request("GET", "/device", timeout=3.0, expect_json=True)
            _verify_softap_device_info(info, target.mac)
        except WizIdentityError:
            raise
        except WizError:
            if (
                wifi is not None
                and softap_ssid is not None
                and rejoin_attempts < 2
                and not wifi.verify_softap_link(softap_ssid)
            ):
                rejoin_attempts += 1
                print(
                    f"[*] OS left '{softap_ssid}' while waiting for status==5; "
                    f"auto-rejoining ({rejoin_attempts}/2)..."
                )
                try:
                    wifi.connect_softap(softap_ssid, dhcp_timeout=15.0)
                except WizError as exc:
                    print(f"[!] Auto-rejoin attempt {rejoin_attempts}/2 failed: {exc}")
            continue

        last_status = info.get("status")
        if _is_non_five_status(last_status):
            saw_non_five = True
        if last_status == 5:
            if not saw_non_five:
                # Stale status==5 left over from an earlier attempt before /pairing took effect
                continue
            connected = True
            raw_ip = info.get("ip")
            if isinstance(raw_ip, str):
                try:
                    reported_ip = validate_unicast_ipv4(raw_ip)
                except ValueError:
                    reported_ip = None
            break
        if isinstance(last_status, int) and not isinstance(last_status, bool) and last_status in (2, 3, 4):
            consecutive_join_fail += 1
            if consecutive_join_fail >= 2:
                raise WizJoinFailedError(
                    f"Bulb failed to join Wi-Fi (SoftAP status={last_status}). "
                    "Credentials were NOT committed; verify SSID/password and retry."
                )
        else:
            consecutive_join_fail = 0

    if not connected:
        raise WizTimeoutError(
            f"Timed out waiting for SoftAP status==5 (last_status={last_status}). "
            "Credentials were NOT committed."
        )

    print("[+] Bulb joined Wi-Fi (status=5). Sending POST /complete to commit NVS & exit SoftAP...")
    commit_status = _send_and_confirm_complete(
        target.mac,
        wifi=wifi,
        softap_ssid=softap_ssid,
        already_verified_device=True,
    )
    return ProvisionOutcome(
        mac=target.mac,
        status=commit_status,
        ip=reported_ip or target.ip,
        error=None if commit_status == ProvisionStatus.PROVISIONED else "SoftAP /complete not directly acknowledged",
    )


def run_manual_softap_provisioning(
    target: ProvisionTarget,
    ssid: str,
    password: str,
    env: str,
    open_network: bool = False,
    wait_timeout: float = 180.0,
    join_timeout: float = 120.0,
    allow_other_fw: bool = False,
) -> ProvisionOutcome:
    """Manual Wi-Fi switching flow for a single target bulb."""
    validate_positive_finite(wait_timeout, "wait_timeout")
    validate_positive_finite(join_timeout, "join_timeout")
    conflict = check_softap_address_conflict()
    if conflict:
        raise WizTransportError(conflict)

    print(
        "\n[*] Connect this computer to the bulb's open Wi-Fi network named 'WiZConfig_XXXX'\n"
        "    (Note: XXXX is the last 4 hex digits of the bulb's SoftAP MAC, which on ESP32-C3\n"
        "    may differ by +1 from the station MAC; this script verifies exact station MAC via /device.)"
    )
    print(f"    Waiting up to {int(wait_timeout)}s for http://{SOFTAP_HOST}/device...")
    _, dev_info = _wait_softap_device(expected_mac=target.mac, timeout=wait_timeout)
    return provision_connected_softap(
        target=target,
        dev_info=dev_info,
        ssid=ssid,
        password=password,
        env=env,
        open_network=open_network,
        join_timeout=join_timeout,
        allow_other_fw=allow_other_fw,
    )


def run_auto_softap_provisioning(
    targets: list[ProvisionTarget] | None,
    ssid: str,
    password: str,
    env: str,
    wifi: WifiController,
    open_network: bool = False,
    wait_timeout: float = 300.0,
    join_timeout: float = 120.0,
    scan_all_wizconfig: bool = False,
    scan_interval: float = 4.0,
    retry_cooldown: float = 15.0,
    open_pairing_home: tuple[int, str] | None = None,
    max_count: int | None = None,
    idle_timeout: float = 30.0,
    allow_other_fw: bool = False,
    warn_large_batch: int | None = None,
) -> SweepResult:
    """
    Unified hands-free automatic SoftAP coordinator.
      - Allowlist mode (`targets` supplied): provisions only the specified backed-up MACs.
      - Open pairing mode (`open_pairing_home=(home_id, reg)`): provisions any 1.39.x bulb
        currently broadcasting WiZConfig_XXXX (up to `max_count` committed bulbs, or until
        `idle_timeout`s with zero unresolved APs remaining).
      - Restores LAN Wi-Fi in softap_session() on exit, error, or interrupt.
    """
    if bool(targets) == (open_pairing_home is not None):
        raise ValueError("Specify exactly one of `targets` or `open_pairing_home`")
    validate_positive_finite(wait_timeout, "wait_timeout")
    validate_positive_finite(join_timeout, "join_timeout")
    validate_positive_finite(idle_timeout, "idle_timeout")
    if max_count is not None and max_count <= 0:
        raise ValueError(f"max_count must be > 0, got {max_count}")

    conflict = check_softap_address_conflict()
    if conflict:
        raise WizTransportError(conflict)

    open_mode = open_pairing_home is not None
    pending: dict[str, ProvisionTarget] = {t.mac: t for t in (targets or [])}
    outcomes: dict[str, ProvisionOutcome] = {}
    skipped: dict[str, str] = {}
    cooldown_until: dict[str, float] = {}
    resolved_ssids: set[str] = set()  # SSIDs confirmed completed or skipped non-1.39
    seen_candidate_ssids: set[str] = set()
    consecutive_scan_errors = 0
    sweep_error: str | None = None
    last_activity: float | None = None
    last_unresolved_ssids: list[str] = []
    warned_large_open_batch = False

    deadline = time.monotonic() + wait_timeout
    if open_mode:
        count_note = f"up to {max_count} bulb(s)" if max_count else f"all pairing 1.39.x bulbs (idle stop {int(idle_timeout)}s)"
        print(f"\n[*] Auto-Wi-Fi (--any-pairing): scanning for {count_note} on {wifi.interface}...")
    else:
        print(
            f"\n[*] Auto-Wi-Fi: waiting up to {int(wait_timeout)}s for {len(pending)} bulb(s) "
            f"on {wifi.interface}..."
        )

    def _committed_count() -> int:
        return sum(
            1
            for o in outcomes.values()
            if o.status in (ProvisionStatus.PROVISIONED, ProvisionStatus.COMMIT_UNCONFIRMED)
        )

    def _done() -> bool:
        if not open_mode:
            return not pending
        if max_count is not None and _committed_count() >= max_count:
            return True
        return False

    try:
        with wifi.softap_session():
            while not _done() and time.monotonic() < deadline:
                try:
                    scanned = wifi.scan_wizconfig_ssids()
                    consecutive_scan_errors = 0
                except WizError as exc:
                    consecutive_scan_errors += 1
                    print(f"[!] Transient Wi-Fi scan error ({consecutive_scan_errors}/5): {exc}")
                    if consecutive_scan_errors >= 5:
                        sweep_error = f"Aborted after 5 consecutive Wi-Fi scan failures: {exc}"
                        for mac, target in list(pending.items()):
                            outcomes[mac] = ProvisionOutcome(
                                mac=mac,
                                status=ProvisionStatus.FAILED,
                                ip=target.ip,
                                error=sweep_error,
                            )
                            del pending[mac]
                        break
                    time.sleep(min(scan_interval, max(0.0, deadline - time.monotonic())))
                    continue

                now = time.monotonic()
                if open_mode:
                    matching = filter_candidate_wizconfig_ssids(scanned, [], include_all_wizconfig=True)
                    unresolved = [s for s in matching if s not in resolved_ssids]
                    last_unresolved_ssids = unresolved
                    if (
                        warn_large_batch is not None
                        and not warned_large_open_batch
                        and len(unresolved) > warn_large_batch
                    ):
                        warned_large_open_batch = True
                        print(
                            f"[!] Warning: detected {len(unresolved)} WiZConfig_XXXX AP(s) at once "
                            f"(recommended <= {warn_large_batch} per 10-minute SoftAP window). "
                            "Continuing so already-reset bulbs are not left unconfigured."
                        )
                    candidates = [s for s in unresolved if cooldown_until.get(s, 0.0) <= now]
                else:
                    matching = filter_candidate_wizconfig_ssids(
                        scanned, list(pending.keys()), include_all_wizconfig=scan_all_wizconfig
                    )
                    candidates = [s for s in matching if cooldown_until.get(s, 0.0) <= now]
                seen_candidate_ssids.update(matching)

                if not candidates:
                    if open_mode and not last_unresolved_ssids:
                        if last_activity is not None and (now - last_activity) >= idle_timeout:
                            print(f"[*] No unresolved WiZConfig_XXXX APs seen for {int(idle_timeout)}s; finishing sweep.")
                            break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    time.sleep(min(scan_interval, remaining))
                    continue

                for cand_ssid in candidates:
                    remaining = deadline - time.monotonic()
                    if _done() or remaining <= 0:
                        break

                    status_hint = (
                        f"{_committed_count()} provisioned" if open_mode else f"{len(pending)} remaining"
                    )
                    print(f"\n[*] Joining SoftAP '{cand_ssid}' ({status_hint})...")
                    last_activity = time.monotonic()
                    try:
                        wifi.connect_softap(cand_ssid, dhcp_timeout=min(25.0, max(5.0, remaining)))
                        seen_mac, dev_info = _wait_softap_device(
                            expected_mac=None, timeout=min(15.0, max(3.0, deadline - time.monotonic()))
                        )
                    except WizError as exc:
                        cooldown_until[cand_ssid] = time.monotonic() + retry_cooldown
                        last_activity = time.monotonic()
                        print(
                            f"[!] Could not reach '{cand_ssid}' ({exc}); "
                            f"cooling down {int(retry_cooldown)}s before retry."
                        )
                        continue

                    if open_mode:
                        if seen_mac in outcomes:
                            resolved_ssids.add(cand_ssid)
                            cooldown_until[cand_ssid] = time.monotonic() + retry_cooldown
                            print(
                                f"[*] '{cand_ssid}' answered as already-processed "
                                f"{format_mac_label(seen_mac)}; skipping."
                            )
                            continue
                        fw = str(dev_info.get("fw") or "")
                        if not allow_other_fw and not is_affected_fw_version(fw):
                            resolved_ssids.add(cand_ssid)
                            skipped[seen_mac] = f"firmware {fw!r} (not affected; only 1.39.x needs this fix)"
                            print(
                                f"[*] Skipping '{cand_ssid}' ({format_mac_label(seen_mac)}): "
                                f"firmware is {fw!r}, not 1.39.x (pass --allow-other-fw to include)."
                            )
                            continue
                        assert open_pairing_home is not None
                        home_id, reg = open_pairing_home
                        target = ProvisionTarget(
                            mac=seen_mac,
                            home_id=home_id,
                            reg=reg,
                            ip=None,
                            backup_path=Path("<auto>"),
                        )
                    else:
                        if seen_mac not in pending:
                            cooldown_until[cand_ssid] = time.monotonic() + retry_cooldown
                            if seen_mac not in outcomes:
                                skipped[seen_mac] = "not in target allowlist"
                            print(
                                f"[*] '{cand_ssid}' answered as non-pending {format_mac_label(seen_mac)}; "
                                f"cooling down {int(retry_cooldown)}s."
                            )
                            continue
                        fw = str(dev_info.get("fw") or "")
                        if not allow_other_fw and not is_affected_fw_version(fw):
                            skipped[seen_mac] = f"firmware {fw!r} (not affected; only 1.39.x needs this fix)"
                            del pending[seen_mac]
                            print(
                                f"[*] Skipping target {format_mac_label(seen_mac)}: "
                                f"firmware is {fw!r}, not 1.39.x (pass --allow-other-fw to include)."
                            )
                            continue
                        target = pending[seen_mac]

                    try:
                        item_join_budget = min(join_timeout, max(15.0, deadline - time.monotonic()))
                        outcome = provision_connected_softap(
                            target=target,
                            dev_info=dev_info,
                            ssid=ssid,
                            password=password,
                            env=env,
                            open_network=open_network,
                            join_timeout=item_join_budget,
                            wifi=wifi,
                            softap_ssid=cand_ssid,
                            allow_other_fw=allow_other_fw,
                        )
                        outcomes[target.mac] = outcome
                        resolved_ssids.add(cand_ssid)
                        last_activity = time.monotonic()
                        if not open_mode:
                            del pending[target.mac]
                        progress = (
                            f"{_committed_count()} provisioned"
                            if open_mode
                            else f"{len(outcomes)}/{len(targets or [])} done"
                        )
                        print(
                            f"[+] Finished {format_mac_label(target.mac)} "
                            f"({outcome.status.value}, {progress})."
                        )
                    except WizError as exc:
                        outcomes[target.mac] = ProvisionOutcome(
                            mac=target.mac,
                            status=ProvisionStatus.FAILED,
                            ip=target.ip,
                            error=str(exc),
                        )
                        resolved_ssids.add(cand_ssid)
                        last_activity = time.monotonic()
                        if not open_mode:
                            del pending[target.mac]
                        print(f"[!] Failed {format_mac_label(target.mac)}: {exc}")
    except WizError:
        if outcomes:
            committed = [
                format_mac_label(m)
                for m, o in outcomes.items()
                if o.status in (ProvisionStatus.PROVISIONED, ProvisionStatus.COMMIT_UNCONFIRMED)
            ]
            if committed:
                print(
                    f"[!] Already-committed bulb(s) before error: {', '.join(committed)}. "
                    "Once back on your LAN, run 'verify' on those bulbs.",
                    file=sys.stderr,
                )
        raise

    if open_mode and sweep_error is None:
        never_resolved = sorted(seen_candidate_ssids - resolved_ssids)
        if max_count is not None and _committed_count() < max_count:
            sweep_error = f"Requested --count {max_count}, but only {_committed_count()} bulb(s) committed before timeout"
        elif max_count is None and never_resolved:
            sweep_error = (
                f"Sweep ended with {len(never_resolved)} unresolved WiZConfig_XXXX AP(s) "
                f"that could not be provisioned: {', '.join(never_resolved)}"
            )

    for mac, target in pending.items():
        status = ProvisionStatus.NOT_ATTEMPTED if seen_candidate_ssids else ProvisionStatus.NOT_FOUND
        reason = (
            f"Wait timeout ({int(wait_timeout)}s) expired before provisioning completed"
            if status == ProvisionStatus.NOT_ATTEMPTED
            else f"Matching SoftAP not found within {int(wait_timeout)}s"
        )
        outcomes[mac] = ProvisionOutcome(mac=mac, status=status, ip=target.ip, error=reason)

    return SweepResult(outcomes=outcomes, sweep_error=sweep_error, skipped=skipped or None)
