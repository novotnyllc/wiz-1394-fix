"""Fixed-host SoftAP HTTP client (192.168.56.1) and unified provisioning flows."""

from __future__ import annotations

import errno
import http.client
import json
import socket
import sys
import time
from dataclasses import dataclass
from enum import Enum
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
    normalize_mac,
    validate_positive_finite,
    validate_unicast_ipv4,
)
from .wifi import WifiController, filter_candidate_wizconfig_ssids, is_softap_client_ip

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


def softap_http_request(
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    timeout: float = 5.0,
    expect_json: bool = True,
) -> dict[str, Any]:
    """
    Fixed-host HTTP/1.1 request to http://192.168.56.1:80 using http.client.HTTPConnection:
      - Never uses environment HTTP proxies.
      - Never follows 3xx redirects.
      - Bounds response read to MAX_HTTP_BODY_BYTES.
      - Normalizes all socket and HTTP errors into WizError subclasses.
    """
    if not path.startswith("/"):
        raise ValueError(f"SoftAP path must start with '/': {path!r}")
    payload = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Host": SOFTAP_HOST, "Accept": "application/json", "Connection": "close"}
    if payload is not None:
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(payload))

    conn = http.client.HTTPConnection(SOFTAP_HOST, SOFTAP_PORT, timeout=timeout)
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
        else:
            # When OS redacts SSID, re-verify exact station MAC on /device right before mutation.
            info = softap_http_request("GET", "/device", timeout=2.5, expect_json=True)
            _verify_softap_device_info(info, expected_mac)


def _send_and_confirm_complete(
    expected_mac: str,
    wifi: WifiController | None,
    softap_ssid: str | None,
) -> ProvisionStatus:
    """
    Send POST /complete.
      - HTTP 200 -> PROVISIONED.
      - Ambiguous disconnect or timeout -> probe /device once (rejoining if needed):
        * If the same MAC still answers /device, retry POST /complete once.
        * Any subsequent failure after an ambiguous first /complete returns COMMIT_UNCONFIRMED
          so mandatory LAN identity verification still runs.
    """
    _assert_softap_binding(wifi, softap_ssid, expected_mac)
    try:
        softap_http_request("POST", "/complete", body={}, timeout=5.0, expect_json=False)
        print("[+] SoftAP /complete acknowledged (HTTP 200).")
        return ProvisionStatus.PROVISIONED
    except (WizTransportError, WizTimeoutError) as first_exc:
        print(f"[*] /complete outcome ambiguous ({first_exc}); checking whether SoftAP is still up...")

    try:
        if wifi is not None and softap_ssid is not None and not wifi.verify_softap_link(softap_ssid):
            wifi.connect_softap(softap_ssid, dhcp_timeout=10.0)
        info = softap_http_request("GET", "/device", timeout=2.5, expect_json=True)
        _verify_softap_device_info(info, expected_mac)
    except WizError:
        print("[*] SoftAP no longer confirmed for target MAC; treating commit as unconfirmed until LAN check.")
        return ProvisionStatus.COMMIT_UNCONFIRMED

    print("[*] SoftAP still active for target MAC; retrying POST /complete once...")
    try:
        _assert_softap_binding(wifi, softap_ssid, expected_mac)
        softap_http_request("POST", "/complete", body={}, timeout=5.0, expect_json=False)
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
) -> ProvisionOutcome:
    """
    Submit /pairing, wait for status==5 (verifying exact station MAC on every poll),
    and commit via /complete on an already-connected SoftAP.
    """
    _verify_softap_device_info(dev_info, target.mac)
    initial_status = dev_info.get("status")
    print(
        f"[+] Verified SoftAP target {format_mac_label(target.mac)} "
        f"(fw={dev_info.get('fw')}, initial_status={initial_status})."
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
    commit_status = _send_and_confirm_complete(target.mac, wifi=wifi, softap_ssid=softap_ssid)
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
    )


def run_auto_softap_provisioning(
    targets: list[ProvisionTarget],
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
) -> dict[str, ProvisionOutcome]:
    """
    Unified hands-free automatic SoftAP coordinator for 1 or N target bulbs.
      - Scans for matching WiZConfig_XXXX APs, retrying transient scan failures.
      - Uses expiring cooldowns rather than permanent blacklists for transient AP failures
        or stale associations.
      - Isolates per-bulb failures so one bulb's error never aborts or discards the rest.
      - Restores LAN Wi-Fi in softap_session() on exit, error, or interrupt.
    """
    if not targets:
        raise ValueError("At least one target bulb is required")
    validate_positive_finite(wait_timeout, "wait_timeout")
    validate_positive_finite(join_timeout, "join_timeout")
    conflict = check_softap_address_conflict()
    if conflict:
        raise WizTransportError(conflict)

    pending: dict[str, ProvisionTarget] = {t.mac: t for t in targets}
    outcomes: dict[str, ProvisionOutcome] = {}
    cooldown_until: dict[str, float] = {}
    seen_candidate_ssids: set[str] = set()
    consecutive_scan_errors = 0

    deadline = time.monotonic() + wait_timeout
    print(
        f"\n[*] Auto-Wi-Fi: waiting up to {int(wait_timeout)}s for {len(pending)} bulb(s) "
        f"on {wifi.interface}..."
    )

    try:
        with wifi.softap_session():
            while pending and time.monotonic() < deadline:
                try:
                    scanned = wifi.scan_wizconfig_ssids()
                    consecutive_scan_errors = 0
                except WizError as exc:
                    consecutive_scan_errors += 1
                    print(f"[!] Transient Wi-Fi scan error ({consecutive_scan_errors}/5): {exc}")
                    if consecutive_scan_errors >= 5:
                        for mac, target in list(pending.items()):
                            outcomes[mac] = ProvisionOutcome(
                                mac=mac,
                                status=ProvisionStatus.FAILED,
                                ip=target.ip,
                                error=f"Repeated Wi-Fi scan failures: {exc}",
                            )
                            del pending[mac]
                        break
                    time.sleep(min(scan_interval, max(0.0, deadline - time.monotonic())))
                    continue

                now = time.monotonic()
                matching = filter_candidate_wizconfig_ssids(
                    scanned, list(pending.keys()), include_all_wizconfig=scan_all_wizconfig
                )
                seen_candidate_ssids.update(matching)
                candidates = [s for s in matching if cooldown_until.get(s, 0.0) <= now]

                if not candidates:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    time.sleep(min(scan_interval, remaining))
                    continue

                for cand_ssid in candidates:
                    remaining = deadline - time.monotonic()
                    if not pending or remaining <= 0:
                        break

                    print(f"\n[*] Joining SoftAP '{cand_ssid}' ({len(pending)} remaining)...")
                    try:
                        wifi.connect_softap(cand_ssid, dhcp_timeout=min(25.0, max(5.0, remaining)))
                        seen_mac, dev_info = _wait_softap_device(
                            expected_mac=None, timeout=min(15.0, max(3.0, deadline - time.monotonic()))
                        )
                    except WizError as exc:
                        cooldown_until[cand_ssid] = time.monotonic() + retry_cooldown
                        print(
                            f"[!] Could not reach '{cand_ssid}' ({exc}); "
                            f"cooling down {int(retry_cooldown)}s before retry."
                        )
                        continue

                    if seen_mac not in pending:
                        cooldown_until[cand_ssid] = time.monotonic() + retry_cooldown
                        print(
                            f"[*] '{cand_ssid}' answered as non-pending {format_mac_label(seen_mac)}; "
                            f"cooling down {int(retry_cooldown)}s."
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
                        )
                        outcomes[target.mac] = outcome
                        del pending[target.mac]
                        print(
                            f"[+] Finished {format_mac_label(target.mac)} "
                            f"({outcome.status.value}, {len(outcomes)}/{len(targets)} done)."
                        )
                    except WizError as exc:
                        outcomes[target.mac] = ProvisionOutcome(
                            mac=target.mac,
                            status=ProvisionStatus.FAILED,
                            ip=target.ip,
                            error=str(exc),
                        )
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

    for mac, target in pending.items():
        status = ProvisionStatus.NOT_ATTEMPTED if seen_candidate_ssids else ProvisionStatus.NOT_FOUND
        reason = (
            f"Wait timeout ({int(wait_timeout)}s) expired before provisioning completed"
            if status == ProvisionStatus.NOT_ATTEMPTED
            else f"Matching SoftAP not found within {int(wait_timeout)}s"
        )
        outcomes[mac] = ProvisionOutcome(mac=mac, status=status, ip=target.ip, error=reason)

    return outcomes
