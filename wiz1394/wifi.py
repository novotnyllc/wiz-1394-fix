"""Cross-platform OS Wi-Fi switching for hands-free WiZ SoftAP provisioning."""

from __future__ import annotations

import ipaddress
import json
import re
import secrets
import shutil
import signal
import subprocess
import sys
import time
from abc import ABC, abstractmethod
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from .errors import WizError, WizTimeoutError, WizWifiError
from .validation import normalize_mac, validate_positive_finite

SOFTAP_NETWORK = ipaddress.IPv4Network("192.168.56.0/24")
LINK_LOCAL_NETWORK = ipaddress.IPv4Network("169.254.0.0/16")

_WIZCONFIG_RE = re.compile(r"^WiZConfig_[0-9A-Fa-f]{4}$")
_IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,31}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

_JXA_SCAN_SCRIPT = (
    'ObjC.import("CoreWLAN");\n'
    "function run(argv) {\n"
    "  var client = $.CWWiFiClient.sharedWiFiClient;\n"
    "  var ifaceName = (argv && argv.length > 0 && argv[0]) ? argv[0] : null;\n"
    "  var iface = ifaceName ? client.interfaceWithName(ifaceName) : client.interface;\n"
    "  if (!iface || iface.isNil()) { throw new Error('Wi-Fi interface not found: ' + ifaceName); }\n"
    "  var err = Ref();\n"
    "  var nets = iface.scanForNetworksWithNameError($(), err);\n"
    "  if ((!nets || nets.isNil()) && err[0] && !err[0].isNil()) {\n"
    "    throw new Error('CoreWLAN scan error: ' + ObjC.unwrap(err[0].localizedDescription));\n"
    "  }\n"
    "  var cur = iface.ssid;\n"
    "  var curSsid = (cur && !cur.isNil()) ? ObjC.unwrap(cur) : null;\n"
    "  var total = 0, named = 0, out = [];\n"
    "  if (nets && !nets.isNil()) {\n"
    "    var arr = nets.allObjects;\n"
    "    total = Number(arr.count);\n"
    "    for (var i = 0; i < total; i++) {\n"
    "      var s = arr.objectAtIndex(i).ssid;\n"
    "      if (s && !s.isNil()) { named++; out.push(ObjC.unwrap(s)); }\n"
    "    }\n"
    "  }\n"
    "  return JSON.stringify({\n"
    "    iface: ObjC.unwrap(iface.interfaceName),\n"
    "    power: Boolean(iface.powerOn),\n"
    "    current_ssid: curSsid,\n"
    "    total: total,\n"
    "    named: named,\n"
    "    ssids: out\n"
    "  });\n"
    "}\n"
)

_JXA_INFO_SCRIPT = (
    'ObjC.import("CoreWLAN");\n'
    "function run(argv) {\n"
    "  var client = $.CWWiFiClient.sharedWiFiClient;\n"
    "  var ifaceName = (argv && argv.length > 0 && argv[0]) ? argv[0] : null;\n"
    "  var iface = ifaceName ? client.interfaceWithName(ifaceName) : client.interface;\n"
    "  if (!iface || iface.isNil()) { throw new Error('Wi-Fi interface not found: ' + ifaceName); }\n"
    "  var cur = iface.ssid;\n"
    "  var curSsid = (cur && !cur.isNil()) ? ObjC.unwrap(cur) : null;\n"
    "  return JSON.stringify({\n"
    "    iface: ObjC.unwrap(iface.interfaceName),\n"
    "    power: Boolean(iface.powerOn),\n"
    "    current_ssid: curSsid\n"
    "  });\n"
    "}\n"
)

_JXA_DISASSOCIATE_SCRIPT = (
    'ObjC.import("CoreWLAN");\n'
    "function run(argv) {\n"
    "  var client = $.CWWiFiClient.sharedWiFiClient;\n"
    "  var ifaceName = (argv && argv.length > 0 && argv[0]) ? argv[0] : null;\n"
    "  var iface = ifaceName ? client.interfaceWithName(ifaceName) : client.interface;\n"
    "  if (!iface || iface.isNil()) { throw new Error('Wi-Fi interface not found: ' + ifaceName); }\n"
    "  iface.disassociate;\n"
    "  return JSON.stringify({ok: true});\n"
    "}\n"
)


def validate_wifi_interface(iface: str) -> str:
    if not isinstance(iface, str) or not _IFACE_RE.fullmatch(iface):
        raise ValueError(f"Invalid Wi-Fi interface name: {iface!r}")
    return iface


def validate_wizconfig_ssid(ssid: str) -> str:
    if not isinstance(ssid, str) or not _WIZCONFIG_RE.fullmatch(ssid):
        raise ValueError(f"Invalid WiZ SoftAP SSID (expected WiZConfig_XXXX): {ssid!r}")
    return ssid


def validate_return_ssid(ssid: str) -> str:
    if not isinstance(ssid, str) or not ssid:
        raise ValueError("Return SSID/profile must be a non-empty string")
    if ssid.startswith("-"):
        raise ValueError(f"Return SSID/profile must not start with '-': {ssid!r}")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in ssid):
        raise ValueError("Return SSID/profile must not contain control characters")
    if len(ssid.encode("utf-8")) > 32:
        raise ValueError("Return SSID/profile exceeds 32 UTF-8 bytes")
    if _WIZCONFIG_RE.fullmatch(ssid):
        raise ValueError(f"Refusing to use a WiZ SoftAP SSID as --return-ssid: {ssid!r}")
    return ssid


def matching_softap_suffixes(mac: str) -> frozenset[str]:
    """
    ESP32-C3 SoftAP SSIDs ('WiZConfig_XXXX') derive XXXX from the SoftAP interface MAC,
    typically STA MAC or STA MAC + 1. Match [-1, +2] mod 65536 to prioritize targets while
    always verifying exact station MAC via GET http://192.168.56.1/device.
    """
    norm = normalize_mac(mac)
    low16 = int(norm[-4:], 16)
    return frozenset(f"{(low16 + delta) & 0xFFFF:04x}" for delta in (-1, 0, 1, 2))


def filter_candidate_wizconfig_ssids(
    scanned_ssids: list[str],
    target_macs: list[str],
    include_all_wizconfig: bool = False,
) -> list[str]:
    """Return deduplicated, strictly validated WiZConfig_XXXX SSIDs matching target MACs."""
    valid_unique: list[str] = []
    seen: set[str] = set()
    for raw in scanned_ssids:
        if isinstance(raw, str) and _WIZCONFIG_RE.fullmatch(raw) and raw not in seen:
            seen.add(raw)
            valid_unique.append(raw)

    allowed_suffixes: set[str] = set()
    for mac in target_macs:
        allowed_suffixes.update(matching_softap_suffixes(mac))

    matched = [s for s in valid_unique if s.split("_", 1)[1].lower() in allowed_suffixes]
    if not include_all_wizconfig:
        return matched
    others = [s for s in valid_unique if s not in matched]
    return matched + others


def is_softap_client_ip(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return addr in SOFTAP_NETWORK and str(addr) != "192.168.56.1"


def is_lan_client_ip(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return (
        not addr.is_loopback
        and not addr.is_unspecified
        and not addr.is_multicast
        and addr not in SOFTAP_NETWORK
        and addr not in LINK_LOCAL_NETWORK
    )


def _split_nmcli_terse(line: str) -> list[str]:
    """Split an nmcli `-t` line honoring backslash-escaped colons."""
    fields: list[str] = []
    buf: list[str] = []
    escaped = False
    for ch in line:
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ":":
            fields.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if escaped:
        buf.append("\\")
    fields.append("".join(buf))
    return fields


def _run_cmd(args: list[str], timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            start_new_session=True,
        )
    except FileNotFoundError as exc:
        raise WizWifiError(f"Required OS command not found: {args[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise WizTimeoutError(f"OS command timed out after {int(timeout)}s: {args[0]}") from exc
    except OSError as exc:
        raise WizWifiError(f"Failed to execute {args[0]}: {exc}") from exc


@contextmanager
def _defer_termination_signals() -> Iterator[None]:
    """Defer SIGINT, SIGTERM, and SIGHUP during brief critical host-radio transitions."""
    received_sig: int | None = None

    def _handler(signum: int, _frame: Any) -> None:
        nonlocal received_sig
        if received_sig is None:
            received_sig = signum

    prev_handlers: list[tuple[int, Any]] = []
    for sig_name in ("SIGINT", "SIGTERM", "SIGHUP"):
        sig_val = getattr(signal, sig_name, None)
        if sig_val is not None:
            try:
                prev = signal.getsignal(sig_val)
                signal.signal(sig_val, _handler)
                prev_handlers.append((sig_val, prev))
            except (ValueError, OSError):
                pass

    try:
        yield
    finally:
        for sig_val, prev in prev_handlers:
            try:
                signal.signal(sig_val, prev)
            except (ValueError, OSError):
                pass
        if received_sig is not None:
            raise KeyboardInterrupt(f"Deferred signal {received_sig}")


class WifiController(ABC):
    """OS-specific Wi-Fi scanner and switcher with verified LAN restoration."""

    def __init__(self, interface: str, return_target: str | None = None) -> None:
        self.interface = validate_wifi_interface(interface)
        self.return_target = validate_return_ssid(return_target) if return_target else None
        self._switched = False
        self._expected_softap_ssid: str | None = None
        self._explicit_restore_succeeded = False
        self._initial_lan_ip: str | None = None

    @abstractmethod
    def preflight(self) -> str:
        """Validate OS tooling, scan capability, non-SoftAP LAN IP, and return target."""

    @abstractmethod
    def scan_wizconfig_ssids(self) -> list[str]:
        """Scan for nearby WiZConfig_XXXX SSIDs (does not disconnect current Wi-Fi)."""

    @abstractmethod
    def get_interface_ipv4(self) -> str | None:
        """Return the interface's current IPv4 address, or None if unassigned."""

    def get_current_ssid(self) -> str | None:
        """Return currently associated SSID if readable by the OS, else None."""
        return None

    @abstractmethod
    def _associate_softap(self, ssid: str) -> None:
        """Issue OS command to join the open WiZConfig_XXXX SoftAP."""

    @abstractmethod
    def _restore_network(self) -> None:
        """Issue OS command(s) to reconnect the adapter to the user's LAN."""

    def _cleanup_temporary_profiles(self) -> None:
        """Delete any temporary SoftAP profiles created during this session."""

    def _verify_restored_association(self, restored_ip: str | None = None) -> None:
        """Raise WizWifiError if the restored association is wrong or unverified after fallback."""
        cur = self.get_current_ssid()
        if cur is not None and self.return_target is not None and cur != self.return_target:
            raise WizWifiError(
                f"Restored Wi-Fi on {self.interface} joined a different network than requested."
            )
        if cur is None and not self._explicit_restore_succeeded:
            if self._initial_lan_ip is not None and restored_ip is not None:
                try:
                    orig_net = ipaddress.IPv4Network(f"{self._initial_lan_ip}/24", strict=False)
                    new_net = ipaddress.IPv4Network(f"{restored_ip}/24", strict=False)
                except ValueError:
                    orig_net = new_net = None
                if orig_net is not None and orig_net == new_net:
                    print(
                        f"[*] Restored LAN IP {restored_ip} in original /24 via OS preferred-network "
                        "fallback (SSID redacted by OS)."
                    )
                    return
            raise WizWifiError(
                f"Restored a LAN IP on {self.interface} via fallback, but active SSID is redacted "
                "so restored network identity could not be verified. Check your Wi-Fi network."
            )

    def verify_softap_link(self, expected_ssid: str) -> bool:
        """Check whether the adapter still holds a SoftAP lease on the expected SoftAP."""
        if not is_softap_client_ip(self.get_interface_ipv4()):
            return False
        cur = self.get_current_ssid()
        if cur is not None and cur != expected_ssid:
            return False
        return True

    def connect_softap(self, ssid: str, dhcp_timeout: float = 25.0) -> str:
        """Join a validated WiZConfig_XXXX AP and wait for a 192.168.56.x DHCP lease."""
        valid_ssid = validate_wizconfig_ssid(ssid)
        validate_positive_finite(dhcp_timeout, "dhcp_timeout")

        self._switched = True
        self._expected_softap_ssid = valid_ssid
        self._associate_softap(valid_ssid)

        deadline = time.monotonic() + dhcp_timeout
        while time.monotonic() < deadline:
            if self.verify_softap_link(valid_ssid):
                ip = self.get_interface_ipv4()
                if ip is not None:
                    return ip
            time.sleep(min(1.0, max(0.0, deadline - time.monotonic())))

        raise WizTimeoutError(
            f"Joined {valid_ssid} on {self.interface}, but did not confirm a 192.168.56.x lease "
            f"within {int(dhcp_timeout)}s."
        )

    def restore_lan(self, dhcp_timeout: float = 45.0) -> str:
        """Restore the host Wi-Fi adapter back to the user's LAN and verify recovery."""
        validate_positive_finite(dhcp_timeout, "dhcp_timeout")

        self._explicit_restore_succeeded = False
        with _defer_termination_signals():
            self._restore_network()

        deadline = time.monotonic() + dhcp_timeout
        while time.monotonic() < deadline:
            ip = self.get_interface_ipv4()
            if is_lan_client_ip(ip):
                assert ip is not None
                self._verify_restored_association(ip)
                self._cleanup_temporary_profiles()
                self._switched = False
                self._expected_softap_ssid = None
                return ip
            time.sleep(min(1.0, max(0.0, deadline - time.monotonic())))

        raise WizWifiError(
            f"Timed out after {int(dhcp_timeout)}s waiting for {self.interface} to recover a LAN IPv4 address. "
            "Reconnect your Wi-Fi manually."
        )

    @contextmanager
    def softap_session(self) -> Iterator[WifiController]:
        """
        Restore LAN Wi-Fi when exiting a SoftAP session.
          - Converts SIGTERM/SIGHUP into KeyboardInterrupt so cleanup runs.
          - If the body succeeded and restoration fails, raises WizWifiError so callers
            never proceed to LAN discovery on a broken network.
          - If the body raised an exception (or KeyboardInterrupt), still attempts restoration
            and preserves the original exception/interrupt.
        """
        installed_sigs: list[tuple[int, Any]] = []

        def _term_handler(_signum: int, _frame: Any) -> None:
            raise KeyboardInterrupt("Terminated during SoftAP session")

        for sig_name in ("SIGTERM", "SIGHUP"):
            sig_val = getattr(signal, sig_name, None)
            if sig_val is not None:
                try:
                    prev = signal.getsignal(sig_val)
                    signal.signal(sig_val, _term_handler)
                    installed_sigs.append((sig_val, prev))
                except (ValueError, OSError):
                    pass

        body_exc: BaseException | None = None
        try:
            yield self
        except BaseException as exc:
            body_exc = exc
            raise
        finally:
            try:
                if self._switched:
                    try:
                        print(f"\n[*] Restoring LAN Wi-Fi on {self.interface}...")
                    except OSError:
                        pass
                    try:
                        lan_ip = self.restore_lan()
                        try:
                            print(f"[+] Restored LAN Wi-Fi on {self.interface} (IP {lan_ip}).")
                        except OSError:
                            pass
                    except BaseException as restore_exc:
                        try:
                            print(
                                f"[!] WARNING: Failed to auto-restore LAN Wi-Fi on {self.interface}: {restore_exc}\n"
                                "    Please reconnect your Wi-Fi network manually.",
                                file=sys.stderr,
                            )
                        except OSError:
                            pass
                        if body_exc is None:
                            raise
            finally:
                for sig_val, prev in installed_sigs:
                    try:
                        signal.signal(sig_val, prev)
                    except (ValueError, OSError):
                        pass


class MacOSWifiController(WifiController):
    """macOS Wi-Fi controller using stock CoreWLAN (JXA) + networksetup + ipconfig."""

    @staticmethod
    def detect_default_interface() -> str:
        proc = _run_cmd(["networksetup", "-listallhardwareports"], timeout=10.0)
        if proc.returncode != 0:
            raise WizWifiError("Unable to list macOS hardware ports via networksetup")
        lines = proc.stdout.splitlines()
        for idx, line in enumerate(lines):
            if line.strip() in ("Hardware Port: Wi-Fi", "Hardware Port: AirPort"):
                if idx + 1 < len(lines) and lines[idx + 1].strip().startswith("Device:"):
                    dev = lines[idx + 1].split(":", 1)[1].strip()
                    return validate_wifi_interface(dev)
        raise WizWifiError("No Wi-Fi hardware port found on macOS; pass --wifi-interface explicitly.")

    def _query_jxa(self, script: str, timeout: float = 20.0) -> dict[str, Any]:
        proc = _run_cmd(
            ["osascript", "-l", "JavaScript", "-e", script, "--", self.interface],
            timeout=timeout,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()
            raise WizWifiError(f"macOS CoreWLAN command failed on {self.interface}: {err}")
        try:
            payload = json.loads(proc.stdout.strip())
        except json.JSONDecodeError as exc:
            raise WizWifiError("Malformed JSON returned by macOS CoreWLAN command") from exc
        if not isinstance(payload, dict):
            raise WizWifiError("Unexpected non-object JSON returned by macOS CoreWLAN command")
        return payload

    def get_current_ssid(self) -> str | None:
        try:
            info = self._query_jxa(_JXA_INFO_SCRIPT, timeout=10.0)
            ssid = info.get("current_ssid")
            if isinstance(ssid, str) and ssid and ssid != "<redacted>":
                return ssid
        except WizError:
            pass
        proc = _run_cmd(["networksetup", "-getairportnetwork", self.interface], timeout=5.0)
        if proc.returncode == 0:
            out = proc.stdout.strip()
            prefix = "Current Wi-Fi Network: "
            if out.startswith(prefix):
                name = out[len(prefix) :].strip()
                if name and name != "<redacted>":
                    return name
        return None

    def _list_preferred_ssids(self) -> list[str]:
        proc = _run_cmd(["networksetup", "-listpreferredwirelessnetworks", self.interface], timeout=10.0)
        if proc.returncode != 0:
            return []
        return [line.strip() for line in proc.stdout.splitlines()[1:] if line.strip()]

    def preflight(self) -> str:
        for tool in ("networksetup", "ipconfig", "osascript"):
            if shutil.which(tool) is None:
                raise WizWifiError(f"Required macOS tool not found in PATH: {tool}")

        cur_ip = self.get_interface_ipv4()
        if is_softap_client_ip(cur_ip):
            raise WizWifiError(
                f"Interface {self.interface} currently has IP {cur_ip} in {SOFTAP_NETWORK}. "
                "Connect to your normal LAN (not 192.168.56.0/24) before running --auto-wifi."
            )
        if is_lan_client_ip(cur_ip):
            self._initial_lan_ip = cur_ip

        # Live scan check proves CoreWLAN works and Location Services isn't redacting all SSIDs.
        scan_data = self._scan_raw()
        if self.return_target is None:
            cur_ssid = scan_data.get("current_ssid")
            if isinstance(cur_ssid, str) and cur_ssid and cur_ssid != "<redacted>":
                self.return_target = validate_return_ssid(cur_ssid)
            else:
                raise WizWifiError(
                    f"macOS redacted the active SSID on {self.interface}. "
                    "Pass --return-ssid <YOUR_HOME_SSID> explicitly so LAN restoration is unambiguous."
                )

        return f"macOS {self.interface} (return network configured)"

    def get_interface_ipv4(self) -> str | None:
        proc = _run_cmd(["ipconfig", "getifaddr", self.interface], timeout=5.0)
        if proc.returncode != 0:
            return None
        text = proc.stdout.strip()
        return text or None

    def _scan_raw(self) -> dict[str, Any]:
        payload = self._query_jxa(_JXA_SCAN_SCRIPT, timeout=25.0)
        if not payload.get("power", True):
            raise WizWifiError(f"Wi-Fi radio on {self.interface} is powered off")
        total = int(payload.get("total") or 0)
        named = int(payload.get("named") or 0)
        if total > 0 and named == 0:
            raise WizWifiError(
                f"macOS CoreWLAN saw {total} network(s) on {self.interface} but redacted all SSIDs. "
                "Grant Location Services access to your terminal app or omit --auto-wifi."
            )
        return payload

    def scan_wizconfig_ssids(self) -> list[str]:
        payload = self._scan_raw()
        ssids = payload.get("ssids")
        if not isinstance(ssids, list):
            return []
        return [s for s in ssids if isinstance(s, str) and _WIZCONFIG_RE.fullmatch(s)]

    def _associate_softap(self, ssid: str) -> None:
        valid_ssid = validate_wizconfig_ssid(ssid)
        proc = _run_cmd(
            ["networksetup", "-setairportnetwork", self.interface, valid_ssid],
            timeout=25.0,
        )
        out = f"{proc.stdout}\n{proc.stderr}".strip()
        if proc.returncode != 0 or "Failed to join" in out or "Could not find network" in out:
            raise WizWifiError(f"Failed to join {valid_ssid} on {self.interface}: {out}")

    def _restore_network(self) -> None:
        # 1. Try explicit return SSID via networksetup; poll up to 15s for DHCP before any fallback.
        if self.return_target:
            try:
                proc = _run_cmd(
                    ["networksetup", "-setairportnetwork", self.interface, self.return_target],
                    timeout=20.0,
                )
                out = f"{proc.stdout}\n{proc.stderr}".strip()
                if proc.returncode == 0 and "Failed to join" not in out and "Could not find" not in out:
                    dhcp_end = time.monotonic() + 15.0
                    while time.monotonic() < dhcp_end:
                        if is_lan_client_ip(self.get_interface_ipv4()):
                            self._explicit_restore_succeeded = True
                            return
                        time.sleep(min(1.0, max(0.0, dhcp_end - time.monotonic())))
            except WizError:
                pass

        # 2. Disassociate via CoreWLAN so macOS auto-joins preferred Keychain network (handles WPA3).
        try:
            self._query_jxa(_JXA_DISASSOCIATE_SCRIPT, timeout=10.0)
        except WizError:
            pass

        wait_end = time.monotonic() + 6.0
        while time.monotonic() < wait_end:
            if is_lan_client_ip(self.get_interface_ipv4()):
                return
            time.sleep(min(1.0, max(0.0, wait_end - time.monotonic())))

        # 3. Last resort: radio off/on with unconditional power-on + retry in finally.
        try:
            try:
                _run_cmd(["networksetup", "-setairportpower", self.interface, "off"], timeout=10.0)
            except WizError:
                pass
            time.sleep(1.0)
        finally:
            last_on_err: str | None = None
            for _ in range(2):
                try:
                    on_proc = _run_cmd(
                        ["networksetup", "-setairportpower", self.interface, "on"],
                        timeout=10.0,
                    )
                    if on_proc.returncode == 0:
                        last_on_err = None
                        break
                    last_on_err = (on_proc.stderr or on_proc.stdout).strip()
                except WizError as exc:
                    last_on_err = str(exc)
            if last_on_err is not None:
                raise WizWifiError(
                    f"Failed to re-enable Wi-Fi power on {self.interface}: {last_on_err}"
                )


class LinuxWifiController(WifiController):
    """Linux Wi-Fi controller using NetworkManager (nmcli) + iproute2 (ip)."""

    def __init__(self, interface: str, return_target: str | None = None) -> None:
        super().__init__(interface, return_target=return_target)
        self._active_nm_uuid: str | None = None
        self._return_nm_uuid: str | None = None
        self._created_softap_profiles: list[str] = []

    @staticmethod
    def detect_default_interface() -> str:
        proc = _run_cmd(["nmcli", "-t", "-f", "DEVICE,TYPE", "device"], timeout=10.0)
        if proc.returncode != 0:
            raise WizWifiError("Unable to query NetworkManager devices via nmcli")
        for line in proc.stdout.splitlines():
            fields = _split_nmcli_terse(line)
            if len(fields) >= 2 and fields[1].strip() == "wifi" and fields[0].strip():
                return validate_wifi_interface(fields[0].strip())
        raise WizWifiError("No Wi-Fi device found via nmcli; pass --wifi-interface explicitly.")

    def _detect_active_connection_uuid(self) -> str | None:
        proc = _run_cmd(["nmcli", "-t", "-f", "UUID,DEVICE", "con", "show", "--active"], timeout=10.0)
        if proc.returncode != 0:
            return None
        for line in proc.stdout.splitlines():
            fields = _split_nmcli_terse(line)
            if len(fields) >= 2 and fields[1].strip() == self.interface:
                uuid_val = fields[0].strip()
                if _UUID_RE.fullmatch(uuid_val):
                    return uuid_val
        return None

    def _resolve_profile_uuid_by_name(self, name: str) -> str:
        proc = _run_cmd(["nmcli", "-t", "-f", "UUID,NAME,TYPE", "con", "show"], timeout=10.0)
        if proc.returncode != 0:
            raise WizWifiError("Unable to list NetworkManager profiles via nmcli")
        matches: list[str] = []
        for line in proc.stdout.splitlines():
            fields = _split_nmcli_terse(line)
            if len(fields) >= 3 and fields[1] == name and "wireless" in fields[2]:
                if _UUID_RE.fullmatch(fields[0]):
                    matches.append(fields[0])
        if not matches:
            raise WizWifiError(
                f"No saved NetworkManager Wi-Fi profile named {name!r} found."
            )
        if len(matches) > 1:
            raise WizWifiError(
                f"Multiple NetworkManager Wi-Fi profiles share name {name!r} ({len(matches)} matches). "
                "Rename or deduplicate profiles before using --return-ssid."
            )
        return matches[0]

    def get_current_ssid(self) -> str | None:
        proc = _run_cmd(
            ["nmcli", "-t", "-f", "ACTIVE,SSID,DEVICE", "dev", "wifi", "list", "ifname", self.interface, "--rescan", "no"],
            timeout=10.0,
        )
        if proc.returncode != 0:
            return None
        for line in proc.stdout.splitlines():
            fields = _split_nmcli_terse(line)
            if len(fields) >= 3 and fields[0] == "yes" and fields[2] == self.interface:
                return fields[1] or None
        return None

    def preflight(self) -> str:
        for tool in ("nmcli", "ip"):
            if shutil.which(tool) is None:
                raise WizWifiError(f"Required Linux tool not found in PATH: {tool}")

        cur_ip = self.get_interface_ipv4()
        if is_softap_client_ip(cur_ip):
            raise WizWifiError(
                f"Interface {self.interface} currently has IP {cur_ip} in {SOFTAP_NETWORK}. "
                "Connect to your normal LAN (not 192.168.56.0/24) before running --auto-wifi."
            )
        if is_lan_client_ip(cur_ip):
            self._initial_lan_ip = cur_ip

        # Always capture the active connection UUID as a fallback even if --return-ssid is given.
        self._active_nm_uuid = self._detect_active_connection_uuid()
        if self.return_target is not None:
            self._return_nm_uuid = self._resolve_profile_uuid_by_name(self.return_target)
        elif self._active_nm_uuid is not None:
            self._return_nm_uuid = self._active_nm_uuid
        else:
            raise WizWifiError(
                f"No active NetworkManager connection on {self.interface}. "
                "Pass --return-ssid <SAVED_NM_PROFILE> explicitly."
            )

        # Verify scan works during preflight so --dry-run catches permission/radio failures.
        self.scan_wizconfig_ssids()
        return f"Linux {self.interface} (return profile resolved)"

    def get_interface_ipv4(self) -> str | None:
        proc = _run_cmd(["ip", "-4", "-o", "addr", "show", "dev", self.interface], timeout=5.0)
        if proc.returncode != 0:
            return None
        for line in proc.stdout.splitlines():
            match = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/\d+", line)
            if match:
                return match.group(1)
        return None

    def scan_wizconfig_ssids(self) -> list[str]:
        proc = _run_cmd(
            ["nmcli", "-t", "-f", "SSID", "dev", "wifi", "list", "ifname", self.interface, "--rescan", "yes"],
            timeout=25.0,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()
            raise WizWifiError(f"nmcli Wi-Fi scan failed on {self.interface}: {err}")
        out: list[str] = []
        for line in proc.stdout.splitlines():
            fields = _split_nmcli_terse(line)
            ssid = fields[0].strip() if fields else ""
            if _WIZCONFIG_RE.fullmatch(ssid):
                out.append(ssid)
        return out

    def _associate_softap(self, ssid: str) -> None:
        valid_ssid = validate_wizconfig_ssid(ssid)
        # Create an exclusively owned, non-autoconnecting temporary profile so we never
        # touch pre-existing profiles and NetworkManager never auto-rejoins an open SoftAP.
        profile_name = f"wiz1394-tmp-{secrets.token_hex(4)}"
        self._created_softap_profiles.append(profile_name)
        add_proc = _run_cmd(
            [
                "nmcli",
                "connection",
                "add",
                "type",
                "wifi",
                "ifname",
                self.interface,
                "con-name",
                profile_name,
                "ssid",
                valid_ssid,
                "connection.autoconnect",
                "no",
            ],
            timeout=15.0,
        )
        if add_proc.returncode != 0:
            self._created_softap_profiles.remove(profile_name)
            err = (add_proc.stderr or add_proc.stdout).strip()
            raise WizWifiError(f"nmcli failed to create temporary profile for {valid_ssid}: {err}")

        proc = _run_cmd(
            ["nmcli", "--wait", "20", "connection", "up", "id", profile_name, "ifname", self.interface],
            timeout=25.0,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()
            raise WizWifiError(f"nmcli failed to join {valid_ssid} on {self.interface}: {err}")

    def _restore_network(self) -> None:
        uuids_to_try: list[str] = []
        if self._return_nm_uuid:
            uuids_to_try.append(self._return_nm_uuid)
        if self._active_nm_uuid and self._active_nm_uuid not in uuids_to_try:
            uuids_to_try.append(self._active_nm_uuid)

        last_err = "No saved NetworkManager UUID available"
        for target_uuid in uuids_to_try:
            try:
                proc = _run_cmd(
                    ["nmcli", "--wait", "30", "connection", "up", "uuid", target_uuid, "ifname", self.interface],
                    timeout=35.0,
                )
                if proc.returncode == 0:
                    self._explicit_restore_succeeded = True
                    return
                last_err = (proc.stderr or proc.stdout).strip()
            except WizError as exc:
                last_err = str(exc)

        raise WizWifiError(f"nmcli failed to restore {self.interface}: {last_err}")

    def _verify_restored_association(self, restored_ip: str | None = None) -> None:
        cur_uuid = self._detect_active_connection_uuid()
        expected = [u for u in (self._return_nm_uuid, self._active_nm_uuid) if u]
        if cur_uuid is None:
            raise WizWifiError(
                f"Unable to confirm active NetworkManager connection on {self.interface} after restore."
            )
        if expected and cur_uuid not in expected:
            raise WizWifiError(
                f"Restored connection on {self.interface} did not match the expected profile."
            )

    def _cleanup_temporary_profiles(self) -> None:
        for profile_name in list(self._created_softap_profiles):
            try:
                proc = _run_cmd(["nmcli", "connection", "delete", "id", profile_name], timeout=10.0)
                if proc.returncode == 0:
                    self._created_softap_profiles.remove(profile_name)
            except WizError:
                pass


def create_wifi_controller(
    interface: str | None = None,
    return_ssid: str | None = None,
    platform: str | None = None,
) -> WifiController:
    """Instantiate the OS-appropriate Wi-Fi controller for --auto-wifi."""
    plat = platform or sys.platform
    if plat == "darwin":
        iface = validate_wifi_interface(interface) if interface else MacOSWifiController.detect_default_interface()
        return MacOSWifiController(iface, return_target=return_ssid)
    if plat.startswith("linux"):
        iface = validate_wifi_interface(interface) if interface else LinuxWifiController.detect_default_interface()
        return LinuxWifiController(iface, return_target=return_ssid)
    raise WizWifiError(
        f"--auto-wifi is supported on macOS and Linux (NetworkManager), not {plat!r}. "
        "Omit --auto-wifi to switch Wi-Fi manually."
    )
