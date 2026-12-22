"""CLI subcommands (discover, backup, provision, batch, verify) and shared orchestration."""

from __future__ import annotations

import argparse
import getpass
import os
import re
import shlex
import stat
import sys
import time
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from .backup import (
    ProvisionTarget,
    collect_backup_dir_paths,
    load_backup_record,
    load_backup_records,
    prepare_provision_targets,
    write_backup_atomic,
)
from .errors import WizError, WizIdentityError, WizTransportError
from .mqtt_reset import (
    DEFAULT_BATCH_SIZE,
    DEFAULT_MQTT_PORT,
    run_mqtt_reset_listener,
)
from .softap import (
    ProvisionOutcome,
    ProvisionStatus,
    check_softap_address_conflict,
    complete_provision_over_lan,
    run_auto_softap_provisioning,
    run_manual_softap_provisioning,
)
from .udp import (
    backup_targets,
    check_firmware_affected,
    discover_bulb_by_mac,
    get_system_config,
    resolve_home_config,
    scan_lan_bulbs,
    wait_for_ip_and_collect_backup,
    watch_and_backup_subnet,
)
from .validation import (
    format_mac_label,
    is_affected_fw_version,
    normalize_mac,
    validate_broadcast_ipv4,
    validate_env,
    validate_home_id,
    validate_local_cidr,
    validate_non_negative_finite,
    validate_positive_finite,
    validate_provisioning_inputs,
    validate_region,
    validate_unicast_ipv4,
)
from .verify import VerifyTarget, verify_rejoin_identity, verify_targets
from .wifi import WifiController, create_wifi_controller


MAX_DOTENV_BYTES = 16384
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _default_dotenv_paths() -> list[Path]:
    cwd_env = Path.cwd() / ".env"
    repo_env = Path(__file__).resolve().parent.parent / ".env"
    paths = [cwd_env]
    try:
        if repo_env.parent.resolve() != cwd_env.parent.resolve():
            paths.append(repo_env)
    except OSError:
        if repo_env != cwd_env:
            paths.append(repo_env)
    return paths


def _parse_dotenv_value(raw_val: str, line_no: int) -> str:
    val = raw_val.strip()
    if not val:
        return ""
    if val[0] == "'":
        if len(val) < 2 or val[-1] != "'":
            raise ValueError(f".env line {line_no}: unterminated single-quoted value")
        return val[1:-1]
    if val[0] == '"':
        if len(val) < 2 or val[-1] != '"':
            raise ValueError(f".env line {line_no}: unterminated double-quoted value")
        inner = val[1:-1]
        out: list[str] = []
        i = 0
        while i < len(inner):
            ch = inner[i]
            if ch == "\\" and i + 1 < len(inner) and inner[i + 1] in ('"', "\\"):
                out.append(inner[i + 1])
                i += 2
            elif ch == '"':
                raise ValueError(f".env line {line_no}: unescaped double quote inside value")
            else:
                out.append(ch)
                i += 1
        return "".join(out)
    return val


def load_dotenv_file(
    path: Path,
    *,
    secret_keys: tuple[str, ...] = ("WIZ_WIFI_PW",),
) -> dict[str, str]:
    """Safely parse a local .env file without shell evaluation or symlink following."""
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Env file must be a regular file (not a symlink): {path}")
    st = path.stat()
    if st.st_size > MAX_DOTENV_BYTES:
        raise ValueError(f"Env file exceeds {MAX_DOTENV_BYTES}-byte limit: {path}")
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError(f"Env file contains a UTF-8 BOM; save as plain UTF-8: {path}")
    if b"\x00" in raw:
        raise ValueError(f"Env file contains NUL bytes: {path}")

    parsed: dict[str, str] = {}
    for line_no, raw_line in enumerate(raw.decode("utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export") and len(line) > 6 and line[6].isspace():
            line = line[6:].lstrip()
        if "=" not in line:
            raise ValueError(f".env line {line_no}: expected KEY=VALUE")
        key, raw_val = line.split("=", 1)
        key = key.strip()
        if not _ENV_KEY_RE.match(key):
            raise ValueError(f".env line {line_no}: invalid variable name {key!r}")
        parsed[key] = _parse_dotenv_value(raw_val, line_no)

    if os.name == "posix":
        present_secrets = [k for k in secret_keys if k and parsed.get(k)]
        if present_secrets:
            mode = stat.S_IMODE(st.st_mode)
            if mode & 0o077:
                raise ValueError(
                    f"Refusing {path} containing {', '.join(present_secrets)} with overly permissive permissions "
                    f"(mode {mode:04o}); run: chmod 600 {shlex.quote(str(path))}"
                )
    return parsed


def _apply_env_defaults(args: argparse.Namespace) -> None:
    secret_keys = ["WIZ_WIFI_PW"]
    pw_env_arg = getattr(args, "password_env", None)
    if isinstance(pw_env_arg, str) and pw_env_arg.strip():
        secret_keys.append(pw_env_arg.strip())

    dotenv_vals: dict[str, str] = {}
    if not getattr(args, "no_env", False):
        explicit_env = getattr(args, "env_file", None)
        if explicit_env is not None:
            if not explicit_env.strip():
                raise ValueError("--env-file must not be empty")
            env_path = Path(explicit_env.strip())
            if not env_path.exists() and not env_path.is_symlink():
                raise ValueError(f"Env file not found: {env_path}")
            dotenv_vals = load_dotenv_file(env_path, secret_keys=tuple(secret_keys))
        else:
            for candidate in _default_dotenv_paths():
                if candidate.exists() or candidate.is_symlink():
                    dotenv_vals = load_dotenv_file(candidate, secret_keys=tuple(secret_keys))
                    break

    effective_env: dict[str, str] = {**dotenv_vals, **os.environ}
    args._effective_env = effective_env

    if args.command in ("fix", "batch", "provision"):
        if args.ssid is None:
            args.ssid = effective_env.get("WIZ_WIFI_SSID")
        if not args.ssid:
            raise ValueError("--ssid is required (or set WIZ_WIFI_SSID in .env / environment)")
        uses_auto_wifi = (
            args.command == "batch"
            or (args.command == "fix" and not args.manual_wifi)
            or (args.command == "provision" and args.auto_wifi)
        )
        if uses_auto_wifi:
            if args.return_ssid is None and effective_env.get("WIZ_RETURN_SSID"):
                args.return_ssid = effective_env["WIZ_RETURN_SSID"]
            if args.wifi_interface is None and effective_env.get("WIZ_WIFI_INTERFACE"):
                args.wifi_interface = effective_env["WIZ_WIFI_INTERFACE"]
        if not args.ack_open_ap and effective_env.get("WIZ_ACK_OPEN_AP", "").strip().lower() in (
            "1",
            "true",
            "yes",
        ):
            args.ack_open_ap = True
        if args.verify_seconds is None:
            raw_vs = effective_env.get("WIZ_VERIFY_SECONDS")
            if raw_vs is not None and raw_vs.strip() != "":
                try:
                    args.verify_seconds = int(raw_vs.strip())
                except ValueError as exc:
                    raise ValueError(f"Invalid WIZ_VERIFY_SECONDS={raw_vs!r}; expected integer >= 0") from exc
            else:
                args.verify_seconds = 300
        if args.cidr is None and args.broadcast is None and effective_env.get("WIZ_CIDR"):
            args.cidr = effective_env["WIZ_CIDR"]
    elif args.command == "discover":
        if args.cidr is None and args.broadcast is None and effective_env.get("WIZ_CIDR"):
            args.cidr = effective_env["WIZ_CIDR"]
    elif args.command == "backup":
        has_explicit = bool(
            args.auto or args.ip is not None or args.mac is not None or args.target
        )
        if args.cidr is None and args.broadcast is None and not has_explicit and effective_env.get("WIZ_CIDR"):
            args.cidr = effective_env["WIZ_CIDR"]
    elif args.command == "verify":
        has_explicit = bool(
            args.ip is not None
            or args.mac is not None
            or args.target
            or args.backup is not None
            or args.backups is not None
            or args.backup_dir is not None
        )
        if args.cidr is None and not has_explicit and effective_env.get("WIZ_CIDR"):
            args.cidr = effective_env["WIZ_CIDR"]


def read_wifi_password(
    ssid: str,
    password_env: str | None = None,
    password_file: str | None = None,
    open_network: bool = False,
    env_map: Mapping[str, str] | None = None,
) -> str:
    env_source = os.environ if env_map is None else env_map
    if open_network:
        if password_env is not None or password_file is not None:
            raise ValueError("--open-network cannot be combined with --password-env or --password-file")
        return ""
    if password_env is not None and password_file is not None:
        raise ValueError("Specify at most one of --password-env or --password-file")
    if password_env is not None:
        if not password_env.strip():
            raise ValueError("--password-env must not be empty")
        val = env_source.get(password_env)
        if val is None:
            raise ValueError(f"Environment variable {password_env!r} is not set")
        return val
    if password_file is not None:
        if not password_file.strip():
            raise ValueError("--password-file must not be empty")
        p = Path(password_file)
        if p.is_symlink() or not p.is_file():
            raise ValueError(f"Password file must be a regular file: {password_file}")
        raw = p.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            raise ValueError("Password file contains a UTF-8 BOM; save as plain UTF-8 without BOM")
        if b"\x00" in raw:
            raise ValueError("Password file contains NUL bytes")
        text = raw.decode("utf-8")
        lines = text.splitlines()
        if not lines:
            raise ValueError("Password file is empty")
        if len(lines) > 1:
            raise ValueError(
                "Password file contains multiple lines; store only a single-line passphrase"
            )
        return lines[0]

    if "WIZ_WIFI_PW" in env_source:
        return env_source["WIZ_WIFI_PW"]

    if not sys.stdin.isatty():
        raise RuntimeError(
            "Non-interactive stdin detected: supply WIZ_WIFI_PW in .env/environment, "
            "--password-env, --password-file, or --open-network "
            "(refusing getpass fallback that could echo credentials)."
        )
    return getpass.getpass(f"Wi-Fi passphrase for '{ssid}': ")


def parse_target_spec(spec: str) -> tuple[str, str]:
    """Parse 'IP:MAC' (with MAC as 12 hex or colon/dash-separated) into (ip, normalized_mac)."""
    if ":" not in spec:
        raise ValueError(f"Target must be formatted as IP:MAC, got {spec!r}")
    raw_ip, raw_mac = spec.split(":", 1)
    return validate_unicast_ipv4(raw_ip.strip()), normalize_mac(raw_mac.strip())


def _confirm_open_ap(ack_open_ap: bool, *, open_pairing: bool = False) -> bool:
    if open_pairing:
        print(
            "[!] Note: --any-pairing provisions ANY 1.39.x WiZ bulb currently broadcasting\n"
            "    WiZConfig_XXXX in radio range into your WiZ home (use --backup-dir for a strict MAC allowlist)."
        )
    if ack_open_ap:
        return True
    if not sys.stdin.isatty():
        raise RuntimeError(
            "Pass --ack-open-ap for non-interactive runs to acknowledge WiZ SoftAP open-AP obfuscation."
        )
    print(
        "\n[!] Security notice: WiZ SoftAP (WiZConfig_XXXX) is an open Wi-Fi network that\n"
        "    obfuscates credentials using a public certificate (not an authenticated encrypted\n"
        "    channel). Prefer an isolated IoT SSID with replaceable credentials."
    )
    ans = input("    Continue with local SoftAP provisioning? [y/N]: ").strip().lower()
    if ans not in ("y", "yes"):
        print("Aborted.")
        return False
    return True


def _add_env_args(p: argparse.ArgumentParser) -> None:
    env_grp = p.add_mutually_exclusive_group()
    env_grp.add_argument("--env-file", help="Path to a .env file (default: auto-load ./.env if present)")
    env_grp.add_argument("--no-env", action="store_true", help="Ignore any local .env file")


def _add_shared_provisioning_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--ssid",
        default=None,
        help="2.4 GHz Wi-Fi SSID (isolated IoT SSID recommended; or set WIZ_WIFI_SSID in .env)",
    )
    pw_grp = p.add_mutually_exclusive_group()
    pw_grp.add_argument("--password-env", help="Env var holding the WPA/WPA2 passphrase (default: WIZ_WIFI_PW if set)")
    pw_grp.add_argument("--password-file", help="Single-line UTF-8 file holding the WPA/WPA2 passphrase")
    pw_grp.add_argument("--open-network", action="store_true", help="Explicitly allow an open (no-password) SSID")
    p.add_argument("--env", default="pro", help="WiZ cloud environment (1..3 ASCII chars, default: 'pro')")
    p.add_argument("--reg", help="WiZ region (1..3 ASCII letters; auto-detected from backup or LAN bulb)")
    p.add_argument("--cidr", help="Local IoT subnet CIDR (e.g. 192.0.2.0/24; or set WIZ_CIDR in .env)")
    p.add_argument("--broadcast", help="Optional subnet broadcast IP for same-VLAN discovery")
    p.add_argument(
        "--verify-seconds",
        type=int,
        default=None,
        help="Stability check seconds (0 to skip; default: WIZ_VERIFY_SECONDS or 300)",
    )
    p.add_argument("--dry-run", action="store_true", help="Validate targets, credentials & preflights only")
    p.add_argument(
        "--ack-open-ap",
        action="store_true",
        help="Acknowledge that WiZ SoftAP is an open Wi-Fi network (or set WIZ_ACK_OPEN_AP=1 in .env)",
    )
    _add_env_args(p)


def _add_mqtt_reset_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--mqtt-reset",
        action="store_true",
        help=(
            "Trigger targeted per-wave MQTT reset before SoftAP provisioning "
            "(requires a temporary router TCP 8883 redirect; resets each wave only after the previous wave succeeds)"
        ),
    )
    p.add_argument("--mqtt-listen-host", default="0.0.0.0", help="Bind address for --mqtt-reset listener (default: 0.0.0.0)")
    p.add_argument(
        "--mqtt-listen-port",
        type=int,
        default=DEFAULT_MQTT_PORT,
        help=f"TCP port for --mqtt-reset listener (default: {DEFAULT_MQTT_PORT})",
    )
    p.add_argument(
        "--mqtt-timeout",
        type=float,
        default=3900.0,
        help="Max seconds per wave to wait for bulb(s) to connect to --mqtt-reset (default: 3900)",
    )
    p.add_argument("--mqtt-cert", help="Optional TLS certificate PEM for --mqtt-reset")
    p.add_argument("--mqtt-key", help="Optional TLS private key PEM for --mqtt-reset (pair with --mqtt-cert)")


def _add_auto_wifi_args(p: argparse.ArgumentParser, required: bool = False) -> None:
    if not required:
        p.add_argument(
            "--auto-wifi",
            action="store_true",
            help="Automatically scan, join WiZConfig_XXXX, and restore home Wi-Fi (macOS / Linux nmcli)",
        )
    p.add_argument("--wifi-interface", help="Wi-Fi adapter name (e.g. en0, wlan0; auto-detected by default)")
    p.add_argument(
        "--return-ssid",
        help="Saved home Wi-Fi SSID (macOS) or NetworkManager profile (Linux) to restore after SoftAP",
    )
    p.add_argument(
        "--scan-all-wizconfig",
        action="store_true",
        help="Probe all WiZConfig_XXXX APs even if SSID suffix differs from target MAC by >2 (still verifies exact MAC via /device)",
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Auto-discovery, backup, hands-free SoftAP re-provisioning, and stability "
            "verification for WiZ firmware 1.39.x hourly Wi-Fi disconnects."
        )
    )
    sub = p.add_subparsers(dest="command", required=True)

    # 0. fix (unified all-in-one entrypoint: 1 bulb via --ip/--mac, backed-up set via --backup-dir, or all pairing bulbs)
    p_fix = sub.add_parser(
        "fix",
        help="All-in-one fix: omit target flags to fix all pairing 1.39.x bulbs, or pass --ip, --mac, or --backup-dir.",
    )
    fix_mode = p_fix.add_mutually_exclusive_group(required=False)
    fix_mode.add_argument(
        "--ip",
        help="Target one specific bulb by IP (auto-reads MAC/homeId/region, saves backup, fixes ONLY that bulb)",
    )
    fix_mode.add_argument(
        "--mac",
        help="Target one specific bulb already in pairing mode by MAC (auto-detects homeId/region from LAN)",
    )
    fix_mode.add_argument(
        "--backup-dir",
        dest="fix_backup_dir",
        help="Fix only backed-up bulbs in a directory (strict MAC allowlist)",
    )
    p_fix.add_argument(
        "--count",
        type=int,
        help="Optional expected bulb count when fixing pairing bulbs (exits non-zero if fewer commit)",
    )
    p_fix.add_argument(
        "--batch-size",
        type=int,
        default=DEFAULT_BATCH_SIZE,
        help=(
            f"Bulbs per provisioning/reset wave (default: {DEFAULT_BATCH_SIZE}; "
            "each bulb's WiZConfig_XXXX SoftAP expires after 10 minutes)"
        ),
    )
    p_fix.add_argument("--save-backup-dir", default="./backups", help="Directory to save automatic backup when using --ip (default: ./backups)")
    p_fix.add_argument("--wait-wakeup", type=float, default=3900.0, help="Max seconds to wait for --ip bulb wakeup")
    p_fix.add_argument("--home-id", type=int, help="Explicit WiZ homeId (auto-detected from LAN bulbs by default)")
    p_fix.add_argument("--home-from", help="IP of one online WiZ bulb to read homeId/region from")
    p_fix.add_argument("--idle-timeout", type=float, default=30.0, help="Idle stop seconds for default pairing sweep (default: 30)")
    p_fix.add_argument("--wait-timeout", type=float, default=None, help="Seconds to wait for SoftAP (default: 300)")
    p_fix.add_argument(
        "--check-seconds",
        type=int,
        default=150,
        help="For --ip: monitor N seconds (0 or >=150) before fixing; skips already-healthy bulbs (default: 150, pass --force to bypass)",
    )
    p_fix.add_argument("--force", action="store_true", help="Skip the healthy-bulb pre-check for --ip")
    p_fix.add_argument("--allow-other-fw", action="store_true", help="Allow fixing non-1.39.x firmware")
    p_fix.add_argument("--allow-partial-backup", action="store_true", help="Continue --ip backup if getUserConfig fails")
    p_fix.add_argument("--manual-wifi", action="store_true", help="Switch Wi-Fi manually instead of using auto-Wi-Fi")
    _add_shared_provisioning_args(p_fix)
    _add_auto_wifi_args(p_fix, required=True)
    _add_mqtt_reset_args(p_fix)

    # 1. discover
    p_disc = sub.add_parser(
        "discover",
        help="Discover all online WiZ bulbs on your LAN or IoT VLAN (no manual IPs needed).",
    )
    disc_net = p_disc.add_mutually_exclusive_group()
    disc_net.add_argument("--cidr", help="Local IoT subnet CIDR (e.g. 192.0.2.0/24) for cross-VLAN scan")
    disc_net.add_argument("--broadcast", help="Broadcast IPv4 address (default: 255.255.255.255)")
    p_disc.add_argument("--timeout", type=float, default=2.5, help="Scan timeout in seconds (default: 2.5)")
    p_disc.add_argument(
        "--check",
        action="store_true",
        help="Monitor online 1.39.x bulbs for 150s to identify which ones are already healthy vs dropping",
    )
    _add_env_args(p_disc)

    # 2. backup
    p_bak = sub.add_parser(
        "backup",
        help="Back up 1.39.x bulbs automatically via subnet discovery (--auto / --cidr) or explicit targets.",
    )
    p_bak.add_argument(
        "--auto",
        action="store_true",
        help="Auto-discover and back up 1.39.x bulbs on the local subnet via UDP broadcast",
    )
    p_bak.add_argument("--cidr", help="Auto-discover and back up 1.39.x bulbs across a local subnet CIDR (e.g. 192.0.2.0/24)")
    p_bak.add_argument("--broadcast", help="Broadcast IP for --auto subnet discovery (default: 255.255.255.255)")
    p_bak.add_argument(
        "--watch",
        type=float,
        default=0.0,
        help="Seconds to keep watching the subnet to catch sleeping 1.39.x bulbs (automatically skips healthy 1.39.x bulbs that stay online >= 150s)",
    )
    p_bak.add_argument(
        "--include-healthy",
        action="store_true",
        help="Also back up healthy 1.39.x bulbs during --watch instead of skipping them",
    )
    p_bak.add_argument("--ip", help="Unicast LAN IPv4 address of a single target bulb (pair with --mac)")
    p_bak.add_argument("--mac", help="Expected 12-hex MAC address of a single target bulb (pair with --ip)")
    p_bak.add_argument(
        "--target",
        action="append",
        default=[],
        help="Repeatable IP:MAC target for concurrent multi-bulb backup",
    )
    p_bak.add_argument("--backup-dir", default="./backups", help="Directory to write backup JSON file(s) (default: ./backups)")
    p_bak.add_argument("--wait-wakeup", type=float, default=3900.0, help="Max seconds to wait for explicit targets")
    p_bak.add_argument("--allow-other-fw", action="store_true", help="Allow backing up non-1.39.x firmware")
    p_bak.add_argument("--allow-partial-backup", action="store_true", help="Continue if getUserConfig fails")
    _add_env_args(p_bak)

    # 3. provision (single bulb)
    p_prov = sub.add_parser(
        "provision",
        help="Re-provision one bulb via local SoftAP (manual or --auto-wifi) and verify stability.",
    )
    p_prov.add_argument("--backup", required=True, help="Path to backup JSON from the 'backup' subcommand")
    p_prov.add_argument("--mac", required=True, help="Expected 12-hex MAC address (must match backup)")
    p_prov.add_argument("--new-ip", help="Optional known post-rejoin LAN IPv4 address")
    p_prov.add_argument("--wait-timeout", type=float, default=180.0, help="Seconds to wait for SoftAP (default: 180)")
    p_prov.add_argument("--allow-other-fw", action="store_true", help="Allow provisioning non-1.39.x firmware")
    _add_shared_provisioning_args(p_prov)
    _add_auto_wifi_args(p_prov, required=False)

    # 4. batch (hands-free auto-Wi-Fi: from backups OR zero-config --any-pairing)
    p_batch = sub.add_parser(
        "batch",
        help="Hands-free multi-bulb SoftAP provisioning with auto-Wi-Fi switching and shared stability verification.",
    )
    src_grp = p_batch.add_mutually_exclusive_group(required=True)
    src_grp.add_argument(
        "--any-pairing",
        action="store_true",
        help="Provision any 1.39.x bulb currently in pairing mode (auto-detects homeId/region from LAN bulbs)",
    )
    src_grp.add_argument("--backup-dir", help="Directory containing wiz_backup_*.json files to provision")
    src_grp.add_argument("--backups", nargs="+", help="Explicit backup JSON files (one per target bulb)")
    p_batch.add_argument("--home-id", type=int, help="Explicit WiZ homeId (optional with --any-pairing; auto-detected by default)")
    p_batch.add_argument("--home-from", help="IP of one online WiZ bulb to read homeId/region from (optional with --any-pairing)")
    p_batch.add_argument("--count", type=int, help="Stop after provisioning N bulbs in --any-pairing mode")
    p_batch.add_argument(
        "--batch-size",
        type=int,
        default=DEFAULT_BATCH_SIZE,
        help=(
            f"Bulbs per provisioning/reset wave (default: {DEFAULT_BATCH_SIZE}; "
            "each bulb's WiZConfig_XXXX SoftAP expires after 10 minutes)"
        ),
    )
    p_batch.add_argument(
        "--idle-timeout",
        type=float,
        default=30.0,
        help="Seconds with no new WiZConfig_XXXX APs before finishing --any-pairing sweep (default: 30)",
    )
    p_batch.add_argument("--allow-other-fw", action="store_true", help="Allow --any-pairing to provision non-1.39.x bulbs")
    p_batch.add_argument(
        "--wait-timeout",
        type=float,
        default=None,
        help="Total seconds to scan/provision batch (default: max(300, 90 * target_count))",
    )
    _add_shared_provisioning_args(p_batch)
    _add_auto_wifi_args(p_batch, required=True)
    _add_mqtt_reset_args(p_batch)

    # 5. verify
    p_ver = sub.add_parser(
        "verify",
        help="Verify that one or more re-paired bulbs stay online past the 1.39.x drop window.",
    )
    p_ver.add_argument("--ip", help="Current LAN IPv4 address of a single bulb (pair with --mac)")
    p_ver.add_argument("--mac", help="Expected 12-hex MAC address of a single bulb (pair with --ip)")
    p_ver.add_argument("--backup", help="Optional backup JSON to cross-check homeId and rgn (only with --ip/--mac)")
    p_ver.add_argument("--backup-dir", help="Verify all backed-up bulbs in a directory in one shared window")
    p_ver.add_argument("--backups", nargs="+", help="Backup JSON files for shared-window multi-bulb verification")
    p_ver.add_argument("--cidr", help="Discover and verify all currently online 1.39.x bulbs on a local CIDR")
    p_ver.add_argument(
        "--target",
        action="append",
        default=[],
        help="Repeatable IP:MAC target for shared-window multi-bulb verification",
    )
    p_ver.add_argument("--duration", type=int, default=300, help="Verification duration in seconds (default: 300)")
    p_ver.add_argument("--interval", type=int, default=10, help="Poll interval in seconds (default: 10)")
    _add_env_args(p_ver)

    # 6. mqtt-reset (targeted per-bulb reset into pairing mode without flipping a shared switch)
    p_mqtt = sub.add_parser(
        "mqtt-reset",
        help="Send a targeted MQTT reset to allowlisted 1.39.x MAC(s) via a temporary router/DNS redirect (keeps app rooms/fades).",
    )
    p_mqtt.add_argument(
        "--mac",
        action="append",
        default=[],
        help="Target 12-hex MAC address to reset (repeatable; non-target bulbs are ignored)",
    )
    p_mqtt.add_argument("--backup-dir", help="Reset all backed-up MACs in a directory")
    p_mqtt.add_argument("--backups", nargs="+", help="Reset MACs from explicit backup JSON file(s)")
    p_mqtt.add_argument("--listen-host", default="0.0.0.0", help="Local address to bind TLS/MQTT listener (default: 0.0.0.0)")
    p_mqtt.add_argument(
        "--listen-port",
        type=int,
        default=DEFAULT_MQTT_PORT,
        help=f"Local TCP port to bind TLS/MQTT listener (default: {DEFAULT_MQTT_PORT})",
    )
    p_mqtt.add_argument(
        "--timeout",
        type=float,
        default=3900.0,
        help="Max seconds to wait for target bulb(s) to connect (default: 3900 to cover 60m sleep)",
    )
    p_mqtt.add_argument(
        "--batch-size",
        type=int,
        default=DEFAULT_BATCH_SIZE,
        help=(
            f"Bulbs reset per wave before pausing to provision (default: {DEFAULT_BATCH_SIZE}; "
            "each bulb's WiZConfig_XXXX SoftAP expires after 10 minutes)"
        ),
    )
    p_mqtt.add_argument("--allow-other-fw", action="store_true", help="Allow resetting non-1.39.x firmware")
    p_mqtt.add_argument("--cert", help="Optional TLS certificate PEM (ephemeral self-signed cert generated by default)")
    p_mqtt.add_argument("--key", help="Optional TLS private key PEM (pair with --cert)")
    _add_env_args(p_mqtt)

    return p


def _validate_check_seconds(value: int, *, force: bool = False) -> int:
    if force:
        return 0
    if value == 0:
        return 0
    if value < 150:
        raise ValueError(
            f"--check-seconds must be 0 or >= 150 (past both the ~44s and ~123s drop windows), got {value}"
        )
    return value


def _execute_single_target(
    target: ProvisionTarget,
    *,
    ssid: str,
    password: str,
    env: str,
    open_network: bool,
    wait_timeout: float,
    wifi: WifiController | None,
    scan_all_wizconfig: bool,
    allow_other_fw: bool,
    cidr: str | None,
    broadcast: str | None,
    verify_seconds: int,
    extra_ip: str | None = None,
) -> int:
    """Shared single-target SoftAP execution and post-rejoin verification path."""
    sweep_err: str | None = None
    sweep_skipped: dict[str, str] | None = None
    if wifi is None:
        outcome = run_manual_softap_provisioning(
            target=target,
            ssid=ssid,
            password=password,
            env=env,
            open_network=open_network,
            wait_timeout=wait_timeout,
            allow_other_fw=allow_other_fw,
        )
        outcomes = {target.mac: outcome}
        if sys.stdin.isatty():
            input("\nReconnect this computer to your normal LAN, then press Enter...")
        else:
            print("[*] Non-interactive mode: waiting for bulb to appear on LAN...")
    else:
        sweep = run_auto_softap_provisioning(
            targets=[target],
            ssid=ssid,
            password=password,
            env=env,
            wifi=wifi,
            open_network=open_network,
            wait_timeout=wait_timeout,
            scan_all_wizconfig=scan_all_wizconfig,
            allow_other_fw=allow_other_fw,
        )
        outcomes = sweep.outcomes
        sweep_err = sweep.sweep_error
        sweep_skipped = sweep.skipped

    return _finalize_provisioned_targets(
        {target.mac: target},
        outcomes,
        cidr=cidr,
        broadcast=broadcast,
        verify_seconds=verify_seconds,
        extra_ips={target.mac: extra_ip} if extra_ip else None,
        allow_manual_ip_prompt=(wifi is None),
        sweep_error=sweep_err,
        skipped=sweep_skipped,
    )


def cmd_fix(args: argparse.Namespace) -> int:
    """
    Unified all-in-one entrypoint:
      - `fix --ssid ... [--cidr ...]` -> fixes all 1.39.x bulbs currently in pairing mode
      - `fix --ip <IP> --ssid ...`    -> auto-backs up that IP (reading MAC/homeId/rgn), skips if healthy, fixes ONLY that bulb
      - `fix --mac <MAC> --ssid ...`  -> auto-detects homeId/rgn from LAN, fixes ONLY that pairing bulb
      - `fix --backup-dir <DIR>`      -> fixes only backed-up MACs in DIR (strict allowlist)
    """
    use_auto_wifi = not args.manual_wifi
    if not use_auto_wifi and (args.wifi_interface or args.return_ssid or args.scan_all_wizconfig):
        raise ValueError("--wifi-interface, --return-ssid, and --scan-all-wizconfig cannot be used with --manual-wifi")
    if args.cidr and args.broadcast:
        raise ValueError("Specify at most one of --cidr or --broadcast")

    # Reject empty supplied target selectors explicitly so `--ip ""` never falls through to open pairing
    for flag_name, raw_val in (
        ("--ip", args.ip),
        ("--mac", args.mac),
        ("--backup-dir", args.fix_backup_dir),
    ):
        if raw_val is not None and not raw_val.strip():
            raise ValueError(f"{flag_name} must be a non-empty value")

    if args.count is not None and (
        args.ip is not None or args.mac is not None or args.fix_backup_dir is not None
    ):
        raise ValueError("--count cannot be combined with --ip, --mac, or --backup-dir")

    if args.ip is not None:
        if args.home_id is not None or args.home_from is not None:
            raise ValueError("--home-id and --home-from are not needed with --ip (read directly from the bulb)")
        target_ip = validate_unicast_ipv4(args.ip)
        check_sec = _validate_check_seconds(args.check_seconds, force=args.force)
        validate_non_negative_finite(args.wait_wakeup, "--wait-wakeup")
        use_mqtt_reset = bool(getattr(args, "mqtt_reset", False))
        if use_mqtt_reset:
            _validate_mqtt_reset_args(args)
        wait_timeout = (
            validate_positive_finite(args.wait_timeout, "--wait-timeout")
            if args.wait_timeout is not None
            else (360.0 if use_mqtt_reset else 300.0)
        )
        reg_override = validate_region(args.reg) if args.reg is not None else None
        # Validate credentials, env, SSID, CIDR/broadcast, SoftAP conflict, and Wi-Fi BEFORE waiting
        env, password, cidr, broadcast, wifi, wifi_summary = _prepare_provisioning(
            [(1, reg_override or "eu")], args, use_auto_wifi=use_auto_wifi
        )

        if args.dry_run:
            cfg = get_system_config(target_ip, expected_mac=None, timeout=2.0, retries=2)
            check_firmware_affected(cfg, allow_other_fw=args.allow_other_fw)
            mac = normalize_mac(str(cfg["mac"]))
            hid = validate_home_id(cfg.get("homeId"))
            raw_reg = reg_override if reg_override is not None else cfg.get("rgn")
            if not raw_reg:
                raise ValueError("Bulb did not report 'rgn'; pass --reg explicitly.")
            reg = validate_region(raw_reg)
            validate_provisioning_inputs(
                args.ssid, password, hid, env, reg, open_network=args.open_network
            )
            mqtt_note = f", mqtt-reset port={args.mqtt_listen_port}" if use_mqtt_reset else ""
            print(
                f"[+] Dry-run OK: {format_mac_label(mac)} at {target_ip}, env={env!r}, reg={reg!r}, "
                f"{wifi_summary}{mqtt_note}, SoftAP preflight clear."
            )
            return 0

        if not _confirm_open_ap(args.ack_open_ap):
            return 1

        mac, payload = wait_for_ip_and_collect_backup(
            target_ip,
            max_wait=args.wait_wakeup,
            allow_other_fw=args.allow_other_fw,
            allow_partial=args.allow_partial_backup,
        )
        sys_cfg = payload["getSystemConfig"]
        hid = validate_home_id(sys_cfg["homeId"])
        raw_reg = reg_override if reg_override is not None else sys_cfg.get("rgn")
        if not raw_reg:
            raise ValueError("Bulb did not report 'rgn'; pass --reg explicitly.")
        reg = validate_region(raw_reg)
        validate_provisioning_inputs(
            args.ssid, password, hid, env, reg, open_network=args.open_network
        )

        # Always run health pre-check unless --force or --check-seconds 0; publish backup only if not skipped
        if check_sec > 0:
            print(
                f"[*] Checking whether {format_mac_label(mac)} is already healthy "
                f"(monitoring for {check_sec}s; pass --force to skip)..."
            )
            pre = verify_targets(
                [VerifyTarget(ip=target_ip, mac=mac)],
                duration=check_sec,
                interval=10,
            )
            vr = pre[mac]
            if vr.passed:
                print(
                    f"[+] {format_mac_label(mac)} stayed online for {check_sec}s with no drop — "
                    "already healthy, skipping re-provisioning (pass --force to re-provision anyway)."
                )
                return 0
            if vr.failure_kind == "identity":
                raise WizIdentityError(f"Pre-check aborted due to identity mismatch: {vr.error}")
            if vr.failure_kind != "connectivity":
                raise WizError(f"Pre-check inconclusive ({vr.error}); pass --force to proceed anyway.")
            print(f"[!] Confirmed {format_mac_label(mac)} dropped during pre-check — proceeding to fix.")

        if not sys_cfg.get("rgn"):
            payload["reg_override"] = reg
        bak_path = write_backup_atomic(Path(args.save_backup_dir), mac, payload)
        print(f"[+] Saved local backup for {format_mac_label(mac)} ({target_ip}) -> {bak_path}")
        target = ProvisionTarget(mac=mac, home_id=hid, reg=reg, ip=target_ip, backup_path=bak_path)

        if use_mqtt_reset:
            try:
                reset_out = _run_mqtt_reset_wave([target.mac], args, batch_size=1)
                if not _mqtt_outcome_triggered(reset_out.get(target.mac)):
                    err = getattr(reset_out.get(target.mac), "error", None) or getattr(
                        reset_out.get(target.mac), "status", "reset did not trigger"
                    )
                    print(f"[!] MQTT reset did not trigger {format_mac_label(target.mac)}: {err}")
                    return 1
                return _execute_single_target(
                    target,
                    ssid=args.ssid,
                    password=password,
                    env=env,
                    open_network=args.open_network,
                    wait_timeout=wait_timeout,
                    wifi=wifi,
                    scan_all_wizconfig=args.scan_all_wizconfig,
                    allow_other_fw=args.allow_other_fw,
                    cidr=cidr,
                    broadcast=broadcast,
                    verify_seconds=args.verify_seconds,
                )
            finally:
                _print_mqtt_redirect_cleanup_notice()

        print(
            f"\n[*] Put ONLY {format_mac_label(target.mac)} into pairing mode now\n"
            "    (power-cycle 3-5x to keep rooms/fades in WiZ Cloud, or delete that bulb in the WiZ app).\n"
            "    Watching for its WiZConfig_XXXX SoftAP automatically..."
        )
        return _execute_single_target(
            target,
            ssid=args.ssid,
            password=password,
            env=env,
            open_network=args.open_network,
            wait_timeout=wait_timeout,
            wifi=wifi,
            scan_all_wizconfig=args.scan_all_wizconfig,
            allow_other_fw=args.allow_other_fw,
            cidr=cidr,
            broadcast=broadcast,
            verify_seconds=args.verify_seconds,
        )

    if args.mac is not None:
        target_mac = normalize_mac(args.mac)
        if args.home_id is not None and args.home_from is not None:
            raise ValueError("Specify at most one of --home-id or --home-from")
        if args.home_id is not None:
            home_id = validate_home_id(args.home_id)
            if not args.reg:
                raise ValueError("Pass --reg (e.g. --reg eu) when specifying --home-id explicitly.")
            reg = validate_region(args.reg)
            responder_note = "explicit --home-id"
        else:
            home_id, reg, responder_count = resolve_home_config(
                cidr=args.cidr,
                broadcast_addr=args.broadcast,
                sample_ip=args.home_from,
                reg_override=args.reg,
            )
            responder_note = f"auto-resolved from {responder_count} online bulb(s)"

        use_mqtt_reset = bool(getattr(args, "mqtt_reset", False))
        if use_mqtt_reset:
            _validate_mqtt_reset_args(args)
        wait_timeout = (
            validate_positive_finite(args.wait_timeout, "--wait-timeout")
            if args.wait_timeout is not None
            else (360.0 if use_mqtt_reset else 300.0)
        )
        env, password, cidr, broadcast, wifi, wifi_summary = _prepare_provisioning(
            [(home_id, reg)], args, use_auto_wifi=use_auto_wifi
        )
        target = ProvisionTarget(
            mac=target_mac, home_id=home_id, reg=reg, ip=None, backup_path=Path("<mac>")
        )

        if args.dry_run:
            mqtt_note = f", mqtt-reset port={args.mqtt_listen_port}" if use_mqtt_reset else ""
            print(
                f"[+] Dry-run OK: {format_mac_label(target_mac)}, env={env!r}, reg={reg!r}, "
                f"homeId {responder_note}, {wifi_summary}{mqtt_note}, SoftAP preflight clear."
            )
            return 0

        if not _confirm_open_ap(args.ack_open_ap):
            return 1

        if use_mqtt_reset:
            try:
                reset_out = _run_mqtt_reset_wave([target.mac], args, batch_size=1)
                if not _mqtt_outcome_triggered(reset_out.get(target.mac)):
                    err = getattr(reset_out.get(target.mac), "error", None) or getattr(
                        reset_out.get(target.mac), "status", "reset did not trigger"
                    )
                    print(f"[!] MQTT reset did not trigger {format_mac_label(target.mac)}: {err}")
                    return 1
                return _execute_single_target(
                    target,
                    ssid=args.ssid,
                    password=password,
                    env=env,
                    open_network=args.open_network,
                    wait_timeout=wait_timeout,
                    wifi=wifi,
                    scan_all_wizconfig=args.scan_all_wizconfig,
                    allow_other_fw=args.allow_other_fw,
                    cidr=cidr,
                    broadcast=broadcast,
                    verify_seconds=args.verify_seconds,
                )
            finally:
                _print_mqtt_redirect_cleanup_notice()

        return _execute_single_target(
            target,
            ssid=args.ssid,
            password=password,
            env=env,
            open_network=args.open_network,
            wait_timeout=wait_timeout,
            wifi=wifi,
            scan_all_wizconfig=args.scan_all_wizconfig,
            allow_other_fw=args.allow_other_fw,
            cidr=cidr,
            broadcast=broadcast,
            verify_seconds=args.verify_seconds,
        )

    if args.fix_backup_dir is not None:
        if not use_auto_wifi:
            raise ValueError("--manual-wifi is only supported with --ip or --mac (single bulb)")
        args.any_pairing = False
        args.backups = None
        args.backup_dir = args.fix_backup_dir
        return cmd_batch(args)

    # Default when no --ip / --mac / --backup-dir is passed: fix ALL 1.39.x bulbs currently in pairing mode
    if not use_auto_wifi:
        raise ValueError("--manual-wifi is only supported with --ip or --mac (single bulb)")
    args.any_pairing = True
    args.backups = None
    args.backup_dir = None
    return cmd_batch(args)


def cmd_discover(args: argparse.Namespace) -> int:
    validate_positive_finite(args.timeout, "--timeout")
    bulbs = scan_lan_bulbs(cidr=args.cidr, broadcast_addr=args.broadcast, timeout=args.timeout)
    if not bulbs:
        print("[!] No online WiZ bulbs responded.")
        if not args.cidr:
            print("    If your bulbs are on a separate IoT VLAN, pass --cidr <SUBNET> (e.g. --cidr 192.0.2.0/24).")
        return 1

    print(f"[+] Found {len(bulbs)} online WiZ bulb(s):\n")
    print(f"  {'IP':<16} {'MAC':<14} {'Firmware':<10} {'Model':<18} {'1.39.x?'}")
    print(f"  {'-' * 16} {'-' * 14} {'-' * 10} {'-' * 18} {'-' * 7}")
    affected = 0
    for b in sorted(bulbs.values(), key=lambda x: tuple(int(p) for p in x.ip.split("."))):
        is_139 = is_affected_fw_version(b.fw_version)
        if is_139:
            affected += 1
        print(
            f"  {b.ip:<16} {format_mac_label(b.mac):<14} {b.fw_version:<10} "
            f"{b.module_name:<18} {'YES' if is_139 else 'no'}"
        )
    print(
        f"\nSummary: {affected} online bulb(s) on 1.39.x, {len(bulbs) - affected} on other firmware.\n"
        "Note: Affected 1.39.x bulbs currently in their 60-minute BLE-Mesh sleep won't answer until they wake;\n"
        "      use 'backup --cidr <SUBNET> --watch 3900' to skip healthy bulbs and catch every dropping bulb automatically."
    )
    if args.check:
        t139 = [
            VerifyTarget(ip=b.ip, mac=b.mac)
            for b in bulbs.values()
            if is_affected_fw_version(b.fw_version)
        ]
        if not t139:
            print("[*] No online 1.39.x bulbs to health-check.")
            return 0
        print(f"\n[*] Health-checking {len(t139)} online 1.39.x bulb(s) for 150s...")
        res = verify_targets(t139, duration=150, interval=10)
        healthy = [m for m, r in res.items() if r.passed]
        dropping = [m for m, r in res.items() if not r.passed and r.failure_kind == "connectivity"]
        other_err = [m for m, r in res.items() if not r.passed and r.failure_kind != "connectivity"]
        print(
            f"\nHealth check summary: {len(healthy)} already healthy (skip), "
            f"{len(dropping)} dropped (needs fix), {len(other_err)} identity/other error."
        )
    return 0


def cmd_backup(args: argparse.Namespace) -> int:
    validate_non_negative_finite(args.wait_wakeup, "--wait-wakeup")
    validate_non_negative_finite(args.watch, "--watch")
    if args.cidr and args.broadcast:
        raise ValueError("Specify at most one of --cidr or --broadcast")

    auto_mode = bool(args.auto or args.cidr or args.broadcast)
    explicit_targets: list[tuple[str, str]] = []
    if args.ip is not None or args.mac is not None:
        if args.ip is None or args.mac is None or not args.ip.strip() or not args.mac.strip():
            raise ValueError("Specify both non-empty --ip and --mac together (or use --auto / --cidr / --target)")
        explicit_targets.append((validate_unicast_ipv4(args.ip.strip()), normalize_mac(args.mac.strip())))
    for spec in args.target:
        explicit_targets.append(parse_target_spec(spec))

    if auto_mode and explicit_targets:
        raise ValueError("Do not combine --auto/--cidr/--broadcast with explicit --ip/--mac/--target")
    if not auto_mode and not explicit_targets:
        raise ValueError("Specify --auto, --cidr <SUBNET>, --ip/--mac, or --target IP:MAC")

    backup_dir = Path(args.backup_dir)
    if auto_mode:
        watch_res = watch_and_backup_subnet(
            backup_dir=backup_dir,
            cidr=args.cidr,
            broadcast_addr=args.broadcast,
            watch_seconds=args.watch,
            include_healthy=args.include_healthy,
            allow_other_fw=args.allow_other_fw,
            allow_partial=args.allow_partial_backup,
        )
        outcomes = watch_res.outcomes
        confirmed_paths = [
            str(o.path)
            for mac, o in outcomes.items()
            if o.ok and o.path is not None and mac not in watch_res.incomplete_macs
        ]
        inconclusive_paths = [
            str(o.path)
            for mac, o in outcomes.items()
            if o.ok and o.path is not None and mac in watch_res.incomplete_macs
        ]
        saved_paths = confirmed_paths + inconclusive_paths
        fail_count = sum(1 for o in outcomes.values() if not o.ok)
        coverage_incomplete = watch_res.last_scan_failed or (
            args.watch > 0
            and (
                watch_res.max_outage_seconds >= 30.0
                or watch_res.max_consecutive_scan_errors >= 2
                or watch_res.scan_errors > watch_res.successful_scans
            )
        )
        if not watch_res.saw_any_bulb:
            print("\n[!] No WiZ bulbs responded on the subnet.")
            return 1
        if coverage_incomplete:
            print(
                f"\n[!] Subnet watch had incomplete scan coverage "
                f"({watch_res.scan_errors} failed / {watch_res.successful_scans} succeeded, "
                f"longest outage {int(watch_res.max_outage_seconds)}s); "
                "sleeping or dropping bulbs may have been missed."
            )
        if not saved_paths and fail_count == 0:
            if coverage_incomplete:
                return 1
            print("\n[+] Nothing to back up (all discovered bulbs are already healthy or not 1.39.x).")
            return 0
        if saved_paths:
            print(f"\n[+] Saved {len(saved_paths)} backup(s) into {backup_dir}.")
            if inconclusive_paths:
                quoted_inc = " ".join(shlex.quote(p) for p in inconclusive_paths)
                print(
                    f"[!] {len(inconclusive_paths)} bulb(s) had an incomplete health window at the watch deadline "
                    "(saved as inconclusive; re-run with a longer --watch or verify before resetting):\n"
                    f"    {quoted_inc}"
                )
            if confirmed_paths:
                files_arg = " ".join(shlex.quote(p) for p in confirmed_paths)
                batch_note = (
                    f"\nNote: {len(confirmed_paths)} bulbs were backed up. The 'batch' / 'fix --backup-dir' "
                    f"commands automatically process them in waves of {DEFAULT_BATCH_SIZE} so later bulbs "
                    "are not reset before earlier waves finish (each bulb's SoftAP expires after 10 minutes)."
                    if len(confirmed_paths) > DEFAULT_BATCH_SIZE
                    else ""
                )
                if watch_res.filtered_healthy:
                    print(
                        "Next step: put those confirmed affected bulbs into pairing mode (3-5x power cycle, no app deletion needed), then run:\n"
                        f"  python3 wiz_fix_1394.py batch --backups {files_arg} --ssid <YOUR_2G4_SSID>"
                        f"{batch_note}"
                    )
                else:
                    print(
                        "Note: health filtering was not active for this run (pass --watch 3900 without --include-healthy "
                        "or run 'discover --check' to filter out already-healthy 1.39.x bulbs before resetting).\n"
                        "To provision these backed-up bulbs after putting them into pairing mode:\n"
                        f"  python3 wiz_fix_1394.py batch --backups {files_arg} --ssid <YOUR_2G4_SSID>"
                        f"{batch_note}"
                    )
        return (
            0
            if (fail_count == 0 and not watch_res.incomplete_macs and not coverage_incomplete)
            else 1
        )

    outcomes = backup_targets(
        explicit_targets,
        backup_dir=backup_dir,
        max_wait=args.wait_wakeup,
        allow_other_fw=args.allow_other_fw,
        allow_partial=args.allow_partial_backup,
    )

    ok_outcomes = [o for o in outcomes.values() if o.ok]
    failed_outcomes = [o for o in outcomes.values() if not o.ok]

    if len(outcomes) == 1 and len(ok_outcomes) == 1:
        o = ok_outcomes[0]
        print(f"[+] Saved local backup to {o.path}")
        print(
            "\nNext step — put this bulb into pairing mode (no app deletion required):\n"
            "  - Recommended: power-cycle the bulb 3-5x until it pulses in pairing mode\n"
            "    (keeps its room, fades, and accessories in WiZ Cloud).\n"
            "  - Optional (single bulb on a multi-light switch): delete ONLY this bulb in the\n"
            "    WiZ app / WiZ Pro Dashboard while online to trigger a per-bulb MQTT reset.\n"
            "Then either re-add via Manual Wi-Fi pairing in the WiZ app, OR run:\n"
            f"  python3 wiz_fix_1394.py provision --backup {shlex.quote(str(o.path))} --mac {o.mac} --ssid <YOUR_2G4_SSID> --auto-wifi"
        )
        return 0

    print("\n=== Backup Summary ===")
    for o in outcomes.values():
        if o.ok:
            print(f"  {format_mac_label(o.mac)}: ok -> {o.path}")
        else:
            print(f"  {format_mac_label(o.mac)}: failed ({o.error})")

    if ok_outcomes and not failed_outcomes:
        files_arg = " ".join(shlex.quote(str(o.path)) for o in ok_outcomes if o.path is not None)
        print(
            "\nNext step: put those bulbs into pairing mode (3-5x power cycle, no app deletion needed), then run:\n"
            f"  python3 wiz_fix_1394.py batch --backups {files_arg} --ssid <YOUR_2G4_SSID>"
        )
        return 0
    return 1


def _prepare_provisioning(
    home_reg_pairs: list[tuple[int, str]],
    args: argparse.Namespace,
    *,
    use_auto_wifi: bool,
) -> tuple[str, str, str | None, str | None, WifiController | None, str]:
    if args.verify_seconds < 0:
        raise ValueError("--verify-seconds must be >= 0")
    if args.cidr and args.broadcast:
        raise ValueError("Specify at most one of --cidr or --broadcast")
    cidr = str(validate_local_cidr(args.cidr)) if args.cidr else None
    broadcast = validate_broadcast_ipv4(args.broadcast) if args.broadcast else None
    env = validate_env(args.env)

    password = read_wifi_password(
        args.ssid,
        password_env=args.password_env,
        password_file=args.password_file,
        open_network=args.open_network,
        env_map=getattr(args, "_effective_env", None),
    )
    for home_id, reg in home_reg_pairs:
        validate_provisioning_inputs(
            args.ssid, password, home_id, env, reg, open_network=args.open_network
        )

    conflict = check_softap_address_conflict()
    if conflict:
        raise WizTransportError(conflict)

    wifi: WifiController | None = None
    wifi_summary = "manual Wi-Fi switching"
    if use_auto_wifi:
        wifi = create_wifi_controller(interface=args.wifi_interface, return_ssid=args.return_ssid)
        wifi_summary = f"auto-wifi ({wifi.preflight()})"

    return env, password, cidr, broadcast, wifi, wifi_summary


def _confirm_provisioned_on_lan(
    targets_by_mac: dict[str, ProvisionTarget],
    outcomes: dict[str, ProvisionOutcome],
    *,
    cidr: str | None,
    broadcast: str | None,
    extra_ips: dict[str, str] | None = None,
    allow_manual_ip_prompt: bool = False,
) -> tuple[dict[str, ProvisionOutcome], list[VerifyTarget]]:
    """Run LAN /complete fallback, UDP discovery, and identity verification for provisioned bulbs."""
    final: dict[str, ProvisionOutcome] = dict(outcomes)
    verify_list: list[VerifyTarget] = []

    # LAN /complete fallback for bulbs whose SoftAP POST /complete timed out after status==5
    # (common on ESP32-C3 when SoftAP hops channels to match the newly joined LAN AP).
    unconfirmed_with_ip: list[tuple[str, str]] = []
    for mac, out in final.items():
        if out.status != ProvisionStatus.COMMIT_UNCONFIRMED:
            continue
        target = targets_by_mac.get(mac)
        lan_ip = out.ip or (extra_ips or {}).get(mac) or (target.ip if target else None)
        if lan_ip:
            unconfirmed_with_ip.append((mac, lan_ip))
    if unconfirmed_with_ip:
        completed_any = False

        def _complete_lan_one(mac: str, ip: str) -> tuple[str, str, bool, WizError | None]:
            try:
                return mac, ip, complete_provision_over_lan(ip, mac), None
            except WizError as exc:
                return mac, ip, False, exc

        workers_c = max(1, min(8, len(unconfirmed_with_ip)))
        with ThreadPoolExecutor(max_workers=workers_c) as pool:
            futs_c = [pool.submit(_complete_lan_one, m, ip) for m, ip in unconfirmed_with_ip]
            for fut in as_completed(futs_c):
                mac, ip, ok_lan, exc = fut.result()
                if exc is not None:
                    final[mac] = final[mac].with_update(
                        status=ProvisionStatus.VERIFY_FAILED, error=str(exc)
                    )
                    print(f"[!] {format_mac_label(mac)}: {exc}")
                elif ok_lan:
                    completed_any = True
                    final[mac] = final[mac].with_update(
                        status=ProvisionStatus.PROVISIONED, ip=ip, error=None
                    )
                    print(f"[+] Completed commit over LAN for {format_mac_label(mac)} ({ip}) (HTTP 200).")
        if completed_any:
            time.sleep(3.0)

    discoverable = [
        (mac, out)
        for mac, out in final.items()
        if out.status in (ProvisionStatus.PROVISIONED, ProvisionStatus.COMMIT_UNCONFIRMED)
    ]

    def _discover_one(
        mac: str, out: ProvisionOutcome
    ) -> tuple[str, str | None, dict[str, object] | None, WizError | None]:
        target = targets_by_mac[mac]
        cands: list[str] = []
        for raw_ip in (out.ip, (extra_ips or {}).get(mac), target.ip):
            if raw_ip and raw_ip not in cands:
                cands.append(raw_ip)
        try:
            found_ip, cfg = discover_bulb_by_mac(
                mac,
                candidate_ips=cands,
                broadcast_addr=broadcast or (None if cidr else "255.255.255.255"),
                cidr=cidr,
                timeout=60.0,
            )
            return mac, found_ip, cfg, None
        except WizError as exc:
            return mac, None, None, exc

    if discoverable:
        workers = max(1, min(8, len(discoverable)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(_discover_one, mac, out) for mac, out in discoverable]
            for fut in as_completed(futs):
                mac, found_ip, cfg, exc = fut.result()
                target = targets_by_mac[mac]
                out = final[mac]

                if exc is not None and allow_manual_ip_prompt and sys.stdin.isatty():
                    manual_ip = input(
                        f"[!] Automatic LAN discovery timed out for {format_mac_label(mac)}. "
                        "Enter the bulb's new IPv4 address (or blank to abort): "
                    ).strip()
                    if manual_ip:
                        found_ip = validate_unicast_ipv4(manual_ip)
                        cfg = get_system_config(found_ip, expected_mac=mac, timeout=2.0, retries=3)
                        exc = None

                if exc is not None or found_ip is None or cfg is None:
                    err = f"LAN discovery failed after SoftAP: {exc}"
                    final[mac] = out.with_update(status=ProvisionStatus.COMMITTED_NOT_FOUND, error=err)
                    print(f"[!] {format_mac_label(mac)}: {err}")
                    continue

                try:
                    verify_rejoin_identity(
                        cfg,
                        expected_mac=mac,
                        expected_home_id=target.home_id,
                        expected_reg=target.reg,
                    )
                except WizIdentityError as id_exc:
                    final[mac] = out.with_update(
                        status=ProvisionStatus.VERIFY_FAILED, ip=found_ip, error=str(id_exc)
                    )
                    print(f"[!] {format_mac_label(mac)}: {id_exc}")
                    continue

                print(
                    f"[+] {format_mac_label(mac)} rejoined LAN ({found_ip}): fw={cfg.get('fwVersion')}, "
                    f"rgn={cfg.get('rgn')}, identity=OK"
                )
                final[mac] = out.with_update(ip=found_ip)
                verify_list.append(
                    VerifyTarget(
                        ip=found_ip,
                        mac=mac,
                        expected_home_id=target.home_id,
                        expected_reg=target.reg,
                    )
                )

    return final, verify_list


def _print_and_verify_final(
    final: dict[str, ProvisionOutcome],
    verify_list: list[VerifyTarget],
    *,
    verify_seconds: int,
    sweep_error: str | None = None,
    skipped: dict[str, str] | None = None,
) -> int:
    if not final:
        if skipped:
            print("\n=== Summary ===")
            for mac, reason in skipped.items():
                print(f"  {format_mac_label(mac)}: skipped ({reason})")
        if sweep_error:
            print(f"[!] {sweep_error}", file=sys.stderr)
            return 1
        if skipped:
            print("[+] Nothing to fix (all seen pairing bulbs were skipped).")
            return 0
        print("[!] No bulbs were provisioned.")
        return 1

    if verify_seconds > 0 and verify_list:
        ver_results = verify_targets(verify_list, duration=verify_seconds)
        for mac, vr in ver_results.items():
            cur = final[mac]
            if not vr.passed:
                final[mac] = cur.with_update(status=ProvisionStatus.VERIFY_FAILED, error=vr.error)
            elif cur.status == ProvisionStatus.COMMIT_UNCONFIRMED and verify_seconds >= 180:
                final[mac] = cur.with_update(status=ProvisionStatus.PROVISIONED, error=None)

    print(
        "\n[*] Note: roomId, fade settings, WiZclick, and paired accessories are managed via WiZ Cloud.\n"
        "    Once the bulb has WAN access to WiZ Cloud, check its room, fades, and accessories in\n"
        "    the WiZ app; some settings may need to be reapplied."
    )

    if sweep_error:
        print(f"\n[!] Sweep incomplete: {sweep_error}", file=sys.stderr)

    print("\n=== Summary ===")
    for mac, res in final.items():
        ip_note = f" ({res.ip})" if res.ip else ""
        detail = f" — {res.error}" if res.error else ""
        print(f"  {format_mac_label(mac)}{ip_note}: {res.status.value}{detail}")
    for mac, reason in (skipped or {}).items():
        if mac not in final:
            print(f"  {format_mac_label(mac)}: skipped ({reason})")

    return 0 if (sweep_error is None and all(res.status == ProvisionStatus.PROVISIONED for res in final.values())) else 1


def _finalize_provisioned_targets(
    targets_by_mac: dict[str, ProvisionTarget],
    outcomes: dict[str, ProvisionOutcome],
    *,
    cidr: str | None,
    broadcast: str | None,
    verify_seconds: int,
    extra_ips: dict[str, str] | None = None,
    allow_manual_ip_prompt: bool = False,
    sweep_error: str | None = None,
    skipped: dict[str, str] | None = None,
) -> int:
    if not outcomes:
        return _print_and_verify_final(
            {},
            [],
            verify_seconds=verify_seconds,
            sweep_error=sweep_error,
            skipped=skipped,
        )
    final, verify_list = _confirm_provisioned_on_lan(
        targets_by_mac,
        outcomes,
        cidr=cidr,
        broadcast=broadcast,
        extra_ips=extra_ips,
        allow_manual_ip_prompt=allow_manual_ip_prompt,
    )
    return _print_and_verify_final(
        final,
        verify_list,
        verify_seconds=verify_seconds,
        sweep_error=sweep_error,
        skipped=skipped,
    )


def cmd_provision(args: argparse.Namespace) -> int:
    validate_positive_finite(args.wait_timeout, "--wait-timeout")
    if not args.auto_wifi and (args.wifi_interface or args.return_ssid or args.scan_all_wizconfig):
        raise ValueError(
            "--wifi-interface, --return-ssid, and --scan-all-wizconfig require --auto-wifi"
        )
    new_ip_override = validate_unicast_ipv4(args.new_ip) if args.new_ip else None
    expected_mac = normalize_mac(args.mac)
    rec = load_backup_record(Path(args.backup), expected_mac=expected_mac)
    targets = prepare_provision_targets({rec.mac: rec}, reg_override=args.reg)
    target = targets[0]

    env, password, cidr, broadcast, wifi, wifi_summary = _prepare_provisioning(
        [(target.home_id, target.reg)], args, use_auto_wifi=args.auto_wifi
    )

    if args.dry_run:
        print(
            f"[+] Dry-run OK: backup valid, {format_mac_label(target.mac)}, "
            f"env={env!r}, reg={target.reg!r}, {wifi_summary}, SoftAP preflight clear."
        )
        return 0

    if not _confirm_open_ap(args.ack_open_ap):
        return 1

    return _execute_single_target(
        target,
        ssid=args.ssid,
        password=password,
        env=env,
        open_network=args.open_network,
        wait_timeout=args.wait_timeout,
        wifi=wifi,
        scan_all_wizconfig=args.scan_all_wizconfig,
        allow_other_fw=args.allow_other_fw,
        cidr=cidr,
        broadcast=broadcast,
        verify_seconds=args.verify_seconds,
        extra_ip=new_ip_override,
    )


def _validate_batch_size(value: int) -> int:
    if isinstance(value, bool) or value < 1:
        raise ValueError(f"--batch-size must be an integer >= 1, got {value!r}")
    return value


def _chunk_items(items: list[object], size: int) -> list[list[object]]:
    return [items[i : i + size] for i in range(0, len(items), size)]


def _validate_mqtt_reset_args(args: argparse.Namespace) -> None:
    port = getattr(args, "mqtt_listen_port", DEFAULT_MQTT_PORT)
    if isinstance(port, bool) or not (1 <= port <= 65535):
        raise ValueError(f"--mqtt-listen-port must be in 1..65535, got {port!r}")
    validate_positive_finite(getattr(args, "mqtt_timeout", 3900.0), "--mqtt-timeout")
    cert = getattr(args, "mqtt_cert", None)
    key = getattr(args, "mqtt_key", None)
    if bool(cert) != bool(key):
        raise ValueError("Specify both --mqtt-cert and --mqtt-key together")


def _mqtt_outcome_triggered(out: object | None) -> bool:
    return getattr(out, "status", None) in ("reset_confirmed", "reset_sent")


def _print_mqtt_redirect_cleanup_notice() -> None:
    print(
        "\n[!] IMPORTANT: Remove your temporary router port-redirect / DNS override now\n"
        "    so your bulbs reconnect cleanly to WiZ Cloud."
    )


def _run_mqtt_reset_wave(
    wave_macs: list[str],
    args: argparse.Namespace,
    *,
    batch_size: int,
) -> dict[str, object]:
    cert_raw = getattr(args, "mqtt_cert", None)
    key_raw = getattr(args, "mqtt_key", None)
    return run_mqtt_reset_listener(
        wave_macs,
        listen_host=getattr(args, "mqtt_listen_host", "0.0.0.0"),
        listen_port=getattr(args, "mqtt_listen_port", DEFAULT_MQTT_PORT),
        timeout=getattr(args, "mqtt_timeout", 3900.0),
        allow_other_fw=bool(getattr(args, "allow_other_fw", False)),
        cert_path=Path(cert_raw) if cert_raw else None,
        key_path=Path(key_raw) if key_raw else None,
        max_batch=batch_size,
    )


def _format_target_brief(target: ProvisionTarget) -> str:
    ip_part = f" ({target.ip})" if target.ip else ""
    return f"{format_mac_label(target.mac)}{ip_part}"


def cmd_batch(args: argparse.Namespace) -> int:
    batch_size = _validate_batch_size(getattr(args, "batch_size", DEFAULT_BATCH_SIZE))
    use_mqtt_reset = bool(getattr(args, "mqtt_reset", False))
    if args.any_pairing:
        if use_mqtt_reset:
            raise ValueError(
                "--mqtt-reset requires an explicit target allowlist (--backup-dir, --backups, --ip, or --mac)"
            )
        if args.home_id is not None and args.home_from is not None:
            raise ValueError("Specify at most one of --home-id or --home-from")
        if args.count is not None and args.count <= 0:
            raise ValueError("--count must be > 0")
        validate_positive_finite(args.idle_timeout, "--idle-timeout")
        if args.cidr and args.broadcast:
            raise ValueError("Specify at most one of --cidr or --broadcast")

        if args.home_id is not None:
            home_id = validate_home_id(args.home_id)
            if not args.reg:
                raise ValueError("Pass --reg (e.g. --reg eu) when specifying --home-id explicitly.")
            reg = validate_region(args.reg)
            responder_note = "explicit --home-id"
        else:
            home_id, reg, responder_count = resolve_home_config(
                cidr=args.cidr,
                broadcast_addr=args.broadcast,
                sample_ip=args.home_from,
                reg_override=args.reg,
            )
            responder_note = f"auto-resolved from {responder_count} online bulb(s)"

        wait_timeout = (
            validate_positive_finite(args.wait_timeout, "--wait-timeout")
            if args.wait_timeout is not None
            else max(300.0, 90.0 * (args.count or batch_size))
        )
        env, password, cidr, broadcast, wifi, wifi_summary = _prepare_provisioning(
            [(home_id, reg)], args, use_auto_wifi=True
        )
        assert wifi is not None

        if args.dry_run:
            count_txt = f"count={args.count}" if args.count else f"idle_timeout={int(args.idle_timeout)}s"
            print(
                f"[+] Dry-run OK: --any-pairing ({count_txt}), env={env!r}, reg={reg!r}, "
                f"homeId {responder_note}, wait_timeout={int(wait_timeout)}s, {wifi_summary}, SoftAP preflight clear."
            )
            return 0

        if not _confirm_open_ap(args.ack_open_ap, open_pairing=True):
            return 1

        sweep = run_auto_softap_provisioning(
            targets=None,
            ssid=args.ssid,
            password=password,
            env=env,
            wifi=wifi,
            open_network=args.open_network,
            wait_timeout=wait_timeout,
            open_pairing_home=(home_id, reg),
            max_count=args.count,
            idle_timeout=args.idle_timeout,
            allow_other_fw=args.allow_other_fw,
            warn_large_batch=batch_size,
        )
        targets_by_mac = {
            mac: ProvisionTarget(mac=mac, home_id=home_id, reg=reg, ip=out.ip, backup_path=Path("<auto>"))
            for mac, out in sweep.outcomes.items()
        }
        return _finalize_provisioned_targets(
            targets_by_mac,
            sweep.outcomes,
            cidr=cidr,
            broadcast=broadcast,
            verify_seconds=args.verify_seconds,
            allow_manual_ip_prompt=False,
            sweep_error=sweep.sweep_error,
            skipped=sweep.skipped,
        )

    if args.home_id is not None or args.home_from is not None or args.count is not None:
        raise ValueError("--home-id, --home-from, and --count only apply to --any-pairing")

    if use_mqtt_reset:
        _validate_mqtt_reset_args(args)

    if args.backups:
        paths = [Path(p) for p in args.backups]
        records = load_backup_records(paths, dedup_newest=False)
    else:
        paths = collect_backup_dir_paths(Path(args.backup_dir))
        records = load_backup_records(paths, dedup_newest=True)

    targets = prepare_provision_targets(records, reg_override=args.reg)
    waves: list[list[ProvisionTarget]] = [
        targets[i : i + batch_size] for i in range(0, len(targets), batch_size)
    ]

    explicit_wait_timeout = (
        validate_positive_finite(args.wait_timeout, "--wait-timeout")
        if args.wait_timeout is not None
        else None
    )

    def _wave_wait_timeout(wave_len: int) -> float:
        if explicit_wait_timeout is not None:
            return explicit_wait_timeout
        if use_mqtt_reset:
            # Account for ~60s Phase-1 Smart pairing delay after mqtt-reset before WiZConfig_XXXX opens
            return max(360.0, 60.0 + 90.0 * wave_len)
        return max(300.0, 90.0 * wave_len)

    env, password, cidr, broadcast, wifi, wifi_summary = _prepare_provisioning(
        [(t.home_id, t.reg) for t in targets], args, use_auto_wifi=True
    )
    assert wifi is not None

    if args.dry_run:
        labels = ", ".join(format_mac_label(t.mac) for t in targets)
        wave_sizes = ", ".join(str(len(w)) for w in waves)
        mqtt_note = f", mqtt-reset port={args.mqtt_listen_port}" if use_mqtt_reset else ""
        print(
            f"[+] Dry-run OK: {len(targets)} target(s) [{labels}] in {len(waves)} wave(s) "
            f"[{wave_sizes}] (batch_size={batch_size}), env={env!r}, "
            f"wait_timeout={int(_wave_wait_timeout(len(waves[0])))}s/wave, {wifi_summary}{mqtt_note}, "
            "SoftAP preflight clear."
        )
        return 0

    if len(waves) > 1 and not use_mqtt_reset and not sys.stdin.isatty():
        raise ValueError(
            f"Non-interactive run has {len(targets)} targets (> --batch-size {batch_size}) without --mqtt-reset. "
            "Each bulb's WiZConfig_XXXX SoftAP expires after 10 minutes, so a non-interactive sweep without "
            "--mqtt-reset cannot pause between waves while you trigger pairing mode. Pass --mqtt-reset for "
            "fully automated wave-by-wave reset and provisioning, run interactively to pause between waves, "
            f"or pass --batch-size {len(targets)} if all {len(targets)} bulbs are already in pairing mode."
        )

    if not _confirm_open_ap(args.ack_open_ap):
        return 1

    # Single wave without --mqtt-reset: preserve the streamlined single-sweep flow
    if len(waves) == 1 and not use_mqtt_reset:
        sweep = run_auto_softap_provisioning(
            targets=targets,
            ssid=args.ssid,
            password=password,
            env=env,
            wifi=wifi,
            open_network=args.open_network,
            wait_timeout=_wave_wait_timeout(len(targets)),
            scan_all_wizconfig=args.scan_all_wizconfig,
            allow_other_fw=args.allow_other_fw,
        )
        return _finalize_provisioned_targets(
            {t.mac: t for t in targets},
            sweep.outcomes,
            cidr=cidr,
            broadcast=broadcast,
            verify_seconds=args.verify_seconds,
            allow_manual_ip_prompt=False,
            sweep_error=sweep.sweep_error,
            skipped=sweep.skipped,
        )

    all_outcomes: dict[str, ProvisionOutcome] = {}
    all_skipped: dict[str, str] = {}
    all_verify_list: list[VerifyTarget] = []
    sweep_error: str | None = None
    stopped_early = False

    if len(waves) > 1:
        print(
            f"\n[*] Splitting {len(targets)} bulb(s) into {len(waves)} wave(s) of up to {batch_size} "
            "so later bulbs are not reset before earlier waves finish."
        )

    try:
        for wave_idx, wave_targets in enumerate(waves, start=1):
            wave_desc = ", ".join(_format_target_brief(t) for t in wave_targets)
            print(f"\n=== Wave {wave_idx}/{len(waves)} ({len(wave_targets)} bulb(s)): {wave_desc} ===")
            wave_targets_by_mac = {t.mac: t for t in wave_targets}
            wave_provision_targets = list(wave_targets)
            wave_had_failure = False

            if use_mqtt_reset:
                print(
                    f"[*] Wave {wave_idx}/{len(waves)}: listening on {args.mqtt_listen_host}:{args.mqtt_listen_port} "
                    f"to reset ONLY this wave's {len(wave_targets)} bulb(s)..."
                )
                reset_outcomes = _run_mqtt_reset_wave(
                    [t.mac for t in wave_targets], args, batch_size=batch_size
                )
                wave_provision_targets = []
                for t in wave_targets:
                    ro = reset_outcomes.get(t.mac)
                    status = getattr(ro, "status", "error")
                    if status in ("reset_confirmed", "reset_sent"):
                        wave_provision_targets.append(t)
                    elif status == "skipped_fw":
                        fw_v = getattr(ro, "fw_version", None)
                        all_skipped[t.mac] = f"firmware {fw_v!r} (not affected; only 1.39.x needs this fix)"
                    else:
                        err_msg = getattr(ro, "error", None) or f"MQTT reset {status}"
                        all_outcomes[t.mac] = ProvisionOutcome(
                            mac=t.mac,
                            status=ProvisionStatus.FAILED,
                            ip=t.ip,
                            error=f"MQTT reset did not trigger bulb ({err_msg})",
                        )
                        wave_had_failure = True
                if not wave_provision_targets:
                    if wave_had_failure:
                        sweep_error = f"Wave {wave_idx}/{len(waves)} failed during MQTT reset; stopped before resetting remaining waves"
                        stopped_early = True
                        break
                    continue
            elif len(waves) > 1:
                print(
                    f"[*] Put ONLY Wave {wave_idx}/{len(waves)} into pairing mode now "
                    "(do NOT reset later waves yet):"
                )
                for t in wave_targets:
                    print(f"      - {_format_target_brief(t)}")
                ans = input(
                    f"    Press Enter when Wave {wave_idx}/{len(waves)} is in pairing mode (or 'q' to stop): "
                ).strip().lower()
                if ans in ("q", "quit", "n", "no"):
                    stopped_early = True
                    for rem_w in waves[wave_idx - 1 :]:
                        for rem_t in rem_w:
                            all_skipped[rem_t.mac] = "cancelled before wave started"
                    break

            sweep = run_auto_softap_provisioning(
                targets=wave_provision_targets,
                ssid=args.ssid,
                password=password,
                env=env,
                wifi=wifi,
                open_network=args.open_network,
                wait_timeout=_wave_wait_timeout(len(wave_provision_targets)),
                scan_all_wizconfig=args.scan_all_wizconfig,
                allow_other_fw=args.allow_other_fw,
            )
            if sweep.skipped:
                all_skipped.update(sweep.skipped)

            wave_final, wave_verify = _confirm_provisioned_on_lan(
                wave_targets_by_mac,
                sweep.outcomes,
                cidr=cidr,
                broadcast=broadcast,
                allow_manual_ip_prompt=False,
            )
            all_outcomes.update(wave_final)
            all_verify_list.extend(wave_verify)

            if sweep.sweep_error:
                wave_had_failure = True
                sweep_error = f"Wave {wave_idx}/{len(waves)}: {sweep.sweep_error}"
            for t in wave_provision_targets:
                res = wave_final.get(t.mac)
                if res is not None and res.status not in (
                    ProvisionStatus.PROVISIONED,
                    ProvisionStatus.COMMIT_UNCONFIRMED,
                ):
                    wave_had_failure = True

            if wave_had_failure and wave_idx < len(waves):
                stopped_early = True
                if sweep_error is None:
                    sweep_error = (
                        f"Wave {wave_idx}/{len(waves)} had a failure; stopped before resetting "
                        f"remaining {len(waves) - wave_idx} wave(s) so untouched bulbs stay online"
                    )
                print(f"\n[!] {sweep_error}")
                for rem_w in waves[wave_idx:]:
                    for rem_t in rem_w:
                        all_skipped[rem_t.mac] = f"not started (stopped after Wave {wave_idx} failure)"
                break
    finally:
        if use_mqtt_reset:
            _print_mqtt_redirect_cleanup_notice()

    rc = _print_and_verify_final(
        all_outcomes,
        all_verify_list,
        verify_seconds=args.verify_seconds,
        sweep_error=sweep_error,
        skipped=all_skipped or None,
    )
    return 1 if stopped_early else rc


def cmd_verify(args: argparse.Namespace) -> int:
    if args.backup is not None and not args.backup.strip():
        raise ValueError("--backup must not be empty")
    if args.backup_dir is not None and not args.backup_dir.strip():
        raise ValueError("--backup-dir must not be empty")
    if args.backup and (args.target or args.backups or args.backup_dir or args.cidr or not (args.ip and args.mac)):
        raise ValueError("--backup may only be used with a single --ip/--mac target")

    verify_list: list[VerifyTarget] = []
    if args.ip is not None or args.mac is not None:
        if args.ip is None or args.mac is None or not args.ip.strip() or not args.mac.strip():
            raise ValueError("Specify both non-empty --ip and --mac together")
        target_ip = validate_unicast_ipv4(args.ip.strip())
        expected_mac = normalize_mac(args.mac.strip())
        expected_home_id: int | None = None
        expected_reg: str | None = None
        if args.backup:
            rec = load_backup_record(Path(args.backup), expected_mac=expected_mac)
            expected_home_id = rec.home_id
            expected_reg = rec.reg
        verify_list.append(
            VerifyTarget(
                ip=target_ip,
                mac=expected_mac,
                expected_home_id=expected_home_id,
                expected_reg=expected_reg,
            )
        )

    for spec in args.target:
        ip, mac = parse_target_spec(spec)
        verify_list.append(VerifyTarget(ip=ip, mac=mac))

    cidr_live_ips: dict[str, str] = {}
    cidr_bulbs: dict[str, object] = {}
    if args.cidr:
        scanned = scan_lan_bulbs(cidr=args.cidr, timeout=2.5)
        cidr_bulbs = dict(scanned)
        cidr_live_ips = {mac: b.ip for mac, b in scanned.items()}

    if args.backup_dir:
        records = load_backup_records(collect_backup_dir_paths(Path(args.backup_dir)), dedup_newest=True)
        for mac, rec in records.items():
            resolved_ip = cidr_live_ips.get(mac) or rec.ip
            if not resolved_ip:
                raise ValueError(f"Backup for {format_mac_label(mac)} has no 'ip' field")
            verify_list.append(
                VerifyTarget(ip=resolved_ip, mac=mac, expected_home_id=rec.home_id, expected_reg=rec.reg)
            )

    if args.backups:
        records = load_backup_records([Path(p) for p in args.backups], dedup_newest=False)
        for mac, rec in records.items():
            resolved_ip = cidr_live_ips.get(mac) or rec.ip
            if not resolved_ip:
                raise ValueError(f"Backup for {format_mac_label(mac)} has no 'ip' field")
            verify_list.append(
                VerifyTarget(ip=resolved_ip, mac=mac, expected_home_id=rec.home_id, expected_reg=rec.reg)
            )

    if args.cidr and not verify_list:
        for b in cidr_bulbs.values():
            if is_affected_fw_version(b.fw_version):  # type: ignore[attr-defined]
                verify_list.append(
                    VerifyTarget(
                        ip=b.ip,  # type: ignore[attr-defined]
                        mac=b.mac,  # type: ignore[attr-defined]
                        expected_home_id=b.home_id,  # type: ignore[attr-defined]
                        expected_reg=b.rgn,  # type: ignore[attr-defined]
                    )
                )
        if not verify_list:
            raise ValueError(f"No online 1.39.x bulbs discovered on {args.cidr}")
        print(
            "[*] Note: --cidr verification checks currently awake 1.39.x bulbs only "
            "(bulbs already asleep in the 60-minute drop window won't appear)."
        )

    if not verify_list:
        raise ValueError("Specify --ip/--mac, --target IP:MAC, --backup-dir, --backups, or --cidr")

    results = verify_targets(verify_list, duration=args.duration, interval=args.interval)
    return 0 if all(r.passed for r in results.values()) else 1


def cmd_mqtt_reset(args: argparse.Namespace) -> int:
    batch_size = _validate_batch_size(getattr(args, "batch_size", DEFAULT_BATCH_SIZE))
    target_macs: list[str] = []
    backup_by_mac: dict[str, Path] = {}
    for raw_mac in args.mac:
        if not raw_mac or not raw_mac.strip():
            raise ValueError("--mac must not be empty")
        m = normalize_mac(raw_mac)
        if m not in target_macs:
            target_macs.append(m)
    if args.backup_dir is not None:
        if not args.backup_dir.strip():
            raise ValueError("--backup-dir must not be empty")
        records = load_backup_records(collect_backup_dir_paths(Path(args.backup_dir)), dedup_newest=True)
        for m, rec in records.items():
            backup_by_mac[m] = rec.path
            if m not in target_macs:
                target_macs.append(m)
    if args.backups:
        records = load_backup_records([Path(p) for p in args.backups], dedup_newest=False)
        for m, rec in records.items():
            backup_by_mac[m] = rec.path
            if m not in target_macs:
                target_macs.append(m)
    if not target_macs:
        raise ValueError("Specify at least one target via --mac, --backup-dir, or --backups")

    waves = [target_macs[i : i + batch_size] for i in range(0, len(target_macs), batch_size)]
    if len(waves) > 1 and not sys.stdin.isatty():
        raise ValueError(
            f"Non-interactive mqtt-reset has {len(target_macs)} target(s) (> --batch-size {batch_size}). "
            "Resetting all of them at once risks expiring later bulbs' 10-minute WiZConfig_XXXX SoftAP "
            "before you can provision them. Use 'fix --backup-dir <DIR> --mqtt-reset' for fully automated "
            "wave-by-wave reset + provisioning, run mqtt-reset interactively to pause between waves, or "
            f"pass --batch-size {len(target_macs)} to override."
        )

    cert_p = Path(args.cert) if args.cert else None
    key_p = Path(args.key) if args.key else None
    outcomes: dict[str, object] = {}
    stopped_early = False

    if len(waves) > 1:
        print(
            f"\n[*] Splitting {len(target_macs)} target(s) into {len(waves)} wave(s) of up to {batch_size} "
            "(pausing after each wave so you can provision before resetting the next wave)."
        )

    try:
        for wave_idx, wave_macs in enumerate(waves, start=1):
            if len(waves) > 1:
                labels = ", ".join(format_mac_label(m) for m in wave_macs)
                print(f"\n=== MQTT Reset Wave {wave_idx}/{len(waves)} ({len(wave_macs)} bulb(s)): {labels} ===")
            wave_out = run_mqtt_reset_listener(
                wave_macs,
                listen_host=args.listen_host,
                listen_port=args.listen_port,
                timeout=args.timeout,
                allow_other_fw=args.allow_other_fw,
                cert_path=cert_p,
                key_path=key_p,
                max_batch=batch_size,
            )
            outcomes.update(wave_out)

            if wave_idx < len(waves):
                wave_triggered = [
                    m for m in wave_macs if getattr(wave_out.get(m), "status", None) in ("reset_confirmed", "reset_sent")
                ]
                if wave_triggered:
                    wave_files = [str(backup_by_mac[m]) for m in wave_triggered if m in backup_by_mac]
                    if len(wave_files) == len(wave_triggered):
                        cmd_hint = "python3 wiz_fix_1394.py batch --backups " + " ".join(
                            shlex.quote(p) for p in wave_files
                        )
                    elif len(wave_triggered) == 1:
                        cmd_hint = f"python3 wiz_fix_1394.py fix --mac {wave_triggered[0]}"
                    else:
                        cmd_hint = "python3 wiz_fix_1394.py fix --mac <MAC> (for each bulb in this wave)"
                    print(f"\n[*] Provision Wave {wave_idx}/{len(waves)} now (within 10 minutes):\n    {cmd_hint}")
                ans = input(
                    f"    Press Enter AFTER Wave {wave_idx}/{len(waves)} is back on LAN to reset "
                    f"Wave {wave_idx + 1}/{len(waves)} (or 'q' to stop): "
                ).strip().lower()
                if ans in ("q", "quit", "n", "no"):
                    stopped_early = True
                    break
    finally:
        _print_mqtt_redirect_cleanup_notice()

    print("\n=== MQTT Reset Summary ===")
    for mac, out in outcomes.items():
        detail = f" ({out.error})" if out.error else (f" (fw={out.fw_version!r})" if out.fw_version else "")
        print(f"  {format_mac_label(mac)}: {out.status}{detail}")

    sent_or_ok = [m for m, o in outcomes.items() if o.status in ("reset_confirmed", "reset_sent")]
    if sent_or_ok and len(waves) == 1:
        if len(sent_or_ok) == 1:
            print(
                "\nNext step (strict single-bulb target): "
                "python3 wiz_fix_1394.py fix --mac <YOUR_TARGET_MAC>"
            )
        else:
            print(
                "\nNext step (preserve strict allowlist): run 'fix --mac <TARGET_MAC>' per bulb, "
                "or pass '--backup-dir <DIR>' / '--backups <FILES...>' to 'batch'."
            )

    return 0 if (not stopped_early and outcomes and all(o.ok for o in outcomes.values())) else 1


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        _apply_env_defaults(args)
        if args.command == "fix":
            return cmd_fix(args)
        if args.command == "discover":
            return cmd_discover(args)
        if args.command == "backup":
            return cmd_backup(args)
        if args.command == "provision":
            return cmd_provision(args)
        if args.command == "batch":
            return cmd_batch(args)
        if args.command == "verify":
            return cmd_verify(args)
        if args.command == "mqtt-reset":
            return cmd_mqtt_reset(args)
        return 2
    except KeyboardInterrupt:
        print("\n[!] Interrupted.", file=sys.stderr)
        return 130
    except (WizError, ValueError, RuntimeError, OSError) as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        return 1
