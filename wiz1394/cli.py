"""CLI subcommands (discover, backup, provision, batch, verify) and shared orchestration."""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from .backup import (
    ProvisionTarget,
    collect_backup_dir_paths,
    load_backup_record,
    load_backup_records,
    prepare_provision_targets,
)
from .errors import WizError, WizIdentityError, WizTransportError
from .softap import (
    ProvisionOutcome,
    ProvisionStatus,
    check_softap_address_conflict,
    run_auto_softap_provisioning,
    run_manual_softap_provisioning,
)
from .udp import (
    backup_targets,
    discover_bulb_by_mac,
    get_system_config,
    resolve_home_config,
    scan_lan_bulbs,
    wait_for_ip_and_backup,
    watch_and_backup_subnet,
)
from .validation import (
    format_mac_label,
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


def read_wifi_password(
    ssid: str,
    password_env: str | None = None,
    password_file: str | None = None,
    open_network: bool = False,
) -> str:
    if open_network:
        if password_env or password_file:
            raise ValueError("--open-network cannot be combined with --password-env or --password-file")
        return ""
    if password_env and password_file:
        raise ValueError("Specify at most one of --password-env or --password-file")
    if password_env:
        val = os.environ.get(password_env)
        if val is None:
            raise ValueError(f"Environment variable {password_env!r} is not set")
        return val
    if password_file:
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

    if not sys.stdin.isatty():
        raise RuntimeError(
            "Non-interactive stdin detected: supply --password-env, --password-file, or --open-network "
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


def _add_shared_provisioning_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--ssid", required=True, help="2.4 GHz Wi-Fi SSID (isolated IoT SSID recommended)")
    pw_grp = p.add_mutually_exclusive_group()
    pw_grp.add_argument("--password-env", help="Env var holding the WPA/WPA2 passphrase")
    pw_grp.add_argument("--password-file", help="Single-line UTF-8 file holding the WPA/WPA2 passphrase")
    pw_grp.add_argument("--open-network", action="store_true", help="Explicitly allow an open (no-password) SSID")
    p.add_argument("--env", default="pro", help="WiZ cloud environment (1..3 ASCII chars, default: 'pro')")
    p.add_argument("--reg", help="WiZ region (1..3 ASCII letters; auto-detected from backup or LAN bulb)")
    p.add_argument("--cidr", help="Local IoT subnet CIDR (e.g. 192.0.2.0/24) for cross-VLAN discovery")
    p.add_argument("--broadcast", help="Optional subnet broadcast IP for same-VLAN discovery")
    p.add_argument("--verify-seconds", type=int, default=300, help="Stability check seconds (0 to skip)")
    p.add_argument("--dry-run", action="store_true", help="Validate targets, credentials & preflights only")
    p.add_argument(
        "--ack-open-ap",
        action="store_true",
        help="Acknowledge that WiZ SoftAP is an open Wi-Fi network using public-cert obfuscation",
    )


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
    p_fix.add_argument("--save-backup-dir", default="./backups", help="Directory to save automatic backup when using --ip (default: ./backups)")
    p_fix.add_argument("--wait-wakeup", type=float, default=3900.0, help="Max seconds to wait for --ip bulb wakeup")
    p_fix.add_argument("--home-id", type=int, help="Explicit WiZ homeId (auto-detected from LAN bulbs by default)")
    p_fix.add_argument("--home-from", help="IP of one online WiZ bulb to read homeId/region from")
    p_fix.add_argument("--idle-timeout", type=float, default=30.0, help="Idle stop seconds for --all (default: 30)")
    p_fix.add_argument("--wait-timeout", type=float, default=None, help="Seconds to wait for SoftAP (default: 300)")
    p_fix.add_argument(
        "--check-seconds",
        type=int,
        default=150,
        help="For --ip when currently online: verify bulb drops within N seconds before fixing; skips already-healthy bulbs (default: 150, 0 or --force to bypass)",
    )
    p_fix.add_argument("--force", action="store_true", help="Skip the healthy-bulb pre-check for --ip")
    p_fix.add_argument("--allow-other-fw", action="store_true", help="Allow fixing non-1.39.x firmware")
    p_fix.add_argument("--allow-partial-backup", action="store_true", help="Continue --ip backup if getUserConfig fails")
    p_fix.add_argument("--manual-wifi", action="store_true", help="Switch Wi-Fi manually instead of using auto-Wi-Fi")
    _add_shared_provisioning_args(p_fix)
    _add_auto_wifi_args(p_fix, required=True)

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

    # 3. provision (single bulb)
    p_prov = sub.add_parser(
        "provision",
        help="Re-provision one bulb via local SoftAP (manual or --auto-wifi) and verify stability.",
    )
    p_prov.add_argument("--backup", required=True, help="Path to backup JSON from the 'backup' subcommand")
    p_prov.add_argument("--mac", required=True, help="Expected 12-hex MAC address (must match backup)")
    p_prov.add_argument("--new-ip", help="Optional known post-rejoin LAN IPv4 address")
    p_prov.add_argument("--wait-timeout", type=float, default=180.0, help="Seconds to wait for SoftAP (default: 180)")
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

    return p


def cmd_fix(args: argparse.Namespace) -> int:
    """
    Unified all-in-one entrypoint:
      - `fix --ssid ... [--cidr ...]` -> fixes all 1.39.x bulbs currently in pairing mode
      - `fix --ip <IP> --ssid ...`    -> auto-backs up that IP (reading MAC/homeId/rgn), fixes ONLY that bulb
      - `fix --mac <MAC> --ssid ...`  -> auto-detects homeId/rgn from LAN, fixes ONLY that pairing bulb
      - `fix --backup-dir <DIR>`      -> fixes only backed-up MACs in DIR (strict allowlist)
    """
    use_auto_wifi = not args.manual_wifi
    if not use_auto_wifi and (args.wifi_interface or args.return_ssid or args.scan_all_wizconfig):
        raise ValueError("--wifi-interface, --return-ssid, and --scan-all-wizconfig cannot be used with --manual-wifi")
    if args.cidr and args.broadcast:
        raise ValueError("Specify at most one of --cidr or --broadcast")
    if args.count is not None and (args.ip or args.mac or args.fix_backup_dir):
        raise ValueError("--count cannot be combined with --ip, --mac, or --backup-dir")

    if args.ip:
        if args.home_id is not None or args.home_from is not None:
            raise ValueError("--home-id and --home-from are not needed with --ip (read directly from the bulb)")
        if args.verify_seconds < 0:
            raise ValueError("--verify-seconds must be >= 0")
        target_ip = validate_unicast_ipv4(args.ip)
        cidr = str(validate_local_cidr(args.cidr)) if args.cidr else None
        broadcast = validate_broadcast_ipv4(args.broadcast) if args.broadcast else None
        validate_non_negative_finite(args.wait_wakeup, "--wait-wakeup")
        wait_timeout = (
            validate_positive_finite(args.wait_timeout, "--wait-timeout")
            if args.wait_timeout is not None
            else 300.0
        )

        if args.dry_run:
            cfg = get_system_config(target_ip, expected_mac=None, timeout=2.0, retries=2)
            from .udp import check_firmware_affected

            check_firmware_affected(cfg, allow_other_fw=args.allow_other_fw)
            mac = normalize_mac(str(cfg["mac"]))
            hid = validate_home_id(cfg.get("homeId"))
            raw_reg = args.reg if args.reg is not None else cfg.get("rgn")
            if not raw_reg:
                raise ValueError("Bulb did not report 'rgn'; pass --reg explicitly.")
            reg = validate_region(raw_reg)
            env, _, _, _, _, wifi_summary = _prepare_provisioning(
                [(hid, reg)], args, use_auto_wifi=use_auto_wifi
            )
            print(
                f"[+] Dry-run OK: {format_mac_label(mac)} at {target_ip}, env={env!r}, reg={reg!r}, "
                f"{wifi_summary}, SoftAP preflight clear."
            )
            return 0

        # Pre-check Wi-Fi & credentials before touching backup/wakeup
        password = read_wifi_password(
            args.ssid,
            password_env=args.password_env,
            password_file=args.password_file,
            open_network=args.open_network,
        )
        env = validate_env(args.env)
        conflict = check_softap_address_conflict()
        if conflict:
            raise WizTransportError(conflict)
        wifi: WifiController | None = None
        if use_auto_wifi:
            wifi = create_wifi_controller(interface=args.wifi_interface, return_ssid=args.return_ssid)
            wifi.preflight()

        if not _confirm_open_ap(args.ack_open_ap):
            return 1

        bak_out, was_already_online = wait_for_ip_and_backup(
            target_ip,
            Path(args.save_backup_dir),
            max_wait=args.wait_wakeup,
            allow_other_fw=args.allow_other_fw,
            allow_partial=args.allow_partial_backup,
        )
        assert bak_out.path is not None
        print(f"[+] Backed up {format_mac_label(bak_out.mac)} ({target_ip}) -> {bak_out.path}")
        rec = load_backup_record(bak_out.path, expected_mac=bak_out.mac)
        target = prepare_provision_targets({rec.mac: rec}, reg_override=args.reg)[0]
        validate_provisioning_inputs(
            args.ssid, password, target.home_id, env, target.reg, open_network=args.open_network
        )

        # If the bulb was already awake at t=0, verify it actually drops before asking the user to reset it
        check_sec = 0 if args.force else args.check_seconds
        if check_sec < 0:
            raise ValueError("--check-seconds must be >= 0")
        if was_already_online and check_sec > 0:
            print(
                f"[*] Checking whether {format_mac_label(target.mac)} is already healthy "
                f"(monitoring for {check_sec}s; pass --force to skip)..."
            )
            pre = verify_targets(
                [VerifyTarget(ip=target_ip, mac=target.mac, expected_home_id=target.home_id, expected_reg=target.reg)],
                duration=check_sec,
                interval=10,
            )
            if pre[target.mac].passed:
                print(
                    f"[+] {format_mac_label(target.mac)} stayed online for {check_sec}s with no drop — "
                    "already healthy, skipping re-provisioning (pass --force to re-provision anyway)."
                )
                return 0
            print(f"[!] Confirmed {format_mac_label(target.mac)} dropped during pre-check — proceeding to fix.")

        print(
            f"\n[*] Put ONLY {format_mac_label(target.mac)} into pairing mode now\n"
            "    (power-cycle 3-5x to keep rooms/fades in WiZ Cloud, or delete that bulb in the WiZ app).\n"
            "    Watching for its WiZConfig_XXXX SoftAP automatically..."
        )

        sweep_err: str | None = None
        sweep_skipped: dict[str, str] | None = None
        if wifi is None:
            outcome = run_manual_softap_provisioning(
                target=target,
                ssid=args.ssid,
                password=password,
                env=env,
                open_network=args.open_network,
                wait_timeout=wait_timeout,
            )
            outcomes = {target.mac: outcome}
            if sys.stdin.isatty():
                input("\nReconnect this computer to your normal LAN, then press Enter...")
        else:
            sweep = run_auto_softap_provisioning(
                targets=[target],
                ssid=args.ssid,
                password=password,
                env=env,
                wifi=wifi,
                open_network=args.open_network,
                wait_timeout=wait_timeout,
                scan_all_wizconfig=args.scan_all_wizconfig,
            )
            outcomes = sweep.outcomes
            sweep_err = sweep.sweep_error
            sweep_skipped = sweep.skipped

        return _finalize_provisioned_targets(
            {target.mac: target},
            outcomes,
            cidr=cidr,
            broadcast=broadcast,
            verify_seconds=args.verify_seconds,
            allow_manual_ip_prompt=(wifi is None),
            sweep_error=sweep_err,
            skipped=sweep_skipped,
        )

    if args.mac:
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

        wait_timeout = (
            validate_positive_finite(args.wait_timeout, "--wait-timeout")
            if args.wait_timeout is not None
            else 300.0
        )
        env, password, cidr, broadcast, wifi, wifi_summary = _prepare_provisioning(
            [(home_id, reg)], args, use_auto_wifi=use_auto_wifi
        )
        target = ProvisionTarget(
            mac=target_mac, home_id=home_id, reg=reg, ip=None, backup_path=Path("<mac>")
        )

        if args.dry_run:
            print(
                f"[+] Dry-run OK: {format_mac_label(target_mac)}, env={env!r}, reg={reg!r}, "
                f"homeId {responder_note}, {wifi_summary}, SoftAP preflight clear."
            )
            return 0

        if not _confirm_open_ap(args.ack_open_ap):
            return 1

        sweep_err = None
        sweep_skipped = None
        if wifi is None:
            outcome = run_manual_softap_provisioning(
                target=target,
                ssid=args.ssid,
                password=password,
                env=env,
                open_network=args.open_network,
                wait_timeout=wait_timeout,
            )
            outcomes = {target.mac: outcome}
            if sys.stdin.isatty():
                input("\nReconnect this computer to your normal LAN, then press Enter...")
        else:
            sweep = run_auto_softap_provisioning(
                targets=[target],
                ssid=args.ssid,
                password=password,
                env=env,
                wifi=wifi,
                open_network=args.open_network,
                wait_timeout=wait_timeout,
                scan_all_wizconfig=args.scan_all_wizconfig,
            )
            outcomes = sweep.outcomes
            sweep_err = sweep.sweep_error
            sweep_skipped = sweep.skipped

        return _finalize_provisioned_targets(
            {target.mac: target},
            outcomes,
            cidr=cidr,
            broadcast=broadcast,
            verify_seconds=args.verify_seconds,
            allow_manual_ip_prompt=(wifi is None),
            sweep_error=sweep_err,
            skipped=sweep_skipped,
        )

    if args.fix_backup_dir:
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
        is_139 = b.fw_version.startswith("1.39.")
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
            VerifyTarget(ip=b.ip, mac=b.mac, expected_home_id=b.home_id, expected_reg=b.rgn)
            for b in bulbs.values()
            if b.fw_version.startswith("1.39.")
        ]
        if not t139:
            print("[*] No online 1.39.x bulbs to health-check.")
            return 0
        print(f"\n[*] Health-checking {len(t139)} online 1.39.x bulb(s) for 150s...")
        res = verify_targets(t139, duration=150, interval=10)
        healthy = [m for m, r in res.items() if r.passed]
        dropping = [m for m, r in res.items() if not r.passed]
        print(
            f"\nHealth check summary: {len(healthy)} already healthy (skip), "
            f"{len(dropping)} dropped (needs fix)."
        )
    return 0


def cmd_backup(args: argparse.Namespace) -> int:
    validate_non_negative_finite(args.wait_wakeup, "--wait-wakeup")
    validate_non_negative_finite(args.watch, "--watch")
    if args.cidr and args.broadcast:
        raise ValueError("Specify at most one of --cidr or --broadcast")

    auto_mode = bool(args.auto or args.cidr or args.broadcast)
    explicit_targets: list[tuple[str, str]] = []
    if args.ip or args.mac:
        if not (args.ip and args.mac):
            raise ValueError("Specify both --ip and --mac together (or use --auto / --cidr / --target)")
        explicit_targets.append((validate_unicast_ipv4(args.ip), normalize_mac(args.mac)))
    for spec in args.target:
        explicit_targets.append(parse_target_spec(spec))

    if auto_mode and explicit_targets:
        raise ValueError("Do not combine --auto/--cidr/--broadcast with explicit --ip/--mac/--target")
    if not auto_mode and not explicit_targets:
        raise ValueError("Specify --auto, --cidr <SUBNET>, --ip/--mac, or --target IP:MAC")

    backup_dir = Path(args.backup_dir)
    if auto_mode:
        outcomes = watch_and_backup_subnet(
            backup_dir=backup_dir,
            cidr=args.cidr,
            broadcast_addr=args.broadcast,
            watch_seconds=args.watch,
            include_healthy=args.include_healthy,
            allow_other_fw=args.allow_other_fw,
            allow_partial=args.allow_partial_backup,
        )
        ok_count = sum(1 for o in outcomes.values() if o.ok)
        fail_count = sum(1 for o in outcomes.values() if not o.ok)
        if ok_count == 0 and fail_count == 0:
            print("\n[+] Nothing to back up (no affected 1.39.x bulbs detected).")
            return 0
        if ok_count == 0:
            print("[!] No matching bulbs were backed up.")
            return 1
        print(f"\n[+] Backed up {ok_count} affected bulb(s) into {backup_dir}.")
        print(
            "Next step: put those bulbs into pairing mode (3-5x power cycle, no app deletion needed), then run:\n"
            f"  python3 wiz_fix_1394.py fix --backup-dir {backup_dir} --ssid <YOUR_2G4_SSID>"
        )
        return 0 if fail_count == 0 else 1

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
            f"  python3 wiz_fix_1394.py provision --backup {o.path} --mac {o.mac} --ssid <YOUR_2G4_SSID> --auto-wifi"
        )
        return 0

    print("\n=== Backup Summary ===")
    for o in outcomes.values():
        if o.ok:
            print(f"  {format_mac_label(o.mac)}: ok -> {o.path}")
        else:
            print(f"  {format_mac_label(o.mac)}: failed ({o.error})")

    if ok_outcomes and not failed_outcomes:
        print(
            "\nNext step: put those bulbs into pairing mode (3-5x power cycle, no app deletion needed), then run:\n"
            f"  python3 wiz_fix_1394.py batch --backup-dir {backup_dir} --ssid <YOUR_2G4_SSID>"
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

    final: dict[str, ProvisionOutcome] = dict(outcomes)
    verify_list: list[VerifyTarget] = []

    discoverable = [
        (mac, out)
        for mac, out in outcomes.items()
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

    if verify_seconds > 0 and verify_list:
        ver_results = verify_targets(verify_list, duration=verify_seconds)
        for mac, vr in ver_results.items():
            cur = final[mac]
            if not vr.passed:
                final[mac] = cur.with_update(status=ProvisionStatus.VERIFY_FAILED, error=vr.error)
            elif cur.status == ProvisionStatus.COMMIT_UNCONFIRMED and verify_seconds >= 180:
                final[mac] = cur.with_update(status=ProvisionStatus.PROVISIONED, error=None)

    print(
        "\n[*] Note: roomId, fade settings, and paired accessories are MQTT-only setters.\n"
        "    Power-cycled bulbs re-sync automatically from WiZ Cloud on syncInit; bulbs\n"
        "    deleted from the app need room/fade/accessory assignment in the WiZ app."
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

    sweep_err: str | None = None
    if wifi is None:
        outcome = run_manual_softap_provisioning(
            target=target,
            ssid=args.ssid,
            password=password,
            env=env,
            open_network=args.open_network,
            wait_timeout=args.wait_timeout,
        )
        outcomes = {target.mac: outcome}
        if sys.stdin.isatty():
            input("\nReconnect this computer to your normal LAN, then press Enter...")
        else:
            print("[*] Non-interactive mode: waiting for bulb to appear on LAN...")
    else:
        sweep = run_auto_softap_provisioning(
            targets=targets,
            ssid=args.ssid,
            password=password,
            env=env,
            wifi=wifi,
            open_network=args.open_network,
            wait_timeout=args.wait_timeout,
            scan_all_wizconfig=args.scan_all_wizconfig,
        )
        outcomes = sweep.outcomes
        sweep_err = sweep.sweep_error

    return _finalize_provisioned_targets(
        {target.mac: target},
        outcomes,
        cidr=cidr,
        broadcast=broadcast,
        verify_seconds=args.verify_seconds,
        extra_ips={target.mac: new_ip_override} if new_ip_override else None,
        allow_manual_ip_prompt=(wifi is None),
        sweep_error=sweep_err,
    )


def cmd_batch(args: argparse.Namespace) -> int:
    if args.any_pairing:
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
            else max(300.0, 90.0 * (args.count or 4))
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

    if args.home_id is not None or args.home_from is not None or args.count is not None or args.allow_other_fw:
        raise ValueError("--home-id, --home-from, --count, and --allow-other-fw only apply to --any-pairing")

    if args.backups:
        paths = [Path(p) for p in args.backups]
        records = load_backup_records(paths, dedup_newest=False)
    else:
        paths = collect_backup_dir_paths(Path(args.backup_dir))
        records = load_backup_records(paths, dedup_newest=True)

    targets = prepare_provision_targets(records, reg_override=args.reg)
    wait_timeout = (
        validate_positive_finite(args.wait_timeout, "--wait-timeout")
        if args.wait_timeout is not None
        else max(300.0, 90.0 * len(targets))
    )

    env, password, cidr, broadcast, wifi, wifi_summary = _prepare_provisioning(
        [(t.home_id, t.reg) for t in targets], args, use_auto_wifi=True
    )
    assert wifi is not None

    if args.dry_run:
        labels = ", ".join(format_mac_label(t.mac) for t in targets)
        print(
            f"[+] Dry-run OK: {len(targets)} target(s) [{labels}], env={env!r}, "
            f"wait_timeout={int(wait_timeout)}s, {wifi_summary}, SoftAP preflight clear."
        )
        return 0

    if not _confirm_open_ap(args.ack_open_ap):
        return 1

    sweep = run_auto_softap_provisioning(
        targets=targets,
        ssid=args.ssid,
        password=password,
        env=env,
        wifi=wifi,
        open_network=args.open_network,
        wait_timeout=wait_timeout,
        scan_all_wizconfig=args.scan_all_wizconfig,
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


def cmd_verify(args: argparse.Namespace) -> int:
    if args.backup and (args.target or args.backups or args.backup_dir or args.cidr or not (args.ip and args.mac)):
        raise ValueError("--backup may only be used with a single --ip/--mac target")

    verify_list: list[VerifyTarget] = []
    if args.ip or args.mac:
        if not (args.ip and args.mac):
            raise ValueError("Specify both --ip and --mac together")
        target_ip = validate_unicast_ipv4(args.ip)
        expected_mac = normalize_mac(args.mac)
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
            if b.fw_version.startswith("1.39."):  # type: ignore[attr-defined]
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


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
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
        return 2
    except KeyboardInterrupt:
        print("\n[!] Interrupted.", file=sys.stderr)
        return 130
    except (WizError, ValueError, RuntimeError, OSError) as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        return 1
