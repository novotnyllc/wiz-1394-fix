#!/usr/bin/env python3
"""Unit and failure-injection tests for wiz_fix_1394 / wiz1394 (pure stdlib, synthetic fixtures)."""

from __future__ import annotations

import base64
import errno
import hashlib
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import wiz_fix_1394 as cli_entry
from wiz1394 import backup, cli, crypto, errors, softap, udp, validation, verify, wifi

# RFC 5737 TEST-NET-1 addresses and WiZ vendor OUI (44:4f:8e) with synthetic suffixes
TEST_IP_1 = "192.0.2.41"
TEST_IP_2 = "192.0.2.99"
TEST_IP_3 = "192.0.2.105"
TEST_MAC_1 = "444f8e000001"
TEST_MAC_2 = "444f8e000002"
TEST_MAC_3 = "444f8e000003"
TEST_HOME_ID = 123456


# Independent reference AES-256-CBC decryptor (FIPS 197) for round-trip verification
_INV_SBOX = [0] * 256
for _i, _v in enumerate(crypto._SBOX):
    _INV_SBOX[_v] = _i


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _aes256_decrypt_block(block: bytes, round_keys: list[bytes]) -> bytes:
    s = [block[i] ^ round_keys[14][i] for i in range(16)]
    for r in range(13, -1, -1):
        s = [
            s[0], s[13], s[10], s[7],
            s[4], s[1], s[14], s[11],
            s[8], s[5], s[2], s[15],
            s[12], s[9], s[6], s[3],
        ]
        s = [_INV_SBOX[b] for b in s]
        rk = round_keys[r]
        s = [s[i] ^ rk[i] for i in range(16)]
        if r != 0:
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                s[c] = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
                s[c + 1] = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
                s[c + 2] = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
                s[c + 3] = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)
    return bytes(s)


def _aes256_cbc_decrypt_pkcs7(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    assert len(ciphertext) >= 16 and len(ciphertext) % 16 == 0
    rks = crypto._aes256_expand_key(key)
    prev = iv
    out = bytearray()
    for i in range(0, len(ciphertext), 16):
        blk = ciphertext[i : i + 16]
        dec = _aes256_decrypt_block(blk, rks)
        out.extend(dec[j] ^ prev[j] for j in range(16))
        prev = blk
    pad = out[-1]
    assert 1 <= pad <= 16 and all(b == pad for b in out[-pad:])
    return bytes(out[:-pad])


class _FakeWifi(wifi.WifiController):
    def __init__(self, scanned: list[str] | None = None, return_target: str = "HomeNet") -> None:
        super().__init__("en0", return_target=return_target)
        self.scanned_list = scanned or []
        self.current_ssid: str | None = return_target
        self.ip: str | None = "192.0.2.10"
        self.joined: list[str] = []
        self.restored = 0
        self.restore_error: Exception | None = None
        self.restore_wrong_ssid: str | None = None

    def preflight(self) -> str:
        return f"fake en0 (return_ssid={self.return_target!r})"

    def scan_wizconfig_ssids(self) -> list[str]:
        return list(self.scanned_list)

    def get_interface_ipv4(self) -> str | None:
        return self.ip

    def get_current_ssid(self) -> str | None:
        return self.current_ssid

    def _associate_softap(self, ssid: str) -> None:
        self.current_ssid = ssid
        self.joined.append(ssid)
        self.ip = "192.168.56.2"

    def _restore_network(self) -> None:
        self.restored += 1
        if self.restore_error is not None:
            raise self.restore_error
        self.current_ssid = self.restore_wrong_ssid or self.return_target
        self.ip = "192.0.2.10"


class TestCryptoAndValidation(unittest.TestCase):
    def test_embedded_pem_checksum(self) -> None:
        digest = hashlib.sha256(crypto.LETS_ENCRYPT_AUTHORITY_X3_PEM.encode("ascii")).hexdigest()
        self.assertEqual(digest, crypto.LETS_ENCRYPT_AUTHORITY_X3_SHA256)
        self.assertEqual(len(crypto.LETS_ENCRYPT_AUTHORITY_X3_PEM), 1647)

    def test_nist_fips197_aes256_kat(self) -> None:
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected_ct = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
        rks = crypto._aes256_expand_key(key)
        self.assertEqual(crypto._aes256_encrypt_block(pt, rks), expected_ct)
        self.assertEqual(_aes256_decrypt_block(expected_ct, rks), pt)

    def test_all_1152_pem_offsets_valid_and_out_of_bounds_rejected(self) -> None:
        for line_idx in range(1, 25):
            for col_off in range(0, 48):
                key = crypto.derive_softap_aes_key(line_idx, col_off)
                self.assertEqual(len(key), 32)
                self.assertTrue(all(c in b"0123456789abcdef" for c in key))
        for bad in ((0, 0), (25, 0), (1, -1), (1, 48), (True, 0), (1, False)):
            with self.assertRaises(ValueError):
                crypto.derive_softap_aes_key(*bad)

    def test_payload_boundary_lengths_and_independent_decrypt(self) -> None:
        cases = [
            ("A", "12345678", False),
            ("S" * 16, "P" * 16, False),
            ("S" * 32, "P" * 63, False),
            ("OpenIoT", "", True),
        ]
        for ssid, pwd, is_open in cases:
            iv = hashlib.sha256(f"{ssid}:{pwd}".encode()).digest()[:16]
            payload = crypto.build_softap_pairing_payload(
                ssid=ssid,
                password=pwd,
                home_id=TEST_HOME_ID,
                env="pro",
                reg="eu",
                open_network=is_open,
                offsets=(5, 17),
                iv=iv,
            )
            self.assertEqual(payload["pwd"], "")
            self.assertEqual(payload["hid"], TEST_HOME_ID)
            self.assertEqual(payload["off_comm"], False)
            key = crypto.derive_softap_aes_key(*payload["offsets"])
            self.assertEqual(
                _aes256_cbc_decrypt_pkcs7(key, iv, base64.b64decode(payload["enc_ssid"])).decode("utf-8"),
                ssid,
            )
            self.assertEqual(
                _aes256_cbc_decrypt_pkcs7(key, iv, base64.b64decode(payload["enc_pwd"])).decode("utf-8"),
                pwd,
            )

    def test_input_validation_rules(self) -> None:
        self.assertNotEqual(validation.format_mac_label(TEST_MAC_1), validation.format_mac_label(TEST_MAC_2))
        with self.assertRaises(ValueError):
            validation.validate_provisioning_inputs("", "12345678", 1, "pro", "eu")
        with self.assertRaises(ValueError):
            validation.validate_provisioning_inputs("S" * 33, "12345678", 1, "pro", "eu")
        with self.assertRaises(ValueError):
            validation.validate_provisioning_inputs("SSID", "", 1, "pro", "eu", open_network=False)
        with self.assertRaises(ValueError):
            validation.validate_provisioning_inputs("SSID", "12345678", 1, "pro", "eu", open_network=True)
        with self.assertRaises(ValueError):
            validation.validate_provisioning_inputs("SSID", "short77", 1, "pro", "eu")
        with self.assertRaises(ValueError):
            validation.validate_provisioning_inputs("SSID", "a" * 64, 1, "pro", "eu")
        with self.assertRaises(ValueError):
            validation.validate_home_id(0)
        with self.assertRaises(ValueError):
            validation.validate_home_id(0x80000000)
        with self.assertRaises(ValueError):
            validation.validate_home_id(True)
        with self.assertRaises(ValueError):
            validation.validate_region("abcd")
        with self.assertRaises(ValueError):
            validation.validate_unicast_ipv4("255.255.255.255")
        with self.assertRaises(ValueError):
            validation.validate_unicast_ipv4("127.0.0.1")
        with self.assertRaises(ValueError):
            validation.validate_broadcast_ipv4("not-an-ip")


class TestPasswordFileReader(unittest.TestCase):
    def test_password_file_valid_bom_multiline_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "pw.txt"
            p.write_text("MyPassphrase123\n", encoding="utf-8")
            self.assertEqual(cli.read_wifi_password("SSID", password_file=str(p)), "MyPassphrase123")

            p_bom = Path(td) / "bom.txt"
            p_bom.write_bytes(b"\xef\xbb\xbfMyPassphrase123\n")
            with self.assertRaises(ValueError):
                cli.read_wifi_password("SSID", password_file=str(p_bom))

            p_multi = Path(td) / "multi.txt"
            p_multi.write_text("line1\nline2\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                cli.read_wifi_password("SSID", password_file=str(p_multi))

            p_link = Path(td) / "link.txt"
            p_link.symlink_to(p)
            with self.assertRaises(ValueError):
                cli.read_wifi_password("SSID", password_file=str(p_link))


class TestUdpBackupAndDiscovery(unittest.TestCase):
    def test_non_allowlisted_udp_methods_blocked_before_socket_creation(self) -> None:
        with mock.patch("socket.socket") as sock_cls:
            for forbidden in ("getTelemetry", "getUnknown", "setModelConfig", "reset", "setUserConfig"):
                with self.assertRaises(RuntimeError):
                    udp.wiz_udp_get(TEST_IP_1, forbidden)
            sock_cls.assert_not_called()

    def test_ehostdown_retried_while_eacces_is_fatal(self) -> None:
        # EHOSTDOWN twice, then valid reply -> succeeds
        fake_sock = mock.MagicMock()
        ehostdown = OSError(errno.EHOSTDOWN, "Host is down")
        fake_sock.sendto.side_effect = [ehostdown, ehostdown, None]
        fake_sock.recvfrom.return_value = (
            json.dumps({"method": "getSystemConfig", "result": {"mac": TEST_MAC_1, "fwVersion": "1.39.4"}}).encode(),
            (TEST_IP_1, 38899),
        )
        with mock.patch("socket.socket", return_value=fake_sock):
            res = udp.get_system_config(TEST_IP_1, expected_mac=TEST_MAC_1, timeout=1.0, retries=3)
        self.assertEqual(res["mac"], TEST_MAC_1)

        # EACCES must remain fatal WizTransportError
        fake_sock2 = mock.MagicMock()
        fake_sock2.sendto.side_effect = PermissionError(errno.EACCES, "Permission denied")
        with mock.patch("socket.socket", return_value=fake_sock2):
            with self.assertRaises(errors.WizTransportError):
                udp.wiz_udp_get(TEST_IP_1, "getSystemConfig", timeout=0.1, retries=1)

    def test_stray_packet_ignored_and_null_result_handled(self) -> None:
        fake_sock = mock.MagicMock()
        fake_sock.recvfrom.side_effect = [
            (b'{"method":"getSystemConfig","result":{"mac":"444f8e000001"}}', ("192.0.2.9", 38899)),
            (b'{"method":"getSystemConfig","result":null}', (TEST_IP_1, 38899)),
            (b'{"method":"getSystemConfig","result":{"mac":"444f8e000001","fwVersion":"1.39.4"}}', (TEST_IP_1, 38899)),
        ]
        with mock.patch("socket.socket", return_value=fake_sock):
            res = udp.wiz_udp_get(TEST_IP_1, "getSystemConfig", timeout=2.0, retries=1)
        self.assertEqual(res["mac"], TEST_MAC_1)

    def test_rpc_error_raises_rejected(self) -> None:
        fake_sock = mock.MagicMock()
        fake_sock.recvfrom.return_value = (
            b'{"method":"getSystemConfig","error":{"code":-32600,"message":"Invalid Request"}}',
            (TEST_IP_1, 38899),
        )
        with mock.patch("socket.socket", return_value=fake_sock):
            with self.assertRaises(errors.WizRpcRejectedError):
                udp.wiz_udp_get(TEST_IP_1, "getSystemConfig", timeout=1.0, retries=1)

    def test_firmware_check_rejects_1380_without_override(self) -> None:
        with self.assertRaises(errors.WizIdentityError):
            udp.check_firmware_affected({"fwVersion": "1.38.0"}, allow_other_fw=False)
        udp.check_firmware_affected({"fwVersion": "1.38.0"}, allow_other_fw=True)
        udp.check_firmware_affected({"fwVersion": "1.39.4"}, allow_other_fw=False)

    def test_backup_refuses_incomplete_required_getter_and_validates_schema(self) -> None:
        sys_cfg = {"mac": TEST_MAC_1, "fwVersion": "1.39.4", "homeId": TEST_HOME_ID, "rgn": "eu"}
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(udp, "wiz_udp_get", side_effect=errors.WizTimeoutError("timeout")):
                with self.assertRaises(errors.WizError):
                    udp.backup_bulb_config(TEST_IP_1, sys_cfg, Path(td), allow_partial=False)

            def only_user_ok(ip: str, method: str, **kwargs: object) -> dict[str, object]:
                if method == "getUserConfig":
                    return {"fadeIn": 0, "fadeOut": 0}
                raise errors.WizTimeoutError("optional timeout")

            with mock.patch.object(udp, "wiz_udp_get", side_effect=only_user_ok):
                path, _ = udp.backup_bulb_config(TEST_IP_1, sys_cfg, Path(td), allow_partial=False)
            rec = backup.load_backup_record(path, expected_mac=TEST_MAC_1)
            self.assertEqual(rec.home_id, TEST_HOME_ID)
            self.assertEqual(rec.reg, "eu")

    def test_backup_rejects_mismatched_internal_mac_and_atomic_interrupt_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.json"
            bad.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "ip": TEST_IP_1,
                        "mac": TEST_MAC_1,
                        "getSystemConfig": {"mac": TEST_MAC_2, "homeId": TEST_HOME_ID, "rgn": "eu"},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(errors.WizIdentityError):
                backup.load_backup_record(bad, expected_mac=TEST_MAC_1)

            # Interrupt during fsync must leave zero discoverable wiz_backup_*.json or .tmp files
            with mock.patch("os.fsync", side_effect=KeyboardInterrupt()):
                with self.assertRaises(KeyboardInterrupt):
                    backup.write_backup_atomic(Path(td), TEST_MAC_1, {"schemaVersion": 1})
            self.assertEqual(list(Path(td).glob("wiz_backup_*.json")), [])
            self.assertEqual(list(Path(td).glob(".wiz_backup_*.tmp")), [])

    def test_backup_targets_isolates_required_getter_failure_and_rejects_conflicting_ip(self) -> None:
        with self.assertRaises(ValueError):
            udp.backup_targets([(TEST_IP_1, TEST_MAC_1), (TEST_IP_1, TEST_MAC_2)], Path("/tmp"))

        sys_1 = {"mac": TEST_MAC_1, "fwVersion": "1.39.4", "homeId": TEST_HOME_ID, "rgn": "eu"}
        sys_2 = {"mac": TEST_MAC_2, "fwVersion": "1.39.4", "homeId": TEST_HOME_ID, "rgn": "eu"}

        def fake_udp(ip: str, method: str, **kwargs: object) -> dict[str, object]:
            if method == "getSystemConfig":
                return sys_1 if ip == TEST_IP_1 else sys_2
            if method == "getUserConfig":
                if ip == TEST_IP_1:
                    raise errors.WizTimeoutError("bulb 1 getUserConfig failed")
                return {"fadeIn": 0}
            return {}

        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(udp, "wiz_udp_get", side_effect=fake_udp):
                outcomes = udp.backup_targets(
                    [(TEST_IP_1, TEST_MAC_1), (TEST_IP_2, TEST_MAC_2)],
                    backup_dir=Path(td),
                    max_wait=0.0,
                )
            self.assertFalse(outcomes[TEST_MAC_1].ok)
            self.assertTrue(outcomes[TEST_MAC_2].ok)

    def test_backup_dir_dedup_newest_compatible_and_reject_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / f"wiz_backup_{TEST_MAC_1}_20260101T000000Z_aaaa.json"
            p2 = Path(td) / f"wiz_backup_{TEST_MAC_1}_20260102T000000Z_bbbb.json"
            for p, utc, hid in ((p1, "2026-01-01T00:00:00Z", TEST_HOME_ID), (p2, "2026-01-02T00:00:00Z", TEST_HOME_ID)):
                p.write_text(
                    json.dumps(
                        {
                            "schemaVersion": 1,
                            "ip": TEST_IP_1,
                            "mac": TEST_MAC_1,
                            "captured_utc": utc,
                            "getSystemConfig": {"mac": TEST_MAC_1, "homeId": hid, "rgn": "eu"},
                        }
                    ),
                    encoding="utf-8",
                )
            recs = backup.load_backup_records([p1, p2], dedup_newest=True)
            self.assertEqual(recs[TEST_MAC_1].path, p2)
            with self.assertRaises(ValueError):
                backup.load_backup_records([p1, p2], dedup_newest=False)

            # Conflicting homeId in dir must still be rejected
            p2.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "ip": TEST_IP_1,
                        "mac": TEST_MAC_1,
                        "captured_utc": "2026-01-02T00:00:00Z",
                        "getSystemConfig": {"mac": TEST_MAC_1, "homeId": TEST_HOME_ID + 1, "rgn": "eu"},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                backup.load_backup_records([p1, p2], dedup_newest=True)

    def test_discover_handles_broadcast_oserror_and_finds_unicast(self) -> None:
        calls = {"n": 0}

        def fake_get_cfg(ip: str, expected_mac: str | None = None, **kwargs: object) -> dict[str, object]:
            calls["n"] += 1
            if calls["n"] >= 2 and ip == TEST_IP_1:
                return {"mac": TEST_MAC_1, "fwVersion": "1.39.4"}
            raise errors.WizTimeoutError("not yet")

        fake_bcast_sock = mock.MagicMock()
        fake_bcast_sock.sendto.side_effect = OSError("network unreachable")

        with (
            mock.patch.object(udp, "get_system_config", side_effect=fake_get_cfg),
            mock.patch("socket.socket", return_value=fake_bcast_sock),
            mock.patch("time.sleep"),
        ):
            ip, cfg = udp.discover_bulb_by_mac(
                TEST_MAC_1, candidate_ips=[TEST_IP_1], broadcast_addr="192.0.2.255", timeout=5.0
            )
        self.assertEqual(ip, TEST_IP_1)
        self.assertEqual(cfg["mac"], TEST_MAC_1)


class TestWifiController(unittest.TestCase):
    def test_validators_suffixes_and_nmcli_unescaping(self) -> None:
        self.assertEqual(wifi.validate_wifi_interface("en0"), "en0")
        with self.assertRaises(ValueError):
            wifi.validate_wifi_interface("-bad")
        with self.assertRaises(ValueError):
            wifi.validate_return_ssid("-flag")
        with self.assertRaises(ValueError):
            wifi.validate_return_ssid("WiZConfig_1234")
        self.assertEqual(wifi._split_nmcli_terse(r"uuid-1:My\:WiFi:wlan0"), ["uuid-1", "My:WiFi", "wlan0"])
        self.assertEqual(wifi.matching_softap_suffixes("444f8e00ffff"), frozenset({"fffe", "ffff", "0000", "0001"}))

    def test_restore_failure_propagates_and_wrong_network_rejected(self) -> None:
        # P0: Restore failure after successful provisioning must propagate WizWifiError
        ctrl = _FakeWifi()
        ctrl.restore_error = errors.WizWifiError("cannot reconnect")
        with self.assertRaises(errors.WizWifiError):
            with ctrl.softap_session():
                ctrl.connect_softap("WiZConfig_0001")

        # P0: Restoring onto wrong SSID with a valid LAN IP must be rejected
        ctrl2 = _FakeWifi(return_target="HomeNet")
        ctrl2.restore_wrong_ssid = "GuestNet"
        with self.assertRaises(errors.WizWifiError):
            with ctrl2.softap_session():
                ctrl2.connect_softap("WiZConfig_0001")

        # P0: KeyboardInterrupt during session restores LAN and still propagates KeyboardInterrupt
        ctrl3 = _FakeWifi()
        with self.assertRaises(KeyboardInterrupt):
            with ctrl3.softap_session():
                ctrl3.connect_softap("WiZConfig_0001")
                raise KeyboardInterrupt()
        self.assertEqual(ctrl3.restored, 1)

    def test_macos_restore_timeout_triggers_fallback_and_power_on_in_finally(self) -> None:
        cmds: list[list[str]] = []
        ip_seq = iter(["192.168.56.2", "192.168.56.2", "192.0.2.50"])

        def fake_run(args: list[str], timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
            cmds.append(args)
            if args[:2] == ["networksetup", "-setairportnetwork"]:
                raise errors.WizTimeoutError("networksetup hung")
            if args[:2] == ["ipconfig", "getifaddr"]:
                return subprocess.CompletedProcess(args, 0, next(ip_seq, "192.0.2.50") + "\n", "")
            return subprocess.CompletedProcess(args, 0, '{"ok":true}', "")

        ctrl = wifi.MacOSWifiController("en0", return_target="HomeNet")
        with (
            mock.patch.object(wifi, "_run_cmd", side_effect=fake_run),
            mock.patch("time.sleep"),
        ):
            ctrl._restore_network()
        # networksetup timeout must NOT skip JXA disassociate
        self.assertTrue(any(c[:2] == ["osascript", "-l"] for c in cmds))

        # H1: Timeout during power-off must STILL execute power-on (and retry on once if needed)
        power_cmds: list[list[str]] = []
        on_attempts = {"n": 0}

        def fake_run_power_timeout(args: list[str], timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
            power_cmds.append(args)
            if args[:2] == ["networksetup", "-setairportnetwork"]:
                return subprocess.CompletedProcess(args, 1, "Failed to join", "")
            if args[:2] == ["ipconfig", "getifaddr"]:
                return subprocess.CompletedProcess(args, 0, "\n", "")
            if args == ["networksetup", "-setairportpower", "en0", "off"]:
                raise errors.WizTimeoutError("off timed out after taking effect")
            if args == ["networksetup", "-setairportpower", "en0", "on"]:
                on_attempts["n"] += 1
                if on_attempts["n"] == 1:
                    raise errors.WizTimeoutError("transient on timeout")
                return subprocess.CompletedProcess(args, 0, "", "")
            return subprocess.CompletedProcess(args, 0, '{"ok":true}', "")

        ctrl2 = wifi.MacOSWifiController("en0", return_target="HomeNet")
        clock = {"t": 0.0}

        def fake_mono() -> float:
            clock["t"] += 2.0
            return clock["t"]

        with (
            mock.patch.object(wifi, "_run_cmd", side_effect=fake_run_power_timeout),
            mock.patch("time.monotonic", side_effect=fake_mono),
            mock.patch("time.sleep"),
        ):
            ctrl2._restore_network()
        self.assertIn(["networksetup", "-setairportpower", "en0", "off"], power_cmds)
        self.assertEqual(on_attempts["n"], 2)

        # H2: Successful explicit join polls DHCP instead of immediately disassociating
        dhcp_cmds: list[list[str]] = []
        dhcp_ips = iter(["", "", "192.0.2.88"])

        def fake_run_dhcp(args: list[str], timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
            dhcp_cmds.append(args)
            if args[:2] == ["networksetup", "-setairportnetwork"]:
                return subprocess.CompletedProcess(args, 0, "", "")
            if args[:2] == ["ipconfig", "getifaddr"]:
                return subprocess.CompletedProcess(args, 0, next(dhcp_ips, "192.0.2.88") + "\n", "")
            return subprocess.CompletedProcess(args, 0, '{"ok":true}', "")

        ctrl3 = wifi.MacOSWifiController("en0", return_target="HomeNet")
        with (
            mock.patch.object(wifi, "_run_cmd", side_effect=fake_run_dhcp),
            mock.patch("time.sleep"),
        ):
            ctrl3._restore_network()
        self.assertTrue(ctrl3._explicit_restore_succeeded)
        self.assertFalse(any(c[:2] == ["osascript", "-l"] for c in dhcp_cmds))

        # H2: Fallback restore with redacted SSID must fail verification
        ctrl4 = _FakeWifi(return_target="HomeNet")
        ctrl4.current_ssid = None
        ctrl4._explicit_restore_succeeded = False
        with self.assertRaises(errors.WizWifiError):
            ctrl4._verify_restored_association()

    def test_linux_ambiguous_profile_rejected_and_temp_profile_deleted(self) -> None:
        # P1: Same-named NM profiles must be rejected during preflight
        def fake_ambig(args: list[str], timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
            if args[:4] == ["ip", "-4", "-o", "addr"]:
                return subprocess.CompletedProcess(args, 0, "3: wlan0 inet 192.0.2.5/24\n", "")
            if args[:4] == ["nmcli", "-t", "-f", "UUID,NAME,TYPE"]:
                return subprocess.CompletedProcess(
                    args,
                    0,
                    "11111111-1111-1111-1111-111111111111:HomeNet:802-11-wireless\n"
                    "22222222-2222-2222-2222-222222222222:HomeNet:802-11-wireless\n",
                    "",
                )
            return subprocess.CompletedProcess(args, 0, "", "")

        ctrl = wifi.LinuxWifiController("wlan0", return_target="HomeNet")
        with (
            mock.patch.object(wifi, "_run_cmd", side_effect=fake_ambig),
            mock.patch("shutil.which", return_value="/usr/bin/tool"),
        ):
            with self.assertRaises(errors.WizWifiError):
                ctrl.preflight()

        # Exclusively owned temporary non-autoconnect NM profile is created and deleted on restore
        cmds: list[list[str]] = []

        def fake_linux_lifecycle(args: list[str], timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
            cmds.append(args)
            if args[:4] == ["nmcli", "-t", "-f", "UUID,DEVICE"]:
                return subprocess.CompletedProcess(args, 0, "11111111-2222-3333-4444-555555555555:wlan0\n", "")
            if args[:4] == ["ip", "-4", "-o", "addr"]:
                return subprocess.CompletedProcess(args, 0, "3: wlan0 inet 192.0.2.77/24\n", "")
            return subprocess.CompletedProcess(args, 0, "", "")

        ctrl2 = wifi.LinuxWifiController("wlan0")
        with (
            mock.patch.object(wifi, "_run_cmd", side_effect=fake_linux_lifecycle),
            mock.patch("shutil.which", return_value="/usr/bin/tool"),
        ):
            ctrl2.preflight()
            ctrl2._associate_softap("WiZConfig_0001")
            self.assertEqual(len(ctrl2._created_softap_profiles), 1)
            created_name = ctrl2._created_softap_profiles[0]
            self.assertTrue(created_name.startswith("wiz1394-tmp-"))
            ctrl2.restore_lan(dhcp_timeout=5.0)
        self.assertEqual(ctrl2._created_softap_profiles, [])
        self.assertTrue(any("connection.autoconnect" in c and "no" in c for c in cmds))
        self.assertIn(["nmcli", "connection", "delete", "id", created_name], cmds)

    @unittest.skipUnless(sys.platform == "darwin" and shutil.which("osascript"), "macOS osascript check")
    def test_macos_jxa_info_script_executes_under_real_osascript(self) -> None:
        proc = subprocess.run(
            ["osascript", "-l", "JavaScript", "-e", wifi._JXA_INFO_SCRIPT, "--", ""],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        parsed = json.loads(proc.stdout.strip())
        self.assertIn("iface", parsed)
        self.assertIn("power", parsed)


class TestSoftAPAndBatchWorkflows(unittest.TestCase):
    def test_http_redirects_rejected_and_oserror_normalized(self) -> None:
        fake_resp = mock.MagicMock()
        fake_resp.status = 302
        fake_resp.read.return_value = b""
        fake_conn = mock.MagicMock()
        fake_conn.getresponse.return_value = fake_resp
        with mock.patch("http.client.HTTPConnection", return_value=fake_conn):
            with self.assertRaises(errors.WizHttpStatusError) as cm:
                softap.softap_http_request("GET", "/device")
        self.assertEqual(cm.exception.status, 302)

        fake_conn2 = mock.MagicMock()
        fake_conn2.request.side_effect = ConnectionResetError("reset")
        with mock.patch("http.client.HTTPConnection", return_value=fake_conn2):
            with self.assertRaises(errors.WizTransportError):
                softap.softap_http_request("POST", "/pairing", body={})

    def test_softap_complete_timeout_returns_commit_unconfirmed_and_retries_if_ap_alive(self) -> None:
        target = backup.ProvisionTarget(TEST_MAC_1, TEST_HOME_ID, "eu", TEST_IP_1, Path("b1.json"))

        # Case 1: /complete times out AND SoftAP is gone -> COMMIT_UNCONFIRMED (never silently PROVISIONED)
        calls: list[tuple[str, str]] = []

        def fake_http_gone(method: str, path: str, body: dict | None = None, **kwargs: object) -> dict:
            calls.append((method, path))
            if path == "/device" and len(calls) == 1:
                return {"mac": TEST_MAC_1, "fw": "1.39.4", "status": 0}
            if path == "/pairing":
                return {}
            if path == "/device" and len(calls) == 3:
                return {"mac": TEST_MAC_1, "fw": "1.39.4", "status": 5, "ip": TEST_IP_1}
            if path == "/complete":
                raise errors.WizTimeoutError("timed out")
            raise errors.WizTimeoutError("softap vanished")

        with (
            mock.patch.object(softap, "check_softap_address_conflict", return_value=None),
            mock.patch.object(softap, "softap_http_request", side_effect=fake_http_gone),
            mock.patch("time.sleep"),
        ):
            out = softap.run_manual_softap_provisioning(target, "TestIoT", "TestPassword123", "pro")
        self.assertEqual(out.status, softap.ProvisionStatus.COMMIT_UNCONFIRMED)
        self.assertEqual(out.ip, TEST_IP_1)

    def test_softap_persistent_failure_stale5_guard_and_pairing_timeout(self) -> None:
        target = backup.ProvisionTarget(TEST_MAC_1, TEST_HOME_ID, "eu", TEST_IP_1, Path("b1.json"))

        # H4: Two consecutive status==3 MUST raise WizJoinFailedError and NEVER send /complete
        sent_paths: list[str] = []

        def fake_persistent_fail(method: str, path: str, body: dict | None = None, **kwargs: object) -> dict:
            sent_paths.append(path)
            if path == "/device" and len(sent_paths) == 1:
                return {"mac": TEST_MAC_1, "fw": "1.39.4", "status": 0}
            if path == "/pairing":
                return {}
            return {"mac": TEST_MAC_1, "fw": "1.39.4", "status": 3}

        with (
            mock.patch.object(softap, "check_softap_address_conflict", return_value=None),
            mock.patch.object(softap, "softap_http_request", side_effect=fake_persistent_fail),
            mock.patch("time.sleep"),
        ):
            with self.assertRaises(errors.WizJoinFailedError):
                softap.run_manual_softap_provisioning(target, "TestIoT", "TestPassword123", "pro")
        self.assertNotIn("/complete", sent_paths)

        # H3: Stale status==5 followed by missing/null status then 5 MUST NOT pass stale-5 guard;
        # real non-5 integer (1) then 5 succeeds. Also exercises M1 (/pairing timeout -> poll /device).
        seq_stale = iter(
            [
                {"mac": TEST_MAC_1, "fw": "1.39.4", "status": 5},
                errors.WizTimeoutError("pairing read timeout on channel shift"),
                {"mac": TEST_MAC_1, "fw": "1.39.4"},  # missing status must NOT count as non-5
                {"mac": TEST_MAC_1, "fw": "1.39.4", "status": 5, "ip": TEST_IP_1},  # still stale!
                {"mac": TEST_MAC_1, "fw": "1.39.4", "status": 1},  # genuine transition
                {"mac": TEST_MAC_1, "fw": "1.39.4", "status": 5, "ip": TEST_IP_1},
                {},
            ]
        )

        def fake_stale_http(*args: object, **kwargs: object) -> dict:
            nxt = next(seq_stale)
            if isinstance(nxt, Exception):
                raise nxt
            return nxt

        with (
            mock.patch.object(softap, "check_softap_address_conflict", return_value=None),
            mock.patch.object(softap, "softap_http_request", side_effect=fake_stale_http),
            mock.patch("time.sleep"),
        ):
            out = softap.run_manual_softap_provisioning(target, "TestIoT", "TestPassword123", "pro")
        self.assertEqual(out.status, softap.ProvisionStatus.PROVISIONED)

        # H3 (initial missing status): missing initial status + polls returning only 5 MUST time out without /complete
        sent_missing: list[str] = []
        clock_m = {"t": 0.0}

        def fake_missing_init(method: str, path: str, body: dict | None = None, **kwargs: object) -> dict:
            sent_missing.append(path)
            if path == "/device" and len(sent_missing) == 1:
                return {"mac": TEST_MAC_1, "fw": "1.39.4"}  # omitted initial status
            if path == "/pairing":
                return {}
            return {"mac": TEST_MAC_1, "fw": "1.39.4", "status": 5, "ip": TEST_IP_1}

        with (
            mock.patch.object(softap, "check_softap_address_conflict", return_value=None),
            mock.patch.object(softap, "softap_http_request", side_effect=fake_missing_init),
            mock.patch("time.monotonic", side_effect=lambda: clock_m["t"]),
            mock.patch("time.sleep", side_effect=lambda s: clock_m.__setitem__("t", clock_m["t"] + s)),
        ):
            with self.assertRaises(errors.WizTimeoutError):
                softap.run_manual_softap_provisioning(
                    target, "TestIoT", "TestPassword123", "pro", join_timeout=6.0
                )
        self.assertNotIn("/complete", sent_missing)

        # P0: Association change after /device check must abort before /pairing
        fake_wifi = _FakeWifi(["WiZConfig_0001"])
        fake_wifi.current_ssid = "WiZConfig_9999"
        fake_wifi.ip = "192.168.56.2"
        with mock.patch.object(softap, "softap_http_request") as mock_http:
            with self.assertRaises(errors.WizTransportError):
                softap.provision_connected_softap(
                    target,
                    {"mac": TEST_MAC_1, "fw": "1.39.4", "status": 0},
                    "TestIoT",
                    "TestPassword123",
                    "pro",
                    wifi=fake_wifi,
                    softap_ssid="WiZConfig_0001",
                )
            mock_http.assert_not_called()

    def test_batch_cooldown_actually_retries_transient_join_failure(self) -> None:
        fake_wifi = _FakeWifi(["WiZConfig_0001"])
        connect_calls = {"n": 0}
        orig_assoc = fake_wifi._associate_softap

        def flaky_assoc(ssid: str) -> None:
            connect_calls["n"] += 1
            if connect_calls["n"] <= 2:
                raise errors.WizWifiError("transient radio busy")
            orig_assoc(ssid)

        fake_wifi._associate_softap = flaky_assoc  # type: ignore[method-assign]
        clock = {"t": 0.0}
        polls = {"n": 0}

        def fake_http(method: str, path: str, body: dict | None = None, **kwargs: object) -> dict:
            if path == "/device":
                polls["n"] += 1
                if polls["n"] == 1:
                    return {"mac": TEST_MAC_1, "fw": "1.39.4", "status": 0}
                return {"mac": TEST_MAC_1, "fw": "1.39.4", "status": 5, "ip": TEST_IP_1}
            return {}

        target = backup.ProvisionTarget(TEST_MAC_1, TEST_HOME_ID, "eu", TEST_IP_1, Path("b1.json"))
        with (
            mock.patch.object(softap, "check_softap_address_conflict", return_value=None),
            mock.patch.object(softap, "softap_http_request", side_effect=fake_http),
            mock.patch("time.monotonic", side_effect=lambda: clock["t"]),
            mock.patch("time.sleep", side_effect=lambda s: clock.__setitem__("t", clock["t"] + s)),
        ):
            sweep = softap.run_auto_softap_provisioning(
                targets=[target],
                ssid="TestIoT",
                password="TestPassword123",
                env="pro",
                wifi=fake_wifi,
                wait_timeout=120.0,
                retry_cooldown=5.0,
                scan_interval=5.0,
            )
        self.assertEqual(connect_calls["n"], 3)
        self.assertIsNone(sweep.sweep_error)
        self.assertEqual(sweep.outcomes[TEST_MAC_1].status, softap.ProvisionStatus.PROVISIONED)

    def test_batch_isolates_pairing_error_on_bulb_2_of_3_and_retries_after_cooldown(self) -> None:
        fake_wifi = _FakeWifi(["WiZConfig_0001", "WiZConfig_0002", "WiZConfig_0003"])
        ap_to_mac = {
            "WiZConfig_0001": TEST_MAC_1,
            "WiZConfig_0002": TEST_MAC_2,
            "WiZConfig_0003": TEST_MAC_3,
        }
        ap_to_ip = {
            "WiZConfig_0001": TEST_IP_1,
            "WiZConfig_0002": TEST_IP_2,
            "WiZConfig_0003": TEST_IP_3,
        }
        polls: dict[str, int] = {}

        def fake_http(method: str, path: str, body: dict | None = None, **kwargs: object) -> dict:
            ssid = fake_wifi.current_ssid
            assert ssid is not None
            mac = ap_to_mac[ssid]
            if path == "/device":
                n = polls.get(ssid, 0)
                polls[ssid] = n + 1
                if n == 0:
                    return {"mac": mac, "fw": "1.39.4", "status": 0}
                return {"mac": mac, "fw": "1.39.4", "status": 5, "ip": ap_to_ip[ssid]}
            if path == "/pairing":
                if mac == TEST_MAC_2:
                    raise errors.WizTransportError("connect failed", disconnected_after_send=False)
                return {}
            if path == "/complete":
                return {}
            raise AssertionError(path)

        targets = [
            backup.ProvisionTarget(TEST_MAC_1, TEST_HOME_ID, "eu", TEST_IP_1, Path("b1.json")),
            backup.ProvisionTarget(TEST_MAC_2, TEST_HOME_ID, "eu", TEST_IP_2, Path("b2.json")),
            backup.ProvisionTarget(TEST_MAC_3, TEST_HOME_ID, "eu", TEST_IP_3, Path("b3.json")),
        ]
        with (
            mock.patch.object(softap, "check_softap_address_conflict", return_value=None),
            mock.patch.object(softap, "softap_http_request", side_effect=fake_http),
            mock.patch("time.sleep"),
        ):
            sweep = softap.run_auto_softap_provisioning(
                targets=targets,
                ssid="TestIoT",
                password="TestPassword123",
                env="pro",
                wifi=fake_wifi,
                wait_timeout=30.0,
            )

        self.assertEqual(sweep.outcomes[TEST_MAC_1].status, softap.ProvisionStatus.PROVISIONED)
        self.assertEqual(sweep.outcomes[TEST_MAC_2].status, softap.ProvisionStatus.FAILED)
        self.assertEqual(sweep.outcomes[TEST_MAC_3].status, softap.ProvisionStatus.PROVISIONED)
        self.assertEqual(fake_wifi.restored, 1)


class TestVerificationAndCli(unittest.TestCase):
    def test_verify_trailing_miss_at_deadline_fails_and_malformed_reply_isolated(self) -> None:
        # OK at t=0, OK at t=10, then MISS at deadline t=20 (plus final retry MISS) -> MUST FAIL
        calls_1 = {"n": 0}
        calls_2 = {"n": 0}

        def fake_get_cfg(ip: str, expected_mac: str | None = None, **kwargs: object) -> dict[str, object]:
            if ip == TEST_IP_1:
                calls_1["n"] += 1
                if calls_1["n"] <= 2:
                    return {"mac": TEST_MAC_1, "fwVersion": "1.39.4", "homeId": TEST_HOME_ID, "rgn": "eu"}
                raise errors.WizTimeoutError("dropped at deadline")
            calls_2["n"] += 1
            if calls_2["n"] == 1:
                raise errors.WizMalformedReplyError("malformed mac")
            return {"mac": TEST_MAC_2, "fwVersion": "1.39.4", "homeId": TEST_HOME_ID, "rgn": "eu"}

        clock = {"t": 0.0}

        def fake_mono() -> float:
            return clock["t"]

        def fake_sleep(sec: float) -> None:
            clock["t"] += sec

        with (
            mock.patch.object(verify, "get_system_config", side_effect=fake_get_cfg),
            mock.patch("time.monotonic", side_effect=fake_mono),
            mock.patch("time.sleep", side_effect=fake_sleep),
        ):
            res = verify.verify_targets(
                [
                    verify.VerifyTarget(TEST_IP_1, TEST_MAC_1, TEST_HOME_ID, "eu"),
                    verify.VerifyTarget(TEST_IP_2, TEST_MAC_2, TEST_HOME_ID, "eu"),
                ],
                duration=20,
                interval=10,
                max_consecutive_misses=2,
            )
        self.assertFalse(res[TEST_MAC_1].passed)
        self.assertTrue(res[TEST_MAC_2].passed)

    def test_verify_slow_probe_crossing_deadline_still_runs_final_probe(self) -> None:
        # Target A answers at t=0; Target B consumes 25s (> duration 20s) on round 1.
        # Target A must STILL receive a fresh probe at >= 20s before passing.
        clock = {"t": 0.0}
        a_probes: list[float] = []

        def fake_get_cfg(ip: str, expected_mac: str | None = None, **kwargs: object) -> dict[str, object]:
            if ip == TEST_IP_1:
                a_probes.append(clock["t"])
                return {"mac": TEST_MAC_1, "fwVersion": "1.39.4", "homeId": TEST_HOME_ID, "rgn": "eu"}
            clock["t"] += 25.0
            raise errors.WizTimeoutError("slow timeout")

        with (
            mock.patch.object(verify, "get_system_config", side_effect=fake_get_cfg),
            mock.patch("time.monotonic", side_effect=lambda: clock["t"]),
            mock.patch("time.sleep", side_effect=lambda s: clock.__setitem__("t", clock["t"] + s)),
        ):
            res = verify.verify_targets(
                [
                    verify.VerifyTarget(TEST_IP_1, TEST_MAC_1, TEST_HOME_ID, "eu"),
                    verify.VerifyTarget(TEST_IP_2, TEST_MAC_2, TEST_HOME_ID, "eu"),
                ],
                duration=20,
                interval=10,
                max_consecutive_misses=2,
                max_workers=1,
            )
        self.assertTrue(res[TEST_MAC_1].passed)
        self.assertGreaterEqual(len(a_probes), 2)
        self.assertGreaterEqual(a_probes[-1], 20.0)
        self.assertFalse(res[TEST_MAC_2].passed)

    def test_cli_flag_validation_and_rejoin_homeid_checked_when_verify_zero(self) -> None:
        # Invalid combos rejected
        with tempfile.TemporaryDirectory() as td:
            b1 = Path(td) / f"wiz_backup_{TEST_MAC_1}_20260101T000000Z_aaaa.json"
            b1.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "ip": TEST_IP_1,
                        "mac": TEST_MAC_1,
                        "getSystemConfig": {"mac": TEST_MAC_1, "homeId": TEST_HOME_ID, "rgn": "eu", "fwVersion": "1.39.4"},
                    }
                ),
                encoding="utf-8",
            )

            # verify --target ... --backup ... must fail
            rc_bad_verify = cli_entry.main(
                ["verify", "--target", f"{TEST_IP_1}:{TEST_MAC_1}", "--backup", str(b1)]
            )
            self.assertEqual(rc_bad_verify, 1)

            # provision --return-ssid without --auto-wifi must fail
            rc_bad_prov = cli_entry.main(
                [
                    "provision",
                    "--backup",
                    str(b1),
                    "--mac",
                    TEST_MAC_1,
                    "--ssid",
                    "TestIoT",
                    "--open-network",
                    "--return-ssid",
                    "HomeNet",
                    "--dry-run",
                ]
            )
            self.assertEqual(rc_bad_prov, 1)

            # Mismatched homeId after rejoin must fail even with --verify-seconds 0
            target = backup.ProvisionTarget(TEST_MAC_1, TEST_HOME_ID, "eu", TEST_IP_1, b1)
            outcomes = {
                TEST_MAC_1: softap.ProvisionOutcome(TEST_MAC_1, softap.ProvisionStatus.PROVISIONED, ip=TEST_IP_1)
            }
            with mock.patch.object(
                cli,
                "discover_bulb_by_mac",
                return_value=(TEST_IP_1, {"mac": TEST_MAC_1, "homeId": 999999, "rgn": "eu", "fwVersion": "1.39.4"}),
            ):
                rc = cli._finalize_provisioned_targets(
                    {TEST_MAC_1: target},
                    outcomes,
                    cidr=None,
                    broadcast=None,
                    verify_seconds=0,
                )
            self.assertEqual(rc, 1)

    def test_cidr_validation_auto_home_and_any_pairing_mode(self) -> None:
        # CIDR bounds: accept RFC 1918 / RFC 5737 <= /22; reject public, too-wide, or SoftAP subnet
        self.assertEqual(str(validation.validate_local_cidr("192.0.2.0/24")), "192.0.2.0/24")
        for bad_cidr in ("8.8.8.0/24", "10.0.0.0/20", "192.168.56.0/24", "127.0.0.0/24"):
            with self.assertRaises(ValueError):
                validation.validate_local_cidr(bad_cidr)

        # resolve_home_config succeeds on unanimous complete bulbs, rejects split incomplete pairs & conflicts, honors reg_override
        b1 = udp.DiscoveredBulb(TEST_IP_1, TEST_MAC_1, "1.39.4", TEST_HOME_ID, "eu", "ESP25_SHRGB_01")
        b2 = udp.DiscoveredBulb(TEST_IP_2, TEST_MAC_2, "1.38.0", TEST_HOME_ID, "eu", "ESP25_SHRGB_01")
        b_conflict = udp.DiscoveredBulb(TEST_IP_3, TEST_MAC_3, "1.38.0", TEST_HOME_ID + 1, "eu", "ESP25_SHRGB_01")
        b_only_hid = udp.DiscoveredBulb(TEST_IP_1, TEST_MAC_1, "1.38.0", TEST_HOME_ID, None, "ESP25_SHRGB_01")
        b_only_rgn = udp.DiscoveredBulb(TEST_IP_2, TEST_MAC_2, "1.38.0", None, "eu", "ESP25_SHRGB_01")

        with mock.patch.object(udp, "scan_lan_bulbs", return_value={TEST_MAC_1: b1, TEST_MAC_2: b2}):
            self.assertEqual(udp.resolve_home_config(cidr="192.0.2.0/24"), (TEST_HOME_ID, "eu", 2))
        with mock.patch.object(udp, "scan_lan_bulbs", return_value={TEST_MAC_1: b_only_hid, TEST_MAC_2: b_only_rgn}):
            with self.assertRaises(errors.WizIdentityError):
                udp.resolve_home_config(cidr="192.0.2.0/24")
            self.assertEqual(
                udp.resolve_home_config(cidr="192.0.2.0/24", reg_override="us"),
                (TEST_HOME_ID, "us", 2),
            )
        with mock.patch.object(udp, "scan_lan_bulbs", return_value={TEST_MAC_1: b1, TEST_MAC_3: b_conflict}):
            with self.assertRaises(errors.WizIdentityError):
                udp.resolve_home_config(cidr="192.0.2.0/24")
        with mock.patch.object(udp, "scan_lan_bulbs", return_value={}):
            with self.assertRaises(errors.WizTimeoutError):
                udp.resolve_home_config(cidr="192.0.2.0/24")

        # watch_and_backup_subnet retains persistent failures across watch rounds (never false exit 0)
        b_ok = udp.DiscoveredBulb(TEST_IP_1, TEST_MAC_1, "1.39.4", TEST_HOME_ID, "eu", "ESP25_SHRGB_01")
        b_fail = udp.DiscoveredBulb(TEST_IP_2, TEST_MAC_2, "1.39.4", TEST_HOME_ID, "eu", "ESP25_SHRGB_01")
        clock_w = {"t": 0.0}

        def fake_udp_watch(ip: str, method: str, **kwargs: object) -> dict[str, object]:
            if method == "getSystemConfig":
                return {"mac": TEST_MAC_1 if ip == TEST_IP_1 else TEST_MAC_2, "fwVersion": "1.39.4", "homeId": TEST_HOME_ID, "rgn": "eu"}
            if ip == TEST_IP_2:
                raise errors.WizTimeoutError("persistent getUserConfig failure")
            return {"fadeIn": 0}

        with tempfile.TemporaryDirectory() as td:
            with (
                mock.patch.object(udp, "scan_lan_bulbs", return_value={TEST_MAC_1: b_ok, TEST_MAC_2: b_fail}),
                mock.patch.object(udp, "wiz_udp_get", side_effect=fake_udp_watch),
                mock.patch("time.monotonic", side_effect=lambda: clock_w["t"]),
                mock.patch("time.sleep", side_effect=lambda s: clock_w.__setitem__("t", clock_w["t"] + s)),
            ):
                watch_res = udp.watch_and_backup_subnet(
                    Path(td), cidr="192.0.2.0/24", watch_seconds=20.0, scan_interval=10.0, include_healthy=True
                )
            self.assertTrue(watch_res[TEST_MAC_1].ok)
            self.assertFalse(watch_res[TEST_MAC_2].ok)

        # watch_and_backup_subnet skips healthy 1.39.4 bulb (online >= 150s) and backs up dropping bulb
        clock_h = {"t": 0.0}
        scan_round = {"n": 0}

        def fake_scan_healthy_vs_drop(**kwargs: object) -> dict[str, udp.DiscoveredBulb]:
            scan_round["n"] += 1
            if scan_round["n"] == 1:
                return {TEST_MAC_1: b_ok, TEST_MAC_2: b_fail}  # both online at t=0
            # bulb 2 drops after t=0; bulb 1 stays online all 160s
            return {TEST_MAC_1: b_ok}

        def fake_udp_both_ok(ip: str, method: str, **kwargs: object) -> dict[str, object]:
            if method == "getSystemConfig":
                return {"mac": TEST_MAC_1 if ip == TEST_IP_1 else TEST_MAC_2, "fwVersion": "1.39.4", "homeId": TEST_HOME_ID, "rgn": "eu"}
            return {"fadeIn": 0}

        with tempfile.TemporaryDirectory() as td:
            with (
                mock.patch.object(udp, "scan_lan_bulbs", side_effect=fake_scan_healthy_vs_drop),
                mock.patch.object(udp, "wiz_udp_get", side_effect=fake_udp_both_ok),
                mock.patch("time.monotonic", side_effect=lambda: clock_h["t"]),
                mock.patch("time.sleep", side_effect=lambda s: clock_h.__setitem__("t", clock_h["t"] + s)),
            ):
                filtered = udp.watch_and_backup_subnet(
                    Path(td), cidr="192.0.2.0/24", watch_seconds=160.0, scan_interval=20.0, healthy_threshold=150.0
                )
            self.assertNotIn(TEST_MAC_1, filtered)  # healthy -> skipped!
            self.assertIn(TEST_MAC_2, filtered)     # dropped -> backed up!
            self.assertTrue(filtered[TEST_MAC_2].ok)

        # --any-pairing: skips 1.38.0, retries bulb B after join timeout without premature idle-out,
        # and reports sweep_error when --count is unmet
        fake_wifi = _FakeWifi(["WiZConfig_0001", "WiZConfig_0002", "WiZConfig_0003"])
        b3_joins = {"n": 0}
        orig_assoc = fake_wifi._associate_softap

        def flaky_b3(ssid: str) -> None:
            if ssid == "WiZConfig_0003":
                b3_joins["n"] += 1
                if b3_joins["n"] == 1:
                    raise errors.WizTimeoutError("first join timed out")
            orig_assoc(ssid)

        fake_wifi._associate_softap = flaky_b3  # type: ignore[method-assign]
        ap_dev = {
            "WiZConfig_0001": {"mac": TEST_MAC_1, "fw": "1.38.0", "status": 0},
            "WiZConfig_0002": {"mac": TEST_MAC_2, "fw": "1.39.4", "status": 0},
            "WiZConfig_0003": {"mac": TEST_MAC_3, "fw": "1.39.4", "status": 0},
        }
        polls: dict[str, int] = {}
        clock_ap = {"t": 0.0}

        def fake_http(method: str, path: str, body: dict | None = None, **kwargs: object) -> dict:
            ssid = fake_wifi.current_ssid
            assert ssid is not None
            if path == "/device":
                n = polls.get(ssid, 0)
                polls[ssid] = n + 1
                if n == 0:
                    return dict(ap_dev[ssid])
                return {
                    "mac": ap_dev[ssid]["mac"],
                    "fw": "1.39.4",
                    "status": 5,
                    "ip": TEST_IP_2 if ssid == "WiZConfig_0002" else TEST_IP_3,
                }
            return {}

        with (
            mock.patch.object(softap, "check_softap_address_conflict", return_value=None),
            mock.patch.object(softap, "softap_http_request", side_effect=fake_http),
            mock.patch("time.monotonic", side_effect=lambda: clock_ap["t"]),
            mock.patch("time.sleep", side_effect=lambda s: clock_ap.__setitem__("t", clock_ap["t"] + s)),
        ):
            sweep = softap.run_auto_softap_provisioning(
                targets=None,
                ssid="TestIoT",
                password="TestPassword123",
                env="pro",
                wifi=fake_wifi,
                wait_timeout=120.0,
                retry_cooldown=10.0,
                idle_timeout=5.0,
                scan_interval=5.0,
                open_pairing_home=(TEST_HOME_ID, "eu"),
                max_count=2,
            )
        self.assertIsNone(sweep.sweep_error)
        self.assertNotIn(TEST_MAC_1, sweep.outcomes)
        self.assertEqual(sweep.outcomes[TEST_MAC_2].status, softap.ProvisionStatus.PROVISIONED)
        self.assertEqual(sweep.outcomes[TEST_MAC_3].status, softap.ProvisionStatus.PROVISIONED)
        self.assertEqual(b3_joins["n"], 2)

        # Unmet --count sets sweep_error (non-zero exit)
        fake_wifi_unmet = _FakeWifi([])
        clock_u = {"t": 0.0}
        with (
            mock.patch.object(softap, "check_softap_address_conflict", return_value=None),
            mock.patch("time.monotonic", side_effect=lambda: clock_u["t"]),
            mock.patch("time.sleep", side_effect=lambda s: clock_u.__setitem__("t", clock_u["t"] + s)),
        ):
            unmet = softap.run_auto_softap_provisioning(
                targets=None,
                ssid="TestIoT",
                password="TestPassword123",
                env="pro",
                wifi=fake_wifi_unmet,
                wait_timeout=10.0,
                scan_interval=5.0,
                open_pairing_home=(TEST_HOME_ID, "eu"),
                max_count=2,
            )
        self.assertIsNotNone(unmet.sweep_error)

        # CLI batch --any-pairing --dry-run resolves homeId/rgn automatically
        fake_ctrl = mock.MagicMock()
        fake_ctrl.preflight.return_value = "macOS en0 (return network configured)"
        with (
            mock.patch.dict(os.environ, {"TEST_WIZ_PW": "TestPassword123"}),
            mock.patch.object(cli, "resolve_home_config", return_value=(TEST_HOME_ID, "eu", 5)),
            mock.patch.object(cli, "create_wifi_controller", return_value=fake_ctrl),
            mock.patch.object(cli, "check_softap_address_conflict", return_value=None),
        ):
            rc = cli_entry.main(
                [
                    "batch",
                    "--any-pairing",
                    "--cidr",
                    "192.0.2.0/24",
                    "--ssid",
                    "TestIoT",
                    "--return-ssid",
                    "HomeNet",
                    "--password-env",
                    "TEST_WIZ_PW",
                    "--dry-run",
                ]
            )
        self.assertEqual(rc, 0)

        # CLI verify --backup-dir + --cidr refreshes stale IP without duplicate-MAC error
        with tempfile.TemporaryDirectory() as td:
            bfile = Path(td) / f"wiz_backup_{TEST_MAC_1}_20260101T000000Z_aaaa.json"
            bfile.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "ip": TEST_IP_1,  # stale IP in backup
                        "mac": TEST_MAC_1,
                        "getSystemConfig": {"mac": TEST_MAC_1, "homeId": TEST_HOME_ID, "rgn": "eu", "fwVersion": "1.39.4"},
                    }
                ),
                encoding="utf-8",
            )
            refreshed = udp.DiscoveredBulb(TEST_IP_2, TEST_MAC_1, "1.39.4", TEST_HOME_ID, "eu", "ESP25_SHRGB_01")
            seen_targets: list[verify.VerifyTarget] = []

            def fake_verify_targets(tlist: list[verify.VerifyTarget], **kwargs: object) -> dict[str, verify.VerifyResult]:
                seen_targets.extend(tlist)
                return {t.mac: verify.VerifyResult(t.mac, t.ip, True, 1, 0, 1.0, 0.0, None) for t in tlist}

            with (
                mock.patch.object(cli, "scan_lan_bulbs", return_value={TEST_MAC_1: refreshed}),
                mock.patch.object(cli, "verify_targets", side_effect=fake_verify_targets),
            ):
                rc_v = cli_entry.main(["verify", "--backup-dir", td, "--cidr", "192.0.2.0/24", "--duration", "0"])
            self.assertEqual(rc_v, 0)
            self.assertEqual(len(seen_targets), 1)
            self.assertEqual(seen_targets[0].ip, TEST_IP_2)

    def test_cli_fix_implies_all_pairing_and_supports_mac_and_ip(self) -> None:
        fake_ctrl = mock.MagicMock()
        fake_ctrl.preflight.return_value = "macOS en0 (return network configured)"

        # `fix --ssid --cidr` (no --ip/--mac) implies ALL pairing 1.39.x bulbs (no arbitrary count=1)
        captured_args: list[object] = []

        def spy_batch(ns: object) -> int:
            captured_args.append(ns)
            return 0

        with mock.patch.object(cli, "cmd_batch", side_effect=spy_batch):
            rc_all = cli_entry.main(
                [
                    "fix",
                    "--cidr",
                    "192.0.2.0/24",
                    "--ssid",
                    "TestIoT",
                    "--return-ssid",
                    "HomeNet",
                    "--open-network",
                    "--dry-run",
                ]
            )
        self.assertEqual(rc_all, 0)
        self.assertTrue(getattr(captured_args[0], "any_pairing"))
        self.assertIsNone(getattr(captured_args[0], "count"))

        # `fix --mac` locks strictly onto that MAC and auto-resolves homeId/rgn
        with (
            mock.patch.dict(os.environ, {"TEST_WIZ_PW": "TestPassword123"}),
            mock.patch.object(cli, "resolve_home_config", return_value=(TEST_HOME_ID, "eu", 3)),
            mock.patch.object(cli, "create_wifi_controller", return_value=fake_ctrl),
            mock.patch.object(cli, "check_softap_address_conflict", return_value=None),
        ):
            rc_mac = cli_entry.main(
                [
                    "fix",
                    "--mac",
                    TEST_MAC_1,
                    "--cidr",
                    "192.0.2.0/24",
                    "--ssid",
                    "TestIoT",
                    "--return-ssid",
                    "HomeNet",
                    "--password-env",
                    "TEST_WIZ_PW",
                    "--dry-run",
                ]
            )
        self.assertEqual(rc_mac, 0)

        # `fix --ip` reads MAC/homeId/rgn directly from the target bulb
        with (
            mock.patch.dict(os.environ, {"TEST_WIZ_PW": "TestPassword123"}),
            mock.patch.object(
                cli,
                "get_system_config",
                return_value={"mac": TEST_MAC_1, "homeId": TEST_HOME_ID, "rgn": "eu", "fwVersion": "1.39.4"},
            ),
            mock.patch.object(cli, "create_wifi_controller", return_value=fake_ctrl),
            mock.patch.object(cli, "check_softap_address_conflict", return_value=None),
        ):
            rc_ip = cli_entry.main(
                [
                    "fix",
                    "--ip",
                    TEST_IP_1,
                    "--ssid",
                    "TestIoT",
                    "--return-ssid",
                    "HomeNet",
                    "--password-env",
                    "TEST_WIZ_PW",
                    "--dry-run",
                ]
            )
        self.assertEqual(rc_ip, 0)


if __name__ == "__main__":
    unittest.main()
