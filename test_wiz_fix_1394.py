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
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import wiz_fix_1394 as cli_entry
from wiz1394 import backup, cli, crypto, errors, mqtt_reset, softap, udp, validation, verify, wifi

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
    def setUp(self) -> None:
        # Isolate CLI unit tests from any local .env file or shell WIZ_* env vars.
        p1 = mock.patch.object(cli, "_default_dotenv_paths", return_value=[])
        p2 = mock.patch.dict(
            os.environ,
            {k: v for k, v in os.environ.items() if not k.startswith("WIZ_")},
            clear=True,
        )
        p1.start()
        p2.start()
        self.addCleanup(p1.stop)
        self.addCleanup(p2.stop)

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
            self.assertTrue(watch_res.outcomes[TEST_MAC_1].ok)
            self.assertFalse(watch_res.outcomes[TEST_MAC_2].ok)

        # watch_and_backup_subnet:
        #   - failed first scan & 2 consecutive scan errors do NOT mark healthy bulb as affected
        #   - dropping bulb IS backed up
        #   - bulb still staged with 1 miss at deadline is flushed as inconclusive (never discarded)
        clock_h = {"t": 0.0}
        scan_round = {"n": 0}
        b_inconc = udp.DiscoveredBulb(TEST_IP_3, TEST_MAC_3, "1.39.4", TEST_HOME_ID, "eu", "ESP25_SHRGB_01")

        def fake_scan_adversarial(**kwargs: object) -> dict[str, udp.DiscoveredBulb]:
            scan_round["n"] += 1
            if scan_round["n"] == 1:
                raise errors.WizTransportError("transient first scan blip")
            if scan_round["n"] == 2:
                return {TEST_MAC_1: b_ok, TEST_MAC_2: b_fail, TEST_MAC_3: b_inconc}
            if scan_round["n"] in (3, 4):
                raise errors.WizTransportError("two consecutive scan errors")
            if scan_round["n"] in (5, 6):
                # bulb 2 dropped on 2 real scans; bulbs 1 & 3 stay online
                return {TEST_MAC_1: b_ok, TEST_MAC_3: b_inconc}
            # Final scans: window restarts on first OK scan after outage (t=80), so full 150s
            # observed uptime finishes at t=240; bulb 3 has 1 miss right at the 240s deadline.
            if clock_h["t"] >= 240.0:
                return {TEST_MAC_1: b_ok}
            return {TEST_MAC_1: b_ok, TEST_MAC_3: b_inconc}

        def fake_udp_all_ok(ip: str, method: str, **kwargs: object) -> dict[str, object]:
            ip_to_mac = {TEST_IP_1: TEST_MAC_1, TEST_IP_2: TEST_MAC_2, TEST_IP_3: TEST_MAC_3}
            if method == "getSystemConfig":
                return {"mac": ip_to_mac[ip], "fwVersion": "1.39.4", "homeId": TEST_HOME_ID, "rgn": "eu"}
            return {"fadeIn": 0}

        with tempfile.TemporaryDirectory() as td:
            with (
                mock.patch.object(udp, "scan_lan_bulbs", side_effect=fake_scan_adversarial),
                mock.patch.object(udp, "wiz_udp_get", side_effect=fake_udp_all_ok),
                mock.patch("time.monotonic", side_effect=lambda: clock_h["t"]),
                mock.patch("time.sleep", side_effect=lambda s: clock_h.__setitem__("t", clock_h["t"] + s)),
            ):
                filtered = udp.watch_and_backup_subnet(
                    Path(td), cidr="192.0.2.0/24", watch_seconds=240.0, scan_interval=20.0, healthy_threshold=150.0
                )
            self.assertIn(TEST_MAC_1, filtered.skipped_healthy)
            self.assertNotIn(TEST_MAC_1, filtered.outcomes)
            self.assertIn(TEST_MAC_2, filtered.outcomes)
            self.assertTrue(filtered.outcomes[TEST_MAC_2].ok)
            self.assertIn(TEST_MAC_3, filtered.incomplete_macs)
            self.assertIn(TEST_MAC_3, filtered.outcomes)
            self.assertTrue(filtered.outcomes[TEST_MAC_3].ok)

        # Write failure for one bulb does NOT abort other bulbs in watch
        write_calls = {"n": 0}
        real_write = udp.write_backup_atomic

        def flaky_write(bdir: Path, mac: str, payload: dict) -> Path:
            write_calls["n"] += 1
            if mac == TEST_MAC_1:
                raise OSError("disk full for bulb 1")
            return real_write(bdir, mac, payload)

        with tempfile.TemporaryDirectory() as td:
            with (
                mock.patch.object(udp, "scan_lan_bulbs", return_value={TEST_MAC_1: b_ok, TEST_MAC_2: b_fail}),
                mock.patch.object(udp, "wiz_udp_get", side_effect=fake_udp_all_ok),
                mock.patch.object(udp, "write_backup_atomic", side_effect=flaky_write),
            ):
                w_err = udp.watch_and_backup_subnet(Path(td), cidr="192.0.2.0/24", watch_seconds=0.0)
            self.assertFalse(w_err.outcomes[TEST_MAC_1].ok)
            self.assertTrue(w_err.outcomes[TEST_MAC_2].ok)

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

    def test_v6_adversarial_regressions_empty_selectors_fw_gate_pinning_and_health_checks(self) -> None:
        # C1: Empty target selectors MUST fail before touching batch or Wi-Fi
        with mock.patch.object(cli, "cmd_batch") as mock_batch, mock.patch.object(cli, "create_wifi_controller") as mock_wifi:
            for bad_args in (
                ["fix", "--ip", "", "--ssid", "TestIoT", "--open-network", "--ack-open-ap"],
                ["fix", "--mac", "", "--ssid", "TestIoT", "--open-network", "--ack-open-ap"],
                ["fix", "--backup-dir", "", "--ssid", "TestIoT", "--open-network", "--ack-open-ap"],
            ):
                self.assertEqual(cli_entry.main(bad_args), 1)
            mock_batch.assert_not_called()
            mock_wifi.assert_not_called()

        # H1/H5: Manual and targeted SoftAP provisioning reject 1.38.0 without --allow-other-fw
        t1 = backup.ProvisionTarget(TEST_MAC_1, TEST_HOME_ID, "eu", TEST_IP_1, Path("b1.json"))
        with (
            mock.patch.object(softap, "check_softap_address_conflict", return_value=None),
            mock.patch.object(
                softap,
                "softap_http_request",
                return_value={"mac": TEST_MAC_1, "fw": "1.38.0", "status": 0},
            ),
        ):
            with self.assertRaises(errors.WizIdentityError):
                softap.run_manual_softap_provisioning(t1, "TestIoT", "TestPassword123", "pro", allow_other_fw=False)

        fake_wifi_138 = _FakeWifi(["WiZConfig_0001"])
        with (
            mock.patch.object(softap, "check_softap_address_conflict", return_value=None),
            mock.patch.object(
                softap,
                "softap_http_request",
                return_value={"mac": TEST_MAC_1, "fw": "1.38.0", "status": 0},
            ),
            mock.patch("time.sleep"),
        ):
            sw = softap.run_auto_softap_provisioning(
                [t1], "TestIoT", "TestPassword123", "pro", fake_wifi_138, wait_timeout=15.0, allow_other_fw=False
            )
        self.assertEqual(sw.outcomes, {})
        self.assertIn(TEST_MAC_1, sw.skipped or {})

        # H2: wait_for_ip_and_collect_backup pins first MAC across getter timeouts (rejects IP swap to bulb 2)
        calls = {"sys": 0}

        def fake_swap_udp(ip: str, method: str, **kwargs: object) -> dict[str, object]:
            if method == "getSystemConfig":
                calls["sys"] += 1
                mac = TEST_MAC_1 if calls["sys"] == 1 else TEST_MAC_2
                return {"mac": mac, "fwVersion": "1.39.4", "homeId": TEST_HOME_ID, "rgn": "eu"}
            raise errors.WizTimeoutError("getUserConfig timed out")

        with mock.patch.object(udp, "wiz_udp_get", side_effect=fake_swap_udp), mock.patch("time.sleep"):
            with self.assertRaises(errors.WizIdentityError):
                udp.wait_for_ip_and_collect_backup(TEST_IP_1, max_wait=5.0, poll_interval=0.01)

        # M3/M5: --check-seconds 30 rejected BEFORE waiting or touching network
        with mock.patch.object(cli, "wait_for_ip_and_collect_backup") as mock_wait:
            rc_short = cli_entry.main(
                [
                    "fix",
                    "--ip",
                    TEST_IP_1,
                    "--check-seconds",
                    "30",
                    "--ssid",
                    "TestIoT",
                    "--open-network",
                    "--ack-open-ap",
                    "--manual-wifi",
                ]
            )
            self.assertEqual(rc_short, 1)
            mock_wait.assert_not_called()

        # M4 + H3: fix --ip skips healthy bulb WITHOUT creating backup file, and aborts on identity mismatch
        with tempfile.TemporaryDirectory() as td:
            payload = {
                "schemaVersion": 1,
                "ip": TEST_IP_1,
                "mac": TEST_MAC_1,
                "getSystemConfig": {"mac": TEST_MAC_1, "homeId": TEST_HOME_ID, "rgn": "eu", "fwVersion": "1.39.4"},
            }
            with (
                mock.patch.object(cli, "check_softap_address_conflict", return_value=None),
                mock.patch.object(cli, "wait_for_ip_and_collect_backup", return_value=(TEST_MAC_1, payload)),
                mock.patch.object(
                    cli,
                    "verify_targets",
                    return_value={TEST_MAC_1: verify.VerifyResult(TEST_MAC_1, TEST_IP_1, True, 16, 0, 5.0, 150.0, None, None)},
                ),
            ):
                rc_healthy = cli_entry.main(
                    [
                        "fix",
                        "--ip",
                        TEST_IP_1,
                        "--save-backup-dir",
                        td,
                        "--ssid",
                        "TestIoT",
                        "--open-network",
                        "--ack-open-ap",
                        "--manual-wifi",
                    ]
                )
            self.assertEqual(rc_healthy, 0)
            self.assertEqual(list(Path(td).glob("wiz_backup_*.json")), [])

            # Identity mismatch during pre-check MUST abort (exit 1) and never write backup
            with (
                mock.patch.object(cli, "check_softap_address_conflict", return_value=None),
                mock.patch.object(cli, "wait_for_ip_and_collect_backup", return_value=(TEST_MAC_1, payload)),
                mock.patch.object(
                    cli,
                    "verify_targets",
                    return_value={
                        TEST_MAC_1: verify.VerifyResult(
                            TEST_MAC_1, TEST_IP_1, False, 0, 0, 0.0, None, "MAC mismatch", "identity"
                        )
                    },
                ),
            ):
                rc_id_err = cli_entry.main(
                    [
                        "fix",
                        "--ip",
                        TEST_IP_1,
                        "--save-backup-dir",
                        td,
                        "--ssid",
                        "TestIoT",
                        "--open-network",
                        "--ack-open-ap",
                        "--manual-wifi",
                    ]
                )
            self.assertEqual(rc_id_err, 1)
            self.assertEqual(list(Path(td).glob("wiz_backup_*.json")), [])

        # H2 (empty scan): backup --cidr with zero bulbs discovered must exit 1
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(udp, "scan_lan_bulbs", return_value={}):
                rc_empty = cli_entry.main(["backup", "--cidr", "192.0.2.0/24", "--backup-dir", td])
            self.assertEqual(rc_empty, 1)

        # Open-pairing with 1 skipped 1.38.0 bulb + 1 unreachable AP must set sweep_error (exit 1)
        fake_wifi_mix = _FakeWifi(["WiZConfig_0001", "WiZConfig_0002"])
        orig_a = fake_wifi_mix._associate_softap

        def mix_assoc(ssid: str) -> None:
            if ssid == "WiZConfig_0002":
                raise errors.WizTimeoutError("unreachable AP")
            orig_a(ssid)

        fake_wifi_mix._associate_softap = mix_assoc  # type: ignore[method-assign]
        clock_mix = {"t": 0.0}
        with (
            mock.patch.object(softap, "check_softap_address_conflict", return_value=None),
            mock.patch.object(
                softap,
                "softap_http_request",
                return_value={"mac": TEST_MAC_1, "fw": "1.38.0", "status": 0},
            ),
            mock.patch("time.monotonic", side_effect=lambda: clock_mix["t"]),
            mock.patch("time.sleep", side_effect=lambda s: clock_mix.__setitem__("t", clock_mix["t"] + s)),
        ):
            mix_sw = softap.run_auto_softap_provisioning(
                None,
                "TestIoT",
                "TestPassword123",
                "pro",
                fake_wifi_mix,
                wait_timeout=20.0,
                scan_interval=5.0,
                retry_cooldown=10.0,
                open_pairing_home=(TEST_HOME_ID, "eu"),
            )
        self.assertIn(TEST_MAC_1, mix_sw.skipped or {})
        self.assertIsNotNone(mix_sw.sweep_error)

    def test_v7_adversarial_regressions(self) -> None:
        # 1. Strict 1.39.<patch> firmware validation rejects truncated '1.39.' everywhere
        self.assertFalse(validation.is_affected_fw_version("1.39."))
        self.assertFalse(validation.is_affected_fw_version("1.39.x"))
        self.assertFalse(validation.is_affected_fw_version(""))
        self.assertTrue(validation.is_affected_fw_version("1.39.4"))
        self.assertTrue(validation.is_affected_fw_version("1.39.12-rc1"))
        with self.assertRaises(errors.WizIdentityError):
            udp.check_firmware_affected({"fwVersion": "1.39."})
        t_trunc = backup.ProvisionTarget(TEST_MAC_1, TEST_HOME_ID, "eu", TEST_IP_1, Path("b.json"))
        with self.assertRaises(errors.WizIdentityError):
            softap.provision_connected_softap(
                t_trunc, {"mac": TEST_MAC_1, "fw": "1.39.", "status": 0}, "TestIoT", "TestPassword123", "pro"
            )

        # 2. Host-side ENETUNREACH/ENETDOWN in CIDR scan raises WizTransportError (never returns {})
        class _EnedownSock:
            def setblocking(self, flag: bool) -> None:
                pass

            def sendto(self, data: bytes, addr: tuple[str, int]) -> int:
                raise OSError(errno.ENETUNREACH, "Network is unreachable")

            def close(self) -> None:
                pass

            def fileno(self) -> int:
                return 99

        class _DummySel:
            def register(self, *args: object, **kwargs: object) -> None:
                pass

            def select(self, timeout: float = 0.0) -> list[object]:
                return []

            def close(self) -> None:
                pass

        with (
            mock.patch("socket.socket", return_value=_EnedownSock()),
            mock.patch("selectors.DefaultSelector", return_value=_DummySel()),
        ):
            with self.assertRaises(errors.WizTransportError):
                udp.scan_lan_bulbs(cidr="192.0.2.0/30", timeout=0.1)

        # Raw socket creation OSError wrapped in WizTransportError
        with mock.patch("socket.socket", side_effect=OSError(errno.EMFILE, "too many open files")):
            with self.assertRaises(errors.WizTransportError):
                udp.scan_lan_bulbs(cidr="192.0.2.0/30", timeout=0.1)

        # 3. wiz_udp_get raises WizTransportError (not WizTimeoutError) on host-side ENETDOWN,
        #    and verify_targets classifies RPC/malformed/transport errors as failure_kind="other"
        class _HostDownUdpSock:
            def sendto(self, data: bytes, addr: tuple[str, int]) -> int:
                raise OSError(errno.ENETDOWN, "Network is down")

            def close(self) -> None:
                pass

        with mock.patch("socket.socket", return_value=_HostDownUdpSock()):
            with self.assertRaises(errors.WizTransportError):
                udp.wiz_udp_get(TEST_IP_1, "getSystemConfig", timeout=0.1, retries=1)

        for non_timeout_err in (
            errors.WizRpcRejectedError("code=-32600"),
            errors.WizMalformedReplyError("bad mac"),
            errors.WizTransportError("ENETDOWN"),
        ):
            clk_v = {"t": 0.0}
            with (
                mock.patch.object(verify, "get_system_config", side_effect=non_timeout_err),
                mock.patch("time.monotonic", side_effect=lambda: clk_v["t"]),
                mock.patch("time.sleep", side_effect=lambda s: clk_v.__setitem__("t", clk_v["t"] + s)),
            ):
                vres = verify.verify_targets(
                    [verify.VerifyTarget(TEST_IP_1, TEST_MAC_1)], duration=20, interval=10
                )
            self.assertFalse(vres[TEST_MAC_1].passed)
            self.assertEqual(vres[TEST_MAC_1].failure_kind, "other")

        # True WizTimeoutError -> failure_kind="connectivity"
        clk_t = {"t": 0.0}
        with (
            mock.patch.object(verify, "get_system_config", side_effect=errors.WizTimeoutError("timeout")),
            mock.patch("time.monotonic", side_effect=lambda: clk_t["t"]),
            mock.patch("time.sleep", side_effect=lambda s: clk_t.__setitem__("t", clk_t["t"] + s)),
        ):
            vres_t = verify.verify_targets(
                [verify.VerifyTarget(TEST_IP_1, TEST_MAC_1)], duration=20, interval=10
            )
        self.assertEqual(vres_t[TEST_MAC_1].failure_kind, "connectivity")

        # 4. Failed backup write on confirmed drop is NEVER forgotten / reclassified as healthy
        b1 = udp.DiscoveredBulb(TEST_IP_1, TEST_MAC_1, "1.39.4", TEST_HOME_ID, "eu", "ESP25_SHRGB_01")
        clk_f = {"t": 0.0}
        rnd_f = {"n": 0}

        def scan_drop_then_recover(**kwargs: object) -> dict[str, udp.DiscoveredBulb]:
            rnd_f["n"] += 1
            if rnd_f["n"] in (2, 3):
                return {}  # 2 consecutive misses -> confirmed affected
            return {TEST_MAC_1: b1}

        def udp_ok_1(ip: str, method: str, **kwargs: object) -> dict[str, object]:
            if method == "getSystemConfig":
                return {"mac": TEST_MAC_1, "fwVersion": "1.39.4", "homeId": TEST_HOME_ID, "rgn": "eu"}
            return {"fadeIn": 0}

        with tempfile.TemporaryDirectory() as td:
            with (
                mock.patch.object(udp, "scan_lan_bulbs", side_effect=scan_drop_then_recover),
                mock.patch.object(udp, "wiz_udp_get", side_effect=udp_ok_1),
                mock.patch.object(udp, "write_backup_atomic", side_effect=OSError("disk full")),
                mock.patch("time.monotonic", side_effect=lambda: clk_f["t"]),
                mock.patch("time.sleep", side_effect=lambda s: clk_f.__setitem__("t", clk_f["t"] + s)),
            ):
                res_fail = udp.watch_and_backup_subnet(
                    Path(td), cidr="192.0.2.0/24", watch_seconds=260.0, scan_interval=20.0, healthy_threshold=150.0
                )
            self.assertNotIn(TEST_MAC_1, res_fail.skipped_healthy)
            self.assertIn(TEST_MAC_1, res_fail.outcomes)
            self.assertFalse(res_fail.outcomes[TEST_MAC_1].ok)

        # 5. Scan error resets window_start to NEXT successful scan (135s observed recovery != healthy)
        clk_r = {"t": 0.0}
        rnd_r = {"n": 0}

        def scan_outage_short_recovery(**kwargs: object) -> dict[str, udp.DiscoveredBulb]:
            rnd_r["n"] += 1
            if rnd_r["n"] == 2:
                raise errors.WizTransportError("outage at t=20")
            return {TEST_MAC_1: b1}

        with tempfile.TemporaryDirectory() as td:
            with (
                mock.patch.object(udp, "scan_lan_bulbs", side_effect=scan_outage_short_recovery),
                mock.patch.object(udp, "wiz_udp_get", side_effect=udp_ok_1),
                mock.patch("time.monotonic", side_effect=lambda: clk_r["t"]),
                mock.patch("time.sleep", side_effect=lambda s: clk_r.__setitem__("t", clk_r["t"] + s)),
            ):
                # t=0 OK (staged), t=20 FAIL (window cleared), t=40 OK (window starts at 40),
                # deadline t=175 -> only 135s observed since t=40 -> must NOT be skipped_healthy
                res_short = udp.watch_and_backup_subnet(
                    Path(td), cidr="192.0.2.0/24", watch_seconds=175.0, scan_interval=20.0, healthy_threshold=150.0
                )
            self.assertNotIn(TEST_MAC_1, res_short.skipped_healthy)
            self.assertIn(TEST_MAC_1, res_short.incomplete_macs)

        # 6. KeyboardInterrupt on first deadline flush still saves second staged backup
        b2 = udp.DiscoveredBulb(TEST_IP_2, TEST_MAC_2, "1.39.4", TEST_HOME_ID, "eu", "ESP25_SHRGB_01")
        clk_ki = {"t": 0.0}
        real_write = udp.write_backup_atomic
        ki_calls = {"n": 0}

        def ki_on_first_write(bdir: Path, mac: str, payload: dict) -> Path:
            ki_calls["n"] += 1
            if ki_calls["n"] == 1:
                raise KeyboardInterrupt()
            return real_write(bdir, mac, payload)

        def udp_ok_12(ip: str, method: str, **kwargs: object) -> dict[str, object]:
            m = TEST_MAC_1 if ip == TEST_IP_1 else TEST_MAC_2
            if method == "getSystemConfig":
                return {"mac": m, "fwVersion": "1.39.4", "homeId": TEST_HOME_ID, "rgn": "eu"}
            return {"fadeIn": 0}

        with tempfile.TemporaryDirectory() as td:
            with (
                mock.patch.object(
                    udp,
                    "scan_lan_bulbs",
                    side_effect=lambda **kw: {} if clk_ki["t"] == 0.0 else {TEST_MAC_1: b1, TEST_MAC_2: b2},
                ),
                mock.patch.object(udp, "wiz_udp_get", side_effect=udp_ok_12),
                mock.patch.object(udp, "write_backup_atomic", side_effect=ki_on_first_write),
                mock.patch("time.monotonic", side_effect=lambda: clk_ki["t"]),
                mock.patch("time.sleep", side_effect=lambda s: clk_ki.__setitem__("t", clk_ki["t"] + s)),
            ):
                with self.assertRaises(KeyboardInterrupt):
                    udp.watch_and_backup_subnet(
                        Path(td), cidr="192.0.2.0/24", watch_seconds=160.0, scan_interval=100.0, healthy_threshold=150.0
                    )
            self.assertEqual(len(list(Path(td).glob("wiz_backup_*.json"))), 1)

        # 7. Watch where scan 1 sees only 1.38.0 and all later scans fail exits 1 (incomplete coverage)
        b_old = udp.DiscoveredBulb(TEST_IP_1, TEST_MAC_1, "1.38.0", TEST_HOME_ID, "eu", "ESP25_SHRGB_01")
        clk_cov = {"t": 0.0}
        rnd_cov = {"n": 0}

        def scan_first_only(**kwargs: object) -> dict[str, udp.DiscoveredBulb]:
            rnd_cov["n"] += 1
            if rnd_cov["n"] == 1:
                return {TEST_MAC_1: b_old}
            raise errors.WizTransportError("network lost")

        with tempfile.TemporaryDirectory() as td:
            with (
                mock.patch.object(udp, "scan_lan_bulbs", side_effect=scan_first_only),
                mock.patch("time.monotonic", side_effect=lambda: clk_cov["t"]),
                mock.patch("time.sleep", side_effect=lambda s: clk_cov.__setitem__("t", clk_cov["t"] + s)),
            ):
                rc_cov = cli_entry.main(
                    ["backup", "--cidr", "192.0.2.0/24", "--backup-dir", td, "--watch", "60"]
                )
            self.assertEqual(rc_cov, 1)

        # 8. fix --ip --force --reg eu with empty bulb rgn="" writes a backup loadable by load_backup_record
        with tempfile.TemporaryDirectory() as td:
            empty_rgn_payload = {
                "schemaVersion": backup.BACKUP_SCHEMA_VERSION,
                "ip": TEST_IP_1,
                "mac": TEST_MAC_1,
                "captured_utc": "2026-01-01T00:00:00Z",
                "getSystemConfig": {
                    "mac": TEST_MAC_1,
                    "fwVersion": "1.39.4",
                    "homeId": TEST_HOME_ID,
                    "rgn": "",
                },
            }
            with (
                mock.patch.object(cli, "check_softap_address_conflict", return_value=None),
                mock.patch.object(
                    cli, "wait_for_ip_and_collect_backup", return_value=(TEST_MAC_1, empty_rgn_payload)
                ),
                mock.patch.object(cli, "_execute_single_target", return_value=0),
            ):
                rc_rgn = cli_entry.main(
                    [
                        "fix",
                        "--ip",
                        TEST_IP_1,
                        "--reg",
                        "eu",
                        "--force",
                        "--save-backup-dir",
                        td,
                        "--ssid",
                        "TestIoT",
                        "--open-network",
                        "--ack-open-ap",
                        "--manual-wifi",
                    ]
                )
            self.assertEqual(rc_rgn, 0)
            saved_files = list(Path(td).glob("wiz_backup_*.json"))
            self.assertEqual(len(saved_files), 1)
            loaded = backup.load_backup_record(saved_files[0], expected_mac=TEST_MAC_1)
            self.assertEqual(loaded.reg, "eu")

        # 9. Open-pairing: skipped 1.38.0 + AP that fails association then disappears -> sweep_error set!
        scan_seq = [["WiZConfig_0001", "WiZConfig_0002"], [], [], []]
        seq_idx = {"i": 0}
        fake_wifi_dis = _FakeWifi([])

        def seq_scan() -> list[str]:
            i = min(seq_idx["i"], len(scan_seq) - 1)
            seq_idx["i"] += 1
            return list(scan_seq[i])

        orig_dis_assoc = fake_wifi_dis._associate_softap

        def dis_assoc(ssid: str) -> None:
            if ssid == "WiZConfig_0002":
                raise errors.WizTimeoutError("failed join")
            orig_dis_assoc(ssid)

        fake_wifi_dis.scan_wizconfig_ssids = seq_scan  # type: ignore[method-assign]
        fake_wifi_dis._associate_softap = dis_assoc  # type: ignore[method-assign]
        clk_dis = {"t": 0.0}
        with (
            mock.patch.object(softap, "check_softap_address_conflict", return_value=None),
            mock.patch.object(
                softap,
                "softap_http_request",
                return_value={"mac": TEST_MAC_1, "fw": "1.38.0", "status": 0},
            ),
            mock.patch("time.monotonic", side_effect=lambda: clk_dis["t"]),
            mock.patch("time.sleep", side_effect=lambda s: clk_dis.__setitem__("t", clk_dis["t"] + s)),
        ):
            sw_dis = softap.run_auto_softap_provisioning(
                None,
                "TestIoT",
                "TestPassword123",
                "pro",
                fake_wifi_dis,
                wait_timeout=120.0,
                idle_timeout=10.0,
                scan_interval=5.0,
                retry_cooldown=10.0,
                open_pairing_home=(TEST_HOME_ID, "eu"),
            )
        self.assertIn(TEST_MAC_1, sw_dis.skipped or {})
        self.assertIsNotNone(sw_dis.sweep_error)
        self.assertIn("WiZConfig_0002", sw_dis.sweep_error or "")

        # 10. Open-pairing: deadline passes WHILE last bulb finishes provisioning -> no false failure!
        fake_wifi_dl = _FakeWifi(["WiZConfig_0001"])
        clk_dl = {"t": 0.0}

        def slow_prov(*args: object, **kwargs: object) -> softap.ProvisionOutcome:
            clk_dl["t"] += 25.0  # crosses wait_timeout=20.0 while finishing cleanly
            return softap.ProvisionOutcome(TEST_MAC_1, softap.ProvisionStatus.PROVISIONED)

        with (
            mock.patch.object(softap, "check_softap_address_conflict", return_value=None),
            mock.patch.object(
                softap,
                "softap_http_request",
                return_value={"mac": TEST_MAC_1, "fw": "1.39.4", "status": 0},
            ),
            mock.patch.object(softap, "provision_connected_softap", side_effect=slow_prov),
            mock.patch("time.monotonic", side_effect=lambda: clk_dl["t"]),
            mock.patch("time.sleep", side_effect=lambda s: clk_dl.__setitem__("t", clk_dl["t"] + s)),
        ):
            sw_dl = softap.run_auto_softap_provisioning(
                None,
                "TestIoT",
                "TestPassword123",
                "pro",
                fake_wifi_dl,
                wait_timeout=20.0,
                idle_timeout=10.0,
                scan_interval=5.0,
                open_pairing_home=(TEST_HOME_ID, "eu"),
            )
        self.assertIsNone(sw_dl.sweep_error)
        self.assertEqual(sw_dl.outcomes[TEST_MAC_1].status, softap.ProvisionStatus.PROVISIONED)

        # 11. Blank --home-from "" rejected instead of silently falling back to LAN scan
        with self.assertRaises(ValueError):
            udp.resolve_home_config(sample_ip="")

        # 12. Mid-sweep ENETDOWN (after first sendto succeeds) & recvfrom ENETDOWN raise WizTransportError
        class _MidDropSock:
            def __init__(self) -> None:
                self.calls = 0

            def setblocking(self, flag: bool) -> None:
                pass

            def sendto(self, data: bytes, addr: tuple[str, int]) -> int:
                self.calls += 1
                if self.calls == 1:
                    return len(data)
                raise OSError(errno.ENETDOWN, "Network is down mid-sweep")

            def close(self) -> None:
                pass

        with (
            mock.patch("socket.socket", return_value=_MidDropSock()),
            mock.patch("selectors.DefaultSelector", return_value=_DummySel()),
        ):
            with self.assertRaises(errors.WizTransportError):
                udp.scan_lan_bulbs(cidr="192.0.2.0/30", timeout=0.1)

        class _RecvFailSock:
            def setblocking(self, flag: bool) -> None:
                pass

            def sendto(self, data: bytes, addr: tuple[str, int]) -> int:
                return len(data)

            def recvfrom(self, n: int) -> tuple[bytes, tuple[str, int]]:
                raise OSError(errno.ENETDOWN, "Network down on recv")

            def close(self) -> None:
                pass

        class _ReadySel(_DummySel):
            def select(self, timeout: float = 0.0) -> list[object]:
                return [(None, 1)]

        with (
            mock.patch("socket.socket", return_value=_RecvFailSock()),
            mock.patch("selectors.DefaultSelector", return_value=_ReadySel()),
        ):
            with self.assertRaises(errors.WizTransportError):
                udp.scan_lan_bulbs(cidr="192.0.2.0/30", timeout=0.1)

        # Selector setup OSError wrapped in WizTransportError
        with (
            mock.patch("socket.socket", return_value=_EnedownSock()),
            mock.patch("selectors.DefaultSelector", side_effect=OSError(errno.EMFILE, "selector fail")),
        ):
            with self.assertRaises(errors.WizTransportError):
                udp.scan_lan_bulbs(cidr="192.0.2.0/30", timeout=0.1)

        # 13. --count 1 with 2 visible APs succeeds without false unresolved sweep_error
        fake_wifi_cnt = _FakeWifi(["WiZConfig_0001", "WiZConfig_0002"])
        with (
            mock.patch.object(softap, "check_softap_address_conflict", return_value=None),
            mock.patch.object(
                softap,
                "softap_http_request",
                return_value={"mac": TEST_MAC_1, "fw": "1.39.4", "status": 0},
            ),
            mock.patch.object(
                softap,
                "provision_connected_softap",
                return_value=softap.ProvisionOutcome(TEST_MAC_1, softap.ProvisionStatus.PROVISIONED),
            ),
        ):
            sw_cnt = softap.run_auto_softap_provisioning(
                None,
                "TestIoT",
                "TestPassword123",
                "pro",
                fake_wifi_cnt,
                wait_timeout=30.0,
                max_count=1,
                open_pairing_home=(TEST_HOME_ID, "eu"),
            )
        self.assertIsNone(sw_cnt.sweep_error)
        self.assertEqual(len(sw_cnt.outcomes), 1)

        # 14. verify_targets with max_consecutive_misses=4, duration=0 and RPC errors -> failure_kind="other"
        clk_rpc = {"t": 0.0}
        with (
            mock.patch.object(
                verify, "get_system_config", side_effect=errors.WizRpcRejectedError("code=-32600")
            ),
            mock.patch("time.monotonic", side_effect=lambda: clk_rpc["t"]),
            mock.patch("time.sleep", side_effect=lambda s: clk_rpc.__setitem__("t", clk_rpc["t"] + s)),
        ):
            vr_rpc = verify.verify_targets(
                [verify.VerifyTarget(TEST_IP_1, TEST_MAC_1)],
                duration=0,
                interval=5,
                max_consecutive_misses=4,
            )
        self.assertFalse(vr_rpc[TEST_MAC_1].passed)
        self.assertEqual(vr_rpc[TEST_MAC_1].failure_kind, "other")

        # 15. Explicit wait loops retry transient WizTransportError on BOTH getSystemConfig AND getUserConfig
        roam_calls = {"n": 0}

        def roam_then_ok(ip: str, method: str, **kwargs: object) -> dict[str, object]:
            roam_calls["n"] += 1
            if roam_calls["n"] == 1:
                raise errors.WizTransportError("transient ENETUNREACH on getSystemConfig")
            if roam_calls["n"] == 3 and method == "getUserConfig":
                raise errors.WizTransportError("transient ENETDOWN on getUserConfig")
            if method == "getSystemConfig":
                return {"mac": TEST_MAC_1, "fwVersion": "1.39.4", "homeId": TEST_HOME_ID, "rgn": "eu"}
            return {"fadeIn": 0}

        clk_roam = {"t": 0.0}
        with (
            mock.patch.object(udp, "wiz_udp_get", side_effect=roam_then_ok),
            mock.patch("time.monotonic", side_effect=lambda: clk_roam["t"]),
            mock.patch("time.sleep", side_effect=lambda s: clk_roam.__setitem__("t", clk_roam["t"] + s)),
        ):
            m_roam, _ = udp.wait_for_ip_and_collect_backup(TEST_IP_1, max_wait=10.0, poll_interval=1.0)
        self.assertEqual(m_roam, TEST_MAC_1)

        # Exhausted ENOBUFS on CIDR sweep & selector cleanup OSError raise WizTransportError
        class _EnobufsSock:
            def setblocking(self, flag: bool) -> None:
                pass

            def sendto(self, data: bytes, addr: tuple[str, int]) -> int:
                if addr[0] == "192.0.2.2":
                    raise OSError(errno.ENOBUFS, "No buffer space available")
                return len(data)

            def recvfrom(self, n: int) -> tuple[bytes, tuple[str, int]]:
                raise BlockingIOError()

            def close(self) -> None:
                pass

        with (
            mock.patch("socket.socket", return_value=_EnobufsSock()),
            mock.patch("selectors.DefaultSelector", return_value=_DummySel()),
        ):
            with self.assertRaises(errors.WizTransportError):
                udp.scan_lan_bulbs(cidr="192.0.2.0/30", timeout=0.05)

        class _CleanupErrSel(_DummySel):
            def close(self) -> None:
                raise OSError(errno.EIO, "selector close failed")

        class _OkSock:
            def setblocking(self, flag: bool) -> None:
                pass

            def sendto(self, data: bytes, addr: tuple[str, int]) -> int:
                return len(data)

            def close(self) -> None:
                pass

        with (
            mock.patch("socket.socket", return_value=_OkSock()),
            mock.patch("selectors.DefaultSelector", return_value=_CleanupErrSel()),
        ):
            with self.assertRaises(errors.WizTransportError):
                udp.scan_lan_bulbs(cidr="192.0.2.0/30", timeout=0.05)

        # 16. Mid-watch 40s outage in a longer watch flags coverage_incomplete (exit 1) even if final scan OK
        clk_mid = {"t": 0.0}
        rnd_mid = {"n": 0}

        def scan_mid_outage(**kwargs: object) -> dict[str, udp.DiscoveredBulb]:
            rnd_mid["n"] += 1
            if rnd_mid["n"] in (2, 3, 4):
                raise errors.WizTransportError("40s mid-watch outage")
            return {TEST_MAC_1: b_old}

        with tempfile.TemporaryDirectory() as td:
            with (
                mock.patch.object(udp, "scan_lan_bulbs", side_effect=scan_mid_outage),
                mock.patch("time.monotonic", side_effect=lambda: clk_mid["t"]),
                mock.patch("time.sleep", side_effect=lambda s: clk_mid.__setitem__("t", clk_mid["t"] + s)),
            ):
                rc_mid = cli_entry.main(
                    ["backup", "--cidr", "192.0.2.0/24", "--backup-dir", td, "--watch", "120"]
                )
            self.assertEqual(rc_mid, 1)

    def test_dotenv_loading_security_and_precedence(self) -> None:
        # 1. Checked-in .env.example parses cleanly once chmod 600
        example_path = Path(__file__).resolve().parent / ".env.example"
        self.assertTrue(example_path.is_file())
        with tempfile.TemporaryDirectory() as td:
            env_copy = Path(td) / ".env"
            env_copy.write_bytes(example_path.read_bytes())
            os.chmod(env_copy, 0o644)
            if os.name == "posix":
                with self.assertRaises(ValueError):
                    cli.load_dotenv_file(env_copy)
            os.chmod(env_copy, 0o600)
            parsed = cli.load_dotenv_file(env_copy)
            self.assertEqual(parsed["WIZ_WIFI_SSID"], "Your-IoT-2.4G")
            self.assertEqual(parsed["WIZ_RETURN_SSID"], "YourHomeWiFi")
            self.assertNotIn("WIZ_ACK_OPEN_AP", parsed)
            self.assertNotIn("WIZ_CIDR", parsed)

            # 2. Quoting rules: single quotes preserve $, \, #; double quotes unescape \" and \\
            custom_env = Path(td) / "custom.env"
            custom_env.write_text(
                "# comment\n"
                "export WIZ_WIFI_SSID='IoT#2.4G'\n"
                "WIZ_WIFI_PW='p$ss\\#word 123'\n"
                'WIZ_RETURN_SSID="Home\\"Net\\\\1"\n'
                "WIZ_CIDR=192.0.2.0/24\n"
                "WIZ_ACK_OPEN_AP=true\n"
                "WIZ_VERIFY_SECONDS=0\n",
                encoding="utf-8",
            )
            os.chmod(custom_env, 0o600)
            cp = cli.load_dotenv_file(custom_env)
            self.assertEqual(cp["WIZ_WIFI_SSID"], "IoT#2.4G")
            self.assertEqual(cp["WIZ_WIFI_PW"], "p$ss\\#word 123")
            self.assertEqual(cp["WIZ_RETURN_SSID"], 'Home"Net\\1')

            # 3. Symlinks, BOM, NUL bytes, and malformed lines rejected
            sym = Path(td) / "link.env"
            sym.symlink_to(custom_env)
            with self.assertRaises(ValueError):
                cli.load_dotenv_file(sym)

            bom = Path(td) / "bom.env"
            bom.write_bytes(b"\xef\xbb\xbfWIZ_CIDR=192.0.2.0/24\n")
            os.chmod(bom, 0o600)
            with self.assertRaises(ValueError):
                cli.load_dotenv_file(bom)

            bad = Path(td) / "bad.env"
            bad.write_text("NOT_A_PAIR\n", encoding="utf-8")
            os.chmod(bad, 0o600)
            with self.assertRaises(ValueError):
                cli.load_dotenv_file(bad)

            # 4. Zero-flag `fix --dry-run` loads SSID, PW, return-ssid, CIDR, ack, verify-seconds from .env
            fake_wifi = _FakeWifi([])
            with (
                mock.patch.object(cli, "_default_dotenv_paths", return_value=[custom_env]),
                mock.patch.object(cli, "resolve_home_config", return_value=(TEST_HOME_ID, "eu", 1)) as mock_rhc,
                mock.patch.object(cli, "check_softap_address_conflict", return_value=None),
                mock.patch.object(cli, "create_wifi_controller", return_value=fake_wifi) as mock_cwc,
            ):
                rc_zero = cli_entry.main(["fix", "--dry-run"])
            self.assertEqual(rc_zero, 0)
            self.assertEqual(mock_rhc.call_args.kwargs["cidr"], "192.0.2.0/24")
            self.assertEqual(mock_cwc.call_args.kwargs["return_ssid"], 'Home"Net\\1')

            # 5. --no-env ignores .env (missing --ssid -> exit 1)
            with mock.patch.object(cli, "_default_dotenv_paths", return_value=[custom_env]):
                rc_noenv = cli_entry.main(["fix", "--no-env", "--dry-run"])
            self.assertEqual(rc_noenv, 1)

            # 6. WIZ_CIDR in .env does NOT break explicit `backup --ip ... --mac ...`
            with (
                mock.patch.object(cli, "_default_dotenv_paths", return_value=[custom_env]),
                mock.patch.object(
                    cli,
                    "backup_targets",
                    return_value={
                        TEST_MAC_1: udp.BackupOutcome(TEST_MAC_1, TEST_IP_1, Path(td) / "b.json")
                    },
                ),
            ):
                rc_bak_exp = cli_entry.main(
                    ["backup", "--ip", TEST_IP_1, "--mac", TEST_MAC_1, "--backup-dir", td]
                )
            self.assertEqual(rc_bak_exp, 0)

            # 7. WIZ_RETURN_SSID in .env does NOT break --manual-wifi or manual provision
            with (
                mock.patch.object(cli, "_default_dotenv_paths", return_value=[custom_env]),
                mock.patch.object(cli, "check_softap_address_conflict", return_value=None),
                mock.patch.object(
                    cli,
                    "get_system_config",
                    return_value={
                        "mac": TEST_MAC_1,
                        "fwVersion": "1.39.4",
                        "homeId": TEST_HOME_ID,
                        "rgn": "eu",
                    },
                ),
            ):
                rc_man = cli_entry.main(["fix", "--ip", TEST_IP_1, "--manual-wifi", "--dry-run"])
            self.assertEqual(rc_man, 0)

            # 8. Empty selectors in backup / verify NEVER widen to WIZ_CIDR
            with (
                mock.patch.object(cli, "_default_dotenv_paths", return_value=[custom_env]),
                mock.patch.object(cli, "watch_and_backup_subnet") as mock_watch,
                mock.patch.object(cli, "scan_lan_bulbs") as mock_scan,
            ):
                self.assertEqual(cli_entry.main(["backup", "--ip", "", "--mac", ""]), 1)
                self.assertEqual(cli_entry.main(["verify", "--backup-dir", ""]), 1)
                mock_watch.assert_not_called()
                mock_scan.assert_not_called()

            # 9. Empty --password-env "" / --password-file "" rejected instead of falling back to WIZ_WIFI_PW
            with self.assertRaises(ValueError):
                cli.read_wifi_password("TestIoT", password_env="", env_map={"WIZ_WIFI_PW": "SecretPass123"})
            with self.assertRaises(ValueError):
                cli.read_wifi_password("TestIoT", password_file="", env_map={"WIZ_WIFI_PW": "SecretPass123"})

            # 10. Custom --password-env var in 0644 .env is rejected on POSIX
            custom_pw_env = Path(td) / "custom_pw.env"
            custom_pw_env.write_text("WIZ_WIFI_SSID='TestIoT'\nMY_CUSTOM_PW='SecretPass123'\n", encoding="utf-8")
            os.chmod(custom_pw_env, 0o644)
            if os.name == "posix":
                with mock.patch.object(cli, "_default_dotenv_paths", return_value=[custom_pw_env]):
                    self.assertEqual(
                        cli_entry.main(["fix", "--password-env", "MY_CUSTOM_PW", "--dry-run"]), 1
                    )

    def test_mqtt_reset_allowlist_fw_gate_and_confirm(self) -> None:
        # CLI rejects missing or empty --mac
        self.assertEqual(cli_entry.main(["mqtt-reset"]), 1)
        self.assertEqual(cli_entry.main(["mqtt-reset", "--mac", ""]), 1)

        if not shutil.which("openssl"):
            self.skipTest("openssl CLI unavailable")

        # Pick an ephemeral free localhost TCP port
        probe_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe_s.bind(("127.0.0.1", 0))
        port = probe_s.getsockname()[1]
        probe_s.close()

        def _mqtt_str(s: str) -> bytes:
            b = s.encode("utf-8")
            return struct.pack("!H", len(b)) + b

        def _build_connect(mac: str) -> bytes:
            # Protocol MQIsdp v3, flags=0xC2 (clean_session + username + password), keepalive=40
            body = (
                _mqtt_str("MQIsdp")
                + bytes([3, 0xC2])
                + struct.pack("!H", 40)
                + _mqtt_str(f"{mac}_{TEST_HOME_ID}")
                + _mqtt_str(mac)
                + _mqtt_str("synthetic-test-pw")
            )
            return b"\x10" + mqtt_reset.encode_varint(len(body)) + body

        def _build_subscribe(pkt_id: int, topic: str) -> bytes:
            body = struct.pack("!H", pkt_id) + _mqtt_str(topic) + b"\x00"
            return b"\x82" + mqtt_reset.encode_varint(len(body)) + body

        result_box: dict[str, mqtt_reset.MqttResetOutcome] = {}

        def _run_srv() -> None:
            result_box.update(
                mqtt_reset.run_mqtt_reset_listener(
                    [TEST_MAC_1, TEST_MAC_2],
                    listen_host="127.0.0.1",
                    listen_port=port,
                    timeout=10.0,
                    sync_init_wait=2.0,
                    confirm_wait=2.0,
                )
            )

        srv_t = threading.Thread(target=_run_srv, daemon=True)
        srv_t.start()

        # Wait until listener socket accepts TCP connections
        client_ctx = ssl.create_default_context()
        client_ctx.check_hostname = False
        client_ctx.verify_mode = ssl.CERT_NONE

        def _dial() -> ssl.SSLSocket:
            for _ in range(50):
                try:
                    raw = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                    return client_ctx.wrap_socket(raw, server_hostname="eu.mqtt.wiz.world")
                except OSError:
                    time.sleep(0.05)
            raise AssertionError("MQTT reset listener did not start in time")

        # 1. Non-target bulb TEST_MAC_3 -> rejected with CONNACK 0x05
        with _dial() as s3:
            s3.sendall(_build_connect(TEST_MAC_3))
            connack3 = s3.recv(4)
            self.assertEqual(connack3, b"\x20\x02\x00\x05")

        # 2. Target TEST_MAC_2 reporting 1.38.0 -> skipped_fw (no reset sent)
        with _dial() as s2:
            s2.sendall(_build_connect(TEST_MAC_2))
            self.assertEqual(s2.recv(4), b"\x20\x02\x00\x00")
            s2.sendall(_build_subscribe(1, f"OP/pro/{TEST_HOME_ID}/devices/{TEST_MAC_2}"))
            self.assertEqual(s2.recv(5), b"\x90\x03\x00\x01\x00")
            sync_old = json.dumps({"method": "syncInit", "params": {"fwVersion": "1.38.0"}}).encode()
            s2.sendall(mqtt_reset.build_mqtt_publish(f"DEV/pro/{TEST_MAC_2}", sync_old))
            s2.settimeout(2.0)
            self.assertEqual(s2.recv(4096), b"")  # closed cleanly without reset

        # 3. Target TEST_MAC_1 reporting 1.39.4 -> receives reset PUBLISH and confirms
        with _dial() as s1:
            s1.sendall(_build_connect(TEST_MAC_1))
            self.assertEqual(s1.recv(4), b"\x20\x02\x00\x00")
            op_topic = f"OP/pro/{TEST_HOME_ID}/devices/{TEST_MAC_1}"
            s1.sendall(_build_subscribe(2, op_topic))
            self.assertEqual(s1.recv(5), b"\x90\x03\x00\x02\x00")
            sync_139 = json.dumps({"method": "syncInit", "params": {"fwVersion": "1.39.4"}}).encode()
            s1.sendall(mqtt_reset.build_mqtt_publish(f"DEV/pro/{TEST_MAC_1}", sync_139))
            s1.settimeout(3.0)
            pkt = s1.recv(4096)
            self.assertEqual(pkt[0], 0x30)
            rem, hdr_end = mqtt_reset.decode_varint(pkt, 1)
            assert rem is not None and hdr_end is not None
            body = pkt[hdr_end : hdr_end + rem]
            topic_rx, idx = mqtt_reset.read_utf8_field(body, 0)
            self.assertEqual(topic_rx, op_topic)
            rpc = json.loads(body[idx:].decode("utf-8"))
            self.assertEqual(rpc["method"], "reset")
            self.assertEqual(rpc["id"], 1)
            ack = json.dumps({"method": "reset", "id": 1, "result": {"success": True}}).encode()
            s1.sendall(mqtt_reset.build_mqtt_publish(f"DEV/pro/{TEST_MAC_1}", ack))

        srv_t.join(timeout=5.0)
        self.assertFalse(srv_t.is_alive())
        self.assertEqual(result_box[TEST_MAC_1].status, "reset_confirmed")
        self.assertTrue(result_box[TEST_MAC_1].ok)
        self.assertEqual(result_box[TEST_MAC_1].fw_version, "1.39.4")
        self.assertEqual(result_box[TEST_MAC_2].status, "skipped_fw")
        self.assertFalse(result_box[TEST_MAC_2].ok)
        self.assertNotIn(TEST_MAC_3, result_box)

        # 4. EOF after reset stays reset_sent (ok=False, never falsely confirmed) & DISCONNECT before reset sends nothing
        probe_s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe_s2.bind(("127.0.0.1", 0))
        port2 = probe_s2.getsockname()[1]
        probe_s2.close()

        result_box2: dict[str, mqtt_reset.MqttResetOutcome] = {}

        def _run_srv2() -> None:
            result_box2.update(
                mqtt_reset.run_mqtt_reset_listener(
                    [TEST_MAC_1, TEST_MAC_2],
                    listen_host="127.0.0.1",
                    listen_port=port2,
                    timeout=3.0,
                    sync_init_wait=1.0,
                    confirm_wait=1.0,
                )
            )

        srv_t2 = threading.Thread(target=_run_srv2, daemon=True)
        srv_t2.start()

        def _dial2() -> ssl.SSLSocket:
            for _ in range(50):
                try:
                    raw = socket.create_connection(("127.0.0.1", port2), timeout=2.0)
                    return client_ctx.wrap_socket(raw, server_hostname="eu.mqtt.wiz.world")
                except OSError:
                    time.sleep(0.05)
            raise AssertionError("MQTT reset listener 2 did not start in time")

        # TEST_MAC_1 sends syncInit + immediately closes on receiving reset (no JSON-RPC ack) -> reset_sent (ok=False)
        with _dial2() as s1:
            s1.sendall(_build_connect(TEST_MAC_1))
            self.assertEqual(s1.recv(4), b"\x20\x02\x00\x00")
            s1.sendall(_build_subscribe(1, f"OP/pro/{TEST_HOME_ID}/devices/{TEST_MAC_1}"))
            self.assertEqual(s1.recv(5), b"\x90\x03\x00\x01\x00")
            s1.sendall(
                mqtt_reset.build_mqtt_publish(
                    f"DEV/pro/{TEST_MAC_1}",
                    json.dumps({"method": "syncInit", "params": {"fwVersion": "1.39.4"}}).encode(),
                )
            )
            s1.settimeout(3.0)
            pkt = s1.recv(4096)
            self.assertEqual(pkt[0], 0x30)  # received reset, close without JSON-RPC ack

        # TEST_MAC_2 sends SUBSCRIBE + syncInit + DISCONNECT in one chunk -> must NOT send reset
        with _dial2() as s2:
            s2.sendall(_build_connect(TEST_MAC_2))
            self.assertEqual(s2.recv(4), b"\x20\x02\x00\x00")
            bundled = (
                _build_subscribe(2, f"OP/pro/{TEST_HOME_ID}/devices/{TEST_MAC_2}")
                + mqtt_reset.build_mqtt_publish(
                    f"DEV/pro/{TEST_MAC_2}",
                    json.dumps({"method": "syncInit", "params": {"fwVersion": "1.39.4"}}).encode(),
                )
                + b"\xe0\x00"  # DISCONNECT
            )
            s2.sendall(bundled)
            s2.settimeout(1.0)
            try:
                _ = s2.recv(4096)
            except OSError:
                pass

        srv_t2.join(timeout=6.0)
        self.assertFalse(srv_t2.is_alive())
        self.assertEqual(result_box2[TEST_MAC_1].status, "reset_sent")
        self.assertFalse(result_box2[TEST_MAC_1].ok)
        self.assertEqual(result_box2[TEST_MAC_2].status, "timeout")

        # 5. Delayed JSON-RPC ack (1.2s) still confirms (not cut short by _all_resolved),
        #    and `result: false` / `result: null` is marked error (never reset_confirmed)
        probe_s3 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe_s3.bind(("127.0.0.1", 0))
        port3 = probe_s3.getsockname()[1]
        probe_s3.close()
        result_box3: dict[str, mqtt_reset.MqttResetOutcome] = {}

        def _run_srv3() -> None:
            result_box3.update(
                mqtt_reset.run_mqtt_reset_listener(
                    [TEST_MAC_1, TEST_MAC_2],
                    listen_host="127.0.0.1",
                    listen_port=port3,
                    timeout=10.0,
                    sync_init_wait=2.0,
                    confirm_wait=3.0,
                )
            )

        srv_t3 = threading.Thread(target=_run_srv3, daemon=True)
        srv_t3.start()

        def _dial3() -> ssl.SSLSocket:
            for _ in range(50):
                try:
                    raw = socket.create_connection(("127.0.0.1", port3), timeout=2.0)
                    return client_ctx.wrap_socket(raw, server_hostname="eu.mqtt.wiz.world")
                except OSError:
                    time.sleep(0.05)
            raise AssertionError("MQTT reset listener 3 did not start in time")

        with _dial3() as s2:
            s2.sendall(_build_connect(TEST_MAC_2))
            self.assertEqual(s2.recv(4), b"\x20\x02\x00\x00")
            s2.sendall(_build_subscribe(1, f"OP/pro/{TEST_HOME_ID}/devices/{TEST_MAC_2}"))
            self.assertEqual(s2.recv(5), b"\x90\x03\x00\x01\x00")
            s2.sendall(
                mqtt_reset.build_mqtt_publish(
                    f"DEV/pro/{TEST_MAC_2}",
                    json.dumps({"method": "syncInit", "params": {"fwVersion": "1.39.4"}}).encode(),
                )
            )
            s2.settimeout(3.0)
            self.assertEqual(s2.recv(4096)[0], 0x30)
            s2.sendall(
                mqtt_reset.build_mqtt_publish(
                    f"DEV/pro/{TEST_MAC_2}",
                    json.dumps({"method": "reset", "id": 1, "result": False}).encode(),
                )
            )

        with _dial3() as s1:
            s1.sendall(_build_connect(TEST_MAC_1))
            self.assertEqual(s1.recv(4), b"\x20\x02\x00\x00")
            s1.sendall(_build_subscribe(2, f"OP/pro/{TEST_HOME_ID}/devices/{TEST_MAC_1}"))
            self.assertEqual(s1.recv(5), b"\x90\x03\x00\x02\x00")
            s1.sendall(
                mqtt_reset.build_mqtt_publish(
                    f"DEV/pro/{TEST_MAC_1}",
                    json.dumps({"method": "syncInit", "params": {"fwVersion": "1.39.4"}}).encode(),
                )
            )
            s1.settimeout(3.0)
            self.assertEqual(s1.recv(4096)[0], 0x30)
            time.sleep(1.2)  # exceeds 0.5s accept poll; listener must wait out confirm_wait
            s1.sendall(
                mqtt_reset.build_mqtt_publish(
                    f"DEV/pro/{TEST_MAC_1}",
                    json.dumps({"method": "reset", "id": 1, "result": {"success": True}}).encode(),
                )
            )

        srv_t3.join(timeout=6.0)
        self.assertFalse(srv_t3.is_alive())
        self.assertEqual(result_box3[TEST_MAC_1].status, "reset_confirmed")
        self.assertTrue(result_box3[TEST_MAC_1].ok)
        self.assertEqual(result_box3[TEST_MAC_2].status, "error")
        self.assertFalse(result_box3[TEST_MAC_2].ok)

    def test_lan_complete_fallback_and_redacted_same_subnet_restore(self) -> None:
        # 1. complete_provision_over_lan rejects global and SoftAP IPs
        with self.assertRaises(ValueError):
            softap.complete_provision_over_lan("8.8.8.8", TEST_MAC_1)
        with self.assertRaises(ValueError):
            softap.complete_provision_over_lan("192.168.56.1", TEST_MAC_1)

        # 2. MAC mismatch raises WizIdentityError and never sends POST /complete
        sent_methods: list[tuple[str, str]] = []

        def fake_http_mismatch(host: str, port: int, method: str, path: str, **kw: object) -> dict:
            sent_methods.append((method, path))
            return {"mac": TEST_MAC_2, "fw": "1.39.4", "status": 5}

        with mock.patch.object(softap, "_wiz_http_request", side_effect=fake_http_mismatch):
            with self.assertRaises(errors.WizIdentityError):
                softap.complete_provision_over_lan(TEST_IP_1, TEST_MAC_1)
        self.assertEqual(sent_methods, [("GET", "/device")])

        # 3. Matching MAC + status==5 sends POST /complete and returns True
        sent_ok: list[tuple[str, str]] = []

        def fake_http_ok(host: str, port: int, method: str, path: str, **kw: object) -> dict:
            sent_ok.append((method, path))
            if method == "GET":
                return {"mac": TEST_MAC_1, "fw": "1.39.4", "status": 5}
            return {}

        with mock.patch.object(softap, "_wiz_http_request", side_effect=fake_http_ok):
            self.assertTrue(softap.complete_provision_over_lan(TEST_IP_1, TEST_MAC_1))
        self.assertEqual(sent_ok, [("GET", "/device"), ("POST", "/complete")])

        # 4. _finalize_provisioned_targets upgrades COMMIT_UNCONFIRMED -> PROVISIONED via LAN /complete
        t1 = backup.ProvisionTarget(TEST_MAC_1, TEST_HOME_ID, "eu", TEST_IP_1, Path("b1.json"))
        out1 = softap.ProvisionOutcome(
            TEST_MAC_1, softap.ProvisionStatus.COMMIT_UNCONFIRMED, ip=TEST_IP_1, error="unconfirmed"
        )
        with (
            mock.patch.object(cli, "complete_provision_over_lan", return_value=True) as mock_lan_c,
            mock.patch.object(
                cli,
                "discover_bulb_by_mac",
                return_value=(
                    TEST_IP_1,
                    {"mac": TEST_MAC_1, "fwVersion": "1.39.4", "homeId": TEST_HOME_ID, "rgn": "eu"},
                ),
            ),
            mock.patch("time.sleep"),
        ):
            rc = cli._finalize_provisioned_targets(
                {TEST_MAC_1: t1},
                {TEST_MAC_1: out1},
                cidr="192.0.2.0/24",
                broadcast=None,
                verify_seconds=0,
            )
        self.assertEqual(rc, 0)
        mock_lan_c.assert_called_once_with(TEST_IP_1, TEST_MAC_1)

        # 5. Redacted SSID restore after fallback: same /24 passes, different /24 still rejected
        ctrl_same = wifi.MacOSWifiController(interface="en0", return_target="HomeNet")
        ctrl_same._initial_lan_ip = "192.0.2.42"
        ctrl_same._explicit_restore_succeeded = False
        with mock.patch.object(ctrl_same, "get_current_ssid", return_value=None):
            ctrl_same._verify_restored_association("192.0.2.99")  # same /24 -> OK
            with self.assertRaises(errors.WizWifiError):
                ctrl_same._verify_restored_association("198.51.100.10")  # different /24 -> rejected

    def test_lan_complete_retries_transient_errors_and_wave_batching(self) -> None:
        # 1. complete_provision_over_lan retries transient transport/timeout errors after Wi-Fi restore
        calls: list[tuple[str, str]] = []
        state = {"get_n": 0}

        def fake_flaky_http(host: str, port: int, method: str, path: str, **kw: object) -> dict:
            calls.append((method, path))
            if method == "GET":
                state["get_n"] += 1
                if state["get_n"] < 3:
                    raise errors.WizTransportError("no route yet")
                return {"mac": TEST_MAC_1, "fw": "1.39.4", "status": 5}
            return {}

        with (
            mock.patch.object(softap, "_wiz_http_request", side_effect=fake_flaky_http),
            mock.patch("time.sleep"),
        ):
            self.assertTrue(
                softap.complete_provision_over_lan(TEST_IP_1, TEST_MAC_1, attempts=4, retry_delay=0.01)
            )
        self.assertEqual(
            calls, [("GET", "/device"), ("GET", "/device"), ("GET", "/device"), ("POST", "/complete")]
        )

        # 2. Low-level run_mqtt_reset_listener still refuses > max_batch simultaneous MACs
        nine_macs = [f"444f8e0000{i:02d}" for i in range(1, 10)]
        with self.assertRaises(ValueError) as cm:
            mqtt_reset.run_mqtt_reset_listener(nine_macs[:5], timeout=1.0)
        self.assertIn("wave limit: 4", str(cm.exception))
        self.assertEqual(cli.main(["mqtt-reset", "--mac", TEST_MAC_1, "--batch-size", "0"]), 1)

        # 3. 9 backups with `fix --backup-dir ... --mqtt-reset` automatically run in 3 waves [4, 4, 1],
        #    NEVER resetting Wave N+1 until Wave N is provisioned & confirmed on LAN, then verifying all 9 once.
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td)
            for i, mac in enumerate(nine_macs, start=1):
                ip = f"192.0.2.{40 + i}"
                payload = {
                    "schemaVersion": backup.BACKUP_SCHEMA_VERSION,
                    "saved_at": "2026-01-01T00:00:00Z",
                    "ip": ip,
                    "mac": mac,
                    "getSystemConfig": {"mac": mac, "fwVersion": "1.39.4", "homeId": TEST_HOME_ID, "rgn": "eu"},
                    "getUserConfig": {},
                }
                backup.write_backup_atomic(bdir, mac, payload)

            events: list[tuple[str, list[str]]] = []

            def fake_mqtt_wave(macs: list[str], **kw: object) -> dict[str, mqtt_reset.MqttResetOutcome]:
                events.append(("reset", list(macs)))
                return {
                    m: mqtt_reset.MqttResetOutcome(mac=m, status="reset_sent", fw_version="1.39.4")
                    for m in macs
                }

            def fake_softap_wave(**kw: object) -> softap.SweepResult:
                tlist = kw["targets"]
                macs = [t.mac for t in tlist]
                events.append(("provision", macs))
                return softap.SweepResult(
                    outcomes={
                        t.mac: softap.ProvisionOutcome(t.mac, softap.ProvisionStatus.PROVISIONED, ip=t.ip)
                        for t in tlist
                    }
                )

            def fake_discover(mac: str, **kw: object) -> tuple[str, dict[str, object]]:
                events.append(("lan_confirm", [mac]))
                idx = nine_macs.index(mac) + 1
                return f"192.0.2.{40 + idx}", {
                    "mac": mac,
                    "fwVersion": "1.39.4",
                    "homeId": TEST_HOME_ID,
                    "rgn": "eu",
                }

            def fake_verify(vlist: list[verify.VerifyTarget], **kw: object) -> dict[str, verify.VerifyResult]:
                events.append(("verify", [v.mac for v in vlist]))
                return {
                    v.mac: verify.VerifyResult(
                        mac=v.mac, ip=v.ip, passed=True, ok_count=3, total_misses=0, max_rtt_ms=5.0
                    )
                    for v in vlist
                }

            fake_wifi = _FakeWifi()
            with (
                mock.patch.object(cli, "create_wifi_controller", return_value=fake_wifi),
                mock.patch.object(cli, "check_softap_address_conflict", return_value=None),
                mock.patch.object(cli, "run_mqtt_reset_listener", side_effect=fake_mqtt_wave),
                mock.patch.object(cli, "run_auto_softap_provisioning", side_effect=fake_softap_wave),
                mock.patch.object(cli, "discover_bulb_by_mac", side_effect=fake_discover),
                mock.patch.object(cli, "verify_targets", side_effect=fake_verify),
            ):
                rc = cli.main(
                    [
                        "fix",
                        "--no-env",
                        "--backup-dir",
                        str(bdir),
                        "--mqtt-reset",
                        "--ssid",
                        "IoT-24",
                        "--open-network",
                        "--ack-open-ap",
                        "--verify-seconds",
                        "180",
                    ]
                )
            self.assertEqual(rc, 0)

            # Verify strict wave ordering: wave 1 (4) fully reset->provision->lan_confirm before wave 2 (4), then wave 3 (1), then 1 shared verify of all 9
            reset_waves = [macs for kind, macs in events if kind == "reset"]
            prov_waves = [macs for kind, macs in events if kind == "provision"]
            verify_calls = [macs for kind, macs in events if kind == "verify"]
            self.assertEqual([len(w) for w in reset_waves], [4, 4, 1])
            self.assertEqual([len(w) for w in prov_waves], [4, 4, 1])
            self.assertEqual(len(verify_calls), 1)
            self.assertEqual(len(verify_calls[0]), 9)

            # Wave 2 reset must happen strictly AFTER all 4 Wave 1 lan_confirm events
            w2_reset_idx = next(i for i, (k, m) in enumerate(events) if k == "reset" and len(m) == 4 and i > 0)
            w1_macs = set(reset_waves[0])
            w1_confirms = [i for i, (k, m) in enumerate(events) if k == "lan_confirm" and m[0] in w1_macs]
            self.assertEqual(len(w1_confirms), 4)
            self.assertLess(max(w1_confirms), w2_reset_idx)

            # 4. Fail-safe stop: if a bulb in Wave 1 fails SoftAP, Waves 2 and 3 are NEVER reset
            fail_events: list[tuple[str, list[str]]] = []

            def fake_mqtt_wave_fail(macs: list[str], **kw: object) -> dict[str, mqtt_reset.MqttResetOutcome]:
                fail_events.append(("reset", list(macs)))
                return {
                    m: mqtt_reset.MqttResetOutcome(mac=m, status="reset_sent", fw_version="1.39.4")
                    for m in macs
                }

            def fake_softap_wave_fail(**kw: object) -> softap.SweepResult:
                tlist = kw["targets"]
                fail_events.append(("provision", [t.mac for t in tlist]))
                outs = {}
                for idx, t in enumerate(tlist):
                    if idx == 3:
                        outs[t.mac] = softap.ProvisionOutcome(
                            t.mac, softap.ProvisionStatus.NOT_FOUND, ip=t.ip, error="out of range"
                        )
                    else:
                        outs[t.mac] = softap.ProvisionOutcome(t.mac, softap.ProvisionStatus.PROVISIONED, ip=t.ip)
                return softap.SweepResult(outcomes=outs)

            with (
                mock.patch.object(cli, "create_wifi_controller", return_value=fake_wifi),
                mock.patch.object(cli, "check_softap_address_conflict", return_value=None),
                mock.patch.object(cli, "run_mqtt_reset_listener", side_effect=fake_mqtt_wave_fail),
                mock.patch.object(cli, "run_auto_softap_provisioning", side_effect=fake_softap_wave_fail),
                mock.patch.object(cli, "discover_bulb_by_mac", side_effect=fake_discover),
                mock.patch.object(cli, "verify_targets", side_effect=fake_verify),
            ):
                rc_fail = cli.main(
                    [
                        "fix",
                        "--no-env",
                        "--backup-dir",
                        str(bdir),
                        "--mqtt-reset",
                        "--ssid",
                        "IoT-24",
                        "--open-network",
                        "--ack-open-ap",
                        "--verify-seconds",
                        "180",
                    ]
                )
            self.assertEqual(rc_fail, 1)
            self.assertEqual(len([e for e in fail_events if e[0] == "reset"]), 1)

            # 5. Non-interactive without --mqtt-reset refuses 9 targets (> batch_size 4) unless --batch-size 9
            import io
            err_buf = io.StringIO()
            with (
                mock.patch.object(cli, "create_wifi_controller", return_value=fake_wifi),
                mock.patch.object(cli, "check_softap_address_conflict", return_value=None),
                mock.patch.object(sys.stdin, "isatty", return_value=False),
                mock.patch("sys.stderr", err_buf),
            ):
                rc_ni = cli.main(
                    [
                        "fix",
                        "--no-env",
                        "--backup-dir",
                        str(bdir),
                        "--ssid",
                        "IoT-24",
                        "--open-network",
                        "--ack-open-ap",
                    ]
                )
            self.assertEqual(rc_ni, 1)
            self.assertIn("--mqtt-reset", err_buf.getvalue())

            # 6. Interactive standalone mqtt-reset with 5 MACs resets in 2 waves [4, 1], pausing in between
            mqtt_wave_calls: list[list[str]] = []

            def fake_standalone_mqtt(macs: list[str], **kw: object) -> dict[str, mqtt_reset.MqttResetOutcome]:
                mqtt_wave_calls.append(list(macs))
                return {
                    m: mqtt_reset.MqttResetOutcome(mac=m, status="reset_confirmed", fw_version="1.39.4")
                    for m in macs
                }

            argv_m = ["mqtt-reset"]
            for m in nine_macs[:5]:
                argv_m.extend(["--mac", m])
            with (
                mock.patch.object(sys.stdin, "isatty", return_value=True),
                mock.patch("builtins.input", return_value="") as mock_inp,
                mock.patch.object(cli, "run_mqtt_reset_listener", side_effect=fake_standalone_mqtt),
            ):
                rc_m = cli.main(argv_m)
            self.assertEqual(rc_m, 0)
            self.assertEqual([len(w) for w in mqtt_wave_calls], [4, 1])
            self.assertEqual(mock_inp.call_count, 1)


if __name__ == "__main__":
    unittest.main()
