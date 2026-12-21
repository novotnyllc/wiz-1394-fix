#!/usr/bin/env python3
"""
Unit tests for wiz_fix_1394.py.
Uses only Python stdlib + synthetic RFC 5737 IPs / placeholder IDs / WiZ OUI test MACs.
"""

import base64
import hashlib
import http.client
import json
import os
import socket
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import wiz_fix_1394 as mod

# Synthetic fixtures (RFC 5737 TEST-NET-1 + WiZ vendor OUI 44:4f:8e with synthetic suffix)
TEST_IP = "192.0.2.41"
TEST_NEW_IP = "192.0.2.99"
TEST_MAC = "444f8e000001"
OTHER_MAC = "444f8e000002"
TEST_HOME_ID = 123456
TEST_ROOM_ID = 654321


def _aes256_cbc_decrypt_with_cryptography(key: bytes, iv: bytes, ct: bytes) -> bytes:
    from cryptography.hazmat.primitives import padding as sym_padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = dec.update(ct) + dec.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


class TestCryptoAndPayload(unittest.TestCase):
    def test_embedded_pem_checksum(self):
        mod.verify_pem_integrity()
        self.assertEqual(len(mod.DST_ROOT_CA_X3_PEM), 1647)

    def test_nist_fips197_aes256_kat(self):
        key = bytes.fromhex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        )
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
        rks = mod._aes256_expand_key(key)
        self.assertEqual(mod._aes256_encrypt_block(pt, rks), expected)

    def test_all_1152_pem_offsets_valid_and_out_of_bounds_rejected(self):
        pem_lines = mod.DST_ROOT_CA_X3_PEM.split("\n")
        for line_idx in range(1, 25):
            for col_off in range(0, 48):
                expected = hashlib.md5(
                    pem_lines[line_idx][col_off : col_off + 16].encode("ascii")
                ).hexdigest().encode("ascii")
                self.assertEqual(mod.derive_softap_aes_key(line_idx, col_off), expected)

        for bad in ((0, 0), (25, 0), (1, -1), (1, 48), (True, 0)):
            with self.assertRaises(ValueError):
                mod.derive_softap_aes_key(*bad)

    def test_payload_boundary_lengths_and_independent_decrypt(self):
        # Independent check using `cryptography` if present; skip decrypt assertion only if absent
        has_crypto = False
        try:
            import cryptography  # noqa: F401
            has_crypto = True
        except ImportError:
            pass

        pem_lines = mod.DST_ROOT_CA_X3_PEM.split("\n")
        expected_key = hashlib.md5(pem_lines[5][12:28].encode("ascii")).hexdigest().encode("ascii")

        for ssid, pwd, open_net in (
            ("A", "", True),
            ("IoT-2.4G", "12345678", False),
            ("S" * 15, "P" * 15, False),
            ("S" * 16, "P" * 16, False),
            ("S" * 32, "P" * 63, False),
            ("éclair-IoT", "Passphrase-With-UTF8-é", False),
        ):
            payload = mod.build_softap_pairing_payload(
                ssid=ssid,
                password=pwd,
                home_id=TEST_HOME_ID,
                env="pro",
                reg="eu",
                open_network=open_net,
                offsets=(5, 12),
                iv=b"\x01" * 16,
            )
            self.assertEqual(payload["offsets"], [5, 12])
            self.assertEqual(payload["pwd"], "")
            self.assertEqual(payload["hid"], TEST_HOME_ID)
            self.assertEqual(payload["off_comm"], False)

            decoded_iv = base64.b64decode(payload["iv"])
            self.assertEqual(decoded_iv, b"\x01" * 16)
            if has_crypto:
                dec_ssid = _aes256_cbc_decrypt_with_cryptography(
                    expected_key, decoded_iv, base64.b64decode(payload["enc_ssid"])
                )
                dec_pwd = _aes256_cbc_decrypt_with_cryptography(
                    expected_key, decoded_iv, base64.b64decode(payload["enc_pwd"])
                )
                self.assertEqual(dec_ssid, ssid.encode("utf-8"))
                self.assertEqual(dec_pwd, pwd.encode("utf-8"))

    def test_input_validation_rules(self):
        # Empty password requires --open-network
        with self.assertRaises(ValueError):
            mod.validate_provisioning_inputs("MySSID", "", TEST_HOME_ID, "pro", "eu", open_network=False)
        # Non-empty password rejects --open-network
        with self.assertRaises(ValueError):
            mod.validate_provisioning_inputs("MySSID", "12345678", TEST_HOME_ID, "pro", "eu", open_network=True)
        # WPA passphrase < 8 or > 63 rejected
        with self.assertRaises(ValueError):
            mod.validate_provisioning_inputs("MySSID", "short77", TEST_HOME_ID, "pro", "eu")
        with self.assertRaises(ValueError):
            mod.validate_provisioning_inputs("MySSID", "a" * 64, TEST_HOME_ID, "pro", "eu")
        # NUL bytes rejected
        with self.assertRaises(ValueError):
            mod.validate_provisioning_inputs("My\x00SSID", "12345678", TEST_HOME_ID, "pro", "eu")
        with self.assertRaises(ValueError):
            mod.validate_provisioning_inputs("MySSID", "1234\x005678", TEST_HOME_ID, "pro", "eu")
        # SSID > 32 UTF-8 bytes rejected (multi-byte UTF-8)
        with self.assertRaises(ValueError):
            mod.validate_provisioning_inputs("é" * 17, "12345678", TEST_HOME_ID, "pro", "eu")
        # homeId bounds (signed 32-bit, no bool)
        for bad_hid in (0, -1, True, 0x80000000, "123456"):
            with self.assertRaises(ValueError):
                mod.validate_provisioning_inputs("MySSID", "12345678", bad_hid, "pro", "eu")
        # Region max 3 ASCII letters (firmware persists 3 bytes)
        for bad_reg in ("", "euro", "eu1", "12"):
            with self.assertRaises(ValueError):
                mod.validate_provisioning_inputs("MySSID", "12345678", TEST_HOME_ID, "pro", bad_reg)
        # Env must be 1..3 ASCII alnum
        for bad_env in ("", "prod", "p-1"):
            with self.assertRaises(ValueError):
                mod.validate_provisioning_inputs("MySSID", "12345678", TEST_HOME_ID, bad_env, "eu")


class TestPasswordFileReader(unittest.TestCase):
    def test_password_file_valid_bom_and_multiline(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "pw.txt"
            p.write_text("MyPassphrase123\n", encoding="utf-8")
            self.assertEqual(mod.read_wifi_password("SSID", password_file=str(p)), "MyPassphrase123")

            # Reject BOM
            p_bom = Path(td) / "bom.txt"
            p_bom.write_bytes(b"\xef\xbb\xbfMyPassphrase123\n")
            with self.assertRaises(ValueError):
                mod.read_wifi_password("SSID", password_file=str(p_bom))

            # Reject multi-line file
            p_multi = Path(td) / "multi.txt"
            p_multi.write_text("line1\nline2\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                mod.read_wifi_password("SSID", password_file=str(p_multi))

            # Reject symlink
            p_link = Path(td) / "link.txt"
            p_link.symlink_to(p)
            with self.assertRaises(ValueError):
                mod.read_wifi_password("SSID", password_file=str(p_link))


class TestUdpSafetyAndErrors(unittest.TestCase):
    def test_forbidden_methods_blocked_before_socket_creation(self):
        with mock.patch.object(mod.socket, "socket") as mock_sock:
            for method in ("getTelemetry", "setModelConfig", "reset", "setUserConfig", "setSystemConfig"):
                with self.assertRaises(RuntimeError):
                    mod.wiz_udp_get(TEST_IP, method)
            mock_sock.assert_not_called()

    def test_transport_error_not_collapsed_into_timeout(self):
        with mock.patch.object(mod.socket, "socket") as mock_sock:
            mock_sock.return_value.sendto.side_effect = OSError("Network is unreachable")
            with self.assertRaises(mod.WizTransportError):
                mod.wiz_udp_get(TEST_IP, "getSystemConfig")

    def test_rpc_error_raises_rejected(self):
        with mock.patch.object(mod.socket, "socket") as mock_sock:
            mock_sock.return_value.recvfrom.return_value = (
                json.dumps({"method": "getSystemConfig", "error": {"code": -32600}}).encode(),
                (TEST_IP, mod.WIZ_UDP_PORT),
            )
            with self.assertRaises(mod.WizRpcRejectedError):
                mod.wiz_udp_get(TEST_IP, "getSystemConfig")

    def test_stray_packet_ignored_and_null_result_handled(self):
        with mock.patch.object(mod.socket, "socket") as mock_sock:
            mock_sock.return_value.recvfrom.side_effect = [
                (b'{"method":"getSystemConfig","result":null}', (TEST_IP, mod.WIZ_UDP_PORT)),
                (b'{"method":"getSystemConfig","result":{"mac":"444f8e000001"}}', ("192.0.2.9", mod.WIZ_UDP_PORT)),
                (b'{"method":"getSystemConfig","result":{"mac":"444f8e000001","homeId":123456}}', (TEST_IP, mod.WIZ_UDP_PORT)),
            ]
            res = mod.wiz_udp_get(TEST_IP, "getSystemConfig", timeout=2.0, retries=1)
            self.assertEqual(res["mac"], TEST_MAC)

    def test_wait_online_does_not_swallow_transport_error(self):
        with mock.patch.object(mod, "wiz_udp_get", side_effect=mod.WizTransportError("no route")):
            with self.assertRaises(mod.WizTransportError):
                mod.wait_for_bulb_online(TEST_IP, TEST_MAC, max_wait=10.0)


class TestBackupAndResumeValidation(unittest.TestCase):
    def test_backup_refuses_incomplete_required_getter_and_validates_schema(self):
        sys_cfg = {"mac": TEST_MAC, "homeId": TEST_HOME_ID, "roomId": TEST_ROOM_ID, "rgn": "eu", "fwVersion": "1.39.4"}
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(mod, "wiz_udp_get", side_effect=mod.WizTimeoutError("timeout")):
                with self.assertRaises(RuntimeError):
                    mod.backup_bulb_config(TEST_IP, sys_cfg, Path(td))

            # Succeeds when getUserConfig succeeds even if optional getters fail
            def fake_get(ip, method, **kwargs):
                if method == "getUserConfig":
                    return {"fadeIn": 500, "fadeOut": 1000}
                raise mod.WizTimeoutError("optional timeout")

            with mock.patch.object(mod, "wiz_udp_get", side_effect=fake_get):
                path, _ = mod.backup_bulb_config(TEST_IP, sys_cfg, Path(td))
                self.assertTrue(path.exists())
                if os.name == "posix":
                    mode = stat.S_IMODE(path.stat().st_mode)
                    self.assertEqual(mode, 0o600)
                loaded = mod.load_and_validate_backup(path, expected_mac=TEST_MAC)
                self.assertEqual(loaded["mac"], TEST_MAC)

                # Reject wrong --mac on load
                with self.assertRaises(mod.WizIdentityError):
                    mod.load_and_validate_backup(path, expected_mac=OTHER_MAC)

    def test_backup_rejects_mismatched_internal_mac(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.json"
            p.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "ip": TEST_IP,
                        "mac": TEST_MAC,
                        "getSystemConfig": {"mac": OTHER_MAC, "homeId": TEST_HOME_ID, "rgn": "eu"},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(mod.WizIdentityError):
                mod.load_and_validate_backup(p)


class TestSoftAPWorkflow(unittest.TestCase):
    def test_http_redirects_rejected(self):
        fake_resp = mock.MagicMock()
        fake_resp.status = 302
        fake_resp.read.return_value = b""
        with mock.patch.object(mod.http.client, "HTTPConnection") as mock_conn:
            mock_conn.return_value.getresponse.return_value = fake_resp
            with self.assertRaises(mod.WizHttpStatusError) as ctx:
                mod.softap_http_request("POST", "/pairing", body={"x": 1}, expect_json=False)
            self.assertEqual(ctx.exception.status, 302)

    def test_softap_aborts_if_mac_changes_during_polling_before_complete(self):
        calls = []

        def fake_http(method, path, body=None, timeout=5.0, expect_json=True):
            calls.append((method, path))
            if method == "GET" and path == "/device" and len(calls) == 1:
                return 200, {"mac": TEST_MAC, "fw": "1.39.4", "status": 0}
            if method == "POST" and path == "/pairing":
                return 200, {}
            if method == "GET" and path == "/device":
                return 200, {"mac": OTHER_MAC, "fw": "1.39.4", "status": 5, "ip": TEST_NEW_IP}
            raise AssertionError(f"Unexpected call {method} {path}")

        with (
            mock.patch.object(mod, "check_softap_address_conflict", return_value=None),
            mock.patch.object(mod, "softap_http_request", side_effect=fake_http),
            mock.patch("time.sleep"),
        ):
            with self.assertRaises(mod.WizIdentityError):
                mod.run_softap_provisioning(
                    TEST_MAC, "MyIoT", "ValidPass123", TEST_HOME_ID, "pro", "eu"
                )
        self.assertNotIn(("POST", "/complete"), calls)

    def test_softap_complete_remote_disconnect_handled_and_returns_reported_ip(self):
        calls = []

        def fake_http(method, path, body=None, timeout=5.0, expect_json=True):
            calls.append((method, path))
            if method == "GET" and path == "/device" and len(calls) == 1:
                return 200, {"mac": TEST_MAC, "fw": "1.39.4", "status": 0}
            if method == "POST" and path == "/pairing":
                return 200, {}
            if method == "GET" and path == "/device":
                return 200, {"mac": TEST_MAC, "fw": "1.39.4", "status": 5, "ip": TEST_NEW_IP}
            if method == "POST" and path == "/complete":
                raise http.client.RemoteDisconnected("SoftAP exited")
            raise AssertionError(f"Unexpected call {method} {path}")

        with (
            mock.patch.object(mod, "check_softap_address_conflict", return_value=None),
            mock.patch.object(mod, "softap_http_request", side_effect=fake_http),
            mock.patch("time.sleep"),
        ):
            got_ip = mod.run_softap_provisioning(
                TEST_MAC, "MyIoT", "ValidPass123", TEST_HOME_ID, "pro", "eu"
            )
        self.assertEqual(got_ip, TEST_NEW_IP)
        self.assertIn(("POST", "/complete"), calls)

    def test_softap_requires_persistent_failure_status(self):
        # Single stale status=3 followed by status=5 should succeed
        seq = iter(
            [
                (200, {"mac": TEST_MAC, "fw": "1.39.4", "status": 3}),
                (200, {}),  # /pairing
                (200, {"mac": TEST_MAC, "fw": "1.39.4", "status": 3}),  # stale 1
                (200, {"mac": TEST_MAC, "fw": "1.39.4", "status": 5, "ip": TEST_NEW_IP}),
                (200, {}),  # /complete
            ]
        )
        with (
            mock.patch.object(mod, "check_softap_address_conflict", return_value=None),
            mock.patch.object(mod, "softap_http_request", side_effect=lambda *a, **kw: next(seq)),
            mock.patch("time.sleep"),
        ):
            got_ip = mod.run_softap_provisioning(
                TEST_MAC, "MyIoT", "ValidPass123", TEST_HOME_ID, "pro", "eu"
            )
        self.assertEqual(got_ip, TEST_NEW_IP)


class TestDiscoveryAndVerification(unittest.TestCase):
    def test_discover_handles_broadcast_oserror_and_finds_unicast(self):
        cfg = {"mac": TEST_MAC, "homeId": TEST_HOME_ID, "rgn": "eu", "fwVersion": "1.39.4"}
        with mock.patch.object(mod, "wiz_udp_get", return_value=cfg):
            ip, got = mod.discover_bulb_by_mac(TEST_MAC, [TEST_NEW_IP], broadcast_addr="192.0.2.255", timeout=5.0)
            self.assertEqual(ip, TEST_NEW_IP)
            self.assertEqual(got["mac"], TEST_MAC)

    def test_verify_tolerates_single_miss_and_fails_on_two_consecutive(self):
        ok_cfg = {"mac": TEST_MAC, "homeId": TEST_HOME_ID, "rgn": "eu", "fwVersion": "1.39.4"}
        # Single transient miss passes
        side_effects = [ok_cfg, mod.WizTimeoutError("blip"), ok_cfg, ok_cfg]
        t = [0.0]

        def fake_mono():
            return t[0]

        def fake_sleep(dt):
            t[0] += dt

        with (
            mock.patch.object(mod, "wiz_udp_get", side_effect=side_effects),
            mock.patch.object(mod.time, "monotonic", side_effect=fake_mono),
            mock.patch.object(mod.time, "sleep", side_effect=fake_sleep),
        ):
            self.assertTrue(
                mod.verify_stability(TEST_IP, TEST_MAC, TEST_HOME_ID, "eu", duration=20, interval=10)
            )

        # Two consecutive misses fail
        t[0] = 0.0
        with (
            mock.patch.object(
                mod,
                "wiz_udp_get",
                side_effect=[ok_cfg, mod.WizTimeoutError("m1"), mod.WizTimeoutError("m2")],
            ),
            mock.patch.object(mod.time, "monotonic", side_effect=fake_mono),
            mock.patch.object(mod.time, "sleep", side_effect=fake_sleep),
        ):
            self.assertFalse(
                mod.verify_stability(TEST_IP, TEST_MAC, TEST_HOME_ID, "eu", duration=30, interval=10)
            )

    def test_firmware_check_rejects_1380_without_override(self):
        with self.assertRaises(mod.WizIdentityError):
            mod.check_firmware_affected({"fwVersion": "1.38.0"}, allow_other_fw=False)
        mod.check_firmware_affected({"fwVersion": "1.39.4"}, allow_other_fw=False)


if __name__ == "__main__":
    unittest.main()
