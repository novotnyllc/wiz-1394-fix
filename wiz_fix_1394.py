#!/usr/bin/env python3
"""
wiz_fix_1394.py — Local backup, SoftAP re-provisioning, and stability verifier
for the WiZ 1.39.x IP_EVENT_GOT_IP6 65-minute drop loop.

Why this exists:
  In WiZ firmware 1.39.x, the Wi-Fi event callback (sub_420E0A16) treats any
  event other than IP_EVENT_STA_GOT_IP (12) as a disconnect — including
  IP_EVENT_GOT_IP6 (13), which ESP-IDF fires ~1s after DHCP completes. On
  bulbs with legacy BLE-Mesh NVS flag pairInfo[1] == 1, this triggers a
  6-tick countdown, kills MQTT, launches continuous BLE-Mesh scanning on the
  single-antenna ESP32-C3 (starving 2.4 GHz Wi-Fi RX), drops off the AP, and
  sleeps 60 minutes in an infinite loop.

  Re-provisioning via Wi-Fi/SoftAP calls sub_420D1D8A -> sub_420C1262, which
  clears NVS pairInfo back to [0, 0] and permanently disables the buggy path.

Important transport constraints verified in 1.39.4 firmware:
  - reset (0x420DB3B2, flags 0x404), setUserConfig (flags 0x004), and the
    room/group setSystemConfig handler (flags 0x004) are MQTT-only on paired
    bulbs and are rejected over ordinary LAN UDP 38899 (-32600 Invalid Request).
  - Put ONLY the target bulb into pairing mode either by deleting that single
    bulb in the WiZ app / WiZ Pro Dashboard (sends MQTT reset without flipping
    a multi-light wall switch) or via 3-5x power cycles for standalone lamps.
  - This tool never sends getTelemetry (broken in 1.39.4) or setModelConfig.
  - WiZ SoftAP (WiZConfig_XXXX at 192.168.56.1) is an open wireless network
    using public-cert obfuscation (not authenticated confidentiality). Use an
    isolated IoT SSID with replaceable credentials whenever possible.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import http.client
import ipaddress
import json
import math
import os
import secrets
import socket
import stat
import sys
import time
from pathlib import Path
from typing import Any

WIZ_UDP_PORT = 38899
SOFTAP_HOST = "192.168.56.1"
SOFTAP_PORT = 80
MAX_HTTP_BODY_BYTES = 65536
MAX_BACKUP_BYTES = 131072
MAX_UDP_BYTES = 65535
MAX_SSID_BYTES = 32
MAX_WPA_PASSPHRASE_BYTES = 63
MIN_WPA_PASSPHRASE_BYTES = 8
MAX_HOME_ID = 0x7FFFFFFF  # cJSON valueint is signed 32-bit
BACKUP_SCHEMA_VERSION = 1

# Public Let's Encrypt DST Root CA X3 PEM certificate embedded in WiZ firmware
# (sub_420C2450) for local SoftAP Wi-Fi credential obfuscation.
DST_ROOT_CA_X3_PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIEkjCCA3qgAwIBAgIQCgFBQgAAAVOFc2oLheynCDANBgkqhkiG9w0BAQsFADA/\n"
    "MSQwIgYDVQQKExtEaWdpdGFsIFNpZ25hdHVyZSBUcnVzdCBDby4xFzAVBgNVBAMT\n"
    "DkRTVCBSb290IENBIFgzMB4XDTE2MDMxNzE2NDA0NloXDTIxMDMxNzE2NDA0Nlow\n"
    "SjELMAkGA1UEBhMCVVMxFjAUBgNVBAoTDUxldCdzIEVuY3J5cHQxIzAhBgNVBAMT\n"
    "GkxldCdzIEVuY3J5cHQgQXV0aG9yaXR5IFgzMIIBIjANBgkqhkiG9w0BAQEFAAOC\n"
    "AQ8AMIIBCgKCAQEAnNMM8FrlLke3cl03g7NoYzDq1zUmGSXhvb418XCSL7e4S0EF\n"
    "q6meNQhY7LEqxGiHC6PjdeTm86dicbp5gWAf15Gan/PQeGdxyGkOlZHP/uaZ6WA8\n"
    "SMx+yk13EiSdRxta67nsHjcAHJyse6cF6s5K671B5TaYucv9bTyWaN8jKkKQDIZ0\n"
    "Z8h/pZq4UmEUEz9l6YKHy9v6Dlb2honzhT+Xhq+w3Brvaw2VFn3EK6BlspkENnWA\n"
    "a6xK8xuQSXgvopZPKiAlKQTGdMDQMc2PMTiVFrqoM7hD8bEfwzB/onkxEz0tNvjj\n"
    "/PIzark5McWvxI0NHWQWM6r6hCm21AvA2H3DkwIDAQABo4IBfTCCAXkwEgYDVR0T\n"
    "AQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAYYwfwYIKwYBBQUHAQEEczBxMDIG\n"
    "CCsGAQUFBzABhiZodHRwOi8vaXNyZy50cnVzdGlkLm9jc3AuaWRlbnRydXN0LmNv\n"
    "bTA7BggrBgEFBQcwAoYvaHR0cDovL2FwcHMuaWRlbnRydXN0LmNvbS9yb290cy9k\n"
    "c3Ryb290Y2F4My5wN2MwHwYDVR0jBBgwFoAUxKexpHsscfrb4UuQdf/EFWCFiRAw\n"
    "VAYDVR0gBE0wSzAIBgZngQwBAgEwPwYLKwYBBAGC3xMBAQEwMDAuBggrBgEFBQcC\n"
    "ARYiaHR0cDovL2Nwcy5yb290LXgxLmxldHNlbmNyeXB0Lm9yZzA8BgNVHR8ENTAz\n"
    "MDGgL6AthitodHRwOi8vY3JsLmlkZW50cnVzdC5jb20vRFNUUk9PVENBWDNDUkwu\n"
    "Y3JsMB0GA1UdDgQWBBSoSmpjBH3duubRObemRWXv86jsoTANBgkqhkiG9w0BAQsF\n"
    "AAOCAQEA3TPXEfNjWDjdGBX7CVW+dla5cEilaUcne8IkCJLxWh9KEik3JHRRHGJo\n"
    "uM2VcGfl96S8TihRzZvoroed6ti6WqEBmtzw3Wodatg+VyOeph4EYpr/1wXKtx8/\n"
    "wApIvJSwtmVi4MFU5aMqrSDE6ea73Mj2tcMyo5jMd6jmeWUHK8so/joWUoHOUgwu\n"
    "X4Po1QYz+3dszkDqMp4fklxBwXRsW10KXzPMTZ+sOPAveyxindmjkW8lGy+QsRlG\n"
    "PfZ+G6Z6h7mjem0Y+iWlkYcV4PIWL1iwBi8saCbGS5jN2p8M+X+Q7UNKEkROb3N6\n"
    "KOqkqm57TH2H3eDJAkSnh6/DNFu0Qg==\n"
    "-----END CERTIFICATE-----\n"
)
DST_ROOT_CA_X3_SHA256 = (
    "e446c5e9dbef9d09ac9f7027c034602492437a05ff6c40011d7235fca639c79a"
)
_PEM_LINES = DST_ROOT_CA_X3_PEM.split("\n")


# ---------------------------------------------------------------------------
# Typed errors (never collapse local transport errors into bulb timeouts)
# ---------------------------------------------------------------------------


class WizError(Exception):
    """Base error for wiz_fix_1394."""


class WizTransportError(WizError):
    """Local socket / routing / OS permission error."""


class WizTimeoutError(WizError):
    """Packet transmitted, but no valid reply arrived before timeout."""


class WizMalformedReplyError(WizError):
    """Received packet or HTTP body was malformed or truncated."""


class WizRpcRejectedError(WizError):
    """Bulb explicitly returned a JSON-RPC error object."""


class WizIdentityError(WizError):
    """MAC, firmware, or homeId did not match expected target."""


class WizHttpStatusError(WizError):
    """Non-200 HTTP response from SoftAP (including refused 3xx redirects)."""

    def __init__(self, method: str, path: str, status: int) -> None:
        super().__init__(f"SoftAP {method} {path} returned HTTP {status}")
        self.method = method
        self.path = path
        self.status = status


# ---------------------------------------------------------------------------
# Pure-Python AES-256-CBC + PKCS#7 (single dependency-free implementation)
# ---------------------------------------------------------------------------

_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _aes256_expand_key(key: bytes) -> list[bytes]:
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    w = [list(key[i : i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        temp = list(w[i - 1])
        if i % 8 == 0:
            temp = [_SBOX[b] for b in (temp[1], temp[2], temp[3], temp[0])]
            temp[0] ^= _RCON[i // 8]
        elif i % 8 == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([w[i - 8][j] ^ temp[j] for j in range(4)])
    return [bytes(b for word in w[r * 4 : (r + 1) * 4] for b in word) for r in range(15)]


def _aes256_encrypt_block(block: bytes, round_keys: list[bytes]) -> bytes:
    s = [block[i] ^ round_keys[0][i] for i in range(16)]
    for r in range(1, 15):
        s = [_SBOX[b] for b in s]
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if r != 14:
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                s[c] = a0 ^ t ^ _xtime(a0 ^ a1)
                s[c + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
                s[c + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
                s[c + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
        rk = round_keys[r]
        s = [s[i] ^ rk[i] for i in range(16)]
    return bytes(s)


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def aes256_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Encrypt plaintext with AES-256-CBC + PKCS#7 padding (pure Python)."""
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    if len(iv) != 16:
        raise ValueError("AES-CBC IV must be 16 bytes")
    round_keys = _aes256_expand_key(key)
    padded = pkcs7_pad(plaintext, 16)
    prev = iv
    out = bytearray()
    for i in range(0, len(padded), 16):
        xored = bytes(padded[i + j] ^ prev[j] for j in range(16))
        prev = _aes256_encrypt_block(xored, round_keys)
        out.extend(prev)
    return bytes(out)


# ---------------------------------------------------------------------------
# SoftAP Key Derivation, Validation & Payload Construction
# ---------------------------------------------------------------------------


def verify_pem_integrity() -> None:
    digest = hashlib.sha256(DST_ROOT_CA_X3_PEM.encode("ascii")).hexdigest()
    if digest != DST_ROOT_CA_X3_SHA256:
        raise RuntimeError("Embedded DST Root CA X3 PEM checksum mismatch")


def normalize_mac(mac: str) -> str:
    if not isinstance(mac, str):
        raise ValueError("MAC address must be a string")
    cleaned = mac.lower().replace(":", "").replace("-", "").strip()
    if len(cleaned) != 12 or any(c not in "0123456789abcdef" for c in cleaned):
        raise ValueError(f"Invalid MAC address: {mac!r}")
    return cleaned


def redact_mac(mac: str) -> str:
    m = normalize_mac(mac)
    return f"{m[:6]}******"


def validate_unicast_ipv4(ip_str: str) -> str:
    addr = ipaddress.IPv4Address(ip_str)
    if (
        addr.is_multicast
        or addr.is_unspecified
        or addr.is_loopback
        or str(addr) == "255.255.255.255"
    ):
        raise ValueError(f"Expected a unicast IPv4 address, got {ip_str!r}")
    return str(addr)


def validate_home_id(home_id: Any) -> int:
    if isinstance(home_id, bool) or not isinstance(home_id, int):
        raise ValueError(f"homeId must be a JSON integer, got {type(home_id).__name__}")
    if not (1 <= home_id <= MAX_HOME_ID):
        raise ValueError(f"homeId must be in 1..{MAX_HOME_ID}, got {home_id}")
    return home_id


def validate_region(reg: Any) -> str:
    # sub_420D1E5C and sub_4200676E persist at most 3 bytes + NUL terminator.
    if not isinstance(reg, str) or not (1 <= len(reg) <= 3) or not reg.isascii() or not reg.isalpha():
        raise ValueError(f"region (reg) must be 1..3 ASCII letters (e.g. 'eu', 'us'), got {reg!r}")
    return reg.lower()


def validate_env(env: Any) -> str:
    if not isinstance(env, str) or not (1 <= len(env) <= 3) or not env.isascii() or not env.isalnum():
        raise ValueError(f"env must be 1..3 ASCII alphanumeric characters (e.g. 'pro'), got {env!r}")
    return env


def validate_provisioning_inputs(
    ssid: str,
    password: str,
    home_id: int,
    env: str,
    reg: str,
    open_network: bool = False,
) -> None:
    if not isinstance(ssid, str) or "\x00" in ssid:
        raise ValueError("SSID must be a string without NUL bytes")
    if not isinstance(password, str) or "\x00" in password:
        raise ValueError("Wi-Fi password must be a string without NUL bytes")

    ssid_bytes = ssid.encode("utf-8")
    pwd_bytes = password.encode("utf-8")
    if not ssid_bytes or len(ssid_bytes) > MAX_SSID_BYTES:
        raise ValueError(f"SSID must be 1..{MAX_SSID_BYTES} UTF-8 bytes")

    if len(pwd_bytes) == 0:
        if not open_network:
            raise ValueError(
                "Wi-Fi password is empty. Pass --open-network explicitly for an unencrypted SSID."
            )
    else:
        if open_network:
            raise ValueError("--open-network cannot be combined with a non-empty Wi-Fi password")
        if len(pwd_bytes) < MIN_WPA_PASSPHRASE_BYTES or len(pwd_bytes) > MAX_WPA_PASSPHRASE_BYTES:
            raise ValueError(
                f"WPA/WPA2 passphrase must be {MIN_WPA_PASSPHRASE_BYTES}..{MAX_WPA_PASSPHRASE_BYTES} "
                "UTF-8 bytes (64-hex raw PSKs are not enabled because firmware handling is unverified)"
            )

    validate_home_id(home_id)
    validate_env(env)
    validate_region(reg)


def derive_softap_aes_key(line_idx: int, col_off: int) -> bytes:
    """
    Reproduce firmware sub_420C2450(ctx, line_idx, col_off):
      - line_idx in 1..24 (1-based line after '-----BEGIN CERTIFICATE-----\\n')
      - col_off in 0..47
      - slice_16 = PEM_LINES[line_idx][col_off : col_off + 16]
      - aes_key  = md5(slice_16).hexdigest().encode('ascii')  (32 bytes)
    """
    if isinstance(line_idx, bool) or not isinstance(line_idx, int) or not (1 <= line_idx <= 24):
        raise ValueError(f"offsets[0] (line_idx) must be an int in 1..24, got {line_idx!r}")
    if isinstance(col_off, bool) or not isinstance(col_off, int) or not (0 <= col_off <= 47):
        raise ValueError(f"offsets[1] (col_off) must be an int in 0..47, got {col_off!r}")
    slice_16 = _PEM_LINES[line_idx][col_off : col_off + 16].encode("ascii")
    if len(slice_16) != 16:
        raise ValueError(f"PEM line {line_idx} too short at col_off {col_off}")
    return hashlib.md5(slice_16).hexdigest().encode("ascii")


def build_softap_pairing_payload(
    ssid: str,
    password: str,
    home_id: int,
    env: str = "pro",
    reg: str = "eu",
    open_network: bool = False,
    offsets: tuple[int, int] | None = None,
    iv: bytes | None = None,
) -> dict[str, Any]:
    """Build the JSON payload for POST http://192.168.56.1/pairing."""
    validate_provisioning_inputs(ssid, password, home_id, env, reg, open_network=open_network)
    if offsets is None:
        line_idx = secrets.randbelow(24) + 1
        col_off = secrets.randbelow(48)
    else:
        line_idx, col_off = offsets
    key = derive_softap_aes_key(line_idx, col_off)
    if iv is None:
        iv = os.urandom(16)
    elif len(iv) != 16:
        raise ValueError("iv must be exactly 16 bytes")

    enc_ssid = aes256_cbc_encrypt(key, iv, ssid.encode("utf-8"))
    enc_pwd = aes256_cbc_encrypt(key, iv, password.encode("utf-8"))

    # sub_420ADFC0 requires "pwd" (strcat'd onto decrypted enc_pwd); pass "".
    # Always keep off_comm=False so Wi-Fi connectivity is verified (status==5)
    # before POST /complete commits credentials to NVS.
    return {
        "offsets": [line_idx, col_off],
        "iv": base64.b64encode(iv).decode("ascii"),
        "enc_ssid": base64.b64encode(enc_ssid).decode("ascii"),
        "enc_pwd": base64.b64encode(enc_pwd).decode("ascii"),
        "pwd": "",
        "hid": home_id,
        "env": env,
        "reg": reg,
        "off_comm": False,
    }


# ---------------------------------------------------------------------------
# Local Read-Only UDP 38899 RPC Helpers (never sends getTelemetry / setModelConfig)
# ---------------------------------------------------------------------------

_FORBIDDEN_UDP_METHODS = frozenset(
    {
        "getTelemetry",
        "setModelConfig",
        "reset",
        "reboot",
        "setUserConfig",
        "setSystemConfig",
        "setAcc",
        "setWifi",
        "updateOta",
        "applyUpdate",
    }
)


def _parse_udp_rpc_reply(raw: bytes, expected_method: str, ip: str) -> dict[str, Any]:
    if len(raw) >= MAX_UDP_BYTES:
        raise WizMalformedReplyError(f"UDP reply from {ip} reached {MAX_UDP_BYTES}-byte limit (truncated)")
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
        raise WizMalformedReplyError(f"Missing or non-object 'result' in {expected_method} reply from {ip}")
    return result


def wiz_udp_get(
    ip: str,
    method: str,
    params: dict[str, Any] | None = None,
    timeout: float = 1.5,
    retries: int = 2,
) -> dict[str, Any]:
    """Send a read-only UDP 38899 getter to a single unicast IPv4 address."""
    if method in _FORBIDDEN_UDP_METHODS or not method.startswith("get"):
        raise RuntimeError(f"Refusing non-getter or forbidden UDP method: {method!r}")
    target_ip = validate_unicast_ipv4(ip)
    payload = json.dumps({"method": method, "params": params or {}}).encode("utf-8")

    last_malformed: WizMalformedReplyError | None = None
    for _ in range(max(1, retries)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            deadline = time.monotonic() + timeout
            try:
                sock.sendto(payload, (target_ip, WIZ_UDP_PORT))
            except OSError as exc:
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
    raise WizTimeoutError(f"No valid UDP reply to {method} from {target_ip}:{WIZ_UDP_PORT}")


def check_firmware_affected(sys_cfg: dict[str, Any], allow_other_fw: bool = False) -> None:
    fw = str(sys_cfg.get("fwVersion") or "")
    if not fw.startswith("1.39."):
        if allow_other_fw:
            print(f"[!] Warning: bulb firmware is {fw!r} (not 1.39.x); proceeding due to --allow-other-fw.")
            return
        raise WizIdentityError(
            f"Bulb firmware is {fw!r}, not 1.39.x (the IPv6 drop bug only affects 1.39.x). "
            "Pass --allow-other-fw to override."
        )


def wait_for_bulb_online(
    ip: str,
    expected_mac: str,
    max_wait: float = 3900.0,
    poll_interval: float = 2.0,
) -> dict[str, Any]:
    """Poll getSystemConfig until the expected MAC answers on its LAN IP."""
    target_ip = validate_unicast_ipv4(ip)
    if not math.isfinite(max_wait) or max_wait < 0:
        raise ValueError(f"max_wait must be a finite non-negative number, got {max_wait!r}")
    if not math.isfinite(poll_interval) or poll_interval <= 0:
        raise ValueError(f"poll_interval must be positive and finite, got {poll_interval!r}")

    start = time.monotonic()
    deadline = start + max_wait
    next_progress = start + 30.0
    announced_wait = False

    while True:
        try:
            sys_cfg = wiz_udp_get(target_ip, "getSystemConfig", timeout=1.0, retries=1)
            mac_raw = sys_cfg.get("mac")
            if not isinstance(mac_raw, str):
                raise WizMalformedReplyError("getSystemConfig reply missing string 'mac'")
            mac = normalize_mac(mac_raw)
            if mac != expected_mac:
                raise WizIdentityError(
                    f"Target IP answered with MAC {redact_mac(mac)}, expected {redact_mac(expected_mac)}"
                )
            return sys_cfg
        except (WizTimeoutError, WizMalformedReplyError):
            now = time.monotonic()
            if now >= deadline:
                raise WizTimeoutError(
                    f"Timed out after {int(max_wait)}s waiting for target bulb to answer getSystemConfig"
                )
            if not announced_wait:
                print(
                    "[*] Bulb is currently offline (likely in 60-minute BLE-Mesh sleep). "
                    "Waiting for wakeup (or power-cycle it once to wake immediately)..."
                )
                announced_wait = True
            elif now >= next_progress:
                print(f"    still waiting... ({int(now - start)}s elapsed)")
                next_progress = now + 30.0
            time.sleep(min(poll_interval, max(0.0, deadline - time.monotonic())))


def discover_bulb_by_mac(
    expected_mac: str,
    candidate_ips: list[str],
    broadcast_addr: str | None = None,
    timeout: float = 90.0,
) -> tuple[str, dict[str, Any]]:
    """Find a bulb by exact MAC on the LAN using verified unicast first, optional broadcast second."""
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(f"timeout must be positive and finite, got {timeout!r}")

    dedup_ips: list[str] = []
    for raw_ip in candidate_ips:
        if raw_ip:
            valid = validate_unicast_ipv4(raw_ip)
            if valid not in dedup_ips:
                dedup_ips.append(valid)

    deadline = time.monotonic() + timeout
    payload = json.dumps({"method": "getSystemConfig", "params": {}}).encode("utf-8")

    while time.monotonic() < deadline:
        for cand_ip in dedup_ips:
            try:
                cfg = wiz_udp_get(cand_ip, "getSystemConfig", timeout=1.0, retries=1)
                mac_raw = cfg.get("mac")
                if isinstance(mac_raw, str) and normalize_mac(mac_raw) == expected_mac:
                    return cand_ip, cfg
            except (WizTimeoutError, WizTransportError, WizMalformedReplyError, WizRpcRejectedError, ValueError):
                continue

        if broadcast_addr:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                sock.sendto(payload, (broadcast_addr, WIZ_UDP_PORT))
                probe_end = min(deadline, time.monotonic() + 1.5)
                while time.monotonic() < probe_end:
                    remaining = probe_end - time.monotonic()
                    if remaining <= 0:
                        break
                    sock.settimeout(remaining)
                    try:
                        raw, (src_ip, src_port) = sock.recvfrom(MAX_UDP_BYTES)
                    except socket.timeout:
                        break
                    if src_port != WIZ_UDP_PORT:
                        continue
                    try:
                        res = _parse_udp_rpc_reply(raw, "getSystemConfig", src_ip)
                        mac_raw = res.get("mac")
                        if isinstance(mac_raw, str) and normalize_mac(mac_raw) == expected_mac:
                            return src_ip, res
                    except (WizMalformedReplyError, WizRpcRejectedError, ValueError):
                        continue
            except OSError:
                # Transient network-unreachable while switching back from SoftAP
                pass
            finally:
                sock.close()

        time.sleep(min(1.5, max(0.0, deadline - time.monotonic())))

    raise WizTimeoutError(
        f"Timed out after {int(timeout)}s waiting for MAC {redact_mac(expected_mac)} to answer on LAN"
    )


# ---------------------------------------------------------------------------
# Backup Creation & Validation
# ---------------------------------------------------------------------------


def backup_bulb_config(
    ip: str,
    sys_cfg: dict[str, Any],
    backup_dir: Path,
    allow_partial: bool = False,
) -> tuple[Path, dict[str, Any]]:
    """Read local config via safe UDP getters and write an exclusively-created backup JSON."""
    target_ip = validate_unicast_ipv4(ip)
    mac = normalize_mac(str(sys_cfg["mac"]))
    validate_home_id(sys_cfg.get("homeId"))

    backup: dict[str, Any] = {
        "schemaVersion": BACKUP_SCHEMA_VERSION,
        "ip": target_ip,
        "mac": mac,
        "captured_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "getSystemConfig": sys_cfg,
    }

    required_getters = ("getUserConfig",)
    optional_getters = ("getAcc", "getModelConfig")
    missing_optional: list[str] = []

    for method in required_getters:
        try:
            backup[method] = wiz_udp_get(target_ip, method, timeout=1.5, retries=2)
        except WizError as exc:
            if not allow_partial:
                raise RuntimeError(
                    f"Required backup getter {method} failed ({exc}). "
                    "Refusing to produce an incomplete backup (pass --allow-partial-backup to override)."
                ) from exc
            backup[method] = {"_error": str(exc)}

    for method in optional_getters:
        try:
            backup[method] = wiz_udp_get(target_ip, method, timeout=1.5, retries=2)
        except WizError as exc:
            missing_optional.append(method)
            backup[method] = {"_error": str(exc)}

    if missing_optional:
        print(f"[!] Note: optional backup getters unavailable: {', '.join(missing_optional)}")

    if backup_dir.exists():
        if backup_dir.is_symlink() or not backup_dir.is_dir():
            raise RuntimeError(f"Backup directory path is invalid or a symlink: {backup_dir}")
    else:
        backup_dir.mkdir(parents=True, mode=0o700)

    ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    suffix = secrets.token_hex(4)
    path = backup_dir / f"wiz_backup_{mac}_{ts}_{suffix}.json"

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1  # owned by file object now
            json.dump(backup, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return path, backup


def load_and_validate_backup(backup_path: Path, expected_mac: str | None = None) -> dict[str, Any]:
    if backup_path.is_symlink() or not backup_path.is_file():
        raise ValueError(f"Backup path must be a regular file (not a symlink): {backup_path}")
    size = backup_path.stat().st_size
    if size <= 0 or size > MAX_BACKUP_BYTES:
        raise ValueError(f"Backup file size {size} out of bounds (1..{MAX_BACKUP_BYTES})")
    data = json.loads(backup_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Backup JSON must be an object")

    schema_ver = data.get("schemaVersion")
    if schema_ver != BACKUP_SCHEMA_VERSION:
        raise ValueError(f"Unsupported backup schemaVersion: {schema_ver!r}")

    sys_cfg = data.get("getSystemConfig")
    if not isinstance(sys_cfg, dict):
        raise ValueError("Backup missing getSystemConfig object")

    top_mac = normalize_mac(str(data.get("mac", "")))
    cfg_mac = normalize_mac(str(sys_cfg.get("mac", "")))
    if top_mac != cfg_mac:
        raise WizIdentityError("Backup top-level mac does not match getSystemConfig.mac")
    if expected_mac and top_mac != expected_mac:
        raise WizIdentityError(
            f"Backup MAC {redact_mac(top_mac)} does not match --mac {redact_mac(expected_mac)}"
        )

    if "ip" in data and data["ip"] is not None:
        validate_unicast_ipv4(str(data["ip"]))

    validate_home_id(sys_cfg.get("homeId"))
    if "rgn" in sys_cfg and sys_cfg["rgn"] is not None:
        validate_region(sys_cfg["rgn"])

    return data


# ---------------------------------------------------------------------------
# SoftAP Fixed-Host HTTP Client (no proxies, no redirects)
# ---------------------------------------------------------------------------


def check_softap_address_conflict() -> str | None:
    """
    Detect if 192.168.56.1 is already owned by a local interface (e.g., VirtualBox
    host-only adapter) or already serving a non-WiZ HTTP service.
    """
    # Check whether the local host itself owns 192.168.56.1 by attempting UDP bind
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind((SOFTAP_HOST, 0))
        return (
            f"Local host interface owns {SOFTAP_HOST} (commonly VirtualBox host-only networking). "
            "Disable or renumber that adapter before joining WiZConfig_XXXX."
        )
    except OSError:
        pass
    finally:
        sock.close()
    return None


def softap_http_request(
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    timeout: float = 5.0,
    expect_json: bool = True,
    host: str = SOFTAP_HOST,
    port: int = SOFTAP_PORT,
) -> tuple[int, dict[str, Any]]:
    """
    Fixed-host HTTP/1.1 request to SoftAP using http.client.HTTPConnection:
      - Never uses environment HTTP proxies.
      - Never follows 3xx redirects.
      - Bounds response read to MAX_HTTP_BODY_BYTES.
    """
    if not path.startswith("/"):
        raise ValueError(f"SoftAP path must start with '/': {path!r}")
    payload = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Host": host, "Accept": "application/json", "Connection": "close"}
    if payload is not None:
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(payload))

    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        status = resp.status
        raw = resp.read(MAX_HTTP_BODY_BYTES + 1)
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
        return status, {}
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        if expect_json:
            raise WizMalformedReplyError(f"SoftAP {method} {path} returned non-JSON body") from exc
        return status, {}
    if not isinstance(parsed, dict):
        if expect_json:
            raise WizMalformedReplyError(f"SoftAP {method} {path} returned non-object JSON")
        return status, {}
    return status, parsed


def _verify_softap_device_info(info: dict[str, Any], expected_mac: str) -> str:
    mac_raw = info.get("mac")
    if not isinstance(mac_raw, str):
        raise WizMalformedReplyError("SoftAP /device response missing string 'mac'")
    seen_mac = normalize_mac(mac_raw)
    if seen_mac != expected_mac:
        raise WizIdentityError(
            f"SoftAP at {SOFTAP_HOST} reported MAC {redact_mac(seen_mac)}, "
            f"expected {redact_mac(expected_mac)}. Refusing to provision wrong bulb."
        )
    return seen_mac


def run_softap_provisioning(
    expected_mac: str,
    ssid: str,
    password: str,
    home_id: int,
    env: str,
    reg: str,
    open_network: bool = False,
    wait_timeout: float = 180.0,
    join_timeout: float = 120.0,
) -> str | None:
    """
    Drive http://192.168.56.1 (/device -> /pairing -> /device status==5 -> /complete).
    Returns the bulb's newly reported LAN IPv4 address if supplied at status==5.
    """
    conflict = check_softap_address_conflict()
    if conflict:
        raise WizTransportError(conflict)

    # Note: ESP32-C3 SoftAP SSID uses the SoftAP interface MAC (often STA MAC or
    # STA MAC + 1), so treat any suffix as advisory and verify station MAC via /device.
    print(
        "\n[*] Connect this computer to the bulb's open Wi-Fi network named 'WiZConfig_XXXX'\n"
        "    (Note: XXXX is the last 4 hex digits of the bulb's SoftAP MAC, which on ESP32-C3\n"
        "    may differ by +1 from the station MAC; this script verifies exact station MAC via /device.)"
    )
    print(f"    Waiting up to {int(wait_timeout)}s for http://{SOFTAP_HOST}/device...")

    deadline = time.monotonic() + wait_timeout
    dev_info: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        try:
            _, info = softap_http_request("GET", "/device", timeout=2.0, expect_json=True)
            _verify_softap_device_info(info, expected_mac)
            dev_info = info
            break
        except WizIdentityError:
            raise
        except (OSError, http.client.HTTPException, WizHttpStatusError, WizMalformedReplyError):
            time.sleep(1.5)

    if dev_info is None:
        raise WizTimeoutError(f"Timed out waiting for SoftAP /device at {SOFTAP_HOST}")

    print(
        f"[+] Verified SoftAP target MAC {redact_mac(expected_mac)} "
        f"(fw={dev_info.get('fw')}, initial_status={dev_info.get('status')})."
    )

    payload = build_softap_pairing_payload(
        ssid=ssid,
        password=password,
        home_id=home_id,
        env=env,
        reg=reg,
        open_network=open_network,
    )
    print(
        f"[*] Submitting obfuscated Wi-Fi credentials (env={env!r}, reg={reg!r}) "
        f"to http://{SOFTAP_HOST}/pairing..."
    )
    softap_http_request("POST", "/pairing", body=payload, timeout=5.0, expect_json=False)

    print(
        f"[*] Waiting up to {int(join_timeout)}s for bulb Wi-Fi verification (GET /device -> status==5).\n"
        "    If your OS auto-leaves the no-internet WiZConfig_XXXX AP, manually reconnect to it."
    )
    verify_deadline = time.monotonic() + join_timeout
    reported_ip: str | None = None
    consecutive_join_fail = 0
    last_status: Any = None
    connected = False

    while time.monotonic() < verify_deadline:
        time.sleep(2.0)
        try:
            _, info = softap_http_request("GET", "/device", timeout=3.0, expect_json=True)
            _verify_softap_device_info(info, expected_mac)
            last_status = info.get("status")
            if last_status == 5:
                connected = True
                raw_ip = info.get("ip")
                if isinstance(raw_ip, str):
                    try:
                        reported_ip = validate_unicast_ipv4(raw_ip)
                    except ValueError:
                        reported_ip = None
                break
            if last_status in (2, 3, 4):
                consecutive_join_fail += 1
                # Require persistence across 2 polls to avoid tripping on stale pre-pairing status
                if consecutive_join_fail >= 2:
                    raise RuntimeError(
                        f"Bulb failed to join Wi-Fi (SoftAP status={last_status}). "
                        "Credentials were NOT committed; verify SSID/password and retry."
                    )
            else:
                consecutive_join_fail = 0
        except WizIdentityError:
            raise
        except (OSError, http.client.HTTPException, WizHttpStatusError, WizMalformedReplyError):
            continue

    if not connected:
        raise WizTimeoutError(
            f"Timed out waiting for SoftAP status==5 (last_status={last_status}). "
            "Credentials were NOT committed."
        )

    print("[+] Bulb joined Wi-Fi (status=5). Sending POST /complete to commit NVS & exit SoftAP...")
    try:
        softap_http_request("POST", "/complete", body={}, timeout=5.0, expect_json=False)
        print("[+] SoftAP /complete acknowledged (HTTP 200).")
    except (http.client.RemoteDisconnected, http.client.IncompleteRead, ConnectionResetError, TimeoutError):
        # The bulb shuts down SoftAP immediately upon processing /complete, which
        # can sever the TCP connection before the HTTP 200 response finishes.
        print(
            "[*] Connection closed during /complete (expected if bulb immediately shut down SoftAP). "
            "Proceeding to LAN verification..."
        )

    return reported_ip


# ---------------------------------------------------------------------------
# Post-Fix Verification
# ---------------------------------------------------------------------------


def verify_stability(
    ip: str,
    expected_mac: str,
    expected_home_id: int | None = None,
    expected_reg: str | None = None,
    duration: int = 300,
    interval: int = 10,
    max_consecutive_misses: int = 2,
) -> bool:
    """
    Poll getSystemConfig over UDP 38899 past both the ~44s (fast NTP) and
    ~123s (slow NTP) drop windows, including a final probe at >= duration.
    """
    target_ip = validate_unicast_ipv4(ip)
    if duration < 0:
        raise ValueError(f"duration must be >= 0, got {duration}")
    if interval <= 0:
        raise ValueError(f"interval must be > 0, got {interval}")

    print(
        f"\n[*] Verifying stability for MAC {redact_mac(expected_mac)} "
        f"over {duration}s (poll every {interval}s)..."
    )
    start = time.monotonic()
    ok = 0
    total_fails = 0
    consecutive_fails = 0
    max_ms = 0.0
    final_probe_done = False

    while True:
        elapsed = time.monotonic() - start
        t0 = time.monotonic()
        try:
            cfg = wiz_udp_get(target_ip, "getSystemConfig", timeout=2.0, retries=2)
            rtt_ms = (time.monotonic() - t0) * 1000.0
            max_ms = max(max_ms, rtt_ms)

            mac = normalize_mac(str(cfg.get("mac", "")))
            if mac != expected_mac:
                raise WizIdentityError(
                    f"MAC mismatch during verification: {redact_mac(mac)} != {redact_mac(expected_mac)}"
                )
            if expected_home_id is not None and cfg.get("homeId") != expected_home_id:
                raise WizIdentityError(
                    f"homeId mismatch after rejoin: got {cfg.get('homeId')!r}, expected {expected_home_id!r}"
                )
            if expected_reg is not None and str(cfg.get("rgn") or "").lower() != expected_reg:
                raise WizIdentityError(
                    f"Region mismatch after rejoin: got {cfg.get('rgn')!r}, expected {expected_reg!r}"
                )

            ok += 1
            consecutive_fails = 0
            print(f"    +{int(elapsed):3d}s OK   rtt={rtt_ms:5.1f}ms fw={cfg.get('fwVersion')}")
        except WizIdentityError:
            raise
        except WizError as exc:
            total_fails += 1
            consecutive_fails += 1
            print(f"    +{int(elapsed):3d}s MISS ({exc})")
            if consecutive_fails >= max_consecutive_misses:
                print(
                    f"[!] Stability check FAILED: {consecutive_fails} consecutive misses "
                    f"(ok={ok}, total_misses={total_fails})."
                )
                return False

        if final_probe_done:
            break
        remaining = duration - (time.monotonic() - start)
        if remaining <= 0:
            break
        sleep_for = min(interval, remaining)
        time.sleep(sleep_for)
        if time.monotonic() - start >= duration:
            final_probe_done = True

    print(
        f"[+] Stability check PASSED: {ok} ok, {total_fails} transient miss(es), "
        f"max_rtt={max_ms:.1f}ms"
    )
    return ok > 0


# ---------------------------------------------------------------------------
# Credential Reading
# ---------------------------------------------------------------------------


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


# ---------------------------------------------------------------------------
# CLI Subcommands: backup | provision | verify
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Local backup, SoftAP re-provisioning, and stability verifier for the "
            "WiZ 1.39.x IP_EVENT_GOT_IP6 drop loop."
        )
    )
    sub = p.add_subparsers(dest="command", required=True)

    # 1. backup
    p_bak = sub.add_parser(
        "backup",
        help="Wait for a single 1.39.x bulb's online window and save a read-only local config backup.",
    )
    p_bak.add_argument("--ip", required=True, help="Unicast LAN IPv4 address of the target bulb")
    p_bak.add_argument("--mac", required=True, help="Expected 12-hex MAC address of the target bulb")
    p_bak.add_argument("--backup-dir", default=".", help="Directory to write backup JSON")
    p_bak.add_argument("--wait-wakeup", type=float, default=3900.0, help="Max seconds to wait for wakeup")
    p_bak.add_argument("--allow-other-fw", action="store_true", help="Allow backing up non-1.39.x firmware")
    p_bak.add_argument("--allow-partial-backup", action="store_true", help="Continue if getUserConfig fails")

    # 2. provision
    p_prov = sub.add_parser(
        "provision",
        help="Re-provision a bulb already in pairing mode via local SoftAP (192.168.56.1) and verify stability.",
    )
    p_prov.add_argument("--backup", required=True, help="Path to backup JSON from the 'backup' subcommand")
    p_prov.add_argument("--mac", required=True, help="Expected 12-hex MAC address (must match backup)")
    p_prov.add_argument("--ssid", required=True, help="2.4 GHz Wi-Fi SSID (isolated IoT SSID recommended)")
    pw_grp = p_prov.add_mutually_exclusive_group()
    pw_grp.add_argument("--password-env", help="Env var holding the WPA/WPA2 passphrase")
    pw_grp.add_argument("--password-file", help="Single-line UTF-8 file holding the WPA/WPA2 passphrase")
    pw_grp.add_argument("--open-network", action="store_true", help="Explicitly allow an open (no-password) SSID")
    p_prov.add_argument("--env", default="pro", help="WiZ cloud environment (1..3 ASCII chars, default: 'pro')")
    p_prov.add_argument("--reg", help="WiZ region (1..3 ASCII letters, default: copied from backup rgn)")
    p_prov.add_argument("--broadcast", help="Optional subnet broadcast IP for post-rejoin fallback discovery")
    p_prov.add_argument("--new-ip", help="Optional known post-rejoin LAN IPv4 address")
    p_prov.add_argument("--verify-seconds", type=int, default=300, help="Stability check seconds (0 to skip)")
    p_prov.add_argument("--dry-run", action="store_true", help="Validate backup, credentials & SoftAP preflight only")
    p_prov.add_argument(
        "--ack-open-ap",
        action="store_true",
        help="Acknowledge that WiZ SoftAP is an open Wi-Fi network using public-cert obfuscation",
    )

    # 3. verify
    p_ver = sub.add_parser(
        "verify",
        help="Verify that a re-paired bulb stays online past the 1.39.x drop window.",
    )
    p_ver.add_argument("--ip", required=True, help="Current LAN IPv4 address of the bulb")
    p_ver.add_argument("--mac", required=True, help="Expected 12-hex MAC address")
    p_ver.add_argument("--backup", help="Optional backup JSON to cross-check homeId and rgn")
    p_ver.add_argument("--duration", type=int, default=300, help="Verification duration in seconds (default: 300)")
    p_ver.add_argument("--interval", type=int, default=10, help="Poll interval in seconds (default: 10)")

    return p


def cmd_backup(args: argparse.Namespace) -> int:
    target_ip = validate_unicast_ipv4(args.ip)
    expected_mac = normalize_mac(args.mac)

    sys_cfg = wait_for_bulb_online(target_ip, expected_mac=expected_mac, max_wait=args.wait_wakeup)
    check_firmware_affected(sys_cfg, allow_other_fw=args.allow_other_fw)

    path, _ = backup_bulb_config(
        target_ip, sys_cfg, Path(args.backup_dir), allow_partial=args.allow_partial_backup
    )
    print(f"[+] Saved local backup to {path}")
    print(
        "\nNext step — put ONLY this bulb into pairing mode:\n"
        "  - Multi-light wall switch: delete ONLY this bulb in the WiZ app / WiZ Pro Dashboard\n"
        "    while it is briefly online (sends MQTT reset; does not touch other lights).\n"
        "  - Single-bulb switch/lamp: power-cycle it 3-5x until it pulses in pairing mode.\n"
        "Then either re-add via Manual Wi-Fi pairing in the WiZ app, OR run:\n"
        f"  python3 wiz_fix_1394.py provision --backup {path} --mac {expected_mac} --ssid <YOUR_2G4_SSID>"
    )
    return 0


def cmd_provision(args: argparse.Namespace) -> int:
    if args.verify_seconds < 0:
        raise ValueError("--verify-seconds must be >= 0")

    expected_mac = normalize_mac(args.mac)
    backup = load_and_validate_backup(Path(args.backup), expected_mac=expected_mac)
    sys_cfg = backup["getSystemConfig"]
    home_id = validate_home_id(sys_cfg["homeId"])

    raw_reg = args.reg if args.reg is not None else sys_cfg.get("rgn")
    if not raw_reg:
        raise ValueError("Backup has no 'rgn' field; pass --reg explicitly (e.g. --reg eu).")
    reg = validate_region(raw_reg)
    env = validate_env(args.env)

    password = read_wifi_password(
        args.ssid,
        password_env=args.password_env,
        password_file=args.password_file,
        open_network=args.open_network,
    )
    validate_provisioning_inputs(
        args.ssid, password, home_id, env, reg, open_network=args.open_network
    )
    # Self-test payload construction before touching any network state
    build_softap_pairing_payload(
        args.ssid, password, home_id, env=env, reg=reg, open_network=args.open_network
    )

    conflict = check_softap_address_conflict()
    if conflict:
        raise WizTransportError(conflict)

    if args.dry_run:
        print(
            f"[+] Dry-run OK: backup valid, MAC {redact_mac(expected_mac)}, "
            f"env={env!r}, reg={reg!r}, SoftAP preflight clear."
        )
        return 0

    if not args.ack_open_ap:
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
            return 1

    # State-aware resume check: if the bulb already rejoined the LAN, skip SoftAP!
    candidate_ips: list[str] = []
    if args.new_ip:
        candidate_ips.append(validate_unicast_ipv4(args.new_ip))
    if backup.get("ip"):
        candidate_ips.append(validate_unicast_ipv4(str(backup["ip"])))

    already_online_ip: str | None = None
    for cand in candidate_ips:
        try:
            cfg = wiz_udp_get(cand, "getSystemConfig", timeout=1.0, retries=1)
            if isinstance(cfg.get("mac"), str) and normalize_mac(cfg["mac"]) == expected_mac:
                if cfg.get("homeId") == home_id:
                    already_online_ip = cand
                    break
        except WizError:
            continue

    reported_ip: str | None = None
    if already_online_ip:
        print(
            f"[+] Target bulb (MAC {redact_mac(expected_mac)}) is already online on the LAN "
            "with matching homeId — skipping SoftAP provisioning."
        )
        new_ip = already_online_ip
    else:
        reported_ip = run_softap_provisioning(
            expected_mac=expected_mac,
            ssid=args.ssid,
            password=password,
            home_id=home_id,
            env=env,
            reg=reg,
            open_network=args.open_network,
        )
        if reported_ip:
            candidate_ips.insert(0, reported_ip)
        if sys.stdin.isatty():
            input("\nReconnect this computer to your normal LAN, then press Enter...")
        else:
            print("[*] Non-interactive mode: waiting for bulb to appear on LAN...")

        try:
            new_ip, new_cfg = discover_bulb_by_mac(
                expected_mac,
                candidate_ips=candidate_ips,
                broadcast_addr=args.broadcast,
                timeout=90.0,
            )
        except WizTimeoutError:
            if not sys.stdin.isatty():
                raise
            manual_ip = input(
                "[!] Automatic LAN discovery timed out (common across VLANs/VPNs). "
                "Enter the bulb's new IPv4 address (or blank to abort): "
            ).strip()
            if not manual_ip:
                raise
            new_ip = validate_unicast_ipv4(manual_ip)
            new_cfg = wiz_udp_get(new_ip, "getSystemConfig", timeout=2.0, retries=3)
            if normalize_mac(str(new_cfg.get("mac", ""))) != expected_mac:
                raise WizIdentityError("Manual IP answered with a different MAC address")

        print(
            f"[+] Bulb rejoined LAN: fw={new_cfg.get('fwVersion')}, "
            f"rgn={new_cfg.get('rgn')}, homeId_match={new_cfg.get('homeId') == home_id}"
        )
        print(
            "[*] Note: roomId, userConfig, and paired accessories are MQTT-only RPCs and will\n"
            "    re-sync automatically from WiZ Cloud on syncInit when the bulb has internet access."
        )

    if args.verify_seconds > 0:
        ok = verify_stability(
            new_ip,
            expected_mac=expected_mac,
            expected_home_id=home_id,
            expected_reg=reg,
            duration=args.verify_seconds,
        )
        return 0 if ok else 1
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    target_ip = validate_unicast_ipv4(args.ip)
    expected_mac = normalize_mac(args.mac)
    expected_home_id: int | None = None
    expected_reg: str | None = None
    if args.backup:
        bak = load_and_validate_backup(Path(args.backup), expected_mac=expected_mac)
        sys_cfg = bak["getSystemConfig"]
        expected_home_id = validate_home_id(sys_cfg["homeId"])
        if sys_cfg.get("rgn"):
            expected_reg = validate_region(sys_cfg["rgn"])

    ok = verify_stability(
        target_ip,
        expected_mac=expected_mac,
        expected_home_id=expected_home_id,
        expected_reg=expected_reg,
        duration=args.duration,
        interval=args.interval,
    )
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    verify_pem_integrity()
    args = build_parser().parse_args(argv)
    try:
        if args.command == "backup":
            return cmd_backup(args)
        if args.command == "provision":
            return cmd_provision(args)
        if args.command == "verify":
            return cmd_verify(args)
        return 2
    except (WizError, ValueError, RuntimeError) as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
