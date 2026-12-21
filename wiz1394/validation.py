"""Canonical input and wire-format validation helpers."""

from __future__ import annotations

import ipaddress
import math
import re
from typing import Any

MAX_SSID_BYTES = 32
MAX_WPA_PASSPHRASE_BYTES = 63
MIN_WPA_PASSPHRASE_BYTES = 8
MAX_HOME_ID = 0x7FFFFFFF  # cJSON valueint is signed 32-bit
_AFFECTED_FW_RE = re.compile(r"^1\.39\.\d+(?:[.-][0-9A-Za-z._-]+)?$")


def is_affected_fw_version(fw: Any) -> bool:
    """Return True only for concrete 1.39.<patch> firmware versions (rejects '1.39.' or empty)."""
    return isinstance(fw, str) and bool(_AFFECTED_FW_RE.match(fw.strip()))


def normalize_mac(mac: str) -> str:
    if not isinstance(mac, str):
        raise ValueError("MAC address must be a string")
    cleaned = mac.lower().replace(":", "").replace("-", "").strip()
    if len(cleaned) != 12 or any(c not in "0123456789abcdef" for c in cleaned):
        raise ValueError(f"Invalid MAC address: {mac!r}")
    return cleaned


def format_mac_label(mac: str) -> str:
    """
    Format a MAC for logs/summaries so bulbs sharing a vendor OUI remain
    distinguishable without printing full MAC addresses (keeps OUI + last 4 hex,
    which WiZ SoftAP SSIDs already broadcast).
    """
    m = normalize_mac(mac)
    return f"{m[:6]}..{m[-4:]}"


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


def validate_broadcast_ipv4(ip_str: str) -> str:
    addr = ipaddress.IPv4Address(ip_str)
    if addr.is_multicast or addr.is_unspecified or addr.is_loopback:
        raise ValueError(f"Invalid broadcast IPv4 address: {ip_str!r}")
    return str(addr)


def validate_local_cidr(cidr_str: str) -> ipaddress.IPv4Network:
    """Validate a bounded local IPv4 CIDR (max /22, non-global, not the SoftAP subnet)."""
    net = ipaddress.IPv4Network(cidr_str, strict=False)
    if net.is_global or not net.is_private or net.is_multicast or net.is_loopback:
        raise ValueError(f"CIDR must be a private/local IPv4 subnet, got {cidr_str!r}")
    if net.prefixlen < 22:
        raise ValueError(
            f"CIDR prefix /{net.prefixlen} is too wide (maximum supported is /22 = 1022 hosts): {cidr_str!r}"
        )
    softap_net = ipaddress.IPv4Network("192.168.56.0/24")
    if net.overlaps(softap_net):
        raise ValueError(f"CIDR {cidr_str!r} overlaps the WiZ SoftAP subnet {softap_net}")
    return net


def validate_positive_finite(value: float, name: str) -> float:
    if isinstance(value, bool) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a positive finite number, got {value!r}")
    return float(value)


def validate_non_negative_finite(value: float, name: str) -> float:
    if isinstance(value, bool) or not math.isfinite(value) or value < 0:
        raise ValueError(f"{name} must be a finite non-negative number, got {value!r}")
    return float(value)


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
