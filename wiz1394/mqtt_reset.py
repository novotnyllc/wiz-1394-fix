"""Local allowlisted TLS/MQTT v3.1 listener to trigger per-bulb `reset` into SoftAP pairing mode."""

from __future__ import annotations

import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import WizError, WizTransportError
from .validation import (
    format_mac_label,
    is_affected_fw_version,
    normalize_mac,
    validate_positive_finite,
)

DEFAULT_MQTT_PORT = 8883
DEFAULT_BATCH_SIZE = 4
MAX_MQTT_PACKET_BYTES = 65536
MAX_ACTIVE_CLIENTS = 32
RESET_RPC_ID = 1


@dataclass(frozen=True)
class MqttResetOutcome:
    """Per-MAC result from the local allowlisted MQTT reset listener."""

    mac: str
    status: str  # "reset_confirmed" | "reset_sent" | "skipped_fw" | "timeout" | "error"
    ip: str | None = None
    fw_version: str | None = None
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == "reset_confirmed"


def encode_varint(n: int) -> bytes:
    if n < 0 or n > 268435455:
        raise ValueError(f"MQTT remaining length out of range: {n}")
    out = bytearray()
    while True:
        byte = n % 128
        n //= 128
        if n > 0:
            byte |= 0x80
        out.append(byte)
        if n == 0:
            break
    return bytes(out)


def decode_varint(buf: bytes | bytearray, offset: int) -> tuple[int | None, int | None]:
    mult = 1
    val = 0
    idx = offset
    while True:
        if idx >= len(buf):
            return None, None
        b = buf[idx]
        idx += 1
        val += (b & 0x7F) * mult
        if (b & 0x80) == 0:
            return val, idx
        mult *= 128
        if mult > 128 * 128 * 128:
            raise ValueError("Malformed MQTT remaining length")


def read_utf8_field(buf: bytes, offset: int) -> tuple[str | None, int]:
    if offset + 2 > len(buf):
        return None, offset
    length = struct.unpack("!H", buf[offset : offset + 2])[0]
    offset += 2
    if offset + length > len(buf):
        return None, offset
    return buf[offset : offset + length].decode("utf-8", errors="replace"), offset + length


def build_mqtt_publish(topic: str, payload_bytes: bytes) -> bytes:
    t_bytes = topic.encode("utf-8")
    body = struct.pack("!H", len(t_bytes)) + t_bytes + payload_bytes
    return b"\x30" + encode_varint(len(body)) + body


def build_mqtt_suback(pkt_id: int, granted: bytes) -> bytes:
    body = struct.pack("!H", pkt_id) + granted
    return b"\x90" + encode_varint(len(body)) + body


def parse_mqtt_connect_mac(payload: bytes) -> str | None:
    """
    Extract and normalize the connecting device's MAC from MQTT CONNECT without
    retaining or logging the password field.
    """
    proto, idx = read_utf8_field(payload, 0)
    if proto is None or idx + 4 > len(payload):
        return None
    c_flags = payload[idx + 1]
    idx += 4  # level(1) + flags(1) + keepalive(2)

    client_id, idx = read_utf8_field(payload, idx)
    if client_id is None:
        return None
    if c_flags & 0x04:  # will flag
        will_topic, idx = read_utf8_field(payload, idx)
        if will_topic is None:
            return None
        will_msg, idx = read_utf8_field(payload, idx)
        if will_msg is None:
            return None
    username: str | None = None
    if c_flags & 0x80:  # username flag
        username, idx = read_utf8_field(payload, idx)
    # Intentionally do NOT parse or retain the password field (flag 0x40).

    for candidate in (username, client_id.split("_", 1)[0] if client_id else None):
        if candidate:
            try:
                return normalize_mac(candidate)
            except ValueError:
                continue
    return None


def generate_ephemeral_tls_cert(temp_dir: Path) -> tuple[Path, Path]:
    """Generate a short-lived self-signed RSA-2048 certificate for the local MQTT listener."""
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        raise WizTransportError(
            "'openssl' CLI was not found on PATH. Install OpenSSL or pass --cert and --key."
        )
    cert_path = temp_dir / "mqtt_ephemeral.crt"
    key_path = temp_dir / "mqtt_ephemeral.key"
    cmd = [
        openssl_bin,
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=eu.mqtt.wiz.world",
        "-addext",
        "subjectAltName=DNS:eu.mqtt.wiz.world,DNS:us.mqtt.wiz.world,DNS:ap.mqtt.wiz.world",
        "-keyout",
        str(key_path),
        "-out",
        str(cert_path),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
    if res.returncode != 0 or not cert_path.is_file() or not key_path.is_file():
        # Retry without -addext for older OpenSSL/LibreSSL builds that lack it
        cmd_legacy = [c for c in cmd if c not in ("-addext", cmd[cmd.index("-addext") + 1])]
        res2 = subprocess.run(cmd_legacy, capture_output=True, text=True, timeout=20, check=False)
        if res2.returncode != 0 or not cert_path.is_file() or not key_path.is_file():
            detail = (res2.stderr or res.stderr or "").strip()
            raise WizTransportError(f"Failed to generate ephemeral TLS cert via openssl: {detail}")
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return cert_path, key_path


def run_mqtt_reset_listener(
    target_macs: list[str],
    *,
    listen_host: str = "0.0.0.0",
    listen_port: int = DEFAULT_MQTT_PORT,
    timeout: float = 3900.0,
    allow_other_fw: bool = False,
    cert_path: Path | None = None,
    key_path: Path | None = None,
    sync_init_wait: float = 4.0,
    confirm_wait: float = 5.0,
    max_batch: int = DEFAULT_BATCH_SIZE,
) -> dict[str, MqttResetOutcome]:
    """
    Listen for redirected WiZ Cloud MQTT TLS connections from allowlisted target MAC(s),
    verify 1.39.x firmware via `syncInit` (unless allow_other_fw=True), and send
    `{"method":"reset","id":1,"params":{}}` to put ONLY those bulbs into pairing mode.
    """
    if not target_macs:
        raise ValueError("At least one target --mac is required for mqtt-reset")
    if isinstance(max_batch, bool) or max_batch < 1:
        raise ValueError(f"--batch-size must be an integer >= 1, got {max_batch!r}")
    if not (1 <= listen_port <= 65535):
        raise ValueError(f"--listen-port must be in 1..65535, got {listen_port}")
    validate_positive_finite(timeout, "--timeout")
    validate_positive_finite(sync_init_wait, "sync_init_wait")
    validate_positive_finite(confirm_wait, "confirm_wait")

    allowlist: set[str] = {normalize_mac(m) for m in target_macs}
    if len(allowlist) > max_batch:
        raise ValueError(
            f"Refusing to reset {len(allowlist)} bulb(s) simultaneously (wave limit: {max_batch}). "
            "Each bulb's WiZConfig_XXXX SoftAP expires after 10 minutes; resetting too many bulbs at "
            "once risks leaving later bulbs unconfigured after pairing closes. Use smaller waves "
            "(<= 4 nearby bulbs at a time) or pass --batch-size N."
        )
    lock = threading.Lock()
    outcomes: dict[str, MqttResetOutcome] = {}
    in_progress: set[str] = set()
    stop_event = threading.Event()
    active_sem = threading.BoundedSemaphore(MAX_ACTIVE_CLIENTS)
    threads: list[threading.Thread] = []

    def _all_resolved() -> bool:
        with lock:
            return len(outcomes) >= len(allowlist) and not in_progress

    def _handle_client(raw: socket.socket, addr: tuple[str, int], ctx: ssl.SSLContext) -> None:
        peer_ip = addr[0]
        claimed_mac: str | None = None
        tls: ssl.SSLSocket | None = None
        try:
            raw.settimeout(8.0)
            tls = ctx.wrap_socket(raw, server_side=True)
            tls.settimeout(0.5)

            buf = bytearray()
            mac: str | None = None
            cmd_topic: str | None = None
            fw_version: str | None = None
            sub_at: float | None = None
            reset_sent_at: float | None = None
            reset_confirmed = False
            session_deadline = time.monotonic() + max(20.0, sync_init_wait + confirm_wait + 10.0)

            while not stop_event.is_set() and time.monotonic() < session_deadline:
                # Send reset once subscribed and firmware verified (or after syncInit wait if override)
                if mac is not None and cmd_topic is not None and reset_sent_at is None:
                    ready_to_send = False
                    if fw_version is not None:
                        if not allow_other_fw and not is_affected_fw_version(fw_version):
                            with lock:
                                outcomes[mac] = MqttResetOutcome(
                                    mac=mac,
                                    status="skipped_fw",
                                    ip=peer_ip,
                                    fw_version=fw_version,
                                    error=f"firmware {fw_version!r} is not 1.39.x",
                                )
                            print(
                                f"[*] Skipping {format_mac_label(mac)} ({peer_ip}): "
                                f"firmware is {fw_version!r}, not 1.39.x (pass --allow-other-fw to override)."
                            )
                            return
                        ready_to_send = True
                    elif sub_at is not None and (time.monotonic() - sub_at) >= sync_init_wait:
                        if allow_other_fw:
                            ready_to_send = True
                        else:
                            with lock:
                                outcomes[mac] = MqttResetOutcome(
                                    mac=mac,
                                    status="error",
                                    ip=peer_ip,
                                    error="Bulb did not publish syncInit with fwVersion; pass --allow-other-fw to override",
                                )
                            print(
                                f"[!] Refusing reset for {format_mac_label(mac)} ({peer_ip}): "
                                "no syncInit fwVersion received (pass --allow-other-fw to override)."
                            )
                            return

                    if ready_to_send:
                        reset_payload = json.dumps(
                            {"method": "reset", "id": RESET_RPC_ID, "params": {}},
                            separators=(",", ":"),
                        ).encode("utf-8")
                        tls.sendall(build_mqtt_publish(cmd_topic, reset_payload))
                        reset_sent_at = time.monotonic()
                        with lock:
                            outcomes[mac] = MqttResetOutcome(
                                mac=mac,
                                status="reset_sent",
                                ip=peer_ip,
                                fw_version=fw_version,
                                error="Reset sent; waiting for JSON-RPC confirmation (check if bulb is pulsing)",
                            )
                        print(
                            f"[*] Sent MQTT reset to {format_mac_label(mac)} ({peer_ip}, fw={fw_version!r})..."
                        )

                if reset_sent_at is not None and (time.monotonic() - reset_sent_at) >= confirm_wait:
                    break

                try:
                    chunk = tls.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break

                if not chunk:
                    break

                buf.extend(chunk)
                if len(buf) > MAX_MQTT_PACKET_BYTES:
                    break

                while len(buf) >= 2:
                    header = buf[0]
                    pkt_type = (header >> 4) & 0x0F
                    flags = header & 0x0F
                    try:
                        rem_len, hdr_end = decode_varint(buf, 1)
                    except ValueError:
                        return
                    if rem_len is None or hdr_end is None:
                        break
                    if rem_len > MAX_MQTT_PACKET_BYTES:
                        return
                    if len(buf) < hdr_end + rem_len:
                        break
                    payload = bytes(buf[hdr_end : hdr_end + rem_len])
                    del buf[: hdr_end + rem_len]

                    if pkt_type == 1:  # CONNECT
                        seen_mac = parse_mqtt_connect_mac(payload)
                        if seen_mac is None or seen_mac not in allowlist:
                            label = format_mac_label(seen_mac) if seen_mac else "unknown"
                            print(f"[*] Ignoring non-target MQTT client {label} ({peer_ip}).")
                            try:
                                # CONNACK 0x05 = Not Authorized
                                tls.sendall(b"\x20\x02\x00\x05")
                            except OSError:
                                pass
                            return
                        with lock:
                            if seen_mac in outcomes or seen_mac in in_progress:
                                try:
                                    tls.sendall(b"\x20\x02\x00\x05")
                                except OSError:
                                    pass
                                return
                            in_progress.add(seen_mac)
                            claimed_mac = seen_mac
                        mac = seen_mac
                        tls.sendall(b"\x20\x02\x00\x00")
                        print(f"[+] Target {format_mac_label(mac)} ({peer_ip}) connected via MQTT.")

                    elif pkt_type == 8 and mac is not None:  # SUBSCRIBE
                        if len(payload) < 2:
                            return
                        pkt_id = struct.unpack("!H", payload[:2])[0]
                        idx = 2
                        granted = bytearray()
                        while idx < len(payload):
                            topic, idx = read_utf8_field(payload, idx)
                            if topic is None or idx >= len(payload):
                                return
                            qos = payload[idx]
                            idx += 1
                            granted.append(qos if qos in (0, 1, 2) else 0)
                            if (
                                cmd_topic is None
                                and "+" not in topic
                                and "#" not in topic
                                and topic.lower().endswith(f"/{mac}")
                            ):
                                cmd_topic = topic
                        tls.sendall(build_mqtt_suback(pkt_id, bytes(granted)))
                        if cmd_topic is not None and sub_at is None:
                            sub_at = time.monotonic()

                    elif pkt_type == 3 and mac is not None:  # PUBLISH
                        qos = (flags >> 1) & 0x03
                        topic, idx = read_utf8_field(payload, 0)
                        if topic is None:
                            continue
                        pkt_id = None
                        if qos > 0:
                            if idx + 2 > len(payload):
                                continue
                            pkt_id = struct.unpack("!H", payload[idx : idx + 2])[0]
                            idx += 2
                        if qos == 1 and pkt_id is not None:
                            tls.sendall(b"\x40\x02" + struct.pack("!H", pkt_id))
                        try:
                            msg: Any = json.loads(payload[idx:].decode("utf-8", errors="replace"))
                        except json.JSONDecodeError:
                            continue
                        if not isinstance(msg, dict):
                            continue
                        if msg.get("method") == "syncInit" and isinstance(msg.get("params"), dict):
                            raw_fw = msg["params"].get("fwVersion")
                            if isinstance(raw_fw, str) and raw_fw:
                                fw_version = raw_fw
                        if reset_sent_at is not None and msg.get("id") == RESET_RPC_ID:
                            if "error" in msg:
                                with lock:
                                    outcomes[mac] = MqttResetOutcome(
                                        mac=mac,
                                        status="error",
                                        ip=peer_ip,
                                        fw_version=fw_version,
                                        error=f"Bulb rejected reset RPC: {msg['error']!r}",
                                    )
                                print(f"[!] {format_mac_label(mac)} rejected reset: {msg['error']!r}")
                                return
                            if "result" in msg:
                                res_obj = msg["result"]
                                valid_ok = (res_obj is True) or (
                                    isinstance(res_obj, dict) and res_obj.get("success") is not False
                                )
                                if not valid_ok:
                                    with lock:
                                        outcomes[mac] = MqttResetOutcome(
                                            mac=mac,
                                            status="error",
                                            ip=peer_ip,
                                            fw_version=fw_version,
                                            error=f"Bulb reported reset failure: {res_obj!r}",
                                        )
                                    print(f"[!] {format_mac_label(mac)} reported reset failure: {res_obj!r}")
                                    return
                                reset_confirmed = True
                                with lock:
                                    outcomes[mac] = MqttResetOutcome(
                                        mac=mac,
                                        status="reset_confirmed",
                                        ip=peer_ip,
                                        fw_version=fw_version,
                                    )
                                break

                    elif pkt_type == 12:  # PINGREQ
                        tls.sendall(b"\xd0\x00")

                    elif pkt_type == 14:  # DISCONNECT
                        return

                if reset_confirmed:
                    break

            if mac is not None and reset_sent_at is not None:
                if reset_confirmed:
                    print(
                        f"[+] {format_mac_label(mac)} ({peer_ip}): reset confirmed (JSON-RPC ack) — "
                        "bulb should pulse in WiZConfig_XXXX pairing mode within ~5s."
                    )
                else:
                    print(
                        f"[*] {format_mac_label(mac)} ({peer_ip}): reset sent (bulb disconnected before JSON-RPC ack — "
                        "normal on 1.39.4 as Wi-Fi tears down during reset; allow ~60s after reboot for WiZConfig_XXXX SoftAP to appear)."
                    )
        except (OSError, ssl.SSLError, WizError):
            pass
        finally:
            if claimed_mac is not None:
                with lock:
                    in_progress.discard(claimed_mac)
            for s in (tls, raw):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            active_sem.release()

    with tempfile.TemporaryDirectory(prefix="wiz_mqtt_tls_") as td:
        td_path = Path(td)
        try:
            os.chmod(td_path, 0o700)
        except OSError:
            pass
        if cert_path is not None or key_path is not None:
            if cert_path is None or key_path is None:
                raise ValueError("Specify both --cert and --key together")
            if cert_path.is_symlink() or not cert_path.is_file():
                raise ValueError(f"Invalid --cert file: {cert_path}")
            if key_path.is_symlink() or not key_path.is_file():
                raise ValueError(f"Invalid --key file: {key_path}")
            use_cert, use_key = cert_path, key_path
        else:
            use_cert, use_key = generate_ephemeral_tls_cert(td_path)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            ctx.load_cert_chain(str(use_cert), str(use_key))
        except (ssl.SSLError, OSError) as exc:
            raise WizTransportError(f"Failed to load TLS certificate/key: {exc}") from exc

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind((listen_host, listen_port))
            srv.listen(32)
            srv.settimeout(0.5)
        except OSError as exc:
            srv.close()
            raise WizTransportError(
                f"Failed to bind MQTT reset listener on {listen_host}:{listen_port}: {exc}"
            ) from exc

        labels = ", ".join(format_mac_label(m) for m in sorted(allowlist))
        print(
            f"[*] Listening for redirected WiZ MQTT TLS connections on {listen_host}:{listen_port}\n"
            f"    Allowlisted target(s): {labels} (all other bulbs are ignored).\n"
            f"    Waiting up to {int(timeout)}s (non-target bulbs are never reset)..."
        )
        start = time.monotonic()
        deadline = start + timeout
        next_progress = start + 60.0

        try:
            while not _all_resolved() and time.monotonic() < deadline:
                try:
                    raw, addr = srv.accept()
                except socket.timeout:
                    now = time.monotonic()
                    if now >= next_progress:
                        with lock:
                            done_cnt = len(outcomes)
                        print(
                            f"    waiting for MQTT connect... ({int(now - start)}s/{int(timeout)}s elapsed, "
                            f"{done_cnt}/{len(allowlist)} resolved)"
                        )
                        next_progress = now + 60.0
                    continue
                except OSError:
                    break

                if not active_sem.acquire(blocking=False):
                    try:
                        raw.close()
                    except OSError:
                        pass
                    continue
                t = threading.Thread(target=_handle_client, args=(raw, addr, ctx), daemon=True)
                threads.append(t)
                t.start()
        finally:
            stop_event.set()
            try:
                srv.close()
            except OSError:
                pass
            for t in threads:
                t.join(timeout=2.0)

    with lock:
        final = dict(outcomes)
    for m in sorted(allowlist):
        if m not in final:
            final[m] = MqttResetOutcome(
                mac=m,
                status="timeout",
                error=f"Target did not connect over MQTT within {int(timeout)}s",
            )
    return final
