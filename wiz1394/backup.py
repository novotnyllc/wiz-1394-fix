"""Local backup persistence, atomic publication, and typed target loading."""

from __future__ import annotations

import json
import os
import secrets
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import WizIdentityError
from .validation import (
    format_mac_label,
    normalize_mac,
    validate_home_id,
    validate_region,
    validate_unicast_ipv4,
)

MAX_BACKUP_BYTES = 131072
BACKUP_SCHEMA_VERSION = 1


@dataclass(frozen=True)
class BackupRecord:
    """Validated metadata extracted from a local backup JSON."""

    mac: str
    home_id: int
    reg: str | None
    ip: str | None
    fw_version: str | None
    captured_utc: str
    path: Path


@dataclass(frozen=True)
class ProvisionTarget:
    """Prepared provisioning target with all required fields resolved."""

    mac: str
    home_id: int
    reg: str
    ip: str | None
    backup_path: Path


def write_backup_atomic(backup_dir: Path, mac: str, payload: dict[str, Any]) -> Path:
    """
    Serialize and atomically publish a backup JSON file:
      - Writes to a hidden temporary file in `backup_dir` (O_EXCL | O_NOFOLLOW, 0600).
      - Checks serialized byte length against MAX_BACKUP_BYTES before publishing.
      - Flushes and fsyncs, removes the temporary file on any BaseException
        (including KeyboardInterrupt), then publishes via hard-link/rename.
    """
    norm_mac = normalize_mac(mac)
    serialized = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(serialized) > MAX_BACKUP_BYTES:
        raise ValueError(
            f"Serialized backup ({len(serialized)} bytes) exceeds {MAX_BACKUP_BYTES}-byte limit"
        )

    if backup_dir.exists():
        if backup_dir.is_symlink() or not backup_dir.is_dir():
            raise RuntimeError(f"Backup directory path is invalid or a symlink: {backup_dir}")
    else:
        backup_dir.mkdir(parents=True, mode=0o700)

    ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    suffix = secrets.token_hex(4)
    tmp_path = backup_dir / f".wiz_backup_{norm_mac}_{ts}_{suffix}.tmp"
    final_path = backup_dir / f"wiz_backup_{norm_mac}_{ts}_{suffix}.json"

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    fd = os.open(tmp_path, flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(serialized)
            fh.flush()
            os.fsync(fh.fileno())
        os.link(tmp_path, final_path)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass

    return final_path


def load_backup_record(backup_path: Path, expected_mac: str | None = None) -> BackupRecord:
    """Validate and parse a single backup JSON file into a typed BackupRecord."""
    if backup_path.is_symlink() or not backup_path.is_file():
        raise ValueError(f"Backup path must be a regular file (not a symlink): {backup_path}")
    size = backup_path.stat().st_size
    if size <= 0 or size > MAX_BACKUP_BYTES:
        raise ValueError(f"Backup file size {size} out of bounds (1..{MAX_BACKUP_BYTES})")
    try:
        data = json.loads(backup_path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Backup file is not valid UTF-8 JSON: {backup_path}") from exc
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
    if expected_mac is not None:
        norm_expected = normalize_mac(expected_mac)
        if top_mac != norm_expected:
            raise WizIdentityError(
                f"Backup MAC {format_mac_label(top_mac)} does not match "
                f"expected {format_mac_label(norm_expected)}"
            )

    ip: str | None = None
    if data.get("ip") is not None:
        ip = validate_unicast_ipv4(str(data["ip"]))

    home_id = validate_home_id(sys_cfg.get("homeId"))
    reg: str | None = None
    raw_rgn = sys_cfg.get("rgn")
    if raw_rgn is not None and raw_rgn != "":
        reg = validate_region(raw_rgn)
    elif data.get("reg_override") is not None:
        reg = validate_region(data["reg_override"])

    fw_raw = sys_cfg.get("fwVersion")
    fw_version = str(fw_raw) if isinstance(fw_raw, str) and fw_raw else None
    captured_utc = str(data.get("captured_utc") or "")

    return BackupRecord(
        mac=top_mac,
        home_id=home_id,
        reg=reg,
        ip=ip,
        fw_version=fw_version,
        captured_utc=captured_utc,
        path=backup_path,
    )


def collect_backup_dir_paths(backup_dir: Path) -> list[Path]:
    if backup_dir.is_symlink() or not backup_dir.is_dir():
        raise ValueError(f"Backup directory is invalid or a symlink: {backup_dir}")
    paths = sorted(
        p for p in backup_dir.glob("wiz_backup_*.json") if not p.is_symlink() and p.is_file()
    )
    if not paths:
        raise ValueError(f"No wiz_backup_*.json files found in {backup_dir}")
    return paths


def load_backup_records(
    backup_paths: list[Path],
    *,
    dedup_newest: bool = False,
) -> dict[str, BackupRecord]:
    """
    Load multiple backup JSONs into a MAC-keyed map.
      - When `dedup_newest=False` (explicit --backups): any duplicate MAC raises ValueError.
      - When `dedup_newest=True` (--backup-dir): keeps the newest compatible backup per MAC
        when homeId and rgn agree, and still raises ValueError on conflicting homeId/rgn.
    """
    if not backup_paths:
        raise ValueError("No backup files provided")

    records: dict[str, BackupRecord] = {}
    for path in backup_paths:
        rec = load_backup_record(path)
        prev = records.get(rec.mac)
        if prev is None:
            records[rec.mac] = rec
            continue
        if not dedup_newest:
            raise ValueError(
                f"Duplicate backup files for {format_mac_label(rec.mac)}: "
                f"{prev.path.name} and {rec.path.name}. Pass one backup per bulb."
            )
        if prev.home_id != rec.home_id or prev.reg != rec.reg:
            raise ValueError(
                f"Conflicting backup files for {format_mac_label(rec.mac)} in directory: "
                f"{prev.path.name} and {rec.path.name} disagree on homeId or rgn."
            )
        # Prefer newer captured_utc / filename timestamp
        if (rec.captured_utc, rec.path.name) >= (prev.captured_utc, prev.path.name):
            records[rec.mac] = rec

    # Reject conflicting MACs claiming the exact same IP when both are present
    seen_ips: dict[str, str] = {}
    for mac, rec in records.items():
        if rec.ip is not None:
            other_mac = seen_ips.get(rec.ip)
            if other_mac is not None and other_mac != mac:
                raise ValueError(
                    f"Conflicting backups: {format_mac_label(other_mac)} and "
                    f"{format_mac_label(mac)} both list IP {rec.ip}"
                )
            seen_ips[rec.ip] = mac

    return records


def prepare_provision_targets(
    records: dict[str, BackupRecord],
    *,
    reg_override: str | None = None,
) -> list[ProvisionTarget]:
    """Resolve optional region override and construct validated ProvisionTarget list."""
    override = validate_region(reg_override) if reg_override is not None else None
    targets: list[ProvisionTarget] = []
    for rec in records.values():
        resolved_reg = override if override is not None else rec.reg
        if resolved_reg is None:
            raise ValueError(
                f"Backup {rec.path.name} has no 'rgn' field; pass --reg explicitly (e.g. --reg eu)."
            )
        targets.append(
            ProvisionTarget(
                mac=rec.mac,
                home_id=rec.home_id,
                reg=resolved_reg,
                ip=rec.ip,
                backup_path=rec.path,
            )
        )
    return targets
