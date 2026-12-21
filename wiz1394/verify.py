"""Unified concurrent stability verification engine for 1 or N bulbs."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from .errors import WizError, WizIdentityError, WizTimeoutError
from .udp import get_system_config
from .validation import format_mac_label, normalize_mac, validate_unicast_ipv4


@dataclass(frozen=True)
class VerifyTarget:
    ip: str
    mac: str
    expected_home_id: int | None = None
    expected_reg: str | None = None


@dataclass(frozen=True)
class VerifyResult:
    mac: str
    ip: str
    passed: bool
    ok_count: int
    total_misses: int
    max_rtt_ms: float
    last_ok_elapsed: float | None = None
    error: str | None = None
    failure_kind: str | None = None  # "connectivity", "identity", or "other"


@dataclass
class _ProbeState:
    ok: int = 0
    misses: int = 0
    consecutive_misses: int = 0
    consecutive_timeout_misses: int = 0
    max_rtt_ms: float = 0.0
    last_ok_elapsed: float | None = None
    failed_reason: str | None = None
    failure_kind: str | None = None


def verify_rejoin_identity(
    cfg: dict[str, object],
    expected_mac: str,
    expected_home_id: int | None = None,
    expected_reg: str | None = None,
) -> None:
    """
    Mandatory post-rejoin identity validation (runs even when --verify-seconds 0).
    Never prints raw homeId values in error messages.
    """
    norm_expected = normalize_mac(expected_mac)
    mac_raw = cfg.get("mac")
    if not isinstance(mac_raw, str):
        raise WizIdentityError("Rejoin reply missing string 'mac'")
    try:
        seen_mac = normalize_mac(mac_raw)
    except ValueError as exc:
        raise WizIdentityError("Rejoin reply contained malformed 'mac'") from exc
    if seen_mac != norm_expected:
        raise WizIdentityError(
            f"MAC mismatch: {format_mac_label(seen_mac)} != {format_mac_label(norm_expected)}"
        )
    if expected_home_id is not None and cfg.get("homeId") != expected_home_id:
        raise WizIdentityError("homeId mismatch after rejoin (expected backup homeId)")
    if expected_reg is not None and str(cfg.get("rgn") or "").lower() != expected_reg:
        raise WizIdentityError(
            f"Region mismatch after rejoin: got {cfg.get('rgn')!r}, expected {expected_reg!r}"
        )


def verify_targets(
    targets: list[VerifyTarget],
    duration: int = 300,
    interval: int = 10,
    max_consecutive_misses: int = 2,
    max_workers: int = 8,
) -> dict[str, VerifyResult]:
    """
    Verify 1 or N bulbs concurrently in one shared stability window.
      - Uses bounded ThreadPoolExecutor so one slow/offline bulb never starves another
        bulb's polling schedule.
      - Requires successful evidence at elapsed >= duration (a trailing MISS at the
        deadline cannot pass, and a slow earlier round cannot skip the final probe).
      - Isolates per-bulb identity and malformed-reply errors.
    """
    if not targets:
        raise ValueError("At least one target is required for verification")
    if duration < 0:
        raise ValueError(f"duration must be >= 0, got {duration}")
    if interval <= 0:
        raise ValueError(f"interval must be > 0, got {interval}")

    validated: dict[str, VerifyTarget] = {}
    for t in targets:
        mac = normalize_mac(t.mac)
        ip = validate_unicast_ipv4(t.ip)
        if mac in validated:
            raise ValueError(f"Duplicate target MAC in verification: {format_mac_label(mac)}")
        validated[mac] = VerifyTarget(
            ip=ip,
            mac=mac,
            expected_home_id=t.expected_home_id,
            expected_reg=t.expected_reg,
        )

    states: dict[str, _ProbeState] = {mac: _ProbeState() for mac in validated}
    workers = max(1, min(max_workers, len(validated)))

    print(
        f"\n[*] Verifying stability for {len(validated)} bulb(s) over {duration}s "
        f"(poll every {interval}s)..."
    )
    start = time.monotonic()

    def _probe(target: VerifyTarget) -> tuple[str, float, dict[str, object] | None, WizError | None]:
        t0 = time.monotonic()
        try:
            cfg = get_system_config(target.ip, expected_mac=target.mac, timeout=2.0, retries=2)
            verify_rejoin_identity(
                cfg,
                expected_mac=target.mac,
                expected_home_id=target.expected_home_id,
                expected_reg=target.expected_reg,
            )
            return target.mac, (time.monotonic() - t0) * 1000.0, cfg, None
        except WizError as exc:
            return target.mac, (time.monotonic() - t0) * 1000.0, None, exc

    def _run_round(macs: list[str], elapsed: float) -> None:
        futures = [pool.submit(_probe, validated[m]) for m in macs]
        for fut in as_completed(futures):
            mac, rtt_ms, cfg, exc = fut.result()
            st = states[mac]
            if exc is None and cfg is not None:
                st.ok += 1
                st.consecutive_misses = 0
                st.consecutive_timeout_misses = 0
                st.max_rtt_ms = max(st.max_rtt_ms, rtt_ms)
                st.last_ok_elapsed = elapsed
                print(
                    f"    +{int(elapsed):3d}s [{format_mac_label(mac)}] OK   "
                    f"rtt={rtt_ms:5.1f}ms fw={cfg.get('fwVersion')}"
                )
            elif isinstance(exc, WizIdentityError):
                st.failed_reason = str(exc)
                st.failure_kind = "identity"
                print(f"    +{int(elapsed):3d}s [{format_mac_label(mac)}] FAIL ({exc})")
            elif isinstance(exc, WizTimeoutError):
                st.misses += 1
                st.consecutive_misses += 1
                st.consecutive_timeout_misses += 1
                print(f"    +{int(elapsed):3d}s [{format_mac_label(mac)}] MISS ({exc})")
                if st.consecutive_misses >= max_consecutive_misses:
                    if st.consecutive_timeout_misses >= max_consecutive_misses:
                        st.failed_reason = f"{st.consecutive_misses} consecutive misses"
                        st.failure_kind = "connectivity"
                    else:
                        st.failed_reason = f"{st.consecutive_misses} consecutive errors/misses (last: {exc})"
                        st.failure_kind = "other"
                    print(
                        f"    +{int(elapsed):3d}s [{format_mac_label(mac)}] FAIL ({st.failed_reason})"
                    )
            else:
                st.misses += 1
                st.consecutive_misses += 1
                st.consecutive_timeout_misses = 0
                print(f"    +{int(elapsed):3d}s [{format_mac_label(mac)}] ERR  ({exc})")
                if st.consecutive_misses >= max_consecutive_misses:
                    st.failed_reason = f"{st.consecutive_misses} consecutive non-timeout errors (last: {exc})"
                    st.failure_kind = "other"
                    print(
                        f"    +{int(elapsed):3d}s [{format_mac_label(mac)}] FAIL ({st.failed_reason})"
                    )

    with ThreadPoolExecutor(max_workers=workers) as pool:
        while True:
            elapsed = time.monotonic() - start
            active = [m for m, st in states.items() if st.failed_reason is None]
            if not active:
                break

            _run_round(active, elapsed)

            active = [m for m, st in states.items() if st.failed_reason is None]
            if not active:
                break

            now_elapsed = time.monotonic() - start
            if now_elapsed >= duration:
                # Guarantee every active target gets a fresh probe at/after duration,
                # and never passes on a trailing miss without confirmation.
                need_final = [
                    m
                    for m in active
                    if states[m].last_ok_elapsed is None
                    or states[m].last_ok_elapsed < duration
                    or states[m].consecutive_misses > 0
                ]
                if not need_final:
                    break
                _run_round(need_final, time.monotonic() - start)
                # One final retry if a target had a single transient miss on the final probe
                still_unconfirmed = [
                    m
                    for m in need_final
                    if states[m].failed_reason is None and states[m].consecutive_misses > 0
                ]
                if still_unconfirmed:
                    time.sleep(min(2.0, float(interval)))
                    _run_round(still_unconfirmed, time.monotonic() - start)
                break

            remaining = duration - now_elapsed
            time.sleep(min(float(interval), remaining))

    results: dict[str, VerifyResult] = {}
    for mac, target in validated.items():
        st = states[mac]
        err = st.failed_reason
        kind = st.failure_kind
        if err is None:
            if st.ok == 0:
                err = "No successful probes"
                kind = (
                    "connectivity"
                    if st.consecutive_timeout_misses >= st.consecutive_misses and st.consecutive_timeout_misses > 0
                    else "other"
                )
            elif st.last_ok_elapsed is None or st.last_ok_elapsed < duration:
                err = f"No confirmed probe at or after {duration}s window"
                kind = "other"
            elif st.consecutive_misses > 0:
                err = "Final stability probe missed"
                kind = (
                    "connectivity"
                    if st.consecutive_timeout_misses >= st.consecutive_misses
                    else "other"
                )
        passed = err is None
        results[mac] = VerifyResult(
            mac=mac,
            ip=target.ip,
            passed=passed,
            ok_count=st.ok,
            total_misses=st.misses,
            max_rtt_ms=st.max_rtt_ms,
            last_ok_elapsed=st.last_ok_elapsed,
            error=err,
            failure_kind=kind,
        )
        verdict = "PASSED" if passed else f"FAILED ({err})"
        print(
            f"[{'+' if passed else '!'}] {format_mac_label(mac)}: {verdict} "
            f"(ok={st.ok}, misses={st.misses}, max_rtt={st.max_rtt_ms:.1f}ms)"
        )

    return results
