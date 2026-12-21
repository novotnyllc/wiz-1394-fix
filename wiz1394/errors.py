"""Typed error hierarchy for wiz1394."""

from __future__ import annotations


class WizError(Exception):
    """Base error for wiz1394."""


class WizTransportError(WizError):
    """Local socket, HTTP transport, routing, or OS network error."""

    def __init__(self, message: str, *, disconnected_after_send: bool = False) -> None:
        super().__init__(message)
        self.disconnected_after_send = disconnected_after_send


class WizTimeoutError(WizError):
    """Operation timed out without a valid response."""


class WizMalformedReplyError(WizError):
    """Received UDP packet or SoftAP HTTP body was malformed or truncated."""


class WizRpcRejectedError(WizError):
    """Bulb explicitly returned a JSON-RPC error object."""


class WizIdentityError(WizError):
    """MAC, firmware, homeId, or region did not match expected target."""


class WizHttpStatusError(WizError):
    """Non-200 HTTP response from SoftAP (including refused 3xx redirects)."""

    def __init__(self, method: str, path: str, status: int) -> None:
        super().__init__(f"SoftAP {method} {path} returned HTTP {status}")
        self.method = method
        self.path = path
        self.status = status


class WizWifiError(WizError):
    """OS Wi-Fi scan, association, or LAN restoration failure."""


class WizJoinFailedError(WizError):
    """Bulb persistently reported a Wi-Fi join failure status during SoftAP verification."""
