#!/usr/bin/env python3
"""
wiz_fix_1394.py — CLI entrypoint for local backup, SoftAP re-provisioning
(single or hands-free batch with --auto-wifi), and stability verification
for the WiZ 1.39.x IP_EVENT_GOT_IP6 65-minute drop loop.

Implementation lives in the companion pure-stdlib `wiz1394` package.
"""

from __future__ import annotations

from wiz1394.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
