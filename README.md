# WiZ Firmware `1.39.x` Hourly Wi-Fi Disconnect Bug — Root Cause & Recovery Tool

## Summary

**What is happening:** After updating to firmware `1.39.x` (observed on `1.39.4`), affected WiZ lights connect to Wi-Fi for ~1–2 minutes, drop offline for ~60 minutes, reconnect for ~1–2 minutes, and repeat indefinitely. They are not crashing or rebooting, and the issue is not caused by your router or access point.

**Why it happens:** A bug in `1.39.x` treats a normal IPv6 address event (`IP_EVENT_GOT_IP6`) as a Wi-Fi disconnect. Even on an IPv4-only network, the bulb generates its own IPv6 link-local address on every Wi-Fi join, so disabling IPv6 on your router will not avoid it. On lights originally paired with WiZ's older Bluetooth Mesh mode, that false disconnect triggers a 60-minute Bluetooth fallback scan. Because the ESP32-C3 shares one 2.4 GHz radio, continuous BLE scanning starves Wi-Fi RX until the 60-minute timer ends — then Wi-Fi reconnects, IPv6 fires again, and the loop repeats.

**Who is affected:**
- **Affected:** Lights on `1.39.x` originally paired via legacy Bluetooth Mesh (commonly older setups).
- **Not affected:** Lights still on `1.38.0`, and lights paired via Wi-Fi / SoftAP.

**Mitigation & fix:**
1. **Lights still on `1.38.0`:** Either block their WAN access until WiZ ships a firmware fix so they don't auto-update into the bug, **or fix them proactively now** (`mqtt-reset --allow-other-fw` + `fix --allow-other-fw`) to clear `pairInfo[1] → 0` in advance so later updates won't trigger the bug and they can stay online normally.
2. **Lights already on `1.39.x`:** Put the affected bulb(s) into pairing mode and re-pair via **Wi-Fi / SoftAP** (not Bluetooth) to clear the legacy pairing flag (`pairInfo[1] → 0`).
   - **Recommended — preserves all WiZ Cloud settings (rooms, names, scenes, fades, WiZclick, remotes):**
     - **Single-bulb / small switch:** Power-cycle the bulb or switch 3–5× into pairing mode, then re-provision with [`wiz_fix_1394.py`](./wiz_fix_1394.py) (or Manual/Wi-Fi pairing in the WiZ app).
     - **Shared multi-light wall switch (reset only affected bulb(s) without flipping the switch 3–5×):** Use [`wiz_fix_1394.py mqtt-reset`](#targeted-mqtt-reset-preferred-for-multi-light-switches) with a brief temporary router redirect/DNS override so **only** the allowlisted `1.39.x` bulb(s) enter pairing mode while keeping all WiZ Cloud settings intact.
   - **Last-resort fallback (wipes cloud settings):** Deleting a single bulb in the WiZ app / WiZ Pro Dashboard while it is briefly online sends a cloud MQTT `reset` to that bulb alone, but removes its room, name, scenes, fades, WiZclick, and remote bindings in WiZ Cloud (you must recreate/re-assign them afterward).

---

## The Bug (`1.38.0` → `1.39.4`)

This root cause was isolated by combining LAN/AP packet captures, AP association logs, local MQTT traces, passive BLE scanning, and RV32IMC binary diffing of the `1.38.0` and `1.39.4` ESP32-C3 firmware images in IDA Pro (with `ESP25_SHRGB_01` and `ESP24_SHRGBW_01` `1.39.4` builds confirmed byte-for-byte identical, running the same ESP-IDF commit `509fc0b88b-dirty` and identical `sdkconfig` as `1.38.0`).

### 1. Event-Filter Regression in `sub_420E0A16`

Between `1.38.0` and `1.39.x`, WiZ introduced a new ~9.4 KB Wi-Fi HAL wrapper layer (`0x420f0fc2..0x420f5cb8`) and replaced the network supervisor's Wi-Fi event callback:

- **In `1.38.0` (working):** The network supervisor (`sub_420DF034`) registered a high-level connection-state observer (`sub_420DEFF6` via `sub_420DBFBC`) that only reacted when the Wi-Fi connection state transitioned out of `5` (`GOT_IP`). IPv6 address events did not affect it.
- **In `1.39.4` (broken):** The supervisor (`sub_420DFCEA`) registers **`sub_420E0A16`** on raw Wi-Fi/IP event-bus slot 11 (`sub_420F4732(11, &sub_420E0A16, ...)`):

```c
// 1.39.4 sub_420E0A16(void *ctx, int event_id)
if (event_id == 12) {          // 12 = IP_EVENT_STA_GOT_IP (IPv4)
    sub_420E0A3E(2);           // state = 2 (CONNECTED)
} else {                       // BUG: matches EVERY other Wi-Fi/IP event
    if (*(int *)(ctx + 16) == 6)
        return 1;
    sub_420E0A3E(1);           // falsely sets state = 1 (DISCONNECTED)
}
return 1;
```

On every Wi-Fi join, `sub_420F4262` (`WIFI_EVENT` / `IP_EVENT` dispatcher) runs:
1. `WIFI_EVENT_STA_CONNECTED` (`t = 0.00s`): unconditionally calls `esp_netif_create_ip6_linklocal()` (`0x42142c74`), starting ~1.0s IPv6 Duplicate Address Detection locally even on an IPv4-only VLAN.
2. `IP_EVENT_STA_GOT_IP` (`t ≈ +0.08s`): DHCP completes → dispatches **`event_id = 12`** → `sub_420E0A16` sets `state = 2` (`CONNECTED`).
3. `IP_EVENT_GOT_IP6` (`t ≈ +1.1s` when `fe80::...` link-local DAD completes, and again at `+3.4s` if SLAAC ULA/GUA is advertised): dispatches **`event_id = 13` (`0x0D`)** to all 14 callbacks → `sub_420E0A16` sees **`13 != 12`** and **falsely marks the connected bulb as `DISCONNECTED` (`state = 1`)**.

### 2. Why Only Legacy-Paired Lights Drop (and Why the Cycle Is ~65 Minutes)

`sub_420E0A3E()` only writes `state` — and `sub_420DFCEA` only runs the offline BLE-Mesh fallback state machine — when NVS **`pairInfo[1] != 0`** (`MEMORY[0x3FC9CC9D]`):

- Lights originally paired via **legacy BLE Mesh** (`sub_420D0EA0` bit `0x10` → `sub_420085A4(2, 1)`) have **`pairInfo[1] == 1`**, which `rpc_syncInit` preserves indefinitely.
- Lights paired via **Wi-Fi / SoftAP** have **`pairInfo[1] == 0`**, making `sub_420E0A3E()` a no-op.

When `pairInfo[1] == 1` and `IP_EVENT_GOT_IP6 (13)` sets `state = 1`:
1. **Tick 1 (`state 1`):** Transitions to `state = 6`, `countdown = 4`.
2. **Ticks 2–5 (`state 6`, `4 → 0`):** Calls `sub_420F4966()` (`wifi_connect`), which returns `2` immediately because Wi-Fi is **already connected** (`MEMORY[0x3FC9F8EC] == 3`), so `IP_EVENT_STA_GOT_IP (12)` never re-fires.
3. **Tick 6 (`state 6`, `countdown == 0`):** Calls `sub_42001BE0()`, **killing MQTT** (`sub_420DF6B6(2)`), and transitions to `state = 3`, `countdown = 720`.
4. **Tick 7 (`state 3`):** Calls `sub_420085E2()`, launching **Bluedroid `BTC_TASK` + continuous BLE Mesh ADV-bearer scanning (`sub_420B9CAE` → `sub_420B9532`)** on the single-antenna ESP32-C3 while Wi-Fi is still associated.
   - Because each `sub_420DFCEA` loop tick waits ~5–6s when NTP succeeds vs ~20s when NTP times out (`3 × 5s + 5s`), this triggers at **`~44s`** (fast NTP) or **`~120s`** (blocked NTP).
   - Continuous BLE Mesh scanning starves 2.4 GHz Wi-Fi RX in coex: downlink unicast frames fail to ACK, AP rate control collapses (`72M → 28M`), `hostapd` kicks the client (`disassoc_reason=4` / `wifi_retries`), and passive BLE scans confirm the offline bulb broadcasting **Bluetooth Mesh Proxy (`00001828`)** (`WiZ<last6mac>`).
5. **60-minute recovery (`state 5`, `720 × 5s = 3600s`):** At `59m 55s` (`countdown == 1`), `sub_420DFCEA` posts `sub_420B9B74(22, 0, 0)` → `sub_42014AFC()` **shuts down BLE Mesh**. 5 seconds later, Wi-Fi reconnects cleanly on the first Auth frame in ~10 ms → DHCP (`12`) → 1s later `IP_EVENT_GOT_IP6` (`13`) → loop repeats forever with **`reboots: 0`**.

### 3. Secondary `1.39.4` Bugs Found During IDA Diff
- **`sub_420F2DB6` (`esp_wifi_set_ps` wrapper):** Ends with `seqz a0, a0` (`1 = ESP_OK`), inverted relative to caller `sub_420BEAEE` (`bnez a0`), preventing cached `MEMORY[0x3FC9C5C8]` from ever updating.
- **`sub_420F51EC` (`getTelemetry` promiscuous wrapper):** Times out and blinks the light on `1.39.4`. **Never send `getTelemetry` to `1.39.4` lights.**

---

## The Firmware Fix (Upstream)

In `sub_420E0A16`, restrict the `else` branch to actual disconnect / lost-IP events (`event_id == 4` `WIFI_EVENT_STA_DISCONNECTED` or `event_id == 5` `IP_EVENT_STA_LOST_IP`) instead of matching every `event_id != 12` (specifically ignoring `IP_EVENT_GOT_IP6 = 13`).

---

## Local Workaround & Recovery Tool

### Clearing `pairInfo[1] → 0` on `1.39.x` Lights

Two firmware behaviors govern recovery:
1. **Wi-Fi / SoftAP re-provisioning clears `pairInfo[1]`:** When SoftAP `/complete` (or Manual Wi-Fi pairing in the WiZ app) commits credentials, `sub_420D1D8A()` calls `sub_420C1262()`, erasing internal NVS so `pairInfo` resets to `[0, 0]`.
2. **Getting a bulb into pairing mode (no app deletion required):** Read-only getters (`getSystemConfig`, `getUserConfig`, `getAcc`, `getModelConfig`) work over LAN UDP `38899`, whereas in the `1.39.4` RPC dispatch table (`0x3c1a1e50`) the mutation RPCs `reset` (`flags = 0x404`), `setUserConfig` (`0x004`), `setSystemConfig` (`0x004`), and `setAcc` (`0x004`) require **MQTT (`bit 0x04`)** and return `-32600 Invalid Request` over LAN UDP.
   - **Preferred (preserves rooms, names, scenes, fades, WiZclick & remotes in WiZ Cloud):**
     - **Dedicated bulb/switch:** Power-cycle 3–5× until the bulb(s) pulse in pairing mode, then run `wiz_fix_1394.py fix`.
     - **Shared multi-light switch:** Use [`wiz_fix_1394.py mqtt-reset`](#targeted-mqtt-reset-preferred-for-multi-light-switches) with a temporary router port-redirect or DNS override to reset **only** the allowlisted `1.39.x` MAC(s) into pairing mode without touching other lights on the switch and without deleting them from the WiZ app.
   - **Last-resort fallback (wipes cloud settings):** Deleting a single bulb in the WiZ app / WiZ Pro Dashboard while it is briefly online triggers a cloud MQTT `reset` to that bulb alone, but removes its room, name, scenes, fades, WiZclick, and remote bindings.

Once one or more bulbs are in pairing mode (`WiZConfig_XXXX`), you can either re-add them via Manual / Wi-Fi pairing in the WiZ app, or re-provision them locally with [`wiz_fix_1394.py`](./wiz_fix_1394.py) — zero DNS changes, zero MITM, and zero firewall tricks for SoftAP provisioning itself (the bulb's factory MAC and baked-in MQTT credentials survive reset, and passing your `homeId`/`env`/`rgn` reconnects it cleanly to WiZ Cloud).

### Using `wiz_fix_1394.py`

Clone the repository (the entrypoint [`wiz_fix_1394.py`](./wiz_fix_1394.py) imports the companion pure-stdlib [`wiz1394/`](./wiz1394) package; no third-party packages required, Python 3.10+). Supports automatic subnet discovery and hands-free `--auto-wifi` switching on **macOS** (stock CoreWLAN + `networksetup`) and **Linux** (`nmcli`) — **no manual IP addresses, MAC addresses, or `homeId` lookups needed.**

#### Fastest Workflow: One Command (`fix`)

Copy [`.env.example`](./.env.example) to `.env` (`chmod 600 .env`) once with your IoT SSID/passphrase, home return SSID, and optional IoT CIDR — then run `fix` with **zero flags and zero prompts** (explicit CLI flags always override `.env`, and `--no-env` ignores it):

```sh
# One-time setup (gitignored):
cp .env.example .env && chmod 600 .env   # fill in WIZ_WIFI_SSID, WIZ_WIFI_PW, WIZ_RETURN_SSID, WIZ_CIDR

# Fix ALL 1.39.x bulbs currently in pairing mode (zero prompts):
python3 wiz_fix_1394.py fix

# Fix ONE specific bulb by IP (pass --force to skip the 150s health pre-check):
python3 wiz_fix_1394.py fix --ip 192.0.2.41

# Fix ONE specific bulb already in pairing mode by MAC:
python3 wiz_fix_1394.py fix --mac 444f8e000001
```

Or pass flags directly without a `.env` file:

```sh
python3 wiz_fix_1394.py fix --cidr 192.0.2.0/24 --ssid "Your-IoT-2.4G" --return-ssid "YourHomeWiFi"
```
- **Automatic skipping of healthy bulbs:**
  - Non-`1.39.x` bulbs (such as `1.38.0`) are always skipped unless `--allow-other-fw` is passed.
  - `fix --ip <IP>`: monitors the bulb for 150s first (past both the ~44s and ~123s drop windows) and **skips it automatically if it stays online** (pass `--force` or `--check-seconds 0` to bypass).
  - `backup --cidr <SUBNET> --watch 3900`: monitors discovered `1.39.x` bulbs and **skips any that stay continuously online for 150s**, saving backups for bulbs that drop offline (pass `--include-healthy` to back up all `1.39.x` bulbs).
  - `discover --cidr <SUBNET> --check`: tests all currently online `1.39.x` bulbs for 150s to show which ones are healthy vs dropping.
- *(Why not by WiZ light name? WiZ bulbs do not store or expose their app display name over local UDP `38899` — names live only in WiZ Cloud / Home Assistant.)*
- Without `.env`, interactive runs prompt securely for your IoT Wi-Fi passphrase (hidden input, never stored in shell history), or you can pass `--password-file /path/to/pw.txt` or `--password-env WIZ_WIFI_PW` plus `--ack-open-ap`.
- Add `--dry-run` first to verify Wi-Fi scanning, `homeId`/`rgn` auto-detection, credentials, and SoftAP preflight without switching Wi-Fi.
- Optional flags: `--backup-dir ./backups` (strict MAC allowlist), `--count N` (assert exactly `N` bulbs commit), `--idle-timeout 30`, `--home-from <BULB_IP>`, `--home-id <ID> --reg <RGN>`, `--verify-seconds 0`, or `--manual-wifi` (with `--ip` or `--mac`).

#### Strict Allowlist Workflow (Auto-Discover & Back Up First)

If you want to back up every `1.39.x` bulb first and restrict `batch` strictly to those exact MACs:

```sh
# 1. See all currently online WiZ bulbs on your network (2 seconds, zero manual IPs):
python3 wiz_fix_1394.py discover --cidr 192.0.2.0/24   # or omit --cidr on flat Wi-Fi

# 2. Auto-backup all 1.39.x bulbs (add --watch 3900 to catch sleeping bulbs over a 65m cycle):
python3 wiz_fix_1394.py backup --cidr 192.0.2.0/24 --backup-dir ./backups --watch 3900

# 3. Put those bulbs into pairing mode (3-5x power cycle), then provision ONLY backed-up MACs:
python3 wiz_fix_1394.py batch \
  --backup-dir ./backups \
  --cidr 192.0.2.0/24 \
  --ssid "Your-IoT-2.4G" \
  --return-ssid "YourHomeWiFi"

# 4. Standalone verification of all backed-up bulbs (or all online 1.39.x bulbs on a CIDR):
python3 wiz_fix_1394.py verify --backup-dir ./backups --duration 300
```

*(Single-bulb `provision --backup ... --mac ...` and explicit `backup --ip ... --mac ...` / `--target IP:MAC` also remain supported. On macOS, `--return-ssid` is required when macOS redacts the active SSID; on Linux, the active NetworkManager connection UUID is captured automatically.)*

#### Targeted MQTT Reset (Preferred for Multi-Light Switches)

When an affected `1.39.x` bulb shares a wall switch with many healthy lights, **`mqtt-reset`** is the preferred way to put **only** that bulb into `WiZConfig_XXXX` pairing mode — avoiding both a 3–5× switch flip across the whole circuit and deleting the bulb from the WiZ app (so its room, name, scenes, fades, WiZclick, and remote bindings re-sync automatically from WiZ Cloud once re-provisioned):

1. **Start the allowlisted local MQTT reset listener** (generates an ephemeral self-signed TLS cert, listens on TCP `8883`, ignores all non-target MACs, verifies `1.39.x` firmware from `syncInit`, and never logs or saves device MQTT passwords):
   ```sh
   python3 wiz_fix_1394.py mqtt-reset --mac 444f8e000001
   ```
2. **Temporarily redirect outbound MQTT (`TCP 8883`) on your router or local DNS** to the computer running `mqtt-reset` (using either generic approach):
   - **Per-IP port redirect / DNAT (recommended — zero impact on other bulbs):** On your router/firewall, redirect outbound `TCP 8883` sourced from **only the target bulb's IP** to `<your-computer-IP>:8883` (ensure your host firewall allows inbound `TCP 8883` from the IoT subnet).
   - **Temporary local DNS override (simplest):** On your local DNS resolver, temporarily point `<rgn>.mqtt.wiz.world` (e.g. `eu.mqtt.wiz.world` or `us.mqtt.wiz.world`, matching your bulbs' `rgn`) to `<your-computer-IP>`. Any other bulbs that happen to connect are safely ignored because `mqtt-reset` only resets allowlisted `--mac` targets.
3. **Wait for the target bulb to connect** (automatically at its next wake, or immediately after a single off/on power cycle). Note that `1.39.4` tears down Wi-Fi immediately on `reset` (so disconnecting before a JSON-RPC reply is normal), and after rebooting it spends **~60 seconds** in SmartConfig/BLE pairing before opening **`WiZConfig_XXXX` SoftAP** for 10 minutes.
4. **Always remove the temporary router/DNS rule as soon as `mqtt-reset` exits** (whether it confirmed, sent, timed out, skipped, or you pressed Ctrl-C), then run `python3 wiz_fix_1394.py fix --mac 444f8e000001` (or `batch --backups ...` / `fix --backup-dir ...` for multiple allowlisted targets). If you previously blocked the bulb from WAN, re-allow outbound access to `<rgn>.mqtt.wiz.world:8883` afterward so WiZ Cloud automatically re-syncs its room, name, fades, WiZclick, and remote bindings.

### Security & Privacy Notes
- **SoftAP obfuscation vs. confidentiality:** WiZ's `WiZConfig_XXXX` SoftAP is an open Wi-Fi network and its `/pairing` AES key is derived from a public intermediate certificate (`Let's Encrypt Authority X3`, issued by `DST Root CA X3`) with the offsets and IV sent in plaintext. Anyone within 2.4 GHz radio range sniffing SoftAP traffic — or operating a rogue `WiZConfig_XXXX` AP — can recover the submitted Wi-Fi passphrase. Use an isolated IoT SSID with replaceable credentials whenever possible, and prefer `--backup-dir` (strict MAC allowlist) over `--any-pairing` in dense multi-unit buildings.
- **Home Wi-Fi credentials:** `--auto-wifi` never reads or passes your home Wi-Fi passphrase; it reconnects using your existing saved OS profile (macOS preferred networks / Linux NetworkManager).
- **Redacting logs:** Never share backup JSON files or unredacted terminal logs containing your real `homeId`, MAC addresses, SSIDs, or LAN IPs publicly.

### Running Tests
```sh
python3 -m unittest -v test_wiz_fix_1394.py
```
