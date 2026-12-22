# WiZ 1.39.4 hourly Wi-Fi disconnects — diagnosis and recovery

## Does this match your problem?

After updating to firmware `1.39.4`, affected WiZ lights connect to Wi-Fi for about 1–2 minutes, drop offline for roughly 60 minutes, reconnect for another 1–2 minutes, and repeat indefinitely. The investigated bulbs exhibited this loop with `reboots: 0` even on an IPv4-only network.

Two identical bulbs on the same network and firmware can behave differently:

- **Affected:** Lights on `1.39.4` originally paired using WiZ's older Bluetooth Mesh pairing mode (stored in NVS as `pairInfo[1] != 0`).
- **Not affected:** Lights still on `1.38.0`, and lights paired over Wi-Fi / Manual SoftAP (`pairInfo[1] == 0`).

The workaround is to re-pair affected bulbs over **Manual Wi-Fi (SoftAP)** pairing (`WiZConfig_XXXX`), which clears `pairInfo[1] → 0`. No firmware downgrade is needed.

---

## Recover a light using the WiZ app

Do **not** delete the bulb from the WiZ app first. Keeping it in your WiZ home avoids wiping the cloud device record.

1. Turn the light off and back on 3 or 5 times, leaving 1–2 seconds between each power-on, until it starts pulsing.
2. Confirm you are in **Manual Wi-Fi (SoftAP)** pairing mode, not Smart pairing:

| Light behavior | Pairing mode | What to do |
|---|---|---|
| Gentle blue or cool-white pulse | Smart pairing | Leave the light on for about 1 minute, or switch it off and back on once more while pulsing. |
| Purple double pulse (color bulbs) or white double pulse (white bulbs) | Manual Wi-Fi pairing (SoftAP) | Check your phone's Wi-Fi list for `WiZConfig_XXXX`. The bulb is ready. |

3. Add the light in the same WiZ home using **Manual pairing** in the WiZ app, and join `WiZConfig_XXXX` when prompted. If your phone warns that the network has no internet, stay connected.
4. Confirm the bulb stays online past the first 2–3 minutes, then check its room, name, scenes, fade settings, WiZclick behavior, and remote bindings in the WiZ app (some settings may need to be reapplied).

*For lights still on `1.38.0`: blocking their WAN access prevents automatic updates until a firmware fix is available, though blocking WAN also disables cloud app control and remote sync.*

---

## Recover lights using the Python tool

[`wiz_fix_1394.py`](./wiz_fix_1394.py) (with companion package [`wiz1394/`](./wiz1394)) automates discovery, local config backup, SoftAP re-provisioning, and post-fix stability verification.

### Before you start

> [!WARNING]
> **Wi-Fi password exposure:** During Manual pairing, the bulb creates an open Wi-Fi network (`WiZConfig_XXXX`) and obfuscates submitted credentials with a key derived from a public intermediate certificate. Anyone within 2.4 GHz radio range monitoring the exchange or impersonating `WiZConfig_XXXX` can recover the submitted Wi-Fi password. Use an isolated IoT SSID with a replaceable password whenever possible, and restrict provisioning to known bulbs with `--mac` or `--backup-dir` rather than unrestricted `fix`.

- **Requirements:** Python 3.10+ (no third-party Python packages). Automatic Wi-Fi switching works on macOS (stock CoreWLAN + `networksetup`) and Linux (`nmcli` + `ip`). The optional `mqtt-reset` subcommand uses the `openssl` CLI unless `--cert` and `--key` are provided.
- **Optional `.env` file:** Copy [`.env.example`](./.env.example) to `.env` and run `chmod 600 .env` (files containing `WIZ_WIFI_PW` or a custom `--password-env` variable are rejected on POSIX if group/world-readable). Uncomment `WIZ_CIDR` only if your bulbs are on a separate IoT VLAN; uncomment `WIZ_ACK_OPEN_AP=1` only after reading the SoftAP warning above. Explicit CLI flags and existing shell environment variables take precedence over `.env`, and `--no-env` ignores `.env` (shell env vars still apply).
- **Firmware filter:** The tool targets `1.39.x` (`1.39.<patch>`) by default and skips other versions (such as `1.38.0`). Pass `--allow-other-fw` only as an explicit advanced override.

### Choosing the right command

| Situation | Recommended command | Notes |
|---|---|---|
| Bulb still configured, known IP | `python3 wiz_fix_1394.py fix --ip 192.0.2.41` | Reads MAC/`homeId`/`rgn`, runs a 150s health pre-check (skips if healthy; pass `--force` to bypass), saves backup, then waits for `WiZConfig_XXXX`. |
| Already in Manual pairing, another bulb online in the same home | `python3 wiz_fix_1394.py fix --mac 444f8e000001` | Auto-detects `homeId`/`rgn` from another online bulb. Get the full 12-hex MAC from your router or app (`discover` prints redacted MACs). |
| Previously backed up | `python3 wiz_fix_1394.py fix --backup-dir ./backups` | Strict MAC allowlist from saved backup JSON files. |
| Household's only bulb, already reset | `python3 wiz_fix_1394.py fix --mac 444f8e000001 --home-id <ID> --reg <RGN>` | Or use Manual pairing in the WiZ app when no backup or sibling bulb is available. |
| Multiple intended bulbs already in Manual pairing | `python3 wiz_fix_1394.py fix` | **Unrestricted:** provisions *any* eligible `1.39.x` `WiZConfig_XXXX` AP in radio range (including a neighbor's). Prefer `--mac` or `--backup-dir` in multi-unit buildings. |

Pass `--ssid`, `--cidr` (for cross-VLAN IoT subnets), and `--return-ssid` (saved Wi-Fi SSID on macOS when redacted, or NetworkManager profile name on Linux) on the command line if not set in `.env`. Add `--dry-run` first to check scanning, `homeId`/`rgn` resolution, input validation, and SoftAP conflict checks without switching Wi-Fi (`--dry-run` does not verify that the Wi-Fi passphrase is accepted by your AP).

Run `python3 wiz_fix_1394.py <subcommand> --help` for full options (`--manual-wifi`, `--count N` to stop after `N` bulbs, `--verify-seconds`, `--password-file`, `--password-env`, `--home-from`).

### Multiple lights and backups

```sh
# 1. List online WiZ bulbs (omit --cidr on flat Wi-Fi; add --check for a 150s drop test):
python3 wiz_fix_1394.py discover --cidr 192.0.2.0/24

# 2. Watch for a full 65-minute cycle, skipping healthy 1.39.x bulbs and backing up dropping ones:
#    (Add --include-healthy to back up all 1.39.x bulbs instead of filtering.)
python3 wiz_fix_1394.py backup --cidr 192.0.2.0/24 --backup-dir ./backups --watch 3900

# 3. Provision all backed-up bulbs (automatically processed in waves of 4 by default):
python3 wiz_fix_1394.py batch --backup-dir ./backups --cidr 192.0.2.0/24 --ssid "Your-IoT-2.4G" --return-ssid "YourHomeWiFi"

#    Or combine with --mqtt-reset (with a temporary router TCP 8883 redirect) so each wave
#    is only reset AFTER the previous wave is provisioned and confirmed back on LAN:
python3 wiz_fix_1394.py fix --backup-dir ./backups --mqtt-reset

# 4. Standalone stability verification:
python3 wiz_fix_1394.py verify --backup-dir ./backups --duration 300
```

> [!IMPORTANT]
> **Automatic wave batching (`--batch-size 4` by default):** Each bulb's `WiZConfig_XXXX` SoftAP expires after **10 minutes** (after a ~60s Smart pairing phase), after which an unconfigured bulb exits pairing until power-cycled. When you pass more than 4 bulbs to `fix --backup-dir`, `batch`, or `mqtt-reset`, the tool automatically processes them in **waves of 4** — resetting or prompting for the next wave **only after the current wave finishes** (and stopping before touching later waves if a wave fails). Keep your computer in strong 2.4 GHz range of the room you are working on, especially for fixtures with inaccessible wall switches.

*(Why not select bulbs by WiZ app name? Bulbs do not expose their app display name over local UDP `38899`; names live in WiZ Cloud / Home Assistant.)*

### Shared switches and targeted MQTT reset

When an affected bulb shares a wall switch with many healthy lights, you have three ways to put it into pairing mode:

| Method | Affects other lights on switch? | Deletes bulb from WiZ app? | Extra setup |
|---|---|---|---|
| Power-cycle switch 3–5× | Yes | No | None |
| `wiz_fix_1394.py mqtt-reset` | No | No | Temporary router port-redirect or DNS override |
| Delete single bulb in WiZ app / Pro Dashboard | No | Yes (wipes room/fades/remotes) | Bulb must be briefly online |

**`mqtt-reset` only puts the target bulb(s) into pairing mode.** It does not provision Wi-Fi or complete recovery by itself — for multi-bulb hands-free recovery, pass `--mqtt-reset` directly to `fix --backup-dir <DIR>` (or `batch`) so the tool automatically resets and provisions in waves of `--batch-size 4` and never resets Wave 2 before Wave 1 is back on LAN. Keep your computer within strong 2.4 GHz range of the target room, especially for lights whose wall switches or breakers are hard to reach.

1. Start the allowlisted listener (default timeout: **3,900s / 65 minutes** to cover a full sleep cycle; generates an ephemeral TLS cert, ignores non-target MACs, verifies `1.39.x` firmware in `syncInit`, and never logs or saves MQTT passwords):
   ```sh
   python3 wiz_fix_1394.py mqtt-reset --mac 444f8e000001
   ```
2. Temporarily redirect outbound MQTT (`TCP 8883`) to the computer running `mqtt-reset`:
   - **Per-IP port redirect / DNAT (recommended):** Redirect outbound `TCP 8883` sourced from **only the target bulb's IP** to `<your-computer-IP>:8883` (allow inbound `TCP 8883` on your host firewall). Other bulbs keep normal cloud connectivity.
   - **Temporary local DNS override:** Point `<rgn>.mqtt.wiz.world` (e.g., `eu.mqtt.wiz.world` or `us.mqtt.wiz.world`) to `<your-computer-IP>`. Non-target bulbs are rejected without being reset, though their cloud MQTT connections are interrupted until you remove the override.
3. Wait for the target bulb to connect (at its next wake, or immediately after a single off/on flip). On `1.39.4`, `rpc_reset` tears down Wi-Fi immediately before sending a JSON-RPC ack, so `mqtt-reset` typically reports `reset_sent` with a non-zero exit code. After rebooting, the bulb spends **~60 seconds** in Smart pairing before opening `WiZConfig_XXXX` for 10 minutes.
4. **Remove the temporary router redirect or DNS override immediately when `mqtt-reset` exits** — including after a timeout, error, skipped target, or Ctrl-C. The tool cannot change your router configuration.
5. Once `WiZConfig_XXXX` appears, run `python3 wiz_fix_1394.py fix --mac 444f8e000001` (or Manual pairing in the WiZ app).

### Confirm recovery

By default, `fix`, `batch`, and `provision` verify LAN identity (`mac`, `homeId`, `rgn`) and UDP `38899` responsiveness for **300 seconds** after your computer rejoins normal Wi-Fi (past both the ~44s and ~123s drop windows). Check WiZ app settings and Home Assistant availability separately.

---

## Home Assistant and isolated IoT networks

- Local control and discovery use UDP port `38899`. If your lights are on a separate IoT VLAN, pass `--cidr <SUBNET>` (same-VLAN broadcast does not cross routers). See the [Home Assistant WiZ integration documentation](https://www.home-assistant.io/integrations/wiz/) for cross-VLAN considerations.
- Local LAN stability (`verify`) is independent of WiZ Cloud. If you previously blocked WAN access for affected bulbs, re-allow outbound access to `<rgn>.mqtt.wiz.world:8883` after recovery if you want WiZ Cloud app control and settings sync.

---

## Technical investigation

### Firmware comparison and evidence

The root cause was isolated by combining AP association logs, LAN packet captures, local MQTT traces, passive BLE scans, and RV32IMC binary diffing of the `1.38.0` and `1.39.4` ESP32-C3 firmware images in IDA Pro (`ESP25_SHRGB_01` and `ESP24_SHRGBW_01` `1.39.4` builds were confirmed byte-for-byte identical, built on ESP-IDF commit `509fc0b88b-dirty` with identical `sdkconfig` to `1.38.0`). The CLI firmware filter checks `1.39.<patch>` (`wiz1394/validation.py`) because the regression was introduced in the `1.39.x` Wi-Fi HAL rewrite, though disassembly specifically verified `1.38.0` vs. `1.39.4`.

### IPv6 event handling

Between `1.38.0` and `1.39.4`, WiZ introduced a ~9.4 KB Wi-Fi HAL wrapper layer (`0x420f0fc2..0x420f5cb8`) and replaced the network supervisor's Wi-Fi event callback:

- **In `1.38.0`:** `sub_420DF034` registered a connection-state observer (`sub_420DEFF6` via `sub_420DBFBC`) that reacted only when connection state transitioned out of `5` (`GOT_IP`). IPv6 address events had no effect.
- **In `1.39.4`:** `sub_420DFCEA` registers `sub_420E0A16` on raw Wi-Fi/IP event-bus slot 11 (`sub_420F4732(11, &sub_420E0A16, ...)`):

```c
// 1.39.4 sub_420E0A16(void *ctx, int event_id)
if (event_id == 12) {          // 12 = IP_EVENT_STA_GOT_IP (IPv4)
    sub_420E0A3E(2);           // state = 2 (CONNECTED)
} else {                       // matches every other event delivered to this handler
    if (*(int *)(ctx + 16) == 6)
        return 1;
    sub_420E0A3E(1);           // falsely sets state = 1 (DISCONNECTED)
}
return 1;
```

On every Wi-Fi join, the dispatcher `sub_420F4262` runs:
1. `WIFI_EVENT_STA_CONNECTED` (`t = 0.00s`): unconditionally calls `esp_netif_create_ip6_linklocal()` (`0x42142c74`), starting local IPv6 Duplicate Address Detection even on an IPv4-only VLAN.
2. `IP_EVENT_STA_GOT_IP` (`t ≈ +0.08s`): IPv4 DHCP completes → dispatches `event_id = 12` → `sub_420E0A16` sets `state = 2`.
3. `IP_EVENT_GOT_IP6` (`t ≈ +1.1s` after link-local DAD, and again if SLAAC ULA/GUA is advertised): dispatches `event_id = 13` (`0x0D`) → `sub_420E0A16` sees `13 != 12` and sets `state = 1` (`DISCONNECTED`) while Wi-Fi remains connected.

### Bluetooth Mesh fallback and timing

`sub_420E0A3E()` only updates state — and `sub_420DFCEA` only runs the offline BLE Mesh fallback — when NVS `pairInfo[1] != 0` (`MEMORY[0x3FC9CC9D]`):

- Lights originally paired via legacy BLE Mesh (`sub_420D0EA0` bit `0x10` → `sub_420085A4(2, 1)`) keep `pairInfo[1] == 1` across reboots and `syncInit`.
- Lights paired via Wi-Fi / SoftAP have `pairInfo[1] == 0`, making `sub_420E0A3E()` a no-op.

When `pairInfo[1] == 1` and `event_id = 13` sets `state = 1`:
1. **Tick 1 (`state 1`):** Transitions to `state = 6`, `countdown = 4`.
2. **Ticks 2–5 (`state 6`, `4 → 0`):** Calls `sub_420F4966()` (`wifi_connect`), which returns `2` immediately because Wi-Fi is already associated (`MEMORY[0x3FC9F8EC] == 3`), so `event_id = 12` never re-fires.
3. **Tick 6 (`state 6`, `countdown == 0`):** Calls `sub_42001BE0()`, stopping MQTT (`sub_420DF6B6(2)`), and transitions to `state = 3`, `countdown = 720`.
4. **Tick 7 (`state 3`):** Calls `sub_420085E2()`, starting Bluedroid `BTC_TASK` and continuous BLE Mesh ADV-bearer scanning (`sub_420B9CAE` → `sub_420B9532`) on the single-antenna ESP32-C3 while Wi-Fi is still associated.
   - **Measured time to drop:** ~44s when NTP succeeded (~5–6s per supervisor loop tick) and ~123s when NTP timed out (`3 × 5s + 5s` per tick).
   - **Observed network/RF behavior:** Downlink unicast frames fail to ACK, AP TX rate collapses (`72M → 28M`), `hostapd` disassociates the station (`disassoc_reason=4`), and passive BLE scans confirm the offline bulb advertising Bluetooth Mesh Proxy (`00001828`, `WiZ<last6mac>`).
5. **Calculated 60-minute recovery (`state 5`, `720 × 5s = 3600s`):** At `countdown == 1` (`59m 55s`), `sub_420DFCEA` posts `sub_420B9B74(22, 0, 0)` → `sub_42014AFC()` shuts down BLE Mesh. Five seconds later Wi-Fi reconnects cleanly (`~10 ms`), `event_id = 12` fires, `event_id = 13` fires ~1s later, and the ~61–63 minute cycle repeats indefinitely.

### Why Manual pairing works

When SoftAP `/complete` commits Wi-Fi credentials, `sub_420D1D8A()` calls `sub_420C1262()`, erasing internal NVS so `pairInfo` resets to `[0, 0]`. Read-only getters (`getSystemConfig`, `getUserConfig`, `getAcc`, `getModelConfig`) work over LAN UDP `38899`, whereas in the `1.39.4` RPC dispatch table (`0x3c1a1e50`) mutation RPCs such as `reset` (`flags = 0x404`) and `setUserConfig` (`0x004`) require MQTT (`bit 0x04`) and return `-32600 Invalid Request` over UDP.

### Proposed firmware correction

In `sub_420E0A16`, restrict the disconnect branch to actual disconnect / lost-IP events (`event_id == 4` `WIFI_EVENT_STA_DISCONNECTED` or `event_id == 5` `IP_EVENT_STA_LOST_IP`) instead of matching every `event_id != 12` (specifically ignoring `IP_EVENT_GOT_IP6 = 13`).

### Additional `1.39.4` findings

- **`sub_420F2DB6` (`esp_wifi_set_ps` wrapper):** Ends with `seqz a0, a0` (`1 = ESP_OK`), inverted relative to caller `sub_420BEAEE` (`bnez a0`), preventing cached `MEMORY[0x3FC9C5C8]` from updating.
- **`sub_420F51EC` (`getTelemetry` promiscuous wrapper):** Times out and blinks the light on `1.39.4`. Do not send `getTelemetry` to `1.39.4` lights (the recovery tool enforces a read-only UDP getter allowlist that blocks it).

---

## Security and privacy

- **SoftAP obfuscation:** The `/pairing` AES-256-CBC key is derived from the public `Let's Encrypt Authority X3` certificate with offsets and IV sent in plaintext over an open AP. MAC filtering (`--mac` / `--backup-dir`) limits accidental provisioning of nearby devices, but does not authenticate the AP or provide confidentiality.
- **Home Wi-Fi credentials:** Automatic Wi-Fi switching never reads or transmits your home Wi-Fi passphrase; it reconnects using your existing saved OS profile.
- **Local files and logs:** Keep `.env`, backup JSON files, and unredacted logs private (they may contain your Wi-Fi passphrase, `homeId`, MAC addresses, SSIDs, or LAN IPs).

---

## Running tests

```sh
python3 -m unittest -v test_wiz_fix_1394.py
```
