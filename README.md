# WiZ Firmware `1.39.x` 65-Minute Drop Loop — Root Cause Analysis & Local Fix

## Plain-English Summary

**What is happening?**
After updating to firmware **`1.39.x`** (such as `1.39.4`), some older WiZ lights get stuck in a loop where they connect to Wi-Fi for about **1–2 minutes**, go **offline for ~60 minutes**, come back for 1–2 minutes, and repeat forever. They are not crashing or rebooting, and your Wi-Fi router is not the problem.

**Why does it happen?**
A bug in firmware `1.39.x` misreads a normal IPv6 network setup event as a Wi-Fi disconnect. On lights that were originally set up using WiZ's older Bluetooth pairing mode, this false "disconnected" signal causes the light to turn on a 60-minute Bluetooth fallback mode. Because the chip only has one shared 2.4 GHz radio, continuous Bluetooth scanning drowns out Wi-Fi until the 60-minute timer expires — then Wi-Fi reconnects, IPv6 fires again, and the cycle starts over.

**Who is affected?**
- **Affected:** Lights running **`1.39.x`** that were originally paired with the older Bluetooth Mesh method (often lights set up a few years ago).
- **Not affected:** Lights still on **`1.38.0`** (even old ones), and lights paired more recently via **Wi-Fi / Manual pairing**.

**What can you do right now?**
1. **If you still have older lights on `1.38.0`:** Don't reset them. Blocking their internet access on your router prevents them from auto-updating to `1.39.x` until WiZ releases a fixed firmware (`1.39.5+`).
2. **If a light is already on `1.39.x` and dropping every hour:** Resetting that light and re-pairing it using **Wi-Fi / Manual pairing** (instead of Bluetooth) clears the legacy flag and stops the drop loop permanently.
   - *Tip for multi-light wall switches:* Instead of flipping the wall switch 3–5 times (which resets every light on that circuit), delete **only the affected light** in the WiZ app while it is briefly online to reset just that one light.
   - You can then re-add it via Manual/Wi-Fi pairing in the WiZ app, or use the standalone local recovery script ([`wiz_fix_1394.py`](./wiz_fix_1394.py)) included in this repo.

The rest of this document covers the full technical diagnosis, firmware reverse engineering (`1.38.0` vs `1.39.4`), the one-line fix WiZ needs to ship, and step-by-step instructions for [`wiz_fix_1394.py`](./wiz_fix_1394.py).

---

## Technical Details & Symptoms

After updating from `1.38.0` to `1.39.x` (observed on `1.39.4`), affected lights enter a deterministic infinite loop:

1. Bulb connects to Wi-Fi and answers local UDP (`38899`) and MQTT normally for **~44 seconds** (fast NTP) to **~123 seconds** (slow/blocked NTP).
2. Bulb tears down MQTT, then goes **~90% RX-deaf** on 2.4 GHz Wi-Fi while continuing to transmit occasional uplinks (ARP/NTP).
3. AP rate control collapses (`72M → 28M`), `hostapd` disconnects the client (`disassoc_reason=4` / `wifi_retries`), and even open 802.11 Auth/Assoc responses at `-47 dBm` are missed.
4. During the offline window, the bulb broadcasts **Bluetooth Mesh Proxy (`00001828`)** advertisements (`WiZ<last6mac>`).
5. **60 minutes later**, the bulb shuts down BLE Mesh, reconnects to Wi-Fi on the very first Auth frame in ~10 ms, stays online for another ~44–123 seconds, and repeats forever — with **`reboots: 0`** (no crash/watchdog reboot occurs).

Meanwhile, identical hardware on `1.38.0` and re-paired `1.39.4` lights on the exact same AP/channel stay online indefinitely with zero drops.

---

## How It Was Diagnosed

### 1. Differential Elimination
Before blaming firmware, the following factors were systematically tested and ruled out:
- **AP / channel / BSSID:** Healthy and failing `1.39.4` lights of identical hardware (`ESP25_SHRGB_01`) shared the exact same APs and channels.
- **Hardware batch / age:** Identical 2023-batch `ESP25_SHRGB_01` downlights that had been re-paired later ran `1.39.4` with zero drops (`60+ hours` continuous association).
- **SpaceSense / CSI / RF wall switches:** Wiping SpaceSense virtual sensors and confirming `getWifiBeaconing: {enable: 0}` and `getWifiProcessing.beaconMac: "000000000000"` across all lights still reproduced the drop at `+48s`; all healthy `1.39.x` lights also had paired RF wall switches.
- **Light-sleep / power-save (`ps: 1 → 0`):** Disabling modem/light sleep via `setModelConfig` still dropped at `+50s`.
- **Light state (`ON` vs `OFF`) & WAN access:** Failing lights dropped both ON and OFF, both with full WAN access (starting `+3m` after OTA) and when connected to a local MQTT broker.
- **ESP-IDF / `sdkconfig` / BLE HAL:** Full RV32IMC function-level binary diff between `1.38.0` and `1.39.4` showed `3,567 / 3,688` (96.7%) exact ESP-IDF matches (same ESP-IDF commit `509fc0b88b-dirty`), identical BLE HAL, and byte-for-byte identical firmware code between `ESP25_SHRGB_01` and `ESP24_SHRGBW_01` `1.39.4` builds.

### 2. The Exact `1.38.0` → `1.39.4` Firmware Bug

In `1.39.x`, WiZ introduced a new ~9.4 KB HAL wrapper layer (`0x420f0fc2..0x420f5cb8`) and rewrote the network supervisor's Wi-Fi event callback:

- **In `1.38.0` (working):** The network supervisor (`sub_420DF034`) registered a high-level connection-state observer (`sub_420DEFF6` via `sub_420DBFBC`) that only reacted when the Wi-Fi connection state transitioned out of `5` (`GOT_IP`). IPv6 address events did not affect it.
- **In `1.39.4` (broken):** The supervisor (`sub_420DFCEA`) registers **`sub_420E0A16`** on raw Wi-Fi/IP event-bus slot 11 (`sub_420F4732(11, &sub_420E0A16, ...)`):

```c
// 1.39.4 sub_420E0A16(void *ctx, int event_id)
if (event_id == 12) {          // 12 = IP_EVENT_STA_GOT_IP (IPv4)
    sub_420E0A3E(2);           // state = 2 (CONNECTED)
} else {                       // BUG: matches EVERY other Wi-Fi/IP event!
    if (*(int *)(ctx + 16) == 6)
        return 1;
    sub_420E0A3E(1);           // falsely sets state = 1 (DISCONNECTED)
}
return 1;
```

On every Wi-Fi association, `sub_420F4262` (`WIFI_EVENT` / `IP_EVENT` dispatcher) executes:
1. `WIFI_EVENT_STA_CONNECTED` (`t = 0.00s`): calls `esp_netif_create_ip6_linklocal()` (`0x42142c74`), initiating ~1.0s IPv6 DAD locally (even on IPv4-only VLANs).
2. `IP_EVENT_STA_GOT_IP` (`t ≈ +0.08s`): DHCP completes → dispatches **`event_id = 12`** → `sub_420E0A16` sets `state = 2` (`CONNECTED`).
3. `IP_EVENT_GOT_IP6` (`t ≈ +1.1s` for `fe80::...` link-local DAD, and again at `+3.4s` if SLAAC ULA/GUA is present): dispatches **`event_id = 13` (`0x0D`)** to all 14 callbacks → `sub_420E0A16` sees **`13 != 12`** and **falsely marks the connected light as `DISCONNECTED` (`state = 1`)**.

### 3. Exact Chain Reaction (Why Only Some Lights Drop)

`sub_420E0A3E()` only writes `state` — and `sub_420DFCEA` only runs the offline BLE-Mesh fallback state machine — when NVS **`pairInfo[1] != 0`** (`MEMORY[0x3FC9CC9D]`):

- Lights originally paired via **legacy BLE Mesh** (`sub_420D0EA0` bit `0x10` → `sub_420085A4(2, 1)`) have **`pairInfo[1] == 1`**, which `rpc_syncInit` preserves indefinitely.
- Lights paired via **modern Wi-Fi / SoftAP / WiZ v2** have **`pairInfo[1] == 0`**, making `sub_420E0A3E()` a complete no-op.

When `pairInfo[1] == 1` and `IP_EVENT_GOT_IP6 (13)` sets `state = 1`:
1. **Tick 1 (`state 1`):** Transitions to `state = 6`, `countdown = 4`.
2. **Ticks 2–5 (`state 6`, `4 → 0`):** Calls `sub_420F4966()` (`wifi_connect`), which returns `2` immediately because Wi-Fi is **already connected** (`MEMORY[0x3FC9F8EC] == 3`), so `IP_EVENT_STA_GOT_IP (12)` never re-fires.
3. **Tick 6 (`state 6`, `countdown == 0`):** Calls `sub_42001BE0()`, **killing MQTT** (`sub_420DF6B6(2)`), and transitions to `state = 3`, `countdown = 720`.
4. **Tick 7 (`state 3`):** Calls `sub_420085E2()`, launching **Bluedroid `BTC_TASK` + continuous BLE Mesh ADV-bearer scanning (`sub_420B9CAE` → `sub_420B9532`)** on the single-antenna ESP32-C3 while Wi-Fi is still associated.
   - Because each `sub_420DFCEA` tick takes ~5–6s when NTP succeeds vs ~20s when NTP times out (`3 × 5s + 5s`), this triggers at **`~44s`** (fast NTP) or **`~120s`** (blocked NTP).
   - Continuous BLE Mesh scanning starves 2.4 GHz Wi-Fi RX in coex → `wifi_retries` → `hostapd` kicks the light (`disassoc_reason=4`) → passive BLE scan confirms the light broadcasting **Bluetooth Mesh Proxy (`00001828`)** (`WiZ<last6mac>`).
5. **60-minute recovery (`state 5`, `720 × 5s = 3600s`):** At `59m 55s` (`countdown == 1`), `sub_420DFCEA` posts `sub_420B9B74(22, 0, 0)` → `sub_42014AFC()` **shuts down BLE Mesh**. 5 seconds later, Wi-Fi reconnects cleanly in ~10 ms → DHCP (`12`) → 1s later `IP_EVENT_GOT_IP6` (`13`) → loop repeats forever.

### 4. Secondary `1.39.4` Bugs Found During Diff
- **`sub_420F2DB6` (`esp_wifi_set_ps` wrapper):** Ends with `seqz a0, a0` (`1 = ESP_OK`), inverted relative to caller `sub_420BEAEE` (`bnez a0`), preventing cached `MEMORY[0x3FC9C5C8]` from ever updating.
- **`sub_420F51EC` (`getTelemetry` promiscuous wrapper):** Times out and blinks the light on `1.39.4`. **Never send `getTelemetry` to `1.39.4` lights.**

---

## The Firmware Fix (For WiZ `1.39.5+`)

In `sub_420E0A16`, restrict the `else` branch to actual disconnect / lost-IP events (`event_id == 4` `WIFI_EVENT_STA_DISCONNECTED` or `event_id == 5` `IP_EVENT_STA_LOST_IP`) instead of matching every `event_id != 12` (specifically ignoring `IP_EVENT_GOT_IP6 = 13`).

---

## Local Workaround & Recovery Procedure

### What about lights still on `1.38.0`?
Lights on `1.38.0` are **not affected** even if they have `pairInfo[1] == 1`. If you have legacy-paired `1.38.0` lights, blocking their WAN access until WiZ ships `1.39.5+` prevents them from auto-updating into the drop loop — you do not need to reset them.

### Fixing lights already on `1.39.4` (clearing `pairInfo[1] → 0`)

Firmware analysis confirms two key facts:
1. **Re-provisioning via Wi-Fi/SoftAP clears `pairInfo[1]`:** When SoftAP `/complete` (or Manual Wi-Fi pairing in the WiZ app) commits credentials, `sub_420D1D8A()` calls `sub_420C1262()`, erasing the internal NVS namespace (`pairInfo` resets to `[0, 0]`).
2. **Reset is MQTT-only:** In the `1.39.4` RPC dispatch table (`0x3c1a1e50`), `reset` (`flags = 0x404`), `setUserConfig` (`0x004`), and `setSystemConfig` (`0x004`) require **MQTT (`bit 0x04`)** and return `-32600 Invalid Request` over ordinary LAN UDP `38899`.
   - **Multi-light wall switch (no switch flipping):** Delete **only the single affected bulb** in the WiZ app or WiZ Pro Dashboard while it is briefly online — WiZ Cloud sends MQTT `reset` to just that one bulb.
   - **Standalone lamp / single-bulb switch:** Power-cycle it 3–5× into pairing mode.

Once that single bulb is in pairing mode, you can either:
- **Re-add it via Manual / Wi-Fi pairing** in the WiZ v2 app, **or**
- **Re-provision it locally with [`wiz_fix_1394.py`](./wiz_fix_1394.py)** (works with real WiZ Cloud MQTT — zero DNS changes, zero MITM, zero firewall tricks — because the bulb's factory MAC and baked-in MQTT credentials survive reset, and passing your existing `homeId`/`env`/`rgn` reconnects it cleanly to WiZ Cloud).

### Using `wiz_fix_1394.py`

No third-party packages required (pure Python 3.10+ stdlib).

#### Step 1: Back up the bulb's local config (waits automatically for wakeup)
```sh
python3 wiz_fix_1394.py backup \
  --ip 192.0.2.41 \
  --mac 444f8e000001
```
This waits until the bulb wakes from its 60-minute sleep (or wakes immediately if power-cycled), checks that it is running `1.39.x`, and writes a backup JSON (`wiz_backup_<mac>_<ts>_<rand>.json`).

#### Step 2: Put ONLY that single bulb into pairing mode
- Multi-light switch: delete that one bulb in the WiZ app / WiZ Pro Dashboard while online (triggers MQTT `reset`), **or**
- Standalone lamp: power-cycle 3–5× until it pulses in pairing mode.

#### Step 3: Re-provision locally via SoftAP (`192.168.56.1`) & verify stability
```sh
python3 wiz_fix_1394.py provision \
  --backup wiz_backup_444f8e000001_....json \
  --mac 444f8e000001 \
  --ssid "Your-IoT-2.4G"
```
(You can also pass `--password-env WIZ_WIFI_PW`, `--password-file /path/to/single_line_pw.txt`, or `--open-network`; pass `--dry-run` first to validate everything without sending requests.)

The script will:
1. Preflight `192.168.56.1` for local adapter conflicts (e.g., VirtualBox host-only adapters).
2. Prompt you to join the bulb's open `WiZConfig_XXXX` network (note: `XXXX` comes from the ESP32-C3 SoftAP MAC, which can differ by `+1` from the station MAC; the script verifies the exact station MAC via `GET /device` on every poll).
3. Submit your Wi-Fi credentials + backed-up `homeId`/`env`/`rgn` to `POST /pairing` (using the firmware's public DST Root CA X3 PEM obfuscation).
4. Poll `GET /device` until `status == 5`, capture the bulb's newly assigned LAN IP from `/device`, and send `POST /complete` to commit NVS with `pairInfo = [0, 0]`.
5. Wait for you to return to your LAN, confirm `mac`, `homeId`, and `rgn`, and poll `getSystemConfig` for **300 seconds** to verify the drop loop is gone.

*(Room assignment, fade settings, and paired accessories are MQTT-only RPCs: if the bulb was power-cycled without deleting it in the app, they re-sync from WiZ Cloud on `syncInit` once online; if you deleted the bulb in the app to trigger MQTT `reset`, re-assign its room/fade/accessories in the WiZ app.)*

#### Step 4: Standalone stability check (optional)
```sh
python3 wiz_fix_1394.py verify \
  --ip 192.0.2.41 \
  --mac 444f8e000001 \
  --duration 300
```

### Security & Privacy Notes
- **SoftAP obfuscation vs. confidentiality:** WiZ's `WiZConfig_XXXX` SoftAP is an open Wi-Fi network and its `/pairing` AES key is derived from a public certificate (`DST Root CA X3`) with the offsets and IV sent in plaintext. Anyone within 2.4 GHz radio range sniffing SoftAP traffic can recover the submitted Wi-Fi passphrase. Use an isolated IoT SSID with replaceable credentials whenever possible.
- **Redacting logs:** Never share backup JSON files or unredacted terminal logs containing your real `homeId`, MAC addresses, SSIDs, or LAN IPs publicly.

### Running Tests
```sh
python3 -m unittest -v test_wiz_fix_1394.py
```
