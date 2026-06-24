# Nuclear Option: Deauthentication Attack (Strategy 3)

This document describes the **Nuclear Option** — the third and most aggressive
cutting strategy added to NetWarden-Fixed. It sends spoofed IEEE 802.11
Deauthentication frames to forcibly disconnect WiFi clients from their access
point at the radio layer.

> **Authorized use only.** Sending deauthentication frames on networks you do
> not own or are not explicitly authorized to test is illegal in most
> jurisdictions (e.g. the Computer Fraud and Abuse Act in the US, the Computer
> Misuse Act in the UK). This feature is intended for authorized network
> security research and testing only.

---

## How it works

### The 802.11 Deauthentication frame

IEEE 802.11 management frames include a **Deauthentication** frame (type 0,
subtype 12, frame control = `0xC0 0x00`). When a client or AP receives a
deauth frame from the other party, it tears down the 802.11 association
immediately. Because 802.11 management frames are unauthenticated in WPA2
(Protected Management Frames / 802.11w is optional), a spoofed deauth frame
from a third party is indistinguishable from a legitimate one.

### What NetWarden sends

For each targeted client, two deauth frames are sent per burst:

| Direction | Source (spoofed) | Destination | Effect |
| --- | --- | --- | --- |
| AP → Client | Access-point MAC (BSSID) | Target client MAC | Client tears down its association |
| Client → AP | Target client MAC | Access-point MAC (BSSID) | AP drops the client |

Sending both directions ensures the disconnection even when one side ignores
single-direction deauths (common in newer firmware).

**Reason code:** `3` (Leaving / "Deauthenticated because sending STA is
leaving") — the most universally accepted value.

**Rate:** 1 Mbps (lowest, widest coverage). Wrapped in a RadioTap header for
injection via libpcap.

### Burst parameters

| Constant | Default | Description |
| --- | --- | --- |
| `FramesPerClientPerBurst` | `5` | Deauth pairs sent per client per burst |
| `BurstInterval` | `200 ms` | Delay between bursts |

These can be tuned in `DeauthAttacker.cs`.

---

## Requirements

### Adapter: monitor mode + raw injection

The wireless adapter **must** support:
1. **Monitor mode** — the driver must be able to put the adapter into a
   promiscuous 802.11 monitoring state.
2. **Raw frame injection** — the driver must allow sending arbitrary 802.11
   frames via libpcap/WinPcap.

Not all adapters support this. Common adapters that do:
- **Linux:** Most Atheros (ath9k), Ralink (rt2800), and Realtek (rtl8812au)
  chipsets. Check with `iw list | grep -A 10 "Supported interface modes"`.
- **Windows:** Very few built-in adapters; dedicated USB adapters with Airpcap
  or specific Npcap-compatible drivers are usually required.
- **macOS:** Limited support; airport utility can sometimes enable monitor mode.

If the adapter does not support monitor mode, `DeauthAttacker` catches the
exception and sets `IsMonitorModeSupported = false`. The GUI button shows
`[NUKE] N/A` and only Strategies 1 + 2 (ARP + DHCP starvation) remain active.

### Linux: adapter setup

On Linux the adapter must be placed in monitor mode before starting NetWarden,
or the application must run with `CAP_NET_ADMIN`:

```bash
# Option 1: put adapter in monitor mode manually
sudo ip link set wlan0 down
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 up

# Option 2: run with elevated privileges (lets the app set monitor mode)
sudo ./NetWarden.Tui
```

### Windows: Npcap

Npcap must be installed with the **"Support raw 802.11 traffic"** option
enabled. Most built-in WiFi adapters on Windows do not support raw injection
even with Npcap.

---

## Integration with the Hybrid Approach

The Nuclear Option is the third layer of the Hybrid Approach:

| Strategy | Always on | WiFi only | Requires monitor mode |
| --- | --- | --- | --- |
| 1. ARP flooding | Yes | - | No |
| 2. DHCP starvation | No | Yes | No |
| 3. Deauth (Nuclear) | No | Yes | **Yes** |

The Nuclear Option is **not enabled by default**. It must be explicitly
activated by the user via the `[NUKE] OFF` button in the TUI, which appears
only when a WiFi network is detected.

### Effectiveness

| Mode | Estimated effectiveness |
| --- | --- |
| Wired (ARP only) | ~100% |
| WiFi (ARP + DHCP) | ~70% |
| WiFi + Nuclear Option | ~95% |

The ~95% figure accounts for clients with **802.11w (Protected Management
Frames)** enabled, which makes them immune to spoofed deauth frames. Most
consumer devices do not enable PMF by default, but enterprise APs often do.

---

## GUI indicator states

| Indicator text | Meaning |
| --- | --- |
| `WiFi network - Cutting effectiveness: 70% (ARP + DHCP starvation). Enable Nuclear Option for ~95%.` | WiFi, nuclear off |
| `WiFi network - NUCLEAR OPTION ACTIVE (ARP + DHCP starvation + Deauth). Effectiveness: ~95%.` | WiFi, nuclear on, monitor mode OK |
| `WiFi network - Nuclear Option requested but monitor mode NOT supported by adapter. Effectiveness: 70%.` | WiFi, nuclear on, adapter unsupported |
| `Wired network - Cutting effectiveness: 100% (ARP flooding active).` | Wired link |

---

## New files

| File | Purpose |
| --- | --- |
| `NetWarden.Core/Services/DeauthAttacker.cs` | 802.11 deauth frame crafting and flooding service |

## Modified files

| File | Change |
| --- | --- |
| `NetWarden.Core/Services/Killer.cs` | Integrates `DeauthAttacker` as Strategy 3; `EnableNuclearOption` / `DisableNuclearOption` / `NuclearOptionEnabled` |
| `NetWarden.Core/Services/NetworkTypeDetector.cs` | `GetStatusText` now accepts nuclear-option and monitor-mode params |
| `NetWarden.Core/NetWarden.cs` | Exposes `EnableNuclearOption`, `DisableNuclearOption`, `IsNuclearOptionEnabled`, `IsMonitorModeSupported` |
| `NetWarden.Tui/Controllers/MainController.cs` | `ToggleNuclearOption`, `NuclearOptionChanged` event, `IsNuclearOptionEnabled`, `IsMonitorModeSupported` |
| `NetWarden.Tui/Views/MainView.cs` | `[NUKE]` button handler, `UpdateNuclearOptionButton`, `NuclearOptionChanged` subscription |
| `NetWarden.Tui/Views/MainView.Designer.cs` | `nuclearOptionBtn` layout declaration |
