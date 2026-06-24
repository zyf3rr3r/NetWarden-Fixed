# Hybrid Cutting Approach (ARP Flooding + DHCP Starvation)

This document describes the **Hybrid Approach** added to NetWarden-Fixed, which
combines the existing continuous ARP spoofing with an automatic DHCP-starvation
fallback for WiFi networks, plus a GUI indicator that reports the detected
network type and expected cutting effectiveness.

> **Authorized use only.** These techniques actively disrupt connectivity and
> must only be used on networks you own or are explicitly authorized to test,
> consistent with NetWarden's existing ARP-cutting feature. Running them on
> networks you do not control may be illegal.

## Motivation

ARP spoofing is highly effective on **wired (Ethernet)** segments because the
switch forwards frames at layer 2 and a poisoned ARP cache reliably redirects a
victim's traffic. On **WiFi (802.11)** the same technique is far less reliable:

- Access-point **client isolation** can block station-to-station frames.
- The AP often manages ARP/neighbor state on behalf of clients.
- Wireless frames are encrypted/queued differently than wired frames.

To keep the "cutting" feature useful on WiFi, the application now detects the
link type and engages an additional **DHCP starvation** strategy in parallel.

## The three phases

### Phase 1 - Keep ARP spoofing (Strategy 1, always on)

The original `Killer` behavior is unchanged: while a client is cut, NetWarden
continuously emits spoofed ARP packets impersonating the gateway. This still
works on wired networks and runs on every link type.

### Phase 2 - DHCP starvation on WiFi (Strategy 2, automatic)

When the active adapter is detected as WiFi and at least one client is cut, the
`DhcpStarver` service is started automatically. It floods the DHCP server with
`DHCP DISCOVER` packets, each using a freshly generated random, locally
administered MAC address. A server that allocates a lease per unique client
identifier can have its address pool exhausted, denying new/renewing clients an
IP address. Starvation stops automatically once all clients are restored.

The switch is driven entirely by `NetworkTypeDetector.ShouldUseDhcpStarvation`,
so wired networks continue to use ARP only.

### Phase 3 - GUI "Network Type" indicator

The TUI now shows a persistent status line above the action bar:

| Detected link | Indicator text |
| --- | --- |
| WiFi | `Network type: This is a WiFi network. Cutting effectiveness is 70%.` |
| Wired | `Network type: Wired network. Cutting effectiveness is 100%.` |
| Unknown | `Network type: Network type unknown. Cutting effectiveness may vary.` |

The indicator refreshes on startup, whenever the client list changes, and after
the network interface is changed via **Select Interface**.

## New / changed files

| File | Purpose |
| --- | --- |
| `NetWarden.Core/Services/NetworkTypeDetector.cs` | Classifies the active adapter as WiFi/Wired/Unknown and exposes effectiveness + status text. |
| `NetWarden.Core/Services/DhcpStarver.cs` | Crafts and floods RFC 2131/2132 `DHCP DISCOVER` packets with spoofed MACs. |
| `NetWarden.Core/Services/Killer.cs` | Now detects link type at startup and toggles DHCP starvation based on the hybrid logic. |
| `NetWarden.Core/NetWarden.cs` | Exposes `GetNetworkLinkType`, `GetCuttingEffectiveness`, `GetNetworkStatusText`. |
| `NetWarden.Tui/Controllers/MainController.cs` | Surfaces `NetworkStatusText` / `CuttingEffectiveness` and a `NetworkTypeChanged` event. |
| `NetWarden.Tui/Views/MainView*.cs` | Adds and updates the Network Type indicator label. |

## How link type is detected

`NetworkTypeDetector.Detect` matches the pcap capture device to a managed
`System.Net.NetworkInformation.NetworkInterface` (first by MAC, then by name)
and inspects `NetworkInterfaceType`:

- `Wireless80211` -> **WiFi**
- `Ethernet` / `GigabitEthernet` / `FastEthernet*` -> **Wired**
  (cross-checked against the adapter name, since Linux sometimes reports WiFi
  adapters as Ethernet)
- otherwise -> a name-based heuristic (`wlan`, `wlp`, `wi-fi`, `airport`, ... vs
  `eth`, `enp`, `eno`, `ethernet`, ...)

## DHCP DISCOVER packet structure

The payload is built manually because PacketDotNet 1.4.7 has no BOOTP/DHCP type.
It is a 300-byte BOOTP request (RFC 2131) with DHCP options (RFC 2132):

- `op=1` (BOOTREQUEST), `htype=1` (Ethernet), `hlen=6`
- random 32-bit transaction id (`xid`)
- broadcast flag set (`0x8000`)
- spoofed MAC in `chaddr`
- DHCP magic cookie `63 82 53 63`
- Option 53 (message type = DISCOVER), Option 61 (client identifier),
  Option 55 (parameter request list), Option 255 (end)

The payload is wrapped in `UDP (68 -> 67)` -> `IPv4 (0.0.0.0 -> 255.255.255.255)`
-> `Ethernet (spoofed MAC -> FF:FF:FF:FF:FF:FF)`, with UDP/IPv4 checksums and
lengths recomputed before transmission.

## Tuning

`DhcpStarver` exposes two compile-time constants you can adjust:

- `PacketsPerBurst` (default `25`) - DISCOVER packets per burst.
- `BurstInterval` (default `750 ms`) - delay between bursts.
