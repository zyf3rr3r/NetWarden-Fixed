# NetWarden - Fixed Edition

This is a fixed and maintained version of the original [NetWarden](https://github.com/amdzy/NetWarden) by amdzy. Since the original repository is no longer actively receiving updates, I have decided to fix the existing bugs and maintain this version to ensure it remains functional.

## Overview

NetWarden is an open-source network management tool that provides features for monitoring and controlling devices on your local network. It allows you to see connected devices, cut or restore their internet access (via ARP spoofing), and protect yourself from similar attacks.

## Fixes in this Version

I have implemented several critical fixes to make the application stable and functional:

*   **Interface Selection:** Fixed a bug where changing the network interface would force an application restart even if canceled, leading to a broken state.
*   **Startup Stability:** Improved auto-detection of network adapters. It now supports various network ranges (not just 192.x) and has better fallbacks.
*   **UI Crash Fixes:** Resolved multiple "off-by-one" errors in the TUI (Terminal User Interface) that caused crashes when interacting with the device list.
*   **Advanced Scanning:** Rewrote the IP scanning logic to correctly handle different subnet masks, ensuring all devices on the network are discovered.
*   **Bounds Checking:** Added safety checks for all row-based operations to prevent crashes during real-time network updates.

## Features

*   **Network Discovery:** Show all devices on the same network.
*   **Device Control:** Cut or restore internet for specific devices or the entire network.
*   **Background Scanning:** Ongoing monitoring for new devices.
*   **Device Nicknames:** Add and persist custom names for your devices.
*   **ARP Defense:** Protect your own machine from ARP spoofing attacks.
*   **Hybrid Cutting (ARP + DHCP Starvation):** Continuous ARP spoofing on wired links, with automatic DHCP-starvation fallback when a WiFi network is detected.
*   **Network Type Indicator:** A live status line shows whether you are on WiFi or wired and the expected cutting effectiveness (e.g. *"This is a WiFi network. Cutting effectiveness is 70%."*).

## Hybrid Approach

This edition adds a Hybrid Approach for the cutting feature. ARP spoofing keeps
working on wired networks; on WiFi, where ARP spoofing is unreliable, the app
automatically engages DHCP starvation while a device is cut, and a GUI indicator
reports the detected network type and effectiveness. See
[`docs/HYBRID_APPROACH.md`](docs/HYBRID_APPROACH.md) for details.

> Use the cutting features only on networks you own or are explicitly authorized to test.

## Prerequisites

*   **Windows:** [Npcap](https://npcap.org/)
*   **Linux/Mac:** [libpcap](https://www.tcpdump.org/)

## Build

To build this project from source, you need the [.NET 8.0 SDK](https://dotnet.microsoft.com/download/dotnet/8.0).

```bash
git clone https://github.com/frenzelferrer/NetWarden-Fixed.git
cd NetWarden-Fixed
dotnet restore
dotnet publish -c Release
```

## Credits

*   Original Author: [amdzy](https://github.com/amdzy)
*   Fixes and Maintenance: [frenzelferrer](https://github.com/frenzelferrer)

## License

This project is licensed under the MIT License.
