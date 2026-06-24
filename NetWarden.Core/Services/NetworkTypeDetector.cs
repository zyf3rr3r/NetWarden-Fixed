using System.Net.NetworkInformation;
using SharpPcap.LibPcap;

namespace NetWarden.Core.Services;

/// <summary>
/// Classifies the active capture adapter as a wired (Ethernet) or wireless (WiFi)
/// link. This drives the "Hybrid Approach": the application keeps using ARP
/// flooding on every link type, but on WiFi it additionally enables a
/// DHCP-starvation fallback because ARP spoofing is far less reliable over
/// 802.11 (client isolation, encrypted/managed frames, AP-side ARP handling).
/// </summary>
public enum NetworkLinkType
{
    Unknown = 0,
    Wired = 1,
    WiFi = 2
}

public static class NetworkTypeDetector
{
    /// <summary>
    /// The detected link type for the currently selected adapter.
    /// Defaults to <see cref="NetworkLinkType.Unknown"/> until
    /// <see cref="Detect"/> has been called.
    /// </summary>
    public static NetworkLinkType LinkType { get; private set; } = NetworkLinkType.Unknown;

    /// <summary>
    /// Approximate effectiveness (0-100) of the "cutting" feature on the
    /// detected link type. Wired ARP spoofing is near total; WiFi is degraded.
    /// </summary>
    public static int CuttingEffectiveness => LinkType switch
    {
        NetworkLinkType.Wired => 100,
        NetworkLinkType.WiFi => 70,
        _ => 0
    };

    /// <summary>
    /// Whether DHCP starvation should be engaged as part of a cut on this link.
    /// We only auto-engage the more aggressive DHCP path on WiFi networks where
    /// ARP spoofing alone is unreliable.
    /// </summary>
    public static bool ShouldUseDhcpStarvation => LinkType == NetworkLinkType.WiFi;

    /// <summary>
    /// Inspects the supplied pcap device, matches it against the system
    /// <see cref="NetworkInterface"/> list, and classifies the link type.
    /// </summary>
    public static NetworkLinkType Detect(LibPcapLiveDevice? device)
    {
        LinkType = Classify(device);
        return LinkType;
    }

    private static NetworkLinkType Classify(LibPcapLiveDevice? device)
    {
        if (device is null)
        {
            return NetworkLinkType.Unknown;
        }

        var nic = MatchNetworkInterface(device);
        if (nic is null)
        {
            // Fall back to a name-based heuristic when we cannot match a NIC.
            return ClassifyByName(device.Interface.FriendlyName ?? device.Name);
        }

        switch (nic.NetworkInterfaceType)
        {
            case NetworkInterfaceType.Wireless80211:
                return NetworkLinkType.WiFi;
            case NetworkInterfaceType.Ethernet:
            case NetworkInterfaceType.GigabitEthernet:
            case NetworkInterfaceType.FastEthernetT:
            case NetworkInterfaceType.FastEthernetFx:
            case NetworkInterfaceType.Ethernet3Megabit:
                // Some platforms (notably Linux) report WiFi adapters as
                // Ethernet, so cross-check the friendly/description name.
                var byName = ClassifyByName(nic.Name + " " + nic.Description);
                return byName == NetworkLinkType.WiFi ? NetworkLinkType.WiFi : NetworkLinkType.Wired;
            default:
                return ClassifyByName(nic.Name + " " + nic.Description);
        }
    }

    /// <summary>
    /// Attempts to find the managed <see cref="NetworkInterface"/> that
    /// corresponds to the pcap device, first by MAC address and then by name.
    /// </summary>
    private static NetworkInterface? MatchNetworkInterface(LibPcapLiveDevice device)
    {
        NetworkInterface[] nics;
        try
        {
            nics = NetworkInterface.GetAllNetworkInterfaces();
        }
        catch
        {
            return null;
        }

        var hostMac = HostInfo.HostMac?.ToString();
        if (!string.IsNullOrEmpty(hostMac))
        {
            foreach (var nic in nics)
            {
                var nicMac = nic.GetPhysicalAddress()?.ToString();
                if (!string.IsNullOrEmpty(nicMac) &&
                    string.Equals(nicMac, hostMac, StringComparison.OrdinalIgnoreCase))
                {
                    return nic;
                }
            }
        }

        var friendly = device.Interface.FriendlyName;
        if (!string.IsNullOrEmpty(friendly))
        {
            foreach (var nic in nics)
            {
                if (string.Equals(nic.Name, friendly, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(nic.Description, friendly, StringComparison.OrdinalIgnoreCase))
                {
                    return nic;
                }
            }
        }

        return null;
    }

    /// <summary>
    /// Heuristic classification based on common WiFi adapter naming
    /// conventions across Windows, Linux and macOS.
    /// </summary>
    private static NetworkLinkType ClassifyByName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return NetworkLinkType.Unknown;
        }

        var n = name.ToLowerInvariant();

        string[] wifiHints =
        {
            "wi-fi", "wifi", "wlan", "wireless", "802.11", "airport",
            "wlp", "wlx", "ath", "ra0", "wl0", "en0"
        };
        foreach (var hint in wifiHints)
        {
            if (n.Contains(hint))
            {
                return NetworkLinkType.WiFi;
            }
        }

        string[] wiredHints =
        {
            "ethernet", "eth", "enp", "eno", "ens", "lan", "gigabit", "realtek pcie"
        };
        foreach (var hint in wiredHints)
        {
            if (n.Contains(hint))
            {
                return NetworkLinkType.Wired;
            }
        }

        return NetworkLinkType.Unknown;
    }

    /// <summary>
    /// Human readable label used by the GUI status indicator.
    /// </summary>
    public static string GetStatusText(
        bool nuclearOptionEnabled = false,
        bool monitorModeSupported = true)
    {
        return LinkType switch
        {
            NetworkLinkType.Wired =>
                "Wired network — Cutting effectiveness: 100% (ARP flooding active).",
            NetworkLinkType.WiFi when nuclearOptionEnabled && monitorModeSupported =>
                "WiFi network — NUCLEAR OPTION ACTIVE (ARP + DHCP starvation + Deauth). Effectiveness: ~95%.",
            NetworkLinkType.WiFi when nuclearOptionEnabled && !monitorModeSupported =>
                "WiFi network — Nuclear Option requested but monitor mode NOT supported by adapter. Effectiveness: 70%.",
            NetworkLinkType.WiFi =>
                "WiFi network — Cutting effectiveness: 70% (ARP + DHCP starvation). Enable Nuclear Option for ~95%.",
            _ =>
                "Network type unknown — Cutting effectiveness may vary."
        };
    }
}
