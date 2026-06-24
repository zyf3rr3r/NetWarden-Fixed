using NetWarden.Core.Exceptions;
using NetWarden.Core.Models;
using NetWarden.Core.Services;
// NetworkLinkType / NetworkTypeDetector live in NetWarden.Core.Services
using SharpPcap;
using SharpPcap.LibPcap;

namespace NetWarden.Core;

public class NetWarden : IDisposable
{
    private Scanner? _scanner;
    private DeviceManager? _deviceManager;
    private Killer? _killer;
    private Defender? _defender;
    private NameResolver _nameResolver;
    public event EventHandler? ClientsChanged
    {
        add => _scanner!.ClientsChanged += value;
        remove => _scanner!.ClientsChanged -= value;
    }

    public NetWarden()
    {
        _nameResolver = new NameResolver();
    }

    public void Start()
    {
        try
        {
            _deviceManager = new DeviceManager();
            _scanner = new Scanner(_deviceManager, _nameResolver);
            _killer = new Killer(_scanner, _deviceManager);
            _defender = new Defender(_deviceManager);
        }
        catch (PcapException ex)
        {
            switch (ex.Error)
            {
                case PcapError.PermissionDenied:
                    throw new PermissionDeniedException();
                case PcapError.PlatformNotSupported:
                    throw new Exceptions.PlatformNotSupportedException();
                default:
                    throw;
            }
        }
    }

    private void Stop()
    {
        _defender?.Dispose();
        _killer?.Dispose();
        _scanner?.Dispose();
        _deviceManager?.Dispose();
    }

    public void Restart()
    {
        Stop();
        Start();
    }

    public void StopScan()
    {
        _scanner?.Stop();
    }

    public void StartBackgroundScan()
    {
        _scanner?.StartBackgroundScan();
    }

    public void StopBackgroundScan()
    {
        _scanner?.StopBackgroundScan();
    }

    public void Refresh()
    {
        _scanner?.Refresh();
    }

    public Client[]? GetClients()
    {
        return _scanner?.GetClients().Values.ToArray();
    }

    public void KillClient(Client client)
    {
        _killer?.Kill(client);
    }

    public void UnKillClient(Client client)
    {
        _killer?.UnKill(client);
    }

    public void StartDefend()
    {
        _defender?.Defend();
    }

    public void StopDefend()
    {
        _defender?.StopDefend();
    }

    public bool GetIsDefending()
    {
        return _defender!.IsDefending;
    }

    /// <summary>
    /// The detected link type (WiFi / Wired / Unknown) for the active adapter.
    /// </summary>
    public NetworkLinkType GetNetworkLinkType()
    {
        return NetworkTypeDetector.LinkType;
    }

    /// <summary>
    /// Estimated cutting effectiveness (0-100) for the active link type.
    /// </summary>
    public int GetCuttingEffectiveness()
    {
        return NetworkTypeDetector.CuttingEffectiveness;
    }

    /// <summary>
    /// Enables the Nuclear Option (deauthentication attack) for all currently
    /// cut clients. Only effective on WiFi; requires monitor-mode adapter support.
    /// </summary>
    public void EnableNuclearOption()
    {
        _killer?.EnableNuclearOption();
    }

    /// <summary>
    /// Disables the Nuclear Option. Deauth flooding stops immediately.
    /// </summary>
    public void DisableNuclearOption()
    {
        _killer?.DisableNuclearOption();
    }

    /// <summary>
    /// Whether the Nuclear Option is currently enabled.
    /// </summary>
    public bool IsNuclearOptionEnabled => _killer?.NuclearOptionEnabled ?? false;

    /// <summary>
    /// Whether the active adapter supports monitor mode (required for deauth).
    /// Populated after the first cut attempt on a WiFi link.
    /// </summary>
    public bool IsMonitorModeSupported => _killer?.IsMonitorModeSupported ?? true;

    /// <summary>
    /// Full human-readable status text for the GUI indicator, including
    /// Nuclear Option state and monitor-mode support.
    /// </summary>
    public string GetNetworkStatusText()
    {
        return NetworkTypeDetector.GetStatusText(
            IsNuclearOptionEnabled,
            IsMonitorModeSupported);
    }

    public void UpdateClientName(Client client, string name)
    {
        _scanner?.UpdateClientName(client, name);
        _nameResolver.UpdateClientName(client, name);
    }

    public static IList<LibPcapLiveDevice> ListDevices()
    {
        LibPcapLiveDeviceList captureDeviceList = LibPcapLiveDeviceList.Instance;
        captureDeviceList.Refresh();
        return captureDeviceList.Where(x => x.Addresses.Any(x => x.Addr.type == Sockaddr.AddressTypes.AF_INET_AF_INET6 && x.Addr?.ipAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)).ToList();
    }

    public static void SetDevice(string name)
    {
        var devices = ListDevices();
        var found = false;
        foreach (var device in devices)
        {
            if (device.Name == name)
            {
                var d = new Device
                {
                    Name = device.Name
                };
                DataStore.SaveDevice(d);
                found = true;
                break;
            }
        }
        if (!found)
        {
            throw new Exception("Invalid device name");
        }
    }

    public void Dispose()
    {
        GC.SuppressFinalize(this);

        Stop();
    }
}
