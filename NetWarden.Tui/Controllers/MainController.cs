using System.Data;
using NetWarden.Tui.Views;
using NetWarden.Core.Extensions;
using NetWarden.Core.Models;
using Terminal.Gui;

namespace NetWarden.Tui.Controllers;

public class MainController
{
    private Core.NetWarden _netWarden;

    public Client[] Clients = [];
    public event EventHandler? ClientsChanged;
    public event EventHandler? NetworkTypeChanged;
    public event EventHandler? NuclearOptionChanged;

    public bool IsDefending { get => _netWarden.GetIsDefending(); }

    /// <summary>
    /// Network-type status text shown in the GUI indicator, e.g.
    /// "This is a WiFi network. Cutting effectiveness is 70%."
    /// </summary>
    public string NetworkStatusText { get => _netWarden.GetNetworkStatusText(); }

    /// <summary>Estimated cutting effectiveness (0-100) for the active link.</summary>
    public int CuttingEffectiveness { get => _netWarden.GetCuttingEffectiveness(); }

    /// <summary>Whether the Nuclear Option (deauth attack) is currently enabled.</summary>
    public bool IsNuclearOptionEnabled => _netWarden.IsNuclearOptionEnabled;

    /// <summary>Whether the adapter supports monitor mode (needed for deauth).</summary>
    public bool IsMonitorModeSupported => _netWarden.IsMonitorModeSupported;

    public MainController(Core.NetWarden netWarden)
    {
        _netWarden = netWarden;

        _netWarden.ClientsChanged += OnClientsChanged;
    }

    public void Exit()
    {
        _netWarden.StopScan();
        Application.RequestStop();
    }

    public void KillClient(int row)
    {
        if (row < 0 || row >= Clients.Length) return;
        var client = Clients[row];
        if (client is null) return;
        _netWarden.KillClient(client);
        UpdateClients();
    }

    public void UnKillClient(int row)
    {
        if (row < 0 || row >= Clients.Length) return;
        var client = Clients[row];
        if (client is null) return;
        _netWarden.UnKillClient(client);
        UpdateClients();
    }

    public void KilAllClients()
    {
        if (Clients.Length == 0) return;
        foreach (var client in Clients)
        {
            _netWarden.KillClient(client);
        }
        UpdateClients();
    }

    public void UnKilAllClients()
    {
        if (Clients.Length == 0) return;
        foreach (var client in Clients)
        {
            _netWarden.UnKillClient(client);
        }
        UpdateClients();
    }

    public void HandleDefense()
    {
        if (_netWarden.GetIsDefending())
        {
            _netWarden.StopDefend();
        }
        else
        {
            _netWarden.StartDefend();
        }
    }

    public void UpdateClientName(int row, string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return;
        if (row < 0 || row >= Clients.Length) return;
        var client = Clients[row];
        if (client is null) return;
        _netWarden.UpdateClientName(client, name);
    }

    /// <summary>
    /// Toggles the Nuclear Option on or off and fires <see cref="NuclearOptionChanged"/>.
    /// </summary>
    public void ToggleNuclearOption()
    {
        if (_netWarden.IsNuclearOptionEnabled)
            _netWarden.DisableNuclearOption();
        else
            _netWarden.EnableNuclearOption();

        // Refresh status text and fire event so the GUI indicator updates.
        NetworkTypeChanged?.Invoke(this, EventArgs.Empty);
        NuclearOptionChanged?.Invoke(this, EventArgs.Empty);
    }

    public void UpdateInterface()
    {
        var view = new SelectDeviceVew();
        Application.Run(view);
        if (view.Canceled) return;

        Clients = [];
        ClientsChanged?.Invoke(this, EventArgs.Empty);
        _netWarden.ClientsChanged -= OnClientsChanged;
        _netWarden.Restart();
        _netWarden.ClientsChanged += OnClientsChanged;
        // Restart() rebuilds the Killer, which re-detects the link type, so the
        // GUI indicator will reflect the newly selected adapter.
        NetworkTypeChanged?.Invoke(this, EventArgs.Empty);
    }

    public DataTable GetBaseTableData()
    {
        var dt = new DataTable();

        dt.Columns.Add("Name");
        dt.Columns.Add("IP");
        dt.Columns.Add("MAC");
        dt.Columns.Add("Is Killed");
        dt.Columns.Add("Vendor");
        dt.Columns.Add("Last seen");

        return dt;
    }

    public DataTable GetTableData()
    {
        var dt = GetBaseTableData();

        foreach (var client in Clients)
        {
            dt.Rows.Add(client.Name, client.Ip, client.Mac.GetFormattedAddress(), client.IsKilled ? "Yes" : "No", client.Vendor, client.IsOnline ? "Online" : client.LastArpTime);
        }

        return dt;
    }

    private void UpdateClients()
    {
        Clients = _netWarden.GetClients() ?? [];
        ClientsChanged?.Invoke(this, EventArgs.Empty);
    }

    public void OnClientsChanged(object? obj, EventArgs e)
    {
        UpdateClients();
    }
}