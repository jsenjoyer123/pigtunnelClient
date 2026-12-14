using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using PingTunnel.App.ViewModels;
using PingTunnel.Core.Models;

namespace PingTunnel.App.Services;

public sealed class TrayIconService : IDisposable
{
    private readonly MainViewModel _vm;
    private readonly NotifyIcon _notifyIcon;
    private readonly ToolStripMenuItem _statusItem;
    private readonly ToolStripMenuItem _toggleItem;
    private readonly ToolStripMenuItem _copyProxyItem;
    private readonly Icon _iconDisconnected;
    private readonly Icon _iconConnecting;
    private readonly Icon _iconConnected;
    private readonly Icon _iconError;
    private bool _disposed;

    public TrayIconService(MainViewModel vm, Action onShowWindow, Action onExit)
    {
        _vm = vm;
        _iconDisconnected = CreateStatusIcon(Color.FromArgb(100, 116, 139));
        _iconConnecting = CreateStatusIcon(Color.FromArgb(245, 158, 11));
        _iconConnected = CreateStatusIcon(Color.FromArgb(16, 185, 129));
        _iconError = CreateStatusIcon(Color.FromArgb(239, 68, 68));

        var menu = new ContextMenuStrip();
        _statusItem = new ToolStripMenuItem("PingTunnel: Отключено") { Enabled = false };
        _toggleItem = new ToolStripMenuItem("Подключить", null, (_, _) => _ = _vm.ConnectOrDisconnectAsync());
        _copyProxyItem = new ToolStripMenuItem("Копировать прокси (127.0.0.1:1080)", null, (_, _) => _vm.CopyProxyAddress());
        var openItem = new ToolStripMenuItem("Открыть окно", null, (_, _) => onShowWindow());
        var exitItem = new ToolStripMenuItem("Выход (отключить VPN)", null, (_, _) => onExit());

        menu.Items.Add(_statusItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(_toggleItem);
        menu.Items.Add(_copyProxyItem);
        menu.Items.Add(openItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(exitItem);

        _notifyIcon = new NotifyIcon
        {
            Text = "PingTunnel Client — Отключено",
            Icon = _iconDisconnected,
            ContextMenuStrip = menu,
            Visible = true
        };

        _notifyIcon.DoubleClick += (_, _) => onShowWindow();
        _vm.PropertyChanged += OnViewModelPropertyChanged;
        RefreshState();
    }

    private void OnViewModelPropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(MainViewModel.Status) or nameof(MainViewModel.StatusMessage) or nameof(MainViewModel.LocalPort))
            RefreshState();
    }

    private void RefreshState()
    {
        if (_disposed) return;

        var status = _vm.Status;
        _notifyIcon.Icon = status switch
        {
            ConnectionStatus.Connected => _iconConnected,
            ConnectionStatus.Connecting or ConnectionStatus.Disconnecting => _iconConnecting,
            ConnectionStatus.Error => _iconError,
            _ => _iconDisconnected
        };

        var label = status switch
        {
            ConnectionStatus.Connected => "Подключено",
            ConnectionStatus.Connecting => "Подключение...",
            ConnectionStatus.Disconnecting => "Отключение...",
            ConnectionStatus.Error => "Ошибка",
            _ => "Отключено"
        };

        var tooltip = $"PingTunnel — {label}";
        _notifyIcon.Text = tooltip.Length <= 63 ? tooltip : tooltip[..63];
        _statusItem.Text = $"Статус: {label}";
        _toggleItem.Text = status is ConnectionStatus.Connected or ConnectionStatus.Connecting ? "Отключить" : "Подключить";
        _copyProxyItem.Text = $"Копировать прокси (127.0.0.1:{_vm.LocalPort})";
    }

    private static Icon CreateStatusIcon(Color badgeColor)
    {
        using var bmp = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);
            using var bgBrush = new SolidBrush(Color.FromArgb(15, 23, 42));
            g.FillEllipse(bgBrush, 1, 1, 30, 30);
            using var ringPen = new Pen(badgeColor, 2.8f);
            g.DrawEllipse(ringPen, 3, 3, 26, 26);
            using var centerBrush = new SolidBrush(badgeColor);
            g.FillEllipse(centerBrush, 10, 10, 12, 12);
        }

        var hIcon = bmp.GetHicon();
        try { return (Icon)Icon.FromHandle(hIcon).Clone(); }
        finally { DestroyIcon(hIcon); }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _vm.PropertyChanged -= OnViewModelPropertyChanged;
        _notifyIcon.Visible = false;
        _notifyIcon.Dispose();
        _iconDisconnected.Dispose();
        _iconConnecting.Dispose();
        _iconConnected.Dispose();
        _iconError.Dispose();
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(nint hIcon);
}
