using System.ComponentModel;
using System.Windows;
using System.Windows.Input;
using System.Windows.Threading;
using PingTunnel.App.ViewModels;

namespace PingTunnel.App.Views;

public partial class MainWindow : Window
{
    private readonly MainViewModel _vm;

    public MainWindow(MainViewModel viewModel)
    {
        InitializeComponent();
        _vm = viewModel;
        DataContext = _vm;

        _vm.LogsUpdated += OnLogsUpdated;
        Loaded += (_, _) => UriBox.Focus();
    }

    private void OnLogsUpdated()
    {
        if (!_vm.IsLogsExpanded) return;
        Dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
        {
            try
            {
                if (_vm.IsLogsExpanded && IsLoaded)
                    LogTextBox.ScrollToEnd();
            }
            catch { }
        });
    }

    private void UriBox_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Enter && _vm.ConnectCommand.CanExecute(null))
        {
            _vm.ConnectCommand.Execute(null);
            e.Handled = true;
        }
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (_vm.IsConnected || _vm.IsBusy)
        {
            e.Cancel = true;
            Hide();
            return;
        }

        e.Cancel = true;
        _vm.ExitAppCommand.Execute(null);
    }
}
