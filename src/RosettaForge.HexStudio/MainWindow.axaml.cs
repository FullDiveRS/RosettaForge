using System.Windows.Input;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Markup.Xaml;
using Avalonia.Platform.Storage;
using RosettaForge.Core.Hex;
using RosettaForge.Ui.Controls;

namespace RosettaForge.HexStudio;

public partial class MainWindow : Window
{
    private FilePagedDataProvider? _provider;

    public MainWindow()
    {
        InitializeComponent();
        DataContext = new Vm(this);
    }

    private sealed class Vm
    {
        private readonly MainWindow _w;
        public Vm(MainWindow w) { _w = w; }
        public ICommand OpenCommand => new Cmd(_w.OpenClicked);
        public ICommand CloseCommand => new Cmd(_w.CloseClicked);
        public ICommand GotoCommand => new Cmd(_w.GotoClicked);
        public ICommand ExitCommand => new Cmd(_w.Close);
    }

    private sealed class Cmd : ICommand
    {
        private readonly Action _a;
        public Cmd(Action a) { _a = a; }
        public event EventHandler? CanExecuteChanged { add { } remove { } }
        public bool CanExecute(object? p) => true;
        public void Execute(object? p) => _a();
    }

    private async void OpenClicked()
    {
        try
        {
            var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = "Open file in hex editor",
                AllowMultiple = false
            });
            if (files.Count == 0) return;
            var path = files[0].Path.LocalPath;

            _provider?.Dispose();
            _provider = new FilePagedDataProvider(path);
            HexView.Load(_provider);
            Status($"Opened {path} — {_provider.Length:N0} bytes, {_provider.PageCount:N0} pages of {FilePagedDataProvider.PageSize} bytes.");
            Title = $"HexStudio — {Path.GetFileName(path)}";
        }
        catch (Exception ex)
        {
            Status($"open failed: {ex.Message}");
        }
    }

    private void CloseClicked()
    {
        _provider?.Dispose();
        _provider = null;
        HexView.Close();
        Status("Closed.");
    }

    private async void GotoClicked()
    {
        if (_provider == null) { Status("Open a file first."); return; }
        var dlg = new Window
        {
            Title = "Go to offset",
            Width = 380,
            Height = 130,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            CanResize = false
        };
        var box = new TextBox { Watermark = "0x0000 or decimal", Width = 220, VerticalContentAlignment = VerticalAlignment.Center };
        var ok = new Button { Content = "Go", Padding = new Thickness(14, 5) };
        ok.Click += (_, _) =>
        {
            var t = box.Text?.Trim() ?? "";
            long off = t.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                ? Convert.ToInt64(t[2..], 16)
                : long.TryParse(t, out var v) ? v : -1;
            if (off >= 0 && off < _provider.Length)
            {
                HexView.Goto(off);
                Status($"jumped to 0x{off:X} ({off:N0})");
                dlg.Close();
            }
            else Status("offset out of range");
        };
        var sp = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(10), Spacing = 8 };
        sp.Children.Add(box);
        sp.Children.Add(ok);
        dlg.Content = sp;
        await dlg.ShowDialog(this);
    }

    private void Status(string s) => StatusText.Text = s;
}
