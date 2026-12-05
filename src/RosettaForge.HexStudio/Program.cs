using Avalonia;
using System.Runtime.InteropServices;

namespace RosettaForge.HexStudio;

internal static class Program
{
    [DllImport("user32.dll", SetLastError = true)]
    private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);

    [STAThread]
    public static void Main(string[] args)
    {
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
            Crash("AppDomain.UnhandledException", e.ExceptionObject as Exception);
        try
        {
            BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
        }
        catch (Exception ex)
        {
            Crash("Main fatal", ex);
            throw;
        }
    }

    public static AppBuilder BuildAvaloniaApp()
        => AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .LogToTrace();

    public static string Crash(string origin, Exception? ex)
    {
        try
        {
            var dir = Path.Combine(Path.GetTempPath(), "RosettaForge");
            Directory.CreateDirectory(dir);
            var log = Path.Combine(dir, $"hexstudio-crash-{DateTime.Now:yyyyMMdd-HHmmss}.log");
            File.WriteAllText(log, $"HexStudio 1.4.0 crash — {origin}\n\n{ex}");
            Console.Error.WriteLine($"HexStudio crashed — log: {log}");
            if (OperatingSystem.IsWindows())
                MessageBoxW(IntPtr.Zero, $"HexStudio hit an error and must close.\n\nLog: {log}", "HexStudio 1.4.0", 0x10);
            return log;
        }
        catch { return ""; }
    }
}
