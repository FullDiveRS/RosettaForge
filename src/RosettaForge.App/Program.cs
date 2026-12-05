using Avalonia;
using System.Runtime.InteropServices;

namespace RosettaForge.App;

internal static class Program
{
    [DllImport("user32.dll", SetLastError = true)]
    private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);

    public static string LastCrashLog = "";

    [STAThread]
    public static void Main(string[] args)
    {
        // Bug #2 fix: GUI died silently with no output. Now every unhandled
        // exception is written to a log file AND surfaced via a native
        // MessageBox on Windows (Console.Error elsewhere).
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
            Crash("AppDomain.UnhandledException", e.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, e) =>
        {
            Crash("TaskScheduler.UnobservedTaskException", e.Exception);
            e.SetObserved();
        };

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
            .With(new X11PlatformOptions { EnableMultiTouch = false })
            .With(new Win32PlatformOptions())
            .LogToTrace();

    public static string Crash(string origin, Exception? ex)
    {
        try
        {
            var dir = Path.Combine(Path.GetTempPath(), "RosettaForge");
            Directory.CreateDirectory(dir);
            var log = Path.Combine(dir, $"crash-{DateTime.Now:yyyyMMdd-HHmmss}.log");

            var sb = new System.Text.StringBuilder();
            sb.AppendLine($"RosettaForge 1.4.0 crash log — {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
            sb.AppendLine($"origin: {origin}");
            sb.AppendLine($"cwd   : {Environment.CurrentDirectory}");
            sb.AppendLine();
            sb.AppendLine(ex?.ToString() ?? "(no exception object)");
            File.WriteAllText(log, sb.ToString());
            LastCrashLog = log;
            Console.Error.WriteLine($"RosettaForge crashed — log written to: {log}");
            Console.Error.WriteLine(ex?.ToString());

            try
            {
                if (OperatingSystem.IsWindows())
                    MessageBoxW(IntPtr.Zero,
                        $"RosettaForge hit an unexpected error and must close.\n\nA log was saved to:\n{log}\n\n{Trunc(ex)}",
                        "RosettaForge 1.4.0", 0x10);
            }
            catch { /* best effort */ }
            return log;
        }
        catch
        {
            return "";
        }
    }

    private static string Trunc(Exception? ex)
    {
        var s = ex?.Message ?? "";
        return s.Length > 300 ? s[..300] + "…" : s;
    }
}
