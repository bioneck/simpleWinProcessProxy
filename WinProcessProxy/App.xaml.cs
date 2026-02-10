using Microsoft.UI.Xaml;
using WinProcessProxy.Core;

namespace WinProcessProxy;

public partial class App : Application
{
    private Window? _window;

    public static Window CurrentWindow { get; private set; } = null!;

    public App()
    {
        Log("App constructor");
        this.InitializeComponent();
        Log("App.InitializeComponent done");
        this.UnhandledException += OnUnhandledException;
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        Log("OnLaunched called");
        try
        {
            _window = new MainWindow();
            Log("MainWindow created");
            CurrentWindow = _window;
            _window.Activate();
            Log("Window activated");
        }
        catch (Exception ex)
        {
            Log($"OnLaunched ERROR: {ex}");
            throw;
        }
    }

    private void OnUnhandledException(object sender, Microsoft.UI.Xaml.UnhandledExceptionEventArgs e)
    {
        Log($"UnhandledException: {e.Exception}");
        FileLogger.Log("FATAL", $"WinUI UnhandledException: {e.Exception}");
        e.Handled = true;
    }

    private static void Log(string msg)
    {
        try
        {
            var logPath = System.IO.Path.Combine(AppContext.BaseDirectory, "startup.log");
            System.IO.File.AppendAllText(logPath, $"[{DateTime.Now:HH:mm:ss.fff}] {msg}\n");
        }
        catch { }
    }
}
