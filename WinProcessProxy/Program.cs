using System.Runtime.InteropServices;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.Windows.ApplicationModel.DynamicDependency;
using WinProcessProxy.Core;

namespace WinProcessProxy;

public static class Program
{
    private static readonly string LogPath = Path.Combine(AppContext.BaseDirectory, "startup.log");

    [STAThread]
    static void Main(string[] args)
    {
        Log("=== App starting ===");
        FileLogger.Clear();

        // Catch unhandled exceptions from non-UI threads (native crashes, thread pool, etc.)
        AppDomain.CurrentDomain.UnhandledException += (sender, e) =>
        {
            var ex = e.ExceptionObject as Exception;
            var msg = ex?.ToString() ?? e.ExceptionObject?.ToString() ?? "Unknown";
            Log($"AppDomain.UnhandledException (IsTerminating={e.IsTerminating}): {msg}");
            FileLogger.Log("FATAL", $"AppDomain.UnhandledException (IsTerminating={e.IsTerminating}): {msg}");
        };

        // Catch unobserved task exceptions (fire-and-forget async tasks)
        TaskScheduler.UnobservedTaskException += (sender, e) =>
        {
            Log($"TaskScheduler.UnobservedTaskException: {e.Exception}");
            FileLogger.Log("FATAL", $"UnobservedTaskException: {e.Exception}");
            e.SetObserved(); // Prevent process termination
        };

        try
        {
            Log("Initializing Bootstrap (WindowsAppSDK 1.6 self-contained)...");
            Bootstrap.Initialize(0x00010006);
            Log("Bootstrap OK");
        }
        catch (Exception ex)
        {
            Log($"Bootstrap failed (may be OK for self-contained): {ex.Message}");
        }

        try
        {
            Log("Initializing ComWrappers...");
            WinRT.ComWrappersSupport.InitializeComWrappers();
            Log("ComWrappers OK");

            Log("Calling Application.Start...");
            Application.Start(p =>
            {
                Log("Inside Application.Start callback");
                var context = new DispatcherQueueSynchronizationContext(DispatcherQueue.GetForCurrentThread());
                SynchronizationContext.SetSynchronizationContext(context);
                Log("Creating App instance...");
                _ = new App();
                Log("App instance created");
            });
            Log("Application.Start returned (app closed)");
        }
        catch (Exception ex)
        {
            Log($"FATAL: {ex}");
            FileLogger.Log("FATAL", $"Program.Main crash: {ex}");
            MessageBox(IntPtr.Zero, $"Startup failed:\n\n{ex.Message}\n\nSee startup.log",
                "Error", 0x10);
        }
        finally
        {
            Bootstrap.Shutdown();
        }
    }

    private static void Log(string msg)
    {
        try
        {
            File.AppendAllText(LogPath, $"[{DateTime.Now:HH:mm:ss.fff}] {msg}\n");
        }
        catch { }
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBox(IntPtr hWnd, string text, string caption, uint type);
}
