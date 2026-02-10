namespace WinProcessProxy.Core;

/// <summary>
/// Simple file-based logger for diagnosing startup crashes.
/// Writes to runtime.log alongside the exe.
/// </summary>
public static class FileLogger
{
    private static readonly string LogPath = Path.Combine(AppContext.BaseDirectory, "runtime.log");
    private static readonly object _lock = new();

    public static void Log(string tag, string message)
    {
        try
        {
            var line = $"[{DateTime.Now:HH:mm:ss.fff}] [{tag}] {message}\n";
            lock (_lock)
            {
                File.AppendAllText(LogPath, line);
            }
        }
        catch { }
    }

    public static void Log(string tag, string message, Exception ex)
    {
        Log(tag, $"{message}: {ex}");
    }

    /// <summary>
    /// Clear the log file at startup.
    /// </summary>
    public static void Clear()
    {
        try
        {
            File.WriteAllText(LogPath, $"=== Runtime log started at {DateTime.Now:yyyy-MM-dd HH:mm:ss} ===\n");
        }
        catch { }
    }
}
