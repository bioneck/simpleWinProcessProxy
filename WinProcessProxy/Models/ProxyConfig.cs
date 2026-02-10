using System.Text.Json;

namespace WinProcessProxy.Models;

public sealed class ProxyConfig
{
    public string? Socks5Host { get; set; }
    public int Socks5Port { get; set; }
    public string? Socks5Username { get; set; }
    public string? Socks5Password { get; set; }
    public int InternalTcpListenerPort { get; set; } = 10800;
    public bool KillOnClose { get; set; } = true;

    private static readonly string ConfigDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "WinProcessProxy");

    private static readonly string ConfigPath = Path.Combine(ConfigDir, "config.json");

    public static ProxyConfig Load()
    {
        try
        {
            if (File.Exists(ConfigPath))
            {
                var json = File.ReadAllText(ConfigPath);
                return JsonSerializer.Deserialize<ProxyConfig>(json) ?? new ProxyConfig();
            }
        }
        catch
        {
            // Fall through to default
        }
        return new ProxyConfig();
    }

    public void Save()
    {
        Directory.CreateDirectory(ConfigDir);
        var json = JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(ConfigPath, json);
    }
}
