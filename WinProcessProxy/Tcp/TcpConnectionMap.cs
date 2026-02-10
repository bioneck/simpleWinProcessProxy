using System.Collections.Concurrent;
using System.Net;
using L = WinProcessProxy.Core.FileLogger;

namespace WinProcessProxy.Tcp;

public sealed class TcpConnectionMap : IDisposable
{
    public readonly record struct ConnectionKey(uint ClientAddr, ushort ClientPort);

    public sealed class ConnectionEntry
    {
        public required IPAddress OriginalSrcIP { get; init; }
        public required IPAddress OriginalDstIP { get; init; }
        public required ushort OriginalDstPort { get; init; }
        public DateTime LastActivity { get; set; } = DateTime.UtcNow;
        public DateTime? FinRstTime { get; set; }
    }

    private readonly ConcurrentDictionary<ConnectionKey, ConnectionEntry> _map = new();
    private readonly Timer _cleanupTimer;

    public event Action<IPAddress, ushort, IPAddress, ushort>? ConnectionAdded;

    public TcpConnectionMap()
    {
        _cleanupTimer = new Timer(CleanupCallback, null, TimeSpan.FromSeconds(60), TimeSpan.FromSeconds(60));
    }

    public void AddOrUpdate(ConnectionKey key, IPAddress originalSrcIp, IPAddress originalDstIp, ushort originalDstPort)
    {
        bool isNew = false;
        var entry = _map.GetOrAdd(key, _ =>
        {
            isNew = true;
            return new ConnectionEntry
            {
                OriginalSrcIP = originalSrcIp,
                OriginalDstIP = originalDstIp,
                OriginalDstPort = originalDstPort
            };
        });
        entry.LastActivity = DateTime.UtcNow;

        L.Log("ConnMap", $"AddOrUpdate: key={UintToIp(key.ClientAddr)}:{key.ClientPort} origSrc={originalSrcIp} -> origDst={originalDstIp}:{originalDstPort} isNew={isNew} mapSize={_map.Count}");

        ConnectionAdded?.Invoke(
            originalSrcIp, key.ClientPort,
            originalDstIp, originalDstPort);
    }

    public ConnectionEntry? Lookup(ConnectionKey key)
    {
        var found = _map.TryGetValue(key, out var entry);
        if (!found)
        {
            L.Log("ConnMap", $"Lookup MISS: client={UintToIp(key.ClientAddr)}:{key.ClientPort} mapSize={_map.Count}");
        }
        else
        {
            L.Log("ConnMap", $"Lookup HIT: key={UintToIp(key.ClientAddr)}:{key.ClientPort} -> origSrc={entry!.OriginalSrcIP} origDst={entry.OriginalDstIP}:{entry.OriginalDstPort}");
        }
        return found ? entry : null;
    }

    public void MarkFinRst(ConnectionKey key)
    {
        if (_map.TryGetValue(key, out var entry))
        {
            entry.FinRstTime ??= DateTime.UtcNow;
            L.Log("ConnMap", $"MarkFinRst: client={UintToIp(key.ClientAddr)}:{key.ClientPort}");
        }
    }

    /// <summary>
    /// Lightweight check for existence — used by RewriteOutbound to guard non-SYN packets.
    /// </summary>
    public bool Contains(ConnectionKey key)
    {
        bool found = _map.ContainsKey(key);
        if (!found)
            L.Log("ConnMap", $"Contains MISS: client={UintToIp(key.ClientAddr)}:{key.ClientPort} mapSize={_map.Count}");
        return found;
    }

    public void TouchActivity(ConnectionKey key)
    {
        if (_map.TryGetValue(key, out var entry))
        {
            entry.LastActivity = DateTime.UtcNow;
        }
    }

    public int ActiveCount => _map.Count;

    private void CleanupCallback(object? state)
    {
        var now = DateTime.UtcNow;
        int removedFinRst = 0, removedIdle = 0;
        foreach (var kvp in _map)
        {
            var entry = kvp.Value;

            // Remove FIN/RST entries after 120s (TIME_WAIT)
            if (entry.FinRstTime.HasValue && (now - entry.FinRstTime.Value).TotalSeconds > 120)
            {
                _map.TryRemove(kvp.Key, out _);
                removedFinRst++;
                continue;
            }

            // Remove idle entries after 10 minutes
            if ((now - entry.LastActivity).TotalMinutes > 10)
            {
                _map.TryRemove(kvp.Key, out _);
                removedIdle++;
            }
        }

        if (removedFinRst > 0 || removedIdle > 0 || _map.Count > 0)
            L.Log("ConnMap", $"Cleanup: removedFinRst={removedFinRst} removedIdle={removedIdle} remaining={_map.Count}");
    }

    private static string UintToIp(uint addr)
    {
        var bytes = BitConverter.GetBytes(addr);
        return new IPAddress(bytes).ToString();
    }

    public void Dispose()
    {
        _cleanupTimer.Dispose();
    }
}
