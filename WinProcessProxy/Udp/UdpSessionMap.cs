using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace WinProcessProxy.Udp;

public sealed class UdpSessionMap : IDisposable
{
    public readonly record struct SessionKey(uint ClientAddr, ushort ClientPort);

    public sealed class UdpSession : IDisposable
    {
        public required TcpClient ControlConnection { get; init; }
        public required UdpClient LocalSocket { get; init; }
        public required IPEndPoint RelayEndpoint { get; init; }
        public DateTime LastActivity { get; set; } = DateTime.UtcNow;
        public CancellationTokenSource Cts { get; init; } = new();

        public void Dispose()
        {
            Cts.Cancel();
            Cts.Dispose();
            try { LocalSocket.Dispose(); } catch { }
            try { ControlConnection.Dispose(); } catch { }
        }
    }

    private readonly ConcurrentDictionary<SessionKey, UdpSession> _sessions = new();
    private readonly Timer _cleanupTimer;

    public UdpSessionMap()
    {
        _cleanupTimer = new Timer(CleanupCallback, null, TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30));
    }

    public bool TryGet(SessionKey key, out UdpSession? session)
    {
        return _sessions.TryGetValue(key, out session);
    }

    public void Add(SessionKey key, UdpSession session)
    {
        if (_sessions.TryAdd(key, session))
            return;

        // If key already exists, dispose old and replace
        if (_sessions.TryRemove(key, out var old))
            old.Dispose();
        _sessions.TryAdd(key, session);
    }

    public void TouchActivity(SessionKey key)
    {
        if (_sessions.TryGetValue(key, out var session))
            session.LastActivity = DateTime.UtcNow;
    }

    private void CleanupCallback(object? state)
    {
        var now = DateTime.UtcNow;
        foreach (var kvp in _sessions)
        {
            // 120 second idle timeout
            if ((now - kvp.Value.LastActivity).TotalSeconds > 120)
            {
                if (_sessions.TryRemove(kvp.Key, out var session))
                    session.Dispose();
            }
        }
    }

    public void Dispose()
    {
        _cleanupTimer.Dispose();
        foreach (var kvp in _sessions)
        {
            kvp.Value.Dispose();
        }
        _sessions.Clear();
    }
}
