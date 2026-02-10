using System.Diagnostics;
using WinProcessProxy.Models;
using WinProcessProxy.PacketFilter;
using WinProcessProxy.ProcessManager;
using WinProcessProxy.Tcp;
using WinProcessProxy.Udp;
using L = WinProcessProxy.Core.FileLogger;

namespace WinProcessProxy.Core;

public sealed class ProxyEngine
{
    private static readonly Lazy<ProxyEngine> _instance = new(() => new ProxyEngine());
    public static ProxyEngine Instance => _instance.Value;

    private JobObjectManager? _jobManager;
    private PidLookupCache? _pidCache;
    private TcpConnectionMap? _tcpConnectionMap;
    private UdpSessionMap? _udpSessionMap;
    private TcpTransparentProxy? _tcpProxy;
    private UdpTransparentProxy? _udpProxy;
    private TcpPacketRewriter? _tcpRewriter;
    private PacketInterceptor? _interceptor;

    private Timer? _statsTimer;
    private bool _isRunning;

    public bool IsRunning => _isRunning;

    // Events for UI updates
    public event Action<ProcessInfo>? ProcessAdded;
    public event Action<ProcessInfo>? ProcessRemoved;
    public event Action<ConnectionInfo>? ConnectionAdded;
    public event Action<long, long, long>? StatsUpdated; // activeConnections, bytesSent, bytesReceived
    public event Action<bool>? StateChanged;

    private ProxyEngine() { }

    public async Task StartAsync(ProxyConfig config, string exePath, string? args)
    {
        if (_isRunning)
            throw new InvalidOperationException("Proxy engine is already running");

        L.Log("Engine", $"StartAsync BEGIN — exe={exePath}, socks5={config.Socks5Host}:{config.Socks5Port}, listenerPort={config.InternalTcpListenerPort}");

        try
        {
            // Step 1: Job Object
            L.Log("Engine", "Step 1: Creating JobObjectManager...");
            _jobManager = new JobObjectManager(config.KillOnClose, config);
            _jobManager.ProcessAdded += info => ProcessAdded?.Invoke(info);
            _jobManager.ProcessRemoved += info => ProcessRemoved?.Invoke(info);
            L.Log("Engine", "Step 1: JobObjectManager OK");

            // Step 2: Caches & maps
            L.Log("Engine", "Step 2: Creating PidLookupCache + ConnectionMaps...");
            _pidCache = new PidLookupCache();
            _tcpConnectionMap = new TcpConnectionMap();
            _udpSessionMap = new UdpSessionMap();
            L.Log("Engine", "Step 2: Caches & maps OK");

            // Step 3: TCP Transparent Proxy (Listener)
            L.Log("Engine", $"Step 3: Starting TCP Proxy on 127.0.0.1:{config.InternalTcpListenerPort}...");
            _tcpProxy = new TcpTransparentProxy(_tcpConnectionMap, config);
            _tcpProxy.ConnectionEstablished += info => ConnectionAdded?.Invoke(info);
            _tcpProxy.Start();
            L.Log("Engine", "Step 3: TCP Proxy started OK");

            // Step 4: UDP Transparent Proxy
            L.Log("Engine", "Step 4: Starting UDP Proxy...");
            _udpProxy = new UdpTransparentProxy(_udpSessionMap, config);
            _udpProxy.ConnectionEstablished += info => ConnectionAdded?.Invoke(info);
            _udpProxy.Start();
            L.Log("Engine", "Step 4: UDP Proxy started OK");

            // Step 5: TCP Packet Rewriter
            L.Log("Engine", "Step 5: Creating TcpPacketRewriter...");
            _tcpRewriter = new TcpPacketRewriter(_tcpConnectionMap, config.InternalTcpListenerPort);
            L.Log("Engine", "Step 5: TcpPacketRewriter OK");

            // Step 6: Packet Interceptor (WinDivert) — most likely crash point
            L.Log("Engine", "Step 6: Starting PacketInterceptor (WinDivert)...");
            _interceptor = new PacketInterceptor(_jobManager, _pidCache, _tcpRewriter, _udpProxy, config);
            _interceptor.Start();
            L.Log("Engine", "Step 6: PacketInterceptor started OK");

            // Step 7: Launch target process
            L.Log("Engine", $"Step 7: Launching process: {exePath}");
            var (pid, _) = _jobManager.LaunchProcess(exePath, args);
            L.Log("Engine", $"Step 7: Process launched OK, PID={pid}");
            Debug.WriteLine($"[Engine] Launched PID={pid}: {exePath}");

            // Step 8: Stats timer
            _statsTimer = new Timer(UpdateStats, null, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1));

            _isRunning = true;
            StateChanged?.Invoke(true);
            L.Log("Engine", "StartAsync COMPLETE — engine is running");

            // Monitor: wait for all processes to exit
            _ = MonitorProcessesAsync();
        }
        catch (Exception ex)
        {
            L.Log("Engine", "StartAsync FAILED, running CleanupAsync", ex);
            await CleanupAsync();
            throw;
        }
    }

    public async Task StopAsync()
    {
        if (!_isRunning) return;
        await CleanupAsync();
        _isRunning = false;
        StateChanged?.Invoke(false);
    }

    private async Task CleanupAsync()
    {
        L.Log("Engine", "CleanupAsync BEGIN");
        try
        {
            _statsTimer?.Dispose();
            _statsTimer = null;

            L.Log("Engine", "Cleanup: disposing interceptor...");
            if (_interceptor != null) { await _interceptor.DisposeAsync(); _interceptor = null; }
            L.Log("Engine", "Cleanup: disposing udpProxy...");
            if (_udpProxy != null) { await _udpProxy.DisposeAsync(); _udpProxy = null; }
            L.Log("Engine", "Cleanup: disposing tcpProxy...");
            if (_tcpProxy != null) { await _tcpProxy.DisposeAsync(); _tcpProxy = null; }

            L.Log("Engine", "Cleanup: disposing maps & caches...");
            _tcpConnectionMap?.Dispose(); _tcpConnectionMap = null;
            _udpSessionMap?.Dispose(); _udpSessionMap = null;
            _pidCache?.Dispose(); _pidCache = null;
            L.Log("Engine", "Cleanup: disposing jobManager...");
            _jobManager?.Dispose(); _jobManager = null;
            _tcpRewriter = null;
            L.Log("Engine", "CleanupAsync COMPLETE");
        }
        catch (Exception ex)
        {
            L.Log("Engine", "CleanupAsync EXCEPTION", ex);
            throw;
        }
    }

    private async Task MonitorProcessesAsync()
    {
        L.Log("Engine", $"MonitorProcessesAsync started — jobManager.IsEmpty={_jobManager?.IsEmpty}, processCount={_jobManager?.ProcessCount}");
        try
        {
            // Wait for all tracked processes to exit
            while (_isRunning && _jobManager != null && !_jobManager.IsEmpty)
            {
                await Task.Delay(500);
            }

            L.Log("Engine", $"MonitorProcessesAsync loop ended — _isRunning={_isRunning}, IsEmpty={_jobManager?.IsEmpty}");

            if (_isRunning)
            {
                L.Log("Engine", "All tracked processes exited, calling StopAsync...");
                Debug.WriteLine("[Engine] All tracked processes exited, stopping...");
                await StopAsync();
                L.Log("Engine", "StopAsync completed from MonitorProcessesAsync");
            }
        }
        catch (Exception ex)
        {
            L.Log("Engine", "MonitorProcessesAsync EXCEPTION", ex);
        }
    }

    private void UpdateStats(object? state)
    {
        if (!_isRunning) return;

        var active = _tcpProxy?.ActiveConnections ?? 0;
        var sent = _tcpProxy?.TotalBytesSent ?? 0;
        var received = _tcpProxy?.TotalBytesReceived ?? 0;

        StatsUpdated?.Invoke(active, sent, received);
    }
}
