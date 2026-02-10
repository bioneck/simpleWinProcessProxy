using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using WinProcessProxy.Core;
using WinProcessProxy.Models;
using WinProcessProxy.Socks5;
using StopwatchUtil = System.Diagnostics.Stopwatch;
using L = WinProcessProxy.Core.FileLogger;

namespace WinProcessProxy.Tcp;

public sealed class TcpTransparentProxy : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly TcpConnectionMap _connectionMap;
    private readonly ProxyConfig _config;
    private readonly CancellationTokenSource _cts = new();
    private Task? _acceptTask;
    private long _totalBytesSent;
    private long _totalBytesReceived;
    private int _activeConnections;

    public long TotalBytesSent => Interlocked.Read(ref _totalBytesSent);
    public long TotalBytesReceived => Interlocked.Read(ref _totalBytesReceived);
    public int ActiveConnections => _activeConnections;

    public event Action<ConnectionInfo>? ConnectionEstablished;

    public TcpTransparentProxy(TcpConnectionMap connectionMap, ProxyConfig config)
    {
        _connectionMap = connectionMap;
        _config = config;
        _listener = new TcpListener(IPAddress.Loopback, config.InternalTcpListenerPort);
    }

    public void Start()
    {
        L.Log("TCP Proxy", $"Starting TCP listener on 127.0.0.1:{_config.InternalTcpListenerPort}...");
        _listener.Start();
        _acceptTask = AcceptLoopAsync(_cts.Token);
        L.Log("TCP Proxy", "TCP listener started OK");
        Debug.WriteLine($"[TCP Proxy] Listening on 127.0.0.1:{_config.InternalTcpListenerPort}");
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        L.Log("TCP Proxy", "AcceptLoop started, waiting for connections...");
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var client = await _listener.AcceptTcpClientAsync(ct);
                var remoteEp = client.Client.RemoteEndPoint;
                L.Log("TCP Proxy", $"Accepted connection from {remoteEp}");
                _ = HandleClientAsync(client, ct);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                L.Log("TCP Proxy", $"Accept error: {ex.Message}");
                Debug.WriteLine($"[TCP Proxy] Accept error: {ex.Message}");
            }
        }
        L.Log("TCP Proxy", "AcceptLoop ended");
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        Interlocked.Increment(ref _activeConnections);
        TcpClient? socks5Client = null;
        string connId = "";
        string dstInfo = "";
        long connBytesSent = 0, connBytesReceived = 0;
        var connStart = StopwatchUtil.GetTimestamp();

        try
        {
            var remoteEp = (IPEndPoint)client.Client.RemoteEndPoint!;
            connId = $"{remoteEp.Address}:{remoteEp.Port}";
            var key = new TcpConnectionMap.ConnectionKey(
                IpToUint(remoteEp.Address), (ushort)remoteEp.Port);

            L.Log("TCP Proxy", $"[{connId}] HandleClient: looking up ConnectionMap for key=({remoteEp.Address}, {remoteEp.Port})");

            var entry = _connectionMap.Lookup(key);
            if (entry == null)
            {
                L.Log("TCP Proxy", $"[{connId}] NO ConnectionMap entry — closing connection. MapKeyUint={IpToUint(remoteEp.Address)}, Port={remoteEp.Port}");
                Debug.WriteLine($"[TCP Proxy] No ConnectionMap entry for {remoteEp}");
                client.Close();
                return;
            }

            var dstIp = entry.OriginalDstIP;
            var dstPort = entry.OriginalDstPort;
            dstInfo = $"{dstIp}:{dstPort}";

            L.Log("TCP Proxy", $"[{connId}] Mapped to original dst={dstInfo}, connecting via SOCKS5 {_config.Socks5Host}:{_config.Socks5Port}");
            Debug.WriteLine($"[TCP Proxy] {remoteEp} -> {dstInfo} via SOCKS5");

            ConnectionEstablished?.Invoke(new ConnectionInfo
            {
                Protocol = "TCP",
                Destination = dstInfo,
                Status = "Active"
            });

            var clientStream = client.GetStream();

            // Peek first packet to extract SNI before connecting SOCKS5
            var peekBuf = new byte[4096];
            int peekLen = await clientStream.ReadAsync(peekBuf.AsMemory(), ct);
            string? sni = peekLen > 0 ? TlsSniParser.ExtractSni(peekBuf.AsSpan(0, peekLen)) : null;
            L.Log("TCP Proxy", $"[{connId}] FirstPacket: {peekLen} bytes, SNI={sni ?? "(none)"}, dst={dstInfo}");

            // Connect through SOCKS5 — use domain name (ATYP=0x03) when SNI is available
            var socks5 = new Socks5Client(_config.Socks5Host!, _config.Socks5Port,
                _config.Socks5Username, _config.Socks5Password);

            if (sni != null)
            {
                L.Log("TCP Proxy", $"[{connId}] Using domain CONNECT: {sni}:{dstPort}");
                (socks5Client, var socks5Stream2) = await socks5.ConnectAsync(sni, dstPort, ct);
                var socks5StreamFinal = socks5Stream2;
                L.Log("TCP Proxy", $"[{connId}] SOCKS5 domain CONNECT OK");

                // Forward the already-read first packet
                if (peekLen > 0)
                {
                    await socks5StreamFinal.WriteAsync(peekBuf.AsMemory(0, peekLen), ct);
                    connBytesSent = peekLen;
                    Interlocked.Add(ref _totalBytesSent, peekLen);
                }

                L.Log("TCP Proxy", $"[{connId}] Starting bidirectional pipe");

                // Bidirectional pipe
                using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);

                var upload = CopyStreamAsync(clientStream, socks5StreamFinal,
                    b => { Interlocked.Add(ref _totalBytesSent, b); Interlocked.Add(ref connBytesSent, b); },
                    linkedCts.Token);
                var download = CopyStreamAsync(socks5StreamFinal, clientStream,
                    b => { Interlocked.Add(ref _totalBytesReceived, b); Interlocked.Add(ref connBytesReceived, b); },
                    linkedCts.Token);

                await Task.WhenAny(upload, download);
                await linkedCts.CancelAsync();
            }
            else
            {
                L.Log("TCP Proxy", $"[{connId}] Using IP CONNECT: {dstIp}:{dstPort}");
                (socks5Client, var socks5Stream2) = await socks5.ConnectAsync(dstIp, dstPort, ct);
                var socks5StreamFinal = socks5Stream2;
                L.Log("TCP Proxy", $"[{connId}] SOCKS5 IP CONNECT OK");

                // Forward the already-read first packet
                if (peekLen > 0)
                {
                    await socks5StreamFinal.WriteAsync(peekBuf.AsMemory(0, peekLen), ct);
                    connBytesSent = peekLen;
                    Interlocked.Add(ref _totalBytesSent, peekLen);
                }

                L.Log("TCP Proxy", $"[{connId}] Starting bidirectional pipe");

                // Bidirectional pipe
                using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);

                var upload = CopyStreamAsync(clientStream, socks5StreamFinal,
                    b => { Interlocked.Add(ref _totalBytesSent, b); Interlocked.Add(ref connBytesSent, b); },
                    linkedCts.Token);
                var download = CopyStreamAsync(socks5StreamFinal, clientStream,
                    b => { Interlocked.Add(ref _totalBytesReceived, b); Interlocked.Add(ref connBytesReceived, b); },
                    linkedCts.Token);

                await Task.WhenAny(upload, download);
                await linkedCts.CancelAsync();
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            L.Log("TCP Proxy", $"[{connId}] Connection error: {ex}");
            Debug.WriteLine($"[TCP Proxy] Connection error: {ex.Message}");
        }
        finally
        {
            var elapsed = StopwatchUtil.GetElapsedTime(connStart);
            Interlocked.Decrement(ref _activeConnections);
            client.Dispose();
            socks5Client?.Dispose();
            L.Log("TCP Proxy", $"[{connId}] CLOSED dst={dstInfo} sent={connBytesSent} recv={connBytesReceived} duration={elapsed.TotalSeconds:F1}s active={_activeConnections}");
        }
    }

    private static async Task CopyStreamAsync(Stream source, Stream destination,
        Action<long> onBytesTransferred, CancellationToken ct)
    {
        var buffer = new byte[8192];
        try
        {
            while (!ct.IsCancellationRequested)
            {
                int read = await source.ReadAsync(buffer, ct);
                if (read == 0) break;
                await destination.WriteAsync(buffer.AsMemory(0, read), ct);
                onBytesTransferred(read);
            }
        }
        catch (Exception) when (ct.IsCancellationRequested) { }
        catch (IOException) { }
    }

    private static uint IpToUint(IPAddress addr)
    {
        var bytes = addr.GetAddressBytes();
        return BitConverter.ToUInt32(bytes, 0);
    }

    public async ValueTask DisposeAsync()
    {
        await _cts.CancelAsync();
        _listener.Stop();
        if (_acceptTask != null)
        {
            try { await _acceptTask; } catch { }
        }
        _cts.Dispose();
    }
}
