using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using WindivertDotnet;
using WinProcessProxy.Core;
using WinProcessProxy.Models;
using WinProcessProxy.Socks5;
using L = WinProcessProxy.Core.FileLogger;

namespace WinProcessProxy.Udp;

public sealed class UdpTransparentProxy : IAsyncDisposable
{
    private readonly UdpSessionMap _sessionMap;
    private readonly ProxyConfig _config;
    private readonly CancellationTokenSource _cts = new();
    private WinDivert? _injectHandle;
    private readonly ConcurrentDictionary<UdpSessionMap.SessionKey, Task<UdpSessionMap.UdpSession>> _pendingSessions = new();

    public event Action<ConnectionInfo>? ConnectionEstablished;

    public UdpTransparentProxy(UdpSessionMap sessionMap, ProxyConfig config)
    {
        _sessionMap = sessionMap;
        _config = config;
    }

    public void Start()
    {
        // Open a SendOnly WinDivert handle for injecting inbound UDP reply packets
        L.Log("UDP Proxy", "Opening WinDivert SendOnly handle (filter=\"false\")...");
        _injectHandle = new WinDivert("false", WinDivertLayer.Network, 0, WinDivertFlag.SendOnly);
        L.Log("UDP Proxy", "WinDivert SendOnly handle opened OK");
        Debug.WriteLine("[UDP Proxy] Started (SendOnly inject handle opened)");
    }

    /// <summary>
    /// Handle an outbound UDP packet from an allowed PID.
    /// The original packet is consumed (dropped) — NOT re-injected.
    /// Extracts data synchronously (packet buffer is reused), then dispatches async.
    /// </summary>
    public unsafe void HandleOutboundPacket(WinDivertPacket packet, WinDivertAddress addr)
    {
        var parseResult = packet.GetParseResult();
        if (parseResult.IPV4Header == null || parseResult.UdpHeader == null)
            return;

        ref var ipHdr = ref *parseResult.IPV4Header;
        ref var udpHdr = ref *parseResult.UdpHeader;

        var clientAddr = IpToUint(ipHdr.SrcAddr);
        var clientPort = udpHdr.SrcPort;
        var dstAddr = ipHdr.DstAddr;
        var dstPort = udpHdr.DstPort;

        // Get UDP payload — must copy now since packet buffer is reused by caller
        var payload = parseResult.DataSpan;
        if (payload.Length == 0) return;
        var payloadCopy = payload.ToArray();

        // Fire-and-forget async processing (does not block the packet loop)
        _ = ProcessOutboundAsync(clientAddr, clientPort, dstAddr, dstPort, payloadCopy);
    }

    private async Task ProcessOutboundAsync(uint clientAddr, ushort clientPort,
        IPAddress dstAddr, ushort dstPort, byte[] payload)
    {
        try
        {
            var key = new UdpSessionMap.SessionKey(clientAddr, clientPort);

            if (!_sessionMap.TryGet(key, out var session) || session == null)
            {
                session = await GetOrCreateSessionAsync(key);
            }

            _sessionMap.TouchActivity(key);

            // Encode SOCKS5 UDP datagram and send to relay
            var datagram = Socks5UdpClient.EncodeDatagram(dstAddr, dstPort, payload);
            session.LocalSocket.Send(datagram, datagram.Length, session.RelayEndpoint);

            ConnectionEstablished?.Invoke(new ConnectionInfo
            {
                Protocol = "UDP",
                Destination = $"{dstAddr}:{dstPort}",
                Status = "Relay"
            });
        }
        catch (Exception ex)
        {
            L.Log("UDP Proxy", $"ProcessOutbound error for {dstAddr}:{dstPort}: {ex.Message}");
        }
    }

    private async Task<UdpSessionMap.UdpSession> GetOrCreateSessionAsync(UdpSessionMap.SessionKey key)
    {
        // Double-check after potential await
        if (_sessionMap.TryGet(key, out var existing) && existing != null)
            return existing;

        // Deduplicate concurrent session creation for the same key
        var task = _pendingSessions.GetOrAdd(key, k => CreateSessionCoreAsync(k));
        try
        {
            return await task;
        }
        finally
        {
            _pendingSessions.TryRemove(key, out _);
        }
    }

    private async Task<UdpSessionMap.UdpSession> CreateSessionCoreAsync(UdpSessionMap.SessionKey key)
    {
        L.Log("UDP Proxy", $"Creating UDP Associate session for {new IPAddress(BitConverter.GetBytes(key.ClientAddr))}:{key.ClientPort}...");

        var (controlConn, relayEndpoint) = await Socks5UdpClient.UdpAssociateAsync(
            _config.Socks5Host!, _config.Socks5Port,
            _config.Socks5Username, _config.Socks5Password, _cts.Token);

        var localSocket = new UdpClient(0); // Bind to any available port

        var session = new UdpSessionMap.UdpSession
        {
            ControlConnection = controlConn,
            LocalSocket = localSocket,
            RelayEndpoint = relayEndpoint
        };

        _sessionMap.Add(key, session);

        // Start receive loop for this session
        _ = ReceiveLoopAsync(key, session);

        L.Log("UDP Proxy", $"New session created: relay={relayEndpoint}");
        return session;
    }

    private async Task ReceiveLoopAsync(UdpSessionMap.SessionKey key, UdpSessionMap.UdpSession session)
    {
        try
        {
            while (!session.Cts.Token.IsCancellationRequested && !_cts.IsCancellationRequested)
            {
                var result = await session.LocalSocket.ReceiveAsync(session.Cts.Token);
                var data = result.Buffer;

                // Decode SOCKS5 UDP header
                var (srcAddr, srcPort, payload) = Socks5UdpClient.DecodeDatagram(data);

                _sessionMap.TouchActivity(key);

                // Construct raw IP+UDP inbound packet and inject via WinDivert
                InjectUdpReply(srcAddr, srcPort,
                    new IPAddress(BitConverter.GetBytes(key.ClientAddr)), key.ClientPort,
                    payload.Span);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            Debug.WriteLine($"[UDP Proxy] Receive loop error: {ex.Message}");
        }
    }

    private unsafe void InjectUdpReply(IPAddress srcIp, ushort srcPort,
        IPAddress dstIp, ushort dstPort, ReadOnlySpan<byte> payload)
    {
        if (_injectHandle == null) return;

        int ipHeaderLen = 20;
        int udpHeaderLen = 8;
        int totalLen = ipHeaderLen + udpHeaderLen + payload.Length;

        using var packet = new WinDivertPacket(totalLen);
        var writer = packet.GetWriter(0);

        // IPv4 header
        byte versionIhl = (4 << 4) | 5; // version=4, IHL=5 (20 bytes)
        writer.Write(versionIhl);        // Version + IHL
        writer.Write((byte)0);           // TOS
        writer.WriteReverse((ushort)totalLen); // Total Length (big-endian)
        writer.WriteReverse((ushort)0);  // Identification
        writer.WriteReverse((ushort)0x4000); // Flags (Don't Fragment) + Fragment Offset
        writer.Write((byte)64);          // TTL
        writer.Write((byte)17);          // Protocol = UDP
        writer.WriteReverse((ushort)0);  // Checksum (will be calculated)
        writer.Write(srcIp.GetAddressBytes()); // Src IP
        writer.Write(dstIp.GetAddressBytes()); // Dst IP

        // UDP header
        writer.WriteReverse(srcPort);    // Src Port (big-endian)
        writer.WriteReverse(dstPort);    // Dst Port (big-endian)
        writer.WriteReverse((ushort)(udpHeaderLen + payload.Length)); // UDP Length
        writer.WriteReverse((ushort)0);  // Checksum (will be calculated)

        // Payload
        writer.Write(payload);

        packet.Length = totalLen;

        // Set up address for inbound injection.
        // Route via the REMOTE server IP (srcIp) to get the real NIC interface.
        // Previously routed to the LOCAL client IP (dstIp), which resolved to loopback,
        // causing Loopback=true → "loopback inbound" after clearing Outbound → packet silently dropped.
        var addr = new WinDivertAddress();
        var router = new WinDivertRouter(srcIp, dstIp);
        router.ApplyToAddress(addr);
        // Clear outbound flag to make it inbound on the real NIC
        addr.Flags &= ~WinDivertAddressFlag.Outbound;

        packet.CalcChecksums(addr, ChecksumsFlag.All);

        L.Log("UDP Proxy", $"Inject reply: {srcIp}:{srcPort} -> {dstIp}:{dstPort}, {payload.Length}B, Flags={addr.Flags}");

        try
        {
            _injectHandle.Send(packet, addr);
        }
        catch (Exception ex)
        {
            L.Log("UDP Proxy", $"Inject failed: {ex.Message}");
        }
    }

    private static uint IpToUint(IPAddress addr)
    {
        var bytes = addr.GetAddressBytes();
        return BitConverter.ToUInt32(bytes, 0);
    }

    public async ValueTask DisposeAsync()
    {
        await _cts.CancelAsync();
        _sessionMap.Dispose();
        // Allow pending IOCP callbacks to drain before disposing WinDivert handle
        await Task.Delay(100);
        _injectHandle?.Dispose();
        _cts.Dispose();
    }
}
