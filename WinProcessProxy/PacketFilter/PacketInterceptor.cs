using System.Diagnostics;
using System.Net;
using WindivertDotnet;
using WinProcessProxy.Core;
using WinProcessProxy.Models;
using WinProcessProxy.ProcessManager;
using WinProcessProxy.Tcp;
using WinProcessProxy.Udp;
using L = WinProcessProxy.Core.FileLogger;

namespace WinProcessProxy.PacketFilter;

public sealed class PacketInterceptor : IAsyncDisposable
{
    private readonly JobObjectManager _jobManager;
    private readonly PidLookupCache _pidCache;
    private readonly TcpPacketRewriter _tcpRewriter;
    private readonly UdpTransparentProxy _udpProxy;
    private readonly ProxyConfig _config;

    private WinDivert? _outboundHandle;
    private WinDivert? _injectHandle;  // SendOnly handle for packet injection (loopback DNAT + SNAT)
    private Task? _outboundTask;
    private readonly CancellationTokenSource _cts = new();
    private long _outboundCount;
    private long _outboundTcpRewriteCount;
    private long _outboundUdpForwardCount;
    private long _outboundPassthroughCount;
    private long _snatCount;
    private long _snatDropCount;

    public PacketInterceptor(
        JobObjectManager jobManager,
        PidLookupCache pidCache,
        TcpPacketRewriter tcpRewriter,
        UdpTransparentProxy udpProxy,
        ProxyConfig config)
    {
        _jobManager = jobManager;
        _pidCache = pidCache;
        _tcpRewriter = tcpRewriter;
        _udpProxy = udpProxy;
        _config = config;
    }

    public void Start()
    {
        var filter = BuildCombinedFilter(_config.Socks5Host!, _config.InternalTcpListenerPort);

        L.Log("Interceptor", $"Combined filter: {filter}");
        Debug.WriteLine($"[Interceptor] Combined filter: {filter}");

        L.Log("Interceptor", "Opening WinDivert capture handle...");
        _outboundHandle = new WinDivert(filter, WinDivertLayer.Network, 0, WinDivertFlag.None);
        L.Log("Interceptor", "WinDivert capture handle OK");

        L.Log("Interceptor", "Opening SendOnly inject handle...");
        _injectHandle = new WinDivert("false", WinDivertLayer.Network, 0, WinDivertFlag.SendOnly);
        L.Log("Interceptor", "SendOnly inject handle opened OK");

        _outboundTask = Task.Factory.StartNew(() => OutboundLoopAsync(_cts.Token),
            _cts.Token, TaskCreationOptions.LongRunning, TaskScheduler.Default).Unwrap();

        L.Log("Interceptor", "Started packet loop");
        Debug.WriteLine("[Interceptor] Started packet loop");
    }

    private static string BuildCombinedFilter(string socks5Ip, int listenerPort)
    {
        // Part 1: Outbound non-loopback application traffic (for DNAT + PID filtering)
        string nonLoopback;
        if (socks5Ip == "127.0.0.1" || socks5Ip == "localhost")
            nonLoopback = "outbound and !loopback and (tcp or udp)";
        else
            nonLoopback = $"outbound and !loopback and (tcp or udp) and ip.DstAddr != {socks5Ip} and ip.SrcAddr != {socks5Ip}";

        // Part 2: Outbound loopback responses from our TCP listener (for SNAT)
        // WinDivert sees loopback packets as outbound-only; an "inbound" filter never captures them.
        var loopbackReturn = $"outbound and loopback and tcp and tcp.SrcPort == {listenerPort}";

        return $"({nonLoopback}) or ({loopbackReturn})";
    }

    private enum PacketProtocol { Unknown, Tcp, Udp }

    private readonly record struct ParsedPacketInfo(
        PacketProtocol Protocol, uint SrcAddr, ushort SrcPort, uint DstAddr, ushort DstPort);

    /// <summary>
    /// Extract packet header info using unsafe code. Separated from async to avoid CS4004.
    /// </summary>
    private static unsafe ParsedPacketInfo ExtractPacketInfo(WinDivertPacket packet)
    {
        var parseResult = packet.GetParseResult();
        if (parseResult.IPV4Header == null)
            return new ParsedPacketInfo(PacketProtocol.Unknown, 0, 0, 0, 0);

        ref var ipHdr = ref *parseResult.IPV4Header;
        var srcAddr = IpToUint(ipHdr.SrcAddr);
        var dstAddr = IpToUint(ipHdr.DstAddr);

        if (parseResult.TcpHeader != null)
        {
            ref var tcpHdr = ref *parseResult.TcpHeader;
            return new ParsedPacketInfo(PacketProtocol.Tcp, srcAddr, tcpHdr.SrcPort, dstAddr, tcpHdr.DstPort);
        }

        if (parseResult.UdpHeader != null)
        {
            ref var udpHdr = ref *parseResult.UdpHeader;
            return new ParsedPacketInfo(PacketProtocol.Udp, srcAddr, udpHdr.SrcPort, dstAddr, udpHdr.DstPort);
        }

        return new ParsedPacketInfo(PacketProtocol.Unknown, srcAddr, 0, dstAddr, 0);
    }

    private async Task OutboundLoopAsync(CancellationToken ct)
    {
        using var packet = new WinDivertPacket(65535);
        var addr = new WinDivertAddress();

        L.Log("Interceptor", "PacketLoop started, waiting for packets...");

        while (!ct.IsCancellationRequested)
        {
            try
            {
                await _outboundHandle!.RecvAsync(packet, addr, ct);
                var seq = Interlocked.Increment(ref _outboundCount);

                // Branch: loopback packets are listener responses → SNAT path
                bool isLoopback = (addr.Flags & WinDivertAddressFlag.Loopback) != 0;
                if (isLoopback)
                {
                    var snatSeq = Interlocked.Increment(ref _snatCount);
                    if (snatSeq <= 20 || snatSeq % 100 == 0)
                    {
                        var snatInfo = ExtractPacketInfo(packet);
                        L.Log("Interceptor", $"SNAT#{snatSeq} loopback {UintToIp(snatInfo.SrcAddr)}:{snatInfo.SrcPort} -> {UintToIp(snatInfo.DstAddr)}:{snatInfo.DstPort}");
                    }

                    bool rewritten = _tcpRewriter.RewriteInbound(packet, addr);
                    if (rewritten)
                    {
                        await _injectHandle!.SendAsync(packet, addr, ct);
                    }
                    else
                    {
                        // No ConnectionMap entry — drop packet (connection was not DNAT'd)
                        Interlocked.Increment(ref _snatDropCount);
                    }
                    continue;
                }

                // Non-loopback: application outbound traffic → PID lookup, DNAT/passthrough
                var info = ExtractPacketInfo(packet);

                if (info.Protocol == PacketProtocol.Unknown)
                {
                    await _outboundHandle.SendAsync(packet, addr, ct);
                    continue;
                }

                int pid = info.Protocol == PacketProtocol.Tcp
                    ? _pidCache.LookupTcpPid(info.SrcAddr, info.SrcPort, info.DstAddr, info.DstPort)
                    : _pidCache.LookupUdpPid(info.SrcAddr, info.SrcPort);

                bool isDns = info.Protocol == PacketProtocol.Udp && info.DstPort == 53;
                bool allowed = isDns || (pid > 0 && _jobManager.IsPidAllowed(pid));

                if (seq <= 20 || seq % 100 == 0)
                {
                    L.Log("Interceptor", $"OUT#{seq} {info.Protocol} {UintToIp(info.SrcAddr)}:{info.SrcPort} -> {UintToIp(info.DstAddr)}:{info.DstPort} pid={pid} allowed={allowed} isDns={isDns}");
                }

                if (allowed)
                {
                    if (info.Protocol == PacketProtocol.Tcp)
                    {
                        bool rewritten = _tcpRewriter.RewriteOutbound(packet, addr);
                        if (rewritten)
                        {
                            L.Log("Interceptor", $"OUT#{seq} TCP REWRITE pid={pid} {UintToIp(info.SrcAddr)}:{info.SrcPort} -> {UintToIp(info.DstAddr)}:{info.DstPort} => 127.0.0.1:{_config.InternalTcpListenerPort}");
                            Interlocked.Increment(ref _outboundTcpRewriteCount);
                            await _injectHandle!.SendAsync(packet, addr, ct);
                        }
                        else
                        {
                            // Non-SYN packet for a connection whose SYN was not DNAT'd — passthrough
                            L.Log("Interceptor", $"OUT#{seq} TCP PASSTHROUGH (no DNAT SYN) pid={pid} {UintToIp(info.SrcAddr)}:{info.SrcPort} -> {UintToIp(info.DstAddr)}:{info.DstPort}");
                            Interlocked.Increment(ref _outboundPassthroughCount);
                            await _outboundHandle.SendAsync(packet, addr, ct);
                        }
                    }
                    else
                    {
                        L.Log("Interceptor", $"OUT#{seq} UDP FORWARD pid={pid} {UintToIp(info.SrcAddr)}:{info.SrcPort} -> {UintToIp(info.DstAddr)}:{info.DstPort}");
                        Interlocked.Increment(ref _outboundUdpForwardCount);
                        _udpProxy.HandleOutboundPacket(packet, addr);
                    }
                }
                else
                {
                    Interlocked.Increment(ref _outboundPassthroughCount);
                    await _outboundHandle.SendAsync(packet, addr, ct);
                }

                if (seq % 500 == 0)
                {
                    L.Log("Interceptor", $"SUMMARY: total={seq} tcpRewrite={_outboundTcpRewriteCount} udpForward={_outboundUdpForwardCount} passthrough={_outboundPassthroughCount} snat={_snatCount} snatDrop={_snatDropCount}");
                }
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                L.Log("Interceptor", $"Packet loop error: {ex}");
                Debug.WriteLine($"[Interceptor] Packet loop error: {ex.Message}");
            }
        }
        L.Log("Interceptor", $"Packet loop ended. total={_outboundCount} tcpRewrite={_outboundTcpRewriteCount} udpForward={_outboundUdpForwardCount} passthrough={_outboundPassthroughCount} snat={_snatCount} snatDrop={_snatDropCount}");
    }

    private static uint IpToUint(IPAddress addr)
    {
        var bytes = addr.GetAddressBytes();
        return BitConverter.ToUInt32(bytes, 0);
    }

    private static string UintToIp(uint addr)
    {
        var bytes = BitConverter.GetBytes(addr);
        return new IPAddress(bytes).ToString();
    }

    public async ValueTask DisposeAsync()
    {
        await _cts.CancelAsync();

        if (_outboundTask != null)
            try { await _outboundTask; } catch { }

        // Allow pending IOCP callbacks to drain before disposing handles.
        await Task.Delay(200);

        _outboundHandle?.Dispose();
        _injectHandle?.Dispose();
        _cts.Dispose();
    }
}
