using System.Net;
using WindivertDotnet;
using L = WinProcessProxy.Core.FileLogger;

namespace WinProcessProxy.Tcp;

public sealed class TcpPacketRewriter
{
    private readonly TcpConnectionMap _connectionMap;
    private readonly ushort _listenerPort;

    public TcpPacketRewriter(TcpConnectionMap connectionMap, int listenerPort)
    {
        _connectionMap = connectionMap;
        _listenerPort = (ushort)listenerPort;
    }

    /// <summary>
    /// DNAT: rewrite outbound TCP packet src+dst to 127.0.0.1 (pure loopback).
    /// Records original src+dst in ConnectionMap on SYN.
    /// Returns false if the packet should NOT be DNAT'd (non-SYN without a ConnectionMap entry,
    /// meaning the SYN was not DNAT'd due to PID lookup race — caller should passthrough).
    /// </summary>
    public unsafe bool RewriteOutbound(WinDivertPacket packet, WinDivertAddress addr)
    {
        var parseResult = packet.GetParseResult();
        if (parseResult.IPV4Header == null || parseResult.TcpHeader == null)
            return false;

        ref var ipHdr = ref *parseResult.IPV4Header;
        ref var tcpHdr = ref *parseResult.TcpHeader;

        // Save originals before rewrite
        var origSrcAddr = ipHdr.SrcAddr;
        var origDstAddr = ipHdr.DstAddr;
        var origDstPort = tcpHdr.DstPort;

        // Key uses loopback (the rewritten SrcAddr) so TCP Proxy's RemoteEndPoint matches
        var key = new TcpConnectionMap.ConnectionKey(
            IpToUint(IPAddress.Loopback), tcpHdr.SrcPort);

        if (tcpHdr.Syn && !tcpHdr.Ack)
        {
            // SYN: always DNAT and record in ConnectionMap
            L.Log("Rewriter", $"DNAT SYN: {origSrcAddr}:{tcpHdr.SrcPort} -> {origDstAddr}:{origDstPort} => 127.0.0.1:{tcpHdr.SrcPort} -> 127.0.0.1:{_listenerPort}");
            _connectionMap.AddOrUpdate(key, origSrcAddr, origDstAddr, origDstPort);
        }
        else
        {
            // Non-SYN: only DNAT if the SYN was previously DNAT'd (has ConnectionMap entry)
            if (!_connectionMap.Contains(key))
            {
                L.Log("Rewriter", $"DNAT SKIP: {origSrcAddr}:{tcpHdr.SrcPort} -> {origDstAddr}:{origDstPort}, SYN was not DNAT'd — passthrough");
                return false;
            }

            if (tcpHdr.Fin || tcpHdr.Rst)
            {
                L.Log("Rewriter", $"DNAT FIN/RST: {origSrcAddr}:{tcpHdr.SrcPort} (Fin={tcpHdr.Fin} Rst={tcpHdr.Rst})");
                _connectionMap.MarkFinRst(key);
            }
            else
            {
                _connectionMap.TouchActivity(key);
            }
        }

        // Perform DNAT: rewrite BOTH src and dst to loopback
        ipHdr.SrcAddr = IPAddress.Loopback;
        ipHdr.DstAddr = IPAddress.Loopback;
        tcpHdr.DstPort = _listenerPort;

        // WinDivertRouter computes loopback IfIdx and sets Loopback + Outbound flags.
        // WinDivert treats loopback as outbound-only — do NOT clear Outbound.
        var router = new WinDivertRouter(IPAddress.Loopback, IPAddress.Loopback);
        router.ApplyToAddress(addr);
        packet.CalcChecksums(addr, ChecksumsFlag.All);

        if (tcpHdr.Syn && !tcpHdr.Ack)
            L.Log("Rewriter", $"DNAT addr after setup: Flags={addr.Flags}");

        return true;
    }

    /// <summary>
    /// SNAT: rewrite loopback TCP packet from 127.0.0.1:listenerPort → 127.0.0.1:clientPort
    /// back to OriginalDstIP:OriginalDstPort → OriginalSrcIP:clientPort.
    /// Returns false if no ConnectionMap entry found — caller should drop the packet.
    /// </summary>
    public unsafe bool RewriteInbound(WinDivertPacket packet, WinDivertAddress addr)
    {
        var parseResult = packet.GetParseResult();
        if (parseResult.IPV4Header == null || parseResult.TcpHeader == null)
            return false;

        ref var ipHdr = ref *parseResult.IPV4Header;
        ref var tcpHdr = ref *parseResult.TcpHeader;

        // Lookup by destination (the client — currently 127.0.0.1:clientPort)
        var key = new TcpConnectionMap.ConnectionKey(
            IpToUint(ipHdr.DstAddr), tcpHdr.DstPort);

        var entry = _connectionMap.Lookup(key);
        if (entry == null)
        {
            L.Log("Rewriter", $"SNAT MISS: no mapping for client {ipHdr.DstAddr}:{tcpHdr.DstPort} — dropping packet");
            return false;
        }

        L.Log("Rewriter", $"SNAT: 127.0.0.1:{_listenerPort} -> 127.0.0.1:{tcpHdr.DstPort} => {entry.OriginalDstIP}:{entry.OriginalDstPort} -> {entry.OriginalSrcIP}:{tcpHdr.DstPort}");

        // Perform SNAT: restore both source (original remote server) and destination (original client)
        ipHdr.SrcAddr = entry.OriginalDstIP;
        tcpHdr.SrcPort = entry.OriginalDstPort;
        ipHdr.DstAddr = entry.OriginalSrcIP;

        // Route SNAT'd packet back to the original client via the real network interface
        // Route via the REMOTE server IP (OriginalDstIP) to get the real NIC interface.
        // Previously routed to the LOCAL app IP (OriginalSrcIP), which resolved to loopback,
        // causing Loopback=true → "loopback inbound" after clearing Outbound → packet silently dropped.
        var router = new WinDivertRouter(entry.OriginalDstIP, entry.OriginalSrcIP);
        router.ApplyToAddress(addr);
        addr.Flags &= ~WinDivertAddressFlag.Outbound;
        packet.CalcChecksums(addr, ChecksumsFlag.All);

        L.Log("Rewriter", $"SNAT addr after setup: Flags={addr.Flags}");
        return true;
    }

    private static uint IpToUint(IPAddress addr)
    {
        var bytes = addr.GetAddressBytes();
        return BitConverter.ToUInt32(bytes, 0);
    }
}
