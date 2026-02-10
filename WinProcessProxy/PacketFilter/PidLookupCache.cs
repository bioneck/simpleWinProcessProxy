using System.Net;
using System.Runtime.InteropServices;
using WinProcessProxy.Native;
using L = WinProcessProxy.Core.FileLogger;

namespace WinProcessProxy.PacketFilter;

public sealed class PidLookupCache : IDisposable
{
    private readonly record struct TcpEndpoint(uint LocalAddr, ushort LocalPort, uint RemoteAddr, ushort RemotePort);
    private readonly record struct UdpEndpoint(uint LocalAddr, ushort LocalPort);

    private Dictionary<TcpEndpoint, int>? _tcpCache;
    private Dictionary<UdpEndpoint, int>? _udpCache;
    private long _tcpCacheTimestamp;
    private long _udpCacheTimestamp;
    private const long CacheTtlTicks = 50 * TimeSpan.TicksPerMillisecond; // 50ms TTL
    private readonly object _tcpLock = new();
    private readonly object _udpLock = new();
    private long _tcpLookupCount;
    private long _udpLookupCount;

    /// <summary>
    /// Look up PID owning a TCP connection by 4-tuple. Returns -1 if not found.
    /// </summary>
    public int LookupTcpPid(uint srcAddr, ushort srcPort, uint dstAddr, ushort dstPort)
    {
        bool rebuilt = false;
        int tableSize = 0;
        lock (_tcpLock)
        {
            var now = Environment.TickCount64 * TimeSpan.TicksPerMillisecond;
            if (_tcpCache == null || (now - _tcpCacheTimestamp) > CacheTtlTicks)
            {
                _tcpCache = BuildTcpTable();
                _tcpCacheTimestamp = now;
                rebuilt = true;
                tableSize = _tcpCache.Count;
            }
        }

        var seq = Interlocked.Increment(ref _tcpLookupCount);
        var key = new TcpEndpoint(srcAddr, srcPort, dstAddr, dstPort);
        var found = _tcpCache!.TryGetValue(key, out var pid);
        var result = found ? pid : -1;

        if (seq <= 10 || seq % 50 == 0 || (result > 0 && seq <= 200))
        {
            L.Log("PidCache", $"TCP#{seq} lookup {UintToIp(srcAddr)}:{srcPort} -> {UintToIp(dstAddr)}:{dstPort} => pid={result}{(rebuilt ? $" (table rebuilt, {tableSize} entries)" : "")}");
        }

        return result;
    }

    /// <summary>
    /// Look up PID owning a UDP binding by 2-tuple. Returns -1 if not found.
    /// </summary>
    public int LookupUdpPid(uint srcAddr, ushort srcPort)
    {
        bool rebuilt = false;
        int tableSize = 0;
        lock (_udpLock)
        {
            var now = Environment.TickCount64 * TimeSpan.TicksPerMillisecond;
            if (_udpCache == null || (now - _udpCacheTimestamp) > CacheTtlTicks)
            {
                _udpCache = BuildUdpTable();
                _udpCacheTimestamp = now;
                rebuilt = true;
                tableSize = _udpCache.Count;
            }
        }

        var seq = Interlocked.Increment(ref _udpLookupCount);

        // Try exact match first
        var key = new UdpEndpoint(srcAddr, srcPort);
        if (_udpCache!.TryGetValue(key, out var pid))
        {
            if (seq <= 10 || seq % 50 == 0)
                L.Log("PidCache", $"UDP#{seq} lookup {UintToIp(srcAddr)}:{srcPort} => pid={pid} (exact){(rebuilt ? $" (table rebuilt, {tableSize} entries)" : "")}");
            return pid;
        }

        // Try wildcard (0.0.0.0) match
        var wildcardKey = new UdpEndpoint(0, srcPort);
        var found = _udpCache.TryGetValue(wildcardKey, out pid);
        var result = found ? pid : -1;

        if (seq <= 10 || seq % 50 == 0)
            L.Log("PidCache", $"UDP#{seq} lookup {UintToIp(srcAddr)}:{srcPort} => pid={result} (wildcard={found}){(rebuilt ? $" (table rebuilt, {tableSize} entries)" : "")}");

        return result;
    }

    private static Dictionary<TcpEndpoint, int> BuildTcpTable()
    {
        var result = new Dictionary<TcpEndpoint, int>();
        int size = 0;

        // First call to get required size
        IpHlpApi.GetExtendedTcpTable(IntPtr.Zero, ref size, false,
            NativeConstants.AF_INET, NativeConstants.TCP_TABLE_OWNER_PID_ALL, 0);

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            var ret = IpHlpApi.GetExtendedTcpTable(buffer, ref size, false,
                NativeConstants.AF_INET, NativeConstants.TCP_TABLE_OWNER_PID_ALL, 0);

            if (ret != NativeConstants.NO_ERROR) return result;

            int numEntries = Marshal.ReadInt32(buffer);
            var rowPtr = buffer + 4; // Skip dwNumEntries
            int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();

            for (int i = 0; i < numEntries; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                var localPort = NetworkToHostPort(row.dwLocalPort);
                var remotePort = NetworkToHostPort(row.dwRemotePort);

                var key = new TcpEndpoint(row.dwLocalAddr, localPort, row.dwRemoteAddr, remotePort);
                result.TryAdd(key, (int)row.dwOwningPid);

                rowPtr += rowSize;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        return result;
    }

    private static Dictionary<UdpEndpoint, int> BuildUdpTable()
    {
        var result = new Dictionary<UdpEndpoint, int>();
        int size = 0;

        IpHlpApi.GetExtendedUdpTable(IntPtr.Zero, ref size, false,
            NativeConstants.AF_INET, NativeConstants.UDP_TABLE_OWNER_PID, 0);

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            var ret = IpHlpApi.GetExtendedUdpTable(buffer, ref size, false,
                NativeConstants.AF_INET, NativeConstants.UDP_TABLE_OWNER_PID, 0);

            if (ret != NativeConstants.NO_ERROR) return result;

            int numEntries = Marshal.ReadInt32(buffer);
            var rowPtr = buffer + 4;
            int rowSize = Marshal.SizeOf<MIB_UDPROW_OWNER_PID>();

            for (int i = 0; i < numEntries; i++)
            {
                var row = Marshal.PtrToStructure<MIB_UDPROW_OWNER_PID>(rowPtr);
                var localPort = NetworkToHostPort(row.dwLocalPort);

                var key = new UdpEndpoint(row.dwLocalAddr, localPort);
                result.TryAdd(key, (int)row.dwOwningPid);

                rowPtr += rowSize;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        return result;
    }

    /// <summary>
    /// Convert port from network byte order (stored in lower 16 bits of uint) to host order.
    /// </summary>
    private static ushort NetworkToHostPort(uint networkPort)
    {
        // The port is in the first 2 bytes in network order
        return (ushort)(((networkPort & 0xFF) << 8) | ((networkPort >> 8) & 0xFF));
    }

    private static string UintToIp(uint addr)
    {
        var bytes = BitConverter.GetBytes(addr);
        return new IPAddress(bytes).ToString();
    }

    public void Dispose()
    {
        // No unmanaged resources; cache will be GC'd
    }
}
