using System.Net;
using System.Net.Sockets;
using System.Text;
using L = WinProcessProxy.Core.FileLogger;

namespace WinProcessProxy.Socks5;

public sealed class Socks5Client
{
    private readonly string _proxyHost;
    private readonly int _proxyPort;
    private readonly string? _username;
    private readonly string? _password;

    public Socks5Client(string proxyHost, int proxyPort, string? username = null, string? password = null)
    {
        _proxyHost = proxyHost;
        _proxyPort = proxyPort;
        _username = username;
        _password = password;
    }

    /// <summary>
    /// Connect through SOCKS5 proxy using CONNECT command with IP address (ATYP=0x01).
    /// </summary>
    public async Task<(TcpClient Client, NetworkStream Stream)> ConnectAsync(
        IPAddress destinationIp, ushort destinationPort, CancellationToken ct = default)
    {
        L.Log("SOCKS5", $"ConnectAsync: dst={destinationIp}:{destinationPort} (IP) via proxy={_proxyHost}:{_proxyPort}");
        return await ConnectCoreAsync(
            (stream, token) => SendConnectAsync(stream, destinationIp, destinationPort, token),
            $"{destinationIp}:{destinationPort}", ct);
    }

    /// <summary>
    /// Connect through SOCKS5 proxy using CONNECT command with domain name (ATYP=0x03).
    /// Preferred when SNI is available — allows the proxy to resolve DNS and route by domain.
    /// </summary>
    public async Task<(TcpClient Client, NetworkStream Stream)> ConnectAsync(
        string domain, ushort destinationPort, CancellationToken ct = default)
    {
        L.Log("SOCKS5", $"ConnectAsync: dst={domain}:{destinationPort} (domain) via proxy={_proxyHost}:{_proxyPort}");
        return await ConnectCoreAsync(
            (stream, token) => SendConnectDomainAsync(stream, domain, destinationPort, token),
            $"{domain}:{destinationPort}", ct);
    }

    private async Task<(TcpClient Client, NetworkStream Stream)> ConnectCoreAsync(
        Func<NetworkStream, CancellationToken, Task> sendConnect, string dstLabel, CancellationToken ct)
    {
        var client = new TcpClient();
        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(10));

            L.Log("SOCKS5", $"Connecting to proxy {_proxyHost}:{_proxyPort}...");
            await client.ConnectAsync(_proxyHost, _proxyPort, timeoutCts.Token);
            L.Log("SOCKS5", $"TCP connected to proxy OK");
            var stream = client.GetStream();

            await NegotiateAuthAsync(stream, timeoutCts.Token);
            await sendConnect(stream, timeoutCts.Token);

            L.Log("SOCKS5", $"SOCKS5 CONNECT to {dstLabel} succeeded");
            return (client, stream);
        }
        catch (Exception ex)
        {
            L.Log("SOCKS5", $"ConnectAsync FAILED for {dstLabel}: {ex}");
            client.Dispose();
            throw;
        }
    }

    private async Task NegotiateAuthAsync(NetworkStream stream, CancellationToken ct)
    {
        bool hasAuth = !string.IsNullOrEmpty(_username) && !string.IsNullOrEmpty(_password);
        L.Log("SOCKS5", $"NegotiateAuth: hasAuth={hasAuth}");

        // Send greeting: VER, NMETHODS, METHODS
        byte[] greeting;
        if (hasAuth)
            greeting = [Socks5Protocol.Version, 2, Socks5Protocol.AuthNone, Socks5Protocol.AuthUsernamePassword];
        else
            greeting = [Socks5Protocol.Version, 1, Socks5Protocol.AuthNone];

        await stream.WriteAsync(greeting, ct);

        // Read response: VER, METHOD
        var response = new byte[2];
        await ReadExactAsync(stream, response, ct);

        L.Log("SOCKS5", $"Auth response: VER=0x{response[0]:X2} METHOD=0x{response[1]:X2}");

        if (response[0] != Socks5Protocol.Version)
            throw new InvalidOperationException($"Invalid SOCKS version: {response[0]}");

        if (response[1] == Socks5Protocol.AuthNoAcceptable)
            throw new InvalidOperationException("SOCKS5 proxy: no acceptable authentication method");

        if (response[1] == Socks5Protocol.AuthUsernamePassword)
        {
            if (!hasAuth)
                throw new InvalidOperationException("SOCKS5 proxy requires authentication but no credentials provided");
            L.Log("SOCKS5", "Performing username/password auth...");
            await AuthUsernamePasswordAsync(stream, ct);
            L.Log("SOCKS5", "Username/password auth succeeded");
        }
        else
        {
            L.Log("SOCKS5", "No auth required (METHOD=0x00)");
        }
    }

    private async Task AuthUsernamePasswordAsync(NetworkStream stream, CancellationToken ct)
    {
        var userBytes = Encoding.UTF8.GetBytes(_username!);
        var passBytes = Encoding.UTF8.GetBytes(_password!);

        // VER, ULEN, UNAME, PLEN, PASSWD
        var request = new byte[3 + userBytes.Length + passBytes.Length];
        request[0] = Socks5Protocol.AuthSubVersion;
        request[1] = (byte)userBytes.Length;
        Buffer.BlockCopy(userBytes, 0, request, 2, userBytes.Length);
        request[2 + userBytes.Length] = (byte)passBytes.Length;
        Buffer.BlockCopy(passBytes, 0, request, 3 + userBytes.Length, passBytes.Length);

        await stream.WriteAsync(request, ct);

        // Read response: VER, STATUS
        var response = new byte[2];
        await ReadExactAsync(stream, response, ct);

        if (response[1] != 0x00)
            throw new InvalidOperationException("SOCKS5 authentication failed");
    }

    private async Task SendConnectAsync(NetworkStream stream, IPAddress dstAddr, ushort dstPort, CancellationToken ct)
    {
        L.Log("SOCKS5", $"SendConnect: CONNECT {dstAddr}:{dstPort} (ATYP=IPv4)");
        var addrBytes = dstAddr.GetAddressBytes();

        // VER, CMD, RSV, ATYP, DST.ADDR(4), DST.PORT(2)
        var request = new byte[4 + addrBytes.Length + 2];
        request[0] = Socks5Protocol.Version;
        request[1] = Socks5Protocol.CmdConnect;
        request[2] = 0x00; // RSV
        request[3] = Socks5Protocol.AtypIPv4;
        Buffer.BlockCopy(addrBytes, 0, request, 4, addrBytes.Length);
        request[4 + addrBytes.Length] = (byte)(dstPort >> 8);
        request[4 + addrBytes.Length + 1] = (byte)(dstPort & 0xFF);

        await stream.WriteAsync(request, ct);
        await ReadConnectReplyAsync(stream, ct);
    }

    private async Task SendConnectDomainAsync(NetworkStream stream, string domain, ushort dstPort, CancellationToken ct)
    {
        L.Log("SOCKS5", $"SendConnect: CONNECT domain={domain}:{dstPort} (ATYP=0x03)");
        var domainBytes = Encoding.ASCII.GetBytes(domain);
        if (domainBytes.Length > 255)
            throw new ArgumentException($"Domain name too long: {domainBytes.Length} bytes");

        // VER, CMD, RSV, ATYP, DOMAINLEN(1), DOMAIN(n), DST.PORT(2)
        var request = new byte[4 + 1 + domainBytes.Length + 2];
        request[0] = Socks5Protocol.Version;
        request[1] = Socks5Protocol.CmdConnect;
        request[2] = 0x00; // RSV
        request[3] = Socks5Protocol.AtypDomain;
        request[4] = (byte)domainBytes.Length;
        Buffer.BlockCopy(domainBytes, 0, request, 5, domainBytes.Length);
        request[5 + domainBytes.Length] = (byte)(dstPort >> 8);
        request[5 + domainBytes.Length + 1] = (byte)(dstPort & 0xFF);

        await stream.WriteAsync(request, ct);
        await ReadConnectReplyAsync(stream, ct);
    }

    private async Task ReadConnectReplyAsync(NetworkStream stream, CancellationToken ct)
    {
        // Read reply header: VER, REP, RSV, ATYP
        var header = new byte[4];
        await ReadExactAsync(stream, header, ct);

        L.Log("SOCKS5", $"CONNECT reply: VER=0x{header[0]:X2} REP=0x{header[1]:X2} ATYP=0x{header[3]:X2}");

        if (header[1] != Socks5Protocol.RepSucceeded)
        {
            var msg = Socks5Protocol.GetReplyMessage(header[1]);
            L.Log("SOCKS5", $"CONNECT FAILED: {msg}");
            throw new InvalidOperationException($"SOCKS5 CONNECT failed: {msg}");
        }

        // Read and discard BND.ADDR and BND.PORT based on ATYP
        int addrLen = header[3] switch
        {
            Socks5Protocol.AtypIPv4 => 4,
            Socks5Protocol.AtypIPv6 => 16,
            Socks5Protocol.AtypDomain => await ReadDomainLenAsync(stream, ct),
            _ => throw new InvalidOperationException($"Unknown address type: {header[3]}")
        };

        var remaining = new byte[addrLen + 2]; // addr + port
        await ReadExactAsync(stream, remaining, ct);
        L.Log("SOCKS5", $"CONNECT succeeded, bound addr received ({addrLen} bytes)");
    }

    private static async Task<int> ReadDomainLenAsync(NetworkStream stream, CancellationToken ct)
    {
        var lenBuf = new byte[1];
        await ReadExactAsync(stream, lenBuf, ct);
        return lenBuf[0];
    }

    internal static async Task ReadExactAsync(NetworkStream stream, byte[] buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct);
            if (read == 0) throw new IOException("Connection closed by SOCKS5 proxy");
            offset += read;
        }
    }
}
