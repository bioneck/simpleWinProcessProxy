using System.Net;
using System.Net.Sockets;
using System.Text;

namespace WinProcessProxy.Socks5;

public static class Socks5UdpClient
{
    /// <summary>
    /// Establish a SOCKS5 UDP Associate session.
    /// Returns the TCP control connection (must stay alive) and the relay endpoint.
    /// </summary>
    public static async Task<(TcpClient ControlConnection, IPEndPoint RelayEndpoint)> UdpAssociateAsync(
        string proxyHost, int proxyPort, string? username, string? password, CancellationToken ct = default)
    {
        var client = new TcpClient();
        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(10));

            await client.ConnectAsync(proxyHost, proxyPort, timeoutCts.Token);
            var stream = client.GetStream();

            // Auth negotiation (reuse same logic)
            await NegotiateAuthAsync(stream, username, password, timeoutCts.Token);

            // Send UDP ASSOCIATE: CMD=0x03, DST.ADDR=0.0.0.0, DST.PORT=0
            var request = new byte[]
            {
                Socks5Protocol.Version,
                Socks5Protocol.CmdUdpAssociate,
                0x00, // RSV
                Socks5Protocol.AtypIPv4,
                0, 0, 0, 0, // DST.ADDR = 0.0.0.0
                0, 0         // DST.PORT = 0
            };
            await stream.WriteAsync(request, timeoutCts.Token);

            // Read reply
            var header = new byte[4];
            await Socks5Client.ReadExactAsync(stream, header, timeoutCts.Token);

            if (header[1] != Socks5Protocol.RepSucceeded)
                throw new InvalidOperationException(
                    $"SOCKS5 UDP ASSOCIATE failed: {Socks5Protocol.GetReplyMessage(header[1])}");

            // Parse BND.ADDR and BND.PORT
            IPAddress relayAddr;
            if (header[3] == Socks5Protocol.AtypIPv4)
            {
                var addrBuf = new byte[4];
                await Socks5Client.ReadExactAsync(stream, addrBuf, timeoutCts.Token);
                relayAddr = new IPAddress(addrBuf);
            }
            else if (header[3] == Socks5Protocol.AtypIPv6)
            {
                var addrBuf = new byte[16];
                await Socks5Client.ReadExactAsync(stream, addrBuf, timeoutCts.Token);
                relayAddr = new IPAddress(addrBuf);
            }
            else
            {
                throw new InvalidOperationException($"Unexpected ATYP in UDP ASSOCIATE reply: {header[3]}");
            }

            var portBuf = new byte[2];
            await Socks5Client.ReadExactAsync(stream, portBuf, timeoutCts.Token);
            ushort relayPort = (ushort)((portBuf[0] << 8) | portBuf[1]);

            // If relay address is 0.0.0.0, use the proxy server's actual IP
            if (relayAddr.Equals(IPAddress.Any))
                relayAddr = IPAddress.Parse(proxyHost);

            return (client, new IPEndPoint(relayAddr, relayPort));
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Encode a SOCKS5 UDP relay datagram: RSV + FRAG + ATYP + DST.ADDR + DST.PORT + DATA
    /// </summary>
    public static byte[] EncodeDatagram(IPAddress dstAddr, ushort dstPort, ReadOnlySpan<byte> payload)
    {
        var addrBytes = dstAddr.GetAddressBytes();
        // RSV(2) + FRAG(1) + ATYP(1) + ADDR(4) + PORT(2) + DATA
        var result = new byte[2 + 1 + 1 + addrBytes.Length + 2 + payload.Length];
        result[0] = 0; // RSV
        result[1] = 0; // RSV
        result[2] = 0; // FRAG = 0 (no fragmentation)
        result[3] = Socks5Protocol.AtypIPv4;
        Buffer.BlockCopy(addrBytes, 0, result, 4, addrBytes.Length);
        result[4 + addrBytes.Length] = (byte)(dstPort >> 8);
        result[4 + addrBytes.Length + 1] = (byte)(dstPort & 0xFF);
        payload.CopyTo(result.AsSpan(4 + addrBytes.Length + 2));
        return result;
    }

    /// <summary>
    /// Decode a SOCKS5 UDP relay response datagram.
    /// Returns the source address, source port, and payload data.
    /// </summary>
    public static (IPAddress SrcAddr, ushort SrcPort, ReadOnlyMemory<byte> Data) DecodeDatagram(
        ReadOnlyMemory<byte> datagram)
    {
        var span = datagram.Span;
        if (span.Length < 7) throw new InvalidOperationException("UDP datagram too short");

        // Skip RSV(2) + FRAG(1)
        byte atyp = span[3];
        int addrLen;
        IPAddress srcAddr;

        switch (atyp)
        {
            case Socks5Protocol.AtypIPv4:
                addrLen = 4;
                srcAddr = new IPAddress(span.Slice(4, 4));
                break;
            case Socks5Protocol.AtypIPv6:
                addrLen = 16;
                srcAddr = new IPAddress(span.Slice(4, 16));
                break;
            case Socks5Protocol.AtypDomain:
                int domainLen = span[4];
                addrLen = 1 + domainLen;
                var domain = Encoding.ASCII.GetString(span.Slice(5, domainLen));
                var addresses = System.Net.Dns.GetHostAddresses(domain);
                srcAddr = addresses.Length > 0 ? addresses[0] : IPAddress.Any;
                break;
            default:
                throw new InvalidOperationException($"Unknown ATYP: {atyp}");
        }

        int portOffset = 4 + addrLen;
        ushort srcPort = (ushort)((span[portOffset] << 8) | span[portOffset + 1]);
        int dataOffset = portOffset + 2;

        return (srcAddr, srcPort, datagram[dataOffset..]);
    }

    private static async Task NegotiateAuthAsync(NetworkStream stream, string? username, string? password,
        CancellationToken ct)
    {
        bool hasAuth = !string.IsNullOrEmpty(username) && !string.IsNullOrEmpty(password);

        byte[] greeting = hasAuth
            ? [Socks5Protocol.Version, 2, Socks5Protocol.AuthNone, Socks5Protocol.AuthUsernamePassword]
            : [Socks5Protocol.Version, 1, Socks5Protocol.AuthNone];

        await stream.WriteAsync(greeting, ct);

        var response = new byte[2];
        await Socks5Client.ReadExactAsync(stream, response, ct);

        if (response[0] != Socks5Protocol.Version)
            throw new InvalidOperationException($"Invalid SOCKS version: {response[0]}");

        if (response[1] == Socks5Protocol.AuthNoAcceptable)
            throw new InvalidOperationException("No acceptable auth method");

        if (response[1] == Socks5Protocol.AuthUsernamePassword)
        {
            if (!hasAuth)
                throw new InvalidOperationException("Auth required but no credentials");

            var userBytes = Encoding.UTF8.GetBytes(username!);
            var passBytes = Encoding.UTF8.GetBytes(password!);
            var authReq = new byte[3 + userBytes.Length + passBytes.Length];
            authReq[0] = Socks5Protocol.AuthSubVersion;
            authReq[1] = (byte)userBytes.Length;
            Buffer.BlockCopy(userBytes, 0, authReq, 2, userBytes.Length);
            authReq[2 + userBytes.Length] = (byte)passBytes.Length;
            Buffer.BlockCopy(passBytes, 0, authReq, 3 + userBytes.Length, passBytes.Length);

            await stream.WriteAsync(authReq, ct);

            var authResp = new byte[2];
            await Socks5Client.ReadExactAsync(stream, authResp, ct);
            if (authResp[1] != 0x00)
                throw new InvalidOperationException("SOCKS5 auth failed");
        }
    }
}
