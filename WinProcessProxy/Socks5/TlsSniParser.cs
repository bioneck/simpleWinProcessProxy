using System.Text;

namespace WinProcessProxy.Socks5;

/// <summary>
/// Extracts the SNI (Server Name Indication) hostname from a TLS ClientHello message.
/// </summary>
public static class TlsSniParser
{
    /// <summary>
    /// Try to extract the SNI hostname from a TLS ClientHello.
    /// Returns null if the data is not a valid ClientHello or has no SNI extension.
    /// </summary>
    public static string? ExtractSni(ReadOnlySpan<byte> data)
    {
        // Minimum: TLS record header (5) + handshake header (4) + client version (2) + random (32) = 43
        if (data.Length < 43) return null;

        // TLS Record: ContentType must be Handshake (0x16)
        if (data[0] != 0x16) return null;

        // Handshake: type must be ClientHello (0x01)
        if (data[5] != 0x01) return null;

        int offset = 9; // past record header (5) + handshake header (4)
        offset += 2;    // ClientVersion
        offset += 32;   // Random

        // Session ID
        if (offset >= data.Length) return null;
        int sessionIdLen = data[offset];
        offset += 1 + sessionIdLen;

        // Cipher Suites
        if (offset + 2 > data.Length) return null;
        int cipherLen = (data[offset] << 8) | data[offset + 1];
        offset += 2 + cipherLen;

        // Compression Methods
        if (offset >= data.Length) return null;
        int compLen = data[offset];
        offset += 1 + compLen;

        // Extensions total length
        if (offset + 2 > data.Length) return null;
        int extTotalLen = (data[offset] << 8) | data[offset + 1];
        offset += 2;
        int extEnd = offset + extTotalLen;

        // Walk extensions
        while (offset + 4 <= extEnd && offset + 4 <= data.Length)
        {
            int extType = (data[offset] << 8) | data[offset + 1];
            int extLen = (data[offset + 2] << 8) | data[offset + 3];
            offset += 4;

            if (extType == 0x0000 && offset + 5 <= data.Length) // server_name extension
            {
                // SNI list length (2 bytes), name type (1 byte), name length (2 bytes)
                int nameLen = (data[offset + 3] << 8) | data[offset + 4];
                if (offset + 5 + nameLen <= data.Length && nameLen > 0)
                {
                    return Encoding.ASCII.GetString(data.Slice(offset + 5, nameLen));
                }
                return null;
            }

            offset += extLen;
        }

        return null;
    }
}
