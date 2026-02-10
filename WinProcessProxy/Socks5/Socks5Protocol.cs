namespace WinProcessProxy.Socks5;

public static class Socks5Protocol
{
    public const byte Version = 0x05;

    // Authentication methods
    public const byte AuthNone = 0x00;
    public const byte AuthUsernamePassword = 0x02;
    public const byte AuthNoAcceptable = 0xFF;

    // Username/Password sub-negotiation version
    public const byte AuthSubVersion = 0x01;

    // Commands
    public const byte CmdConnect = 0x01;
    public const byte CmdBind = 0x02;
    public const byte CmdUdpAssociate = 0x03;

    // Address types
    public const byte AtypIPv4 = 0x01;
    public const byte AtypDomain = 0x03;
    public const byte AtypIPv6 = 0x04;

    // Reply codes
    public const byte RepSucceeded = 0x00;
    public const byte RepGeneralFailure = 0x01;
    public const byte RepConnectionNotAllowed = 0x02;
    public const byte RepNetworkUnreachable = 0x03;
    public const byte RepHostUnreachable = 0x04;
    public const byte RepConnectionRefused = 0x05;
    public const byte RepTtlExpired = 0x06;
    public const byte RepCommandNotSupported = 0x07;
    public const byte RepAddressTypeNotSupported = 0x08;

    public static string GetReplyMessage(byte rep) => rep switch
    {
        RepSucceeded => "Succeeded",
        RepGeneralFailure => "General SOCKS server failure",
        RepConnectionNotAllowed => "Connection not allowed by ruleset",
        RepNetworkUnreachable => "Network unreachable",
        RepHostUnreachable => "Host unreachable",
        RepConnectionRefused => "Connection refused",
        RepTtlExpired => "TTL expired",
        RepCommandNotSupported => "Command not supported",
        RepAddressTypeNotSupported => "Address type not supported",
        _ => $"Unknown reply: 0x{rep:X2}"
    };
}
