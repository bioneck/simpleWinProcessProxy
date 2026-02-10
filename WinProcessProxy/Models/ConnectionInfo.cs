namespace WinProcessProxy.Models;

public sealed class ConnectionInfo
{
    public DateTime Timestamp { get; init; } = DateTime.Now;
    public string Protocol { get; init; } = "TCP";
    public int Pid { get; init; }
    public string ProcessName { get; init; } = "";
    public string Destination { get; init; } = "";
    public string Status { get; init; } = "Active";
    public long BytesSent { get; set; }
    public long BytesReceived { get; set; }

    public string TimeString => Timestamp.ToString("HH:mm:ss");
}
