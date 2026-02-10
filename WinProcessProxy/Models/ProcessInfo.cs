using Microsoft.UI.Xaml.Media;
using Microsoft.UI;

namespace WinProcessProxy.Models;

public sealed class ProcessInfo
{
    public int Pid { get; init; }
    public string ProcessName { get; init; } = "";
    public DateTime StartTime { get; init; } = DateTime.Now;
    public bool IsActive { get; set; } = true;

    public SolidColorBrush StatusColor => IsActive
        ? new SolidColorBrush(Colors.LimeGreen)
        : new SolidColorBrush(Colors.Gray);
}
