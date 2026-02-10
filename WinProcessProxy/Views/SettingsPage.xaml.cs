using System.Net.Sockets;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using WinProcessProxy.Models;

namespace WinProcessProxy.Views;

public sealed partial class SettingsPage : Page
{
    public SettingsPage()
    {
        this.InitializeComponent();
        LoadSettings();
    }

    private void LoadSettings()
    {
        var config = ProxyConfig.Load();
        Socks5HostBox.Text = config.Socks5Host ?? "";
        Socks5PortBox.Value = config.Socks5Port > 0 ? config.Socks5Port : double.NaN;
        Socks5UsernameBox.Text = config.Socks5Username ?? "";
        Socks5PasswordBox.Password = config.Socks5Password ?? "";
        ListenerPortBox.Value = config.InternalTcpListenerPort > 0 ? config.InternalTcpListenerPort : 10800;
        KillOnCloseToggle.IsOn = config.KillOnClose;
    }

    private void SaveButton_Click(object sender, RoutedEventArgs e)
    {
        var config = new ProxyConfig
        {
            Socks5Host = Socks5HostBox.Text.Trim(),
            Socks5Port = double.IsNaN(Socks5PortBox.Value) ? 0 : (int)Socks5PortBox.Value,
            Socks5Username = string.IsNullOrWhiteSpace(Socks5UsernameBox.Text) ? null : Socks5UsernameBox.Text.Trim(),
            Socks5Password = string.IsNullOrWhiteSpace(Socks5PasswordBox.Password) ? null : Socks5PasswordBox.Password,
            InternalTcpListenerPort = double.IsNaN(ListenerPortBox.Value) ? 10800 : (int)ListenerPortBox.Value,
            KillOnClose = KillOnCloseToggle.IsOn
        };
        config.Save();

        StatusInfoBar.Message = "设置已保存";
        StatusInfoBar.Severity = InfoBarSeverity.Success;
        StatusInfoBar.IsOpen = true;
    }

    private async void TestButton_Click(object sender, RoutedEventArgs e)
    {
        var host = Socks5HostBox.Text.Trim();
        var port = double.IsNaN(Socks5PortBox.Value) ? 0 : (int)Socks5PortBox.Value;

        if (string.IsNullOrEmpty(host) || port <= 0)
        {
            StatusInfoBar.Message = "请先填写服务器地址和端口";
            StatusInfoBar.Severity = InfoBarSeverity.Warning;
            StatusInfoBar.IsOpen = true;
            return;
        }

        StatusInfoBar.Message = "正在测试连接...";
        StatusInfoBar.Severity = InfoBarSeverity.Informational;
        StatusInfoBar.IsOpen = true;

        try
        {
            using var client = new TcpClient();
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await client.ConnectAsync(host, port, cts.Token);

            StatusInfoBar.Message = $"连接成功: {host}:{port}";
            StatusInfoBar.Severity = InfoBarSeverity.Success;
        }
        catch (Exception ex)
        {
            StatusInfoBar.Message = $"连接失败: {ex.Message}";
            StatusInfoBar.Severity = InfoBarSeverity.Error;
        }
    }
}
