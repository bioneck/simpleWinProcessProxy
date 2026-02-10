using System.Collections.ObjectModel;
using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using WinProcessProxy.Core;
using WinProcessProxy.Models;
using L = WinProcessProxy.Core.FileLogger;

namespace WinProcessProxy.Views;

public sealed partial class DashboardPage : Page
{
    private readonly ObservableCollection<ProcessInfo> _processes = new();
    private readonly ObservableCollection<ConnectionInfo> _connections = new();
    private string? _selectedExePath;

    public DashboardPage()
    {
        this.InitializeComponent();
        ProcessListView.ItemsSource = _processes;
        ConnectionLogView.ItemsSource = _connections;

        ProxyEngine.Instance.ProcessAdded += OnProcessAdded;
        ProxyEngine.Instance.ProcessRemoved += OnProcessRemoved;
        ProxyEngine.Instance.ConnectionAdded += OnConnectionAdded;
        ProxyEngine.Instance.StatsUpdated += OnStatsUpdated;
        ProxyEngine.Instance.StateChanged += OnStateChanged;
    }

    private void DropArea_DragOver(object sender, DragEventArgs e)
    {
        if (e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            e.AcceptedOperation = DataPackageOperation.Copy;
            e.DragUIOverride.Caption = "启动此程序";
        }
    }

    private async void DropArea_Drop(object sender, DragEventArgs e)
    {
        if (e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            var items = await e.DataView.GetStorageItemsAsync();
            foreach (var item in items)
            {
                if (item is StorageFile file && file.Path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                {
                    _selectedExePath = file.Path;
                    DropText.Text = System.IO.Path.GetFileName(file.Path);
                    break;
                }
                if (item is StorageFile lnkFile && lnkFile.Path.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
                {
                    _selectedExePath = lnkFile.Path;
                    DropText.Text = System.IO.Path.GetFileName(lnkFile.Path);
                    break;
                }
            }
        }
    }

    private void BrowseButton_Click(object sender, RoutedEventArgs e)
    {
        var path = ShowWin32OpenFileDialog();
        if (path != null)
        {
            _selectedExePath = path;
            DropText.Text = System.IO.Path.GetFileName(path);
        }
    }

    private static string? ShowWin32OpenFileDialog()
    {
        var dialog = (IFileOpenDialog)new FileOpenDialogClass();
        try
        {
            var filters = new COMDLG_FILTERSPEC[]
            {
                new() { pszName = "可执行文件", pszSpec = "*.exe;*.lnk" },
                new() { pszName = "所有文件", pszSpec = "*.*" }
            };
            dialog.SetFileTypes((uint)filters.Length, filters);

            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(App.CurrentWindow);
            var hr = dialog.Show(hwnd);
            if (hr != 0) return null;

            dialog.GetResult(out var item);
            item.GetDisplayName(SIGDN.FILESYSPATH, out var path);
            return path;
        }
        finally
        {
            Marshal.ReleaseComObject(dialog);
        }
    }

    [ComImport, Guid("DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7")]
    private class FileOpenDialogClass { }

    [ComImport, Guid("42f85136-db7e-439c-85f1-e4075d135fc8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IFileOpenDialog
    {
        [PreserveSig] int Show(IntPtr hwndOwner);
        void SetFileTypes(uint cFileTypes, [MarshalAs(UnmanagedType.LPArray)] COMDLG_FILTERSPEC[] rgFilterSpec);
        void SetFileTypeIndex(uint iFileType);
        void GetFileTypeIndex(out uint piFileType);
        void Advise(IntPtr pfde, out uint pdwCookie);
        void Unadvise(uint dwCookie);
        void SetOptions(uint fos);
        void GetOptions(out uint pfos);
        void SetDefaultFolder(IntPtr psi);
        void SetFolder(IntPtr psi);
        void GetFolder(out IntPtr ppsi);
        void GetCurrentSelection(out IntPtr ppsi);
        void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string pszName);
        void GetFileName([MarshalAs(UnmanagedType.LPWStr)] out string pszName);
        void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string pszTitle);
        void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string pszText);
        void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string pszLabel);
        void GetResult(out IShellItem ppsi);
        void AddPlace(IntPtr psi, int fdap);
        void SetDefaultExtension([MarshalAs(UnmanagedType.LPWStr)] string pszDefaultExtension);
        void Close(int hr);
        void SetClientGuid(ref Guid guid);
        void ClearClientData();
        void SetFilter(IntPtr pFilter);
        void GetResults(out IntPtr ppenum);
        void GetSelectedItems(out IntPtr ppsai);
    }

    [ComImport, Guid("43826d1e-e718-42ee-bc55-a1e261c37bfe"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItem
    {
        void BindToHandler(IntPtr pbc, ref Guid bhid, ref Guid riid, out IntPtr ppv);
        void GetParent(out IShellItem ppsi);
        void GetDisplayName(SIGDN sigdnName, [MarshalAs(UnmanagedType.LPWStr)] out string ppszName);
        void GetAttributes(uint sfgaoMask, out uint psfgaoAttribs);
        void Compare(IShellItem psi, uint hint, out int piOrder);
    }

    private enum SIGDN : uint { FILESYSPATH = 0x80058000 }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct COMDLG_FILTERSPEC
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string pszName;
        [MarshalAs(UnmanagedType.LPWStr)] public string pszSpec;
    }

    private async void StartButton_Click(object sender, RoutedEventArgs e)
    {
        L.Log("UI", $"StartButton clicked, selectedExe={_selectedExePath}");

        if (string.IsNullOrEmpty(_selectedExePath))
        {
            var dialog = new ContentDialog
            {
                Title = "提示",
                Content = "请先选择或拖入要启动的程序",
                CloseButtonText = "确定",
                XamlRoot = this.XamlRoot
            };
            await dialog.ShowAsync();
            return;
        }

        var config = ProxyConfig.Load();
        L.Log("UI", $"Config loaded: Socks5={config.Socks5Host}:{config.Socks5Port}, ListenerPort={config.InternalTcpListenerPort}, KillOnClose={config.KillOnClose}");

        if (string.IsNullOrEmpty(config.Socks5Host) || config.Socks5Port <= 0)
        {
            L.Log("UI", "SOCKS5 not configured, aborting");
            var dialog = new ContentDialog
            {
                Title = "提示",
                Content = "请先在设置页配置 SOCKS5 代理服务器",
                CloseButtonText = "确定",
                XamlRoot = this.XamlRoot
            };
            await dialog.ShowAsync();
            return;
        }

        StartButton.IsEnabled = false;
        StopButton.IsEnabled = true;

        try
        {
            L.Log("UI", "Calling ProxyEngine.StartAsync...");
            await ProxyEngine.Instance.StartAsync(config, _selectedExePath, null);
            L.Log("UI", "ProxyEngine.StartAsync returned successfully");
        }
        catch (Exception ex)
        {
            L.Log("UI", "ProxyEngine.StartAsync FAILED", ex);
            StartButton.IsEnabled = true;
            StopButton.IsEnabled = false;
            var dialog = new ContentDialog
            {
                Title = "启动失败",
                Content = ex.Message,
                CloseButtonText = "确定",
                XamlRoot = this.XamlRoot
            };
            await dialog.ShowAsync();
        }
    }

    private async void StopButton_Click(object sender, RoutedEventArgs e)
    {
        StopButton.IsEnabled = false;
        await ProxyEngine.Instance.StopAsync();
        StartButton.IsEnabled = true;
    }

    private void ClearLogButton_Click(object sender, RoutedEventArgs e)
    {
        _connections.Clear();
    }

    private void OnProcessAdded(ProcessInfo info)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            _processes.Add(info);
            ProcessCountText.Text = _processes.Count.ToString();
        });
    }

    private void OnProcessRemoved(ProcessInfo info)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            var existing = _processes.FirstOrDefault(p => p.Pid == info.Pid);
            if (existing != null)
                _processes.Remove(existing);
            ProcessCountText.Text = _processes.Count.ToString();
        });
    }

    private void OnConnectionAdded(ConnectionInfo info)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            _connections.Insert(0, info);
            if (_connections.Count > 500)
                _connections.RemoveAt(_connections.Count - 1);
        });
    }

    private void OnStatsUpdated(long activeConnections, long bytesSent, long bytesReceived)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            ActiveConnectionsText.Text = activeConnections.ToString();
            UploadText.Text = FormatBytes(bytesSent);
            DownloadText.Text = FormatBytes(bytesReceived);
        });
    }

    private void OnStateChanged(bool isRunning)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            StartButton.IsEnabled = !isRunning;
            StopButton.IsEnabled = isRunning;
            if (!isRunning)
            {
                _processes.Clear();
                ProcessCountText.Text = "0";
            }
        });
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB";
        if (bytes < 1024 * 1024 * 1024) return $"{bytes / (1024.0 * 1024):F1} MB";
        return $"{bytes / (1024.0 * 1024 * 1024):F2} GB";
    }
}
