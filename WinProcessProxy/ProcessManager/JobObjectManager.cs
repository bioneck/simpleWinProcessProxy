using System.Collections;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using WinProcessProxy.Core;
using WinProcessProxy.Models;
using WinProcessProxy.Native;
using L = WinProcessProxy.Core.FileLogger;

namespace WinProcessProxy.ProcessManager;

public sealed class JobObjectManager : IDisposable
{
    private readonly ConcurrentDictionary<int, byte> _allowedPids = new();
    private IntPtr _hJob;
    private IntPtr _hIocp;
    private readonly CancellationTokenSource _cts = new();
    private Task? _iocpListenerTask;
    private bool _disposed;

    public bool IsPidAllowed(int pid) => _allowedPids.ContainsKey(pid);
    public bool IsEmpty => _allowedPids.IsEmpty;
    public int ProcessCount => _allowedPids.Count;

    public event Action<ProcessInfo>? ProcessAdded;
    public event Action<ProcessInfo>? ProcessRemoved;

    private readonly bool _killOnClose;
    private readonly ProxyConfig _config;

    public JobObjectManager(bool killOnClose, ProxyConfig config)
    {
        _killOnClose = killOnClose;
        _config = config;
        Initialize();
    }

    private void Initialize()
    {
        // 1. Create Job Object
        L.Log("Job", "Creating Job Object...");
        _hJob = Kernel32.CreateJobObject(IntPtr.Zero, null);
        if (_hJob == IntPtr.Zero)
            throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateJobObject failed");
        L.Log("Job", $"Job Object created, handle=0x{_hJob:X}");

        // 2. Configure limits: KILL_ON_JOB_CLOSE, no BREAKAWAY flags
        var limitInfo = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        if (_killOnClose)
            limitInfo.BasicLimitInformation.LimitFlags = NativeConstants.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        var limitSize = Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
        var limitPtr = Marshal.AllocHGlobal(limitSize);
        try
        {
            Marshal.StructureToPtr(limitInfo, limitPtr, false);
            if (!Kernel32.SetInformationJobObject(_hJob,
                NativeConstants.JobObjectExtendedLimitInformation, limitPtr, (uint)limitSize))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "SetInformationJobObject (limits) failed");
        }
        finally
        {
            Marshal.FreeHGlobal(limitPtr);
        }

        L.Log("Job", "Job Object limits configured");

        // 3. Create IOCP and associate with Job
        L.Log("Job", "Creating IOCP...");
        _hIocp = Kernel32.CreateIoCompletionPort(NativeConstants.INVALID_HANDLE_VALUE, IntPtr.Zero, IntPtr.Zero, 1);
        if (_hIocp == IntPtr.Zero)
            throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateIoCompletionPort failed");

        var assocInfo = new JOBOBJECT_ASSOCIATE_COMPLETION_PORT
        {
            CompletionKey = IntPtr.Zero,
            CompletionPort = _hIocp
        };
        var assocSize = Marshal.SizeOf<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>();
        var assocPtr = Marshal.AllocHGlobal(assocSize);
        try
        {
            Marshal.StructureToPtr(assocInfo, assocPtr, false);
            if (!Kernel32.SetInformationJobObject(_hJob,
                NativeConstants.JobObjectAssociateCompletionPortInformation, assocPtr, (uint)assocSize))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "SetInformationJobObject (IOCP) failed");
        }
        finally
        {
            Marshal.FreeHGlobal(assocPtr);
        }

        L.Log("Job", "IOCP associated with Job");

        // 4. Start IOCP listener thread
        _iocpListenerTask = Task.Factory.StartNew(IocpListenerLoop,
            _cts.Token, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        L.Log("Job", "IOCP listener thread started");
    }

    public (int ProcessId, int ThreadId) LaunchProcess(string exePath, string? args)
    {
        // Resolve .lnk shortcut to actual executable path
        if (exePath.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
        {
            var (resolvedPath, lnkArgs, workingDir) = ResolveShortcut(exePath);
            L.Log("Job", $"Resolved .lnk: path={resolvedPath}, args={lnkArgs}, workDir={workingDir}");
            exePath = resolvedPath;
            if (string.IsNullOrEmpty(args) && !string.IsNullOrEmpty(lnkArgs))
                args = lnkArgs;
        }

        var si = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>() };
        var commandLine = string.IsNullOrEmpty(args) ? $"\"{exePath}\"" : $"\"{exePath}\" {args}";

        L.Log("Job", $"CreateProcess (SUSPENDED): {commandLine}");

        // Build a clean environment block without proxy variables.
        // Clash etc. set HTTP_PROXY/HTTPS_PROXY pointing to loopback,
        // which causes child processes to bypass WinDivert (!loopback filter).
        var envBlock = BuildProxyEnvironmentBlock();
        var envBytes = Encoding.Unicode.GetBytes(envBlock);
        var envHandle = GCHandle.Alloc(envBytes, GCHandleType.Pinned);

        PROCESS_INFORMATION pi;
        try
        {
            // CREATE_SUSPENDED: process created but main thread not running
            // CREATE_UNICODE_ENVIRONMENT: environment block is Unicode
            if (!Kernel32.CreateProcess(
                null, commandLine,
                IntPtr.Zero, IntPtr.Zero, false,
                NativeConstants.CREATE_SUSPENDED | NativeConstants.CREATE_UNICODE_ENVIRONMENT,
                envHandle.AddrOfPinnedObject(), null,
                ref si, out pi))
            {
                var err = Marshal.GetLastWin32Error();
                L.Log("Job", $"CreateProcess FAILED, Win32 error={err}");
                throw new Win32Exception(err, $"CreateProcess failed for: {exePath}");
            }
        }
        finally
        {
            envHandle.Free();
        }

        L.Log("Job", $"CreateProcess OK: PID={pi.dwProcessId}, TID={pi.dwThreadId}");

        try
        {
            // Assign to Job BEFORE resuming — eliminates race condition
            L.Log("Job", "AssignProcessToJobObject...");
            if (!Kernel32.AssignProcessToJobObject(_hJob, pi.hProcess))
            {
                var err = Marshal.GetLastWin32Error();
                L.Log("Job", $"AssignProcessToJobObject FAILED, Win32 error={err}");
                throw new Win32Exception(err, "AssignProcessToJobObject failed");
            }
            L.Log("Job", "AssignProcessToJobObject OK");

            // Resume main thread
            L.Log("Job", "ResumeThread...");
            if (Kernel32.ResumeThread(pi.hThread) == unchecked((uint)-1))
            {
                var err = Marshal.GetLastWin32Error();
                L.Log("Job", $"ResumeThread FAILED, Win32 error={err}");
                throw new Win32Exception(err, "ResumeThread failed");
            }
            L.Log("Job", "ResumeThread OK — process is running");
        }
        catch
        {
            // If assignment or resume fails, terminate the suspended process
            Kernel32.CloseHandle(pi.hProcess);
            Kernel32.CloseHandle(pi.hThread);
            throw;
        }

        Kernel32.CloseHandle(pi.hProcess);
        Kernel32.CloseHandle(pi.hThread);

        return (pi.dwProcessId, pi.dwThreadId);
    }

    private static readonly HashSet<string> ProxyVarNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
        "http_proxy", "https_proxy", "all_proxy", "no_proxy"
    };

    /// <summary>
    /// Build an environment block (double-null-terminated) with proxy variables set
    /// to point at the SOCKS5/HTTP mixed-mode proxy (e.g. Clash 7890).
    /// Node.js and many other runtimes honour HTTPS_PROXY and use HTTP CONNECT,
    /// which goes through loopback and is NOT captured by WinDivert's !loopback filter,
    /// avoiding the DNAT/SNAT path entirely.
    /// </summary>
    private string BuildProxyEnvironmentBlock()
    {
        var proxyUrl = $"http://{_config.Socks5Host}:{_config.Socks5Port}";
        L.Log("Job", $"Setting proxy env vars to: {proxyUrl}");

        var sb = new StringBuilder();
        int replaced = 0;

        foreach (DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            var key = entry.Key?.ToString() ?? "";
            if (ProxyVarNames.Contains(key))
            {
                replaced++;
                L.Log("Job", $"Overriding proxy env var: {key}={entry.Value} -> {proxyUrl}");
                continue; // skip original value; we'll add our own below
            }
            sb.Append(key).Append('=').Append(entry.Value).Append('\0');
        }

        // Inject proxy variables (both upper and lower case for maximum compatibility)
        sb.Append("HTTP_PROXY").Append('=').Append(proxyUrl).Append('\0');
        sb.Append("HTTPS_PROXY").Append('=').Append(proxyUrl).Append('\0');
        sb.Append("http_proxy").Append('=').Append(proxyUrl).Append('\0');
        sb.Append("https_proxy").Append('=').Append(proxyUrl).Append('\0');
        sb.Append('\0'); // double null terminator

        L.Log("Job", $"Proxy env block built: replaced={replaced}, injected HTTP(S)_PROXY={proxyUrl}");
        return sb.ToString();
    }

    private void IocpListenerLoop()
    {
        while (!_cts.IsCancellationRequested)
        {
            var result = Kernel32.GetQueuedCompletionStatus(
                _hIocp, out uint msgId, out _, out IntPtr pidPtr, 1000);

            if (!result)
                continue;

            // IntPtr -> long -> int to avoid truncation on 64-bit
            int pid = (int)(long)pidPtr;
            if (pid <= 0) continue;

            switch (msgId)
            {
                case NativeConstants.JOB_OBJECT_MSG_NEW_PROCESS:
                    _allowedPids.TryAdd(pid, 0);
                    var processName = GetProcessName(pid);
                    ProcessAdded?.Invoke(new ProcessInfo
                    {
                        Pid = pid,
                        ProcessName = processName,
                        IsActive = true
                    });
                    L.Log("Job", $"IOCP: Process ADDED PID={pid} Name={processName}, total={_allowedPids.Count}");
                    Debug.WriteLine($"[Job] Process added: PID={pid} Name={processName}");
                    break;

                case NativeConstants.JOB_OBJECT_MSG_EXIT_PROCESS:
                case NativeConstants.JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS:
                    _allowedPids.TryRemove(pid, out _);
                    ProcessRemoved?.Invoke(new ProcessInfo
                    {
                        Pid = pid,
                        ProcessName = "",
                        IsActive = false
                    });
                    L.Log("Job", $"IOCP: Process EXITED PID={pid} (abnormal={msgId == NativeConstants.JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS}), remaining={_allowedPids.Count}");
                    Debug.WriteLine($"[Job] Process exited: PID={pid} (abnormal={msgId == NativeConstants.JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS})");
                    break;
            }
        }
    }

    private static string GetProcessName(int pid)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            return proc.ProcessName;
        }
        catch
        {
            return $"PID-{pid}";
        }
    }

    private static (string Path, string? Args, string? WorkingDir) ResolveShortcut(string lnkPath)
    {
        var link = (IShellLinkW)new ShellLinkClass();
        try
        {
            ((IPersistFile)link).Load(lnkPath, 0 /* STGM_READ */);

            var pathBuf = new StringBuilder(260);
            link.GetPath(pathBuf, pathBuf.Capacity, IntPtr.Zero, 0);

            var argsBuf = new StringBuilder(1024);
            link.GetArguments(argsBuf, argsBuf.Capacity);

            var dirBuf = new StringBuilder(260);
            link.GetWorkingDirectory(dirBuf, dirBuf.Capacity);

            var resolvedPath = pathBuf.ToString();
            if (string.IsNullOrEmpty(resolvedPath))
                throw new InvalidOperationException($"Shortcut target is empty: {lnkPath}");

            var resolvedArgs = argsBuf.Length > 0 ? argsBuf.ToString() : null;
            var resolvedDir = dirBuf.Length > 0 ? dirBuf.ToString() : null;

            return (resolvedPath, resolvedArgs, resolvedDir);
        }
        finally
        {
            Marshal.ReleaseComObject(link);
        }
    }

    [ComImport, Guid("00021401-0000-0000-C000-000000000046")]
    private class ShellLinkClass { }

    [ComImport, Guid("000214F9-0000-0000-C000-000000000046"),
     InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellLinkW
    {
        void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile,
            int cch, IntPtr pfd, uint fFlags);
        void GetIDList(out IntPtr ppidl);
        void SetIDList(IntPtr pidl);
        void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cch);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
        void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cch);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
        void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cch);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
        void GetHotkey(out ushort pwHotkey);
        void SetHotkey(ushort wHotkey);
        void GetShowCmd(out int piShowCmd);
        void SetShowCmd(int iShowCmd);
        void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath,
            int cch, out int piIcon);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, uint dwReserved);
        void Resolve(IntPtr hwnd, uint fFlags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
    }

    [ComImport, Guid("0000010b-0000-0000-C000-000000000046"),
     InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IPersistFile
    {
        void GetClassID(out Guid pClassID);
        [PreserveSig] int IsDirty();
        void Load([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, uint dwMode);
        void Save([MarshalAs(UnmanagedType.LPWStr)] string pszFileName,
            [MarshalAs(UnmanagedType.Bool)] bool fRemember);
        void SaveCompleted([MarshalAs(UnmanagedType.LPWStr)] string pszFileName);
        void GetCurFile([MarshalAs(UnmanagedType.LPWStr)] out string ppszFileName);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        _cts.Cancel();
        try { _iocpListenerTask?.Wait(2000); } catch { }

        if (_hJob != IntPtr.Zero) { Kernel32.CloseHandle(_hJob); _hJob = IntPtr.Zero; }
        if (_hIocp != IntPtr.Zero) { Kernel32.CloseHandle(_hIocp); _hIocp = IntPtr.Zero; }

        _cts.Dispose();
    }
}
