# CLAUDE.md — WinProcessProxy 开发指南

## 项目概述

WinProcessProxy 是一个 Windows 进程树级透明代理工具。用户通过本工具启动一个程序（如浏览器、游戏），该程序及其所有子进程的 TCP/UDP 流量自动被 WinDivert 拦截并转发至指定的 SOCKS5 代理，系统中未被本工具启动的软件不受影响。

**与同类工具的差异**:
- 不同于 TUN/TAP 模式 (Clash) — 不接管全系统流量，无 VPN 冲突
- 不同于 Hook 注入模式 (Proxifier) — 不注入 DLL，不受安全机制限制
- 不同于已停维项目 (Netch/SocksCap) — 支持现代 Windows，完整 UDP 支持

## 技术栈

- **框架**: .NET 8.0 (`net8.0-windows10.0.19041.0`)，最低支持 Windows 10 1809
- **语言**: C# 12，启用 `nullable`、`unsafe`、`ImplicitUsings`
- **UI**: WinUI3 (WindowsAppSDK 1.6) + CommunityToolkit.Mvvm 8.4
- **核心库**: WindivertDotnet 1.1.2 — WinDivert 2.2 的 .NET async 封装
- **平台**: 仅 Windows x64，需管理员权限（WinDivert 驱动加载需要）
- **SDK**: `global.json` 锁定 .NET SDK 8.0.417，rollForward: latestPatch

**降级备选**: 若 WindivertDotnet 有兼容问题，可直接 P/Invoke 封装 WinDivert 2.2 C API（仅约 10 个导出函数）。

## 构建与运行

```bash
# 构建
dotnet build simpleWinProcessProxy.sln -c Debug

# 发布
dotnet publish WinProcessProxy/WinProcessProxy.csproj -c Release -r win-x64

# 运行（必须以管理员身份）
WinProcessProxy\bin\x64\Debug\net8.0-windows10.0.19041.0\WinProcessProxy.exe
```

当前项目无单元测试。手动测试方式：
1. 启动浏览器，访问外部网站，验证 TCP 代理
2. 启动游戏，验证 UDP 流量代理
3. Wireshark 抓包验证无 DNS 泄漏（UDP 53 应走代理）

## 项目结构

```
WinProcessProxy/
├── Program.cs                  # 入口点，手写 Main (DISABLE_XAML_GENERATED_MAIN)
├── App.xaml.cs                 # WinUI3 Application
├── MainWindow.xaml(.cs)        # 主窗口导航
├── Core/
│   └── ProxyEngine.cs          # 核心编排引擎（单例），协调所有模块的生命周期
├── Models/
│   ├── ProxyConfig.cs          # 配置模型，JSON 序列化到 %LOCALAPPDATA%\WinProcessProxy\
│   ├── ProcessInfo.cs          # 进程信息（PID、名称、状态）
│   └── ConnectionInfo.cs       # 连接信息（协议、目标、状态）
├── Views/
│   ├── DashboardPage.xaml.cs   # 仪表盘（进程列表、连接日志、流量统计）
│   └── SettingsPage.xaml.cs    # 设置（SOCKS5 地址/端口/认证）
├── PacketFilter/               # 模块 B: 流量过滤器
│   ├── PacketInterceptor.cs    # WinDivert 出站+入站循环，PID 匹配分发
│   └── PidLookupCache.cs       # GetExtendedTcpTable/UdpTable 缓存 (50ms TTL)
├── ProcessManager/             # 模块 A: 进程管理器
│   └── JobObjectManager.cs     # Job Object + IOCP 通知，维护 AllowedPids
├── Tcp/                        # 模块 C: TCP 透明代理
│   ├── TcpTransparentProxy.cs  # 本地 TCP Listener + SOCKS5 CONNECT 中继
│   ├── TcpPacketRewriter.cs    # 出站 DNAT + 入站 SNAT + 校验和重算
│   └── TcpConnectionMap.cs     # {ClientIP,ClientPort} → {OrigDstIP,OrigDstPort} 映射
├── Udp/                        # 模块 D: UDP 透明代理
│   ├── UdpTransparentProxy.cs  # UDP 拦截 → SOCKS5 UDP Associate 转发
│   ├── UdpSessionMap.cs        # UDP 会话状态（含 TCP 控制连接）
│   └── Socks5UdpClient.cs      # RFC 1928 UDP 封装/解封装
├── Socks5/
│   ├── Socks5Client.cs         # SOCKS5 TCP CONNECT（无认证/用户密码认证）
│   ├── Socks5Protocol.cs       # 协议常量 (RFC 1928)
│   └── Socks5UdpClient.cs      # SOCKS5 UDP ASSOCIATE
└── Native/
    ├── Kernel32.cs             # P/Invoke: CreateProcess, Job Object, IOCP
    ├── IpHlpApi.cs             # P/Invoke: GetExtendedTcpTable, GetExtendedUdpTable
    ├── NativeConstants.cs      # Windows API 常量
    └── NativeStructs.cs        # Windows API 结构体（注意 StructLayout 字段偏移）
```

## 核心数据流

### TCP 完整流程（以 HTTPS 请求为例）

```
应用 → [SYN to Google:443]
  → WinDivert 拦截出站包
  → PidLookupCache 查 GetExtendedTcpTable 确认 PID ∈ AllowedPids
  → TcpPacketRewriter DNAT: DstAddr→127.0.0.1, DstPort→ListenerPort, 重算校验和
  → WinDivertSend 注入修改后的包

TcpTransparentProxy 收到连接
  → 从 ConnectionMap 查原始目标 {Google:443}
  → Socks5Client CONNECT Google:443
  → 双向流复制 (async stream copy)

127.0.0.1:ListenerPort → [SYN-ACK]
  → WinDivert 拦截入站包（专用 inbound filter，不加 !loopback）
  → TcpPacketRewriter SNAT: SrcAddr→Google, SrcPort→443, 重算校验和
  → 应用收到 SYN-ACK，认为已直连 Google
```

### UDP 流程

```
应用 → [UDP to RemoteServer:Port]
  → WinDivert 拦截，PidLookupCache 查 GetExtendedUdpTable 确认 PID
  → UdpTransparentProxy 处理:
    1. 查/建 SOCKS5 UDP Associate 会话（TCP 控制连接须保活）
    2. 封装 SOCKS5 UDP 头 (RSV=0, FRAG=0, ATYP=1, DST.ADDR, DST.PORT, DATA)
    3. 通过 LocalUdpSocket 发往 RelayIP:RelayPort
    4. 原始包 Drop（不注入回网络栈）

回程:
  → LocalUdpSocket 收到代理回包
  → 解析 SOCKS5 UDP 头，构造原始 UDP 包
  → WinDivertSend 以 inbound 方向注入
```

## 编码规范与约定

### 命名空间
- 按功能模块划分: `Core`, `Models`, `PacketFilter`, `ProcessManager`, `Tcp`, `Udp`, `Socks5`, `Native`, `Views`
- 文件级命名空间: `namespace WinProcessProxy.Xxx;`

### 异步模式
- 全面 `async/await`，所有 I/O 操作异步
- 长期运行循环用 `Task.Factory.StartNew(..., TaskCreationOptions.LongRunning).Unwrap()`
- 所有可取消操作传递 `CancellationToken`
- 异步清理实现 `IAsyncDisposable` + `ValueTask DisposeAsync()`
- 优雅退出: `_cts.CancelAsync()` → 等待任务完成 → Dispose 资源

### 线程安全
- AllowedPids: `ConcurrentDictionary<int, byte>`（IOCP 线程写，包处理线程读）
- 流量统计: `Interlocked.Add` / `Interlocked.Read` / `Interlocked.Increment`
- PID 缓存: `lock` + 50ms TTL

### 资源管理
- 模块实现 `IDisposable` 或 `IAsyncDisposable`
- `ProxyEngine.CleanupAsync()` 按依赖反序释放
- Windows 句柄 (`IntPtr`) 用后必须 `Kernel32.CloseHandle`
- WinDivert 句柄: 先 `Shutdown(Both)` 再等待任务再 `Dispose`

### unsafe 代码
- 仅用于 WinDivert 包解析（`PacketInterceptor.ExtractPacketInfo`）
- 必须拆为独立非 async 方法，避免 CS4004 编译错误
- P/Invoke 声明集中在 `Native/` 目录

### UI 模式
- XAML + Code-Behind（非严格 MVVM）
- `ProxyEngine` 单例通过事件通知 UI
- UI 线程更新通过 `DispatcherQueue`

### 日志
- 调试: `Debug.WriteLine($"[模块标签] 消息")`
- 标签约定: `[Engine]`, `[Job]`, `[Interceptor]`, `[TCP Proxy]`, `[UDP Proxy]` 等
- 启动诊断: `Program.cs` 写入 `startup.log`

### 错误处理
- 网络循环: `catch (OperationCanceledException) { break; }` 优雅退出
- P/Invoke 失败: `Marshal.GetLastWin32Error()` → `Win32Exception`
- 启动失败: `ProxyEngine.StartAsync` catch 中先 `CleanupAsync()` 再 rethrow
- PID 查找失败: 默认放行，**不可丢弃**，否则影响非代理进程

### 配置
- 路径: `%LOCALAPPDATA%\WinProcessProxy\config.json`
- 读写: `ProxyConfig.Load()` / `.Save()`，用 `System.Text.Json`
- 默认值: `InternalTcpListenerPort = 10800`, `KillOnClose = true`

## 关键设计决策

1. **CREATE_SUSPENDED 消除竞态**: 进程挂起创建 → 加入 Job Object → 恢复执行，确保第一个网络包之前已被管控
2. **不设 BREAKAWAY 标志**: 子进程强制继承 Job，无法通过 `CREATE_BREAKAWAY_FROM_JOB` 逃逸
3. **IOCP 替代轮询**: Job Object 关联 I/O Completion Port，零延迟获取进程加入/退出事件
4. **双 WinDivert 句柄**: 出站句柄（DNAT）+ 入站句柄（SNAT），入站 filter 不加 `!loopback`（DNAT 到 127.0.0.1 后回程走 loopback）
5. **PID 缓存 50ms TTL**: 平衡 GetExtendedTcpTable/UdpTable 调用频率与数据新鲜度
6. **连接清理**: TCP ConnectionMap 10 分钟无活动回收，UDP 会话 120 秒空闲超时
7. **自定义入口点**: `DISABLE_XAML_GENERATED_MAIN` + 手写 `Program.Main`，控制 WindowsAppSDK Bootstrap 初始化
8. **UDP 包 Drop 不注入**: UDP 经 SOCKS5 UDP Associate 转发后原始包丢弃，回程通过 WinDivert inbound 注入

## 死循环防护（必须遵守）

以下流量绝不能被 WinDivert 拦截，否则造成无限循环：
- 本工具自身连接 SOCKS5 代理的 TCP 流量 → Filter 中 `ip.DstAddr != <Socks5IP>`
- SOCKS5 代理返回的流量 → `ip.SrcAddr != <Socks5IP>`
- 本地 Listener 回环通信 → `!loopback` 排除
- 若 SOCKS5 在本机 (127.0.0.1)，`!loopback` 已覆盖，无需额外排除

## WinDivert Filter 语法

出站: `outbound and !loopback and (tcp or udp) and ip.DstAddr != {socks5IP} and ip.SrcAddr != {socks5IP}`
入站: `inbound and tcp and ip.SrcAddr == 127.0.0.1 and tcp.SrcPort == {listenerPort}`

修改 Filter 必须理解 WinDivert DSL 语法，错误的 Filter 导致驱动加载失败。运行时更换 Filter 需要关闭旧句柄、以新 Filter 重开。

## 当前版本限制与规划

### v1 限制
- 仅支持 IPv4（Filter 和 PID 查找 API 均针对 IPv4）
- 全量拦截所有进程出站包（WinDivert 无法在驱动层按 PID 过滤），非目标进程有微量延迟
- 无单元测试

### v2 规划
- IPv6 支持: Filter 扩展为 `(ip or ipv6)`，PID 查找使用 `AF_INET6` 版本
- 性能优化: `WinDivertRecvEx` 批量接收减少内核/用户态切换
- 拖拽启动: 支持将快捷方式/EXE 拖入窗口启动

## 注意事项

- P/Invoke 结构体内存布局必须与 Windows API 完全匹配（`StructLayout`、字段偏移）
- Job Object 的 `KILL_ON_JOB_CLOSE` 会在句柄关闭时终止所有子进程
- SOCKS5 UDP Associate 的 TCP 控制连接断开则 UDP 转发自动终止
- 代理返回 `RelayIP = 0.0.0.0` 时需替换为 SOCKS5 服务器实际 IP (RFC 1928)
- 部分 SOCKS5 代理不支持 UDP Associate，需在 UI 中提示用户
- 杀软可能误报 WinDivert 驱动行为，可能需要白名单处理
- SOCKS5 连接超时建议 5-10 秒，避免应用长时间无响应
- IP 分片: 仅首片含 TCP/UDP 头可匹配 PID，后续分片由内核自动转发（现代网络中极少发生）
