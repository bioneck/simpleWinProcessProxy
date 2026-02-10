# WinProcessProxy

Windows 进程树级透明代理工具。通过本工具启动程序（如浏览器、游戏），该程序及其所有子进程的 TCP/UDP 流量自动经由 SOCKS5 代理转发，系统中其他软件不受影响。

## 特性

- **进程级隔离** — 仅代理目标进程树的流量，不影响系统其他程序
- **完整协议支持** — TCP + UDP 透明代理，包含 DNS 防泄漏（UDP 53 走代理）
- **零注入** — 基于 WinDivert 内核驱动拦截，不注入 DLL，不受安全机制限制
- **子进程自动管控** — 通过 Windows Job Object 追踪进程树，子进程无法逃逸
- **竞态消除** — `CREATE_SUSPENDED` 挂起启动 + Job Object 绑定，确保首个网络包前已被管控

## 与同类工具对比

| 特性 | WinProcessProxy | TUN/TAP (Clash) | Hook 注入 (Proxifier) | Netch / SocksCap |
|------|-----------------|-----------------|----------------------|------------------|
| 影响范围 | 仅目标进程树 | 全系统 | 按规则 | 目标进程 |
| 实现方式 | WinDivert 内核拦截 | 虚拟网卡 | DLL 注入 | Hook / TUN |
| VPN 冲突 | 无 | 容易冲突 | 较少 | 可能冲突 |
| UDP 支持 | 完整 | 完整 | 有限 | 不稳定 |
| 维护状态 | 活跃 | 活跃 | 活跃（付费） | 已停维 |

## 技术架构

```
┌─────────────────────────────────────────────────────┐
│  应用进程 (浏览器/游戏)                                │
│  └─ 子进程 (由 Job Object 自动追踪)                    │
└──────────────┬──────────────────────────────────────┘
               │ 出站 TCP/UDP
               ▼
┌──────────────────────────────────────────────────────┐
│  WinDivert 内核驱动                                    │
│  Filter: outbound && !loopback && (tcp||udp)          │
│          && ip.DstAddr != socks5IP                    │
└──────────────┬───────────────────────────────────────┘
               │ PID ∈ AllowedPids?
               ▼
       ┌───────┴───────┐
       │ TCP           │ UDP
       ▼               ▼
  DNAT → 127.0.0.1   SOCKS5 UDP Associate
  本地 Listener       封装转发 + Drop 原始包
  SOCKS5 CONNECT      回程 WinDivert 注入
  双向流复制
```

## 系统要求

- Windows 10 1809+ / Windows 11 (x64)
- .NET 8.0 Runtime
- **管理员权限**（WinDivert 驱动加载需要）

## 构建

```bash
# 需要 .NET SDK 8.0
dotnet build WinProcessProxy/WinProcessProxy.csproj -c Debug -r win-x64

# 发布
dotnet publish WinProcessProxy/WinProcessProxy.csproj -c Release -r win-x64
```

## 使用

1. 以管理员身份运行 `WinProcessProxy.exe`
2. 在设置页配置 SOCKS5 代理地址和端口
3. 选择要代理的程序 (.exe)，点击启动
4. 该程序及其所有子进程的流量将自动走代理

## 技术栈

- **框架**: .NET 8.0 + WinUI 3 (WindowsAppSDK 1.6)
- **核心库**: [WindivertDotnet](https://github.com/xljiulang/WindivertDotnet) — WinDivert 2.2 的 .NET async 封装
- **UI 工具**: CommunityToolkit.Mvvm 8.4
- **进程管理**: Win32 Job Object + IOCP 通知

## 项目结构

```
WinProcessProxy/
├── Core/               # 核心编排引擎 (ProxyEngine)
├── ProcessManager/     # Job Object 进程树管理
├── PacketFilter/       # WinDivert 流量拦截 + PID 匹配
├── Tcp/                # TCP 透明代理 (DNAT/SNAT + SOCKS5 CONNECT)
├── Udp/                # UDP 透明代理 (SOCKS5 UDP Associate)
├── Socks5/             # SOCKS5 协议实现 (RFC 1928)
├── Native/             # Win32 P/Invoke 声明
├── Models/             # 数据模型
└── Views/              # WinUI3 界面
```

## 已知限制

- 仅支持 IPv4（IPv6 计划在 v2 实现）
- WinDivert 拦截所有进程出站包进行 PID 匹配，非目标进程有微量延迟
- 部分 SOCKS5 代理不支持 UDP Associate
- 杀软可能误报 WinDivert 驱动行为

## 许可证

MIT
