# Windows x64 服务端

Windows 安装包包含 Control、Relay、管理台和托盘工具。安装需要管理员权限，运行需要 Windows 10 22H2、Windows 11 x64 或 Windows Server 2022 及以上（托盘需要桌面体验）。目标机无需 Docker、Go、Rust、Node.js 或 Wintun。

## 安装与本机检查

1. 从 [lan2wlan Releases](https://github.com/Tomosawa/lan2wlan/releases) 下载 `lan2wlan-server-windows-x64-setup.exe`。正式服务端版本提供同名 `.sha256` 文件，桌面预览版本可按 `SHA256SUMS.txt` 核对。双击 EXE 并确认 UAC。
2. 安装器注册两个开机自动启动的服务 `Lan2WlanControl` 与 `Lan2WlanRelay`。安装后托盘图标随用户登录启动。退出托盘不会停止服务。
3. 右键托盘图标打开「服务端设置」，经 UAC 授权后可修改端口、配置 TLS、允许或关闭新账号注册，以及启停服务。

默认只监听回环地址。可以在本机 PowerShell 检查：

```powershell
Get-Service Lan2WlanControl, Lan2WlanRelay
Invoke-RestMethod http://127.0.0.1:18080/health
Invoke-RestMethod http://127.0.0.1:18082/readyz
```

Relay 数据端口默认是 18081，默认同时监听 TCP/TLS 与 UDP/QUIC。自动签发的本机测试证书不受普通客户端信任。本机管理台地址为 `http://127.0.0.1:18080/admin/`，管理令牌可在设置中复制。管理令牌与用户登录密码各自独立。

## 供其他设备访问

1. 在「服务端设置」勾选「允许其他设备访问」，填写客户端能够访问的域名或 IP。
2. 导入包含证书链的 PEM 文件和配套的未加密 PEM 私钥。证书 SAN 须覆盖填写的域名或 IP，客户端须信任证书链。Control HTTPS 与 Relay 共用证书。更换证书时重新导入并保存。
3. 选择 Control HTTPS 端口（默认 443）、Relay 端口（默认 18081），再点击「保存并启动」。启动或健康检查失败时，程序尝试恢复上一套设置和服务状态。
4. 在 Windows 防火墙及相关的路由器或云安全组上放行选定的 HTTPS TCP 和 Relay TCP 端口。启用 UDP Relay 时，再放行相同 Relay 端口的 UDP。Control 的本机 HTTP 和 Relay 状态端口始终只监听回环。安装器不修改防火墙和路由器。
5. 客户端填写 `https://control.example.com`，使用非 443 端口时在地址中加上端口。Control 会自动下发 Relay 地址。管理台路径为 `/admin/`。

## 数据与维护

安装时会生成独立的部署凭据，并保存在仅获授权账户可访问的 `%ProgramData%\lan2wlan Server`。SQLite 数据库位于该目录下的 `data`。重装和卸载均保留配置、证书、凭据与数据库。启动失败时查看「事件查看器 → Windows 日志 → 应用程序」中的 `Lan2WlanControl` 或 `Lan2WlanRelay` 事件。

安装包未做 Authenticode 签名。公布的 SHA-256 用于核对下载文件，不能代替代码签名。

## 前台开发 ZIP

ZIP 包含 Control、Relay、配置生成器、数据库工具和 PowerShell 前台启动脚本，适用于无需管理员权限的本机开发测试。它与上面的系统服务安装程序独立。

### 下载与校验

在 GitHub Actions 的「Windows Server Candidate」工作流中下载成功运行的 artifact，解开外层归档，得到 ZIP 与同名的 `.sha256` 文件。确认 SHA-256 一致，再解出 ZIP：

```powershell
$zip = '.\p2wlan-server-windows-amd64.zip'
$expected = (Get-Content -LiteralPath "$zip.sha256" -Raw).Split(' ')[0]
if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) {
    throw 'ZIP checksum mismatch'
}
Expand-Archive -LiteralPath $zip -DestinationPath .\p2wlan-server
Set-Location .\p2wlan-server
.\p2wlan-control.exe --version
.\p2wlan-relay.exe --version
```

两个程序报告的版本与提交应当和解压目录内 `BUILD-METADATA.txt` 一致。该候选包不提供 Authenticode 签名；校验摘要用于确认文件与所选工作流工件一致，不代表操作系统签名。

### 前台运行

在仅当前账号可写的目录中解包。生成一份新的开发配置；`config` 目录必须不存在，不会覆盖已有配置。此例将两个服务均绑定到本机，Relay 使用本机测试证书，不可作为公网证书。

```powershell
.\p2wlan-config.exe --output .\config --dev-localhost
```

在两个 PowerShell 窗口中分别进入上述解压目录，执行各自的命令：

```powershell
pwsh -NoProfile -File .\run-native.ps1 -Role control -ConfigDirectory .\config -BinaryDirectory .
```

```powershell
pwsh -NoProfile -File .\run-native.ps1 -Role relay -ConfigDirectory .\config -BinaryDirectory .
```

未安装 PowerShell 7 时，将命令中的 `pwsh` 替换为 Windows PowerShell 的 `powershell.exe`。受组织策略限制时，应遵守该策略，不要全局降低脚本执行保护。

在第三个窗口查看 Control 和 Relay 是否就绪：

```powershell
Invoke-RestMethod -Uri http://127.0.0.1:18080/health
Invoke-RestMethod -Uri http://127.0.0.1:18082/readyz
```

两个前台进程均使用各自窗口中的 Ctrl+C 停止。配置目录含本机私钥，`config/data` 含数据库；不要上传或分享整个目录。常规 Linux 生产部署参见仓库自托管指南。
