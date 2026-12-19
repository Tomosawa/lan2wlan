<div align="center">
  <h1>lan2wlan</h1>
  <p><strong>在外面用家里的电脑上网，也能打开它所在局域网里的服务。</strong></p>
  <p>
    <a href="https://github.com/Tomosawa/lan2wlan/releases">下载与校验</a> ·
    <a href="#快速开始">快速开始</a> ·
    <a href="#界面预览">界面预览</a> ·
    <a href="#搭建公网服务">自托管</a> ·
    <a href="README.en.md">English</a> ·
    <a href="LICENSE">MIT</a>
  </p>
</div>

## lan2wlan 是什么

lan2wlan 是可自托管的**远程出口代理**。把一台保持在线的 Windows 或 macOS 电脑设为出口，另一台设备登录同一个 Control 服务并选择它。使用端通过出口电脑访问互联网，也可以打开出口电脑能访问的局域网 Web 服务。

例如，家里的 Windows 电脑和 NAS 在同一台路由器下。出门后，用 Mac 登录同一个 Control，选中家里的 Windows 电脑，然后在浏览器中通过代理打开 NAS 的内网地址。网页请求由家里的电脑发出，NAS 仍使用原来的局域网地址。

**出口角色可以互换。** 例如，家里的 Mac mini 可以分享网络，Windows 笔记本可以作为使用端。两台 Windows 电脑或两台 Mac 也使用同样的角色流程。

## 界面预览

| 使用端选择出口 | 出口端查看连接设备 |
| --- | --- |
| ![lan2wlan 使用端列出家庭 Windows 主机与工作室 Mac，受密码保护的出口显示锁图标](assets/readme/lan2wlan-exits.png) | ![lan2wlan 出口端列出两台已连接的演示设备以及各自的直连或中继路径](assets/readme/lan2wlan-share.png) |

截图由当前客户端界面渲染，设备和连接状态使用演示数据。

## 可以用来做什么

| 场景 | 用法 |
| --- | --- |
| 访问家里的 NAS、路由器或自建面板 | 通过出口打开设备在那一侧的局域网 Web 地址。服务需要能从出口电脑访问。 |
| 从办公室或旅途中使用家里的网络 | 在浏览器或其他支持 HTTP/HTTPS 代理的应用里使用选定出口，公网站点看到出口网络的地址。 |
| 在自己的设备之间直接互访 | 用同一账号登录并连接个人网络，通过设备的虚拟 IP 访问同账号设备。 |
| 分享出口给同一服务上的其他账号 | 发布出口并按需加密码。出口目录与个人网络权限分别管理。 |

## 快速开始

### 1. 下载客户端和服务端

从 [GitHub Releases](https://github.com/Tomosawa/lan2wlan/releases) 选择对应文件。每个发布包含 `SHA256SUMS.txt` 和安装包的构建元数据。

| 要安装的位置 | 文件 |
| --- | --- |
| Windows 10/11 x64 客户端 | `lan2wlan-windows-x64-setup.exe` |
| Apple Silicon Mac | `lan2wlan-macos-arm64.dmg` |
| Intel Mac | `lan2wlan-macos-x64.dmg` |
| 公网 Windows x64 服务端 | `lan2wlan-server-windows-x64-setup.exe` |

使用已有的 lan2wlan 服务时，在客户端填入管理员给你的 HTTPS Control 地址。有公网 Windows 主机时，可以使用服务端 EXE 自建。

桌面预览发布提供上表的安装包。全平台发布还保留 Linux 桌面和 CLI、Android、iOS 与 OpenWrt 的构建入口。iOS 的归档为未签名 IPA，Android 正式 APK 需要配置发布签名。安装时按 Release 中实际提供的资产选择版本。 [发布契约](docs/reference/release-contract.md)

### 2. 在出口电脑上开始共享

1. 登录 Control 并连接个人网络。
2. 打开「出口」，选择「共享本机」。
3. 填入出口连接密码，或留空以允许同一 Control 上的其他账号连接。点击「开始共享」。
4. 当其他设备建立连接后，在「已连接设备」查看设备及当前数据路径。

连接密码和登录密码是两套凭据。连接者可以使用出口网络访问互联网和可达的局域网服务。共享给其他账号时，按你愿意开放的网络访问范围决定是否加密码。

### 3. 在使用端连接并打开远端服务

1. 登录同一个 Control，打开「出口 → 使用出口」。
2. 选择出口并连接。带锁标识的出口需要输入连接密码。
3. 连接后，Windows 可以点击「设为 Windows 系统代理」。macOS 或有独立代理设置的应用可使用页面显示的 `127.0.0.1` 地址和端口。设置代理类型为 HTTP。
4. 打开网站或出口一侧的局域网 Web 地址。例如，出口电脑能打开 `http://192.0.2.20:8080/` 时，使用端通过代理访问同一地址。示例 IP 需要换成实际服务的地址。
5. 使用完毕后点击「断开连接」。Windows 会恢复由 lan2wlan 接管前的代理设置。

## 网络如何工作

```mermaid
flowchart LR
    B["使用端<br/>浏览器或代理应用"] <-->|"认证与出口授权"| C["公网 Control"]
    A["出口电脑"] <-->|"注册与共享状态"| C
    B <-->|"可用时 UDP 直连"| A
    B <-->|"加密中继"| R["TLS Relay"]
    R <-->|"加密中继"| A
    A --> W["互联网"]
    A --> L["出口局域网 Web 服务"]
```

- **Control** 提供设备登录、出口目录、密码授权和直连候选交换。同一账号的个人网络仍独立，加入其他账号的出口不会加入对方的个人网络。
- **Direct 与 Relay** 建立加密数据通路，验证 UDP 直连可用后切换。直连受 NAT 或防火墙限制时，使用 TLS Relay。
- **出口电脑** 建立到目的地址的连接。出口临时不可达时，本地代理暂停转发，并在授权有效期间尝试恢复。授权结束后需要重新选择出口。
- **HTTP/HTTPS 代理** 覆盖遵循代理设置的应用。代理请求里的 IP 由出口网络访问，即使使用端本地也有同样的地址。应用的直连流量、代理绕过规则、系统全局 TUN、局域网广播和未走代理的协议不在此范围内。

## 搭建公网服务

Windows 服务端安装包包含 Control、Relay、管理台和托盘设置工具。安装后先用本机健康检查确认两个服务运行，再在托盘中开启外部访问，填写公网域名或 IP，并导入匹配且受客户端信任的 TLS 证书。

公网需要开放选定的 **Control HTTPS TCP** 和 **TLS Relay TCP** 端口。使用 UDP Relay 或 STUN 观测时按部署指南配置 UDP。两端只需要登录同一个 Control 地址，Relay 地址由 Control 下发。

- [Windows 服务端安装、TLS、端口和运维](docs/guides/windows-server.md)
- [Linux 原生部署、Docker Compose 与证书配置](docs/guides/self-hosting.md)
- [全平台客户端发布](.github/workflows/release.yml) · [服务端发布](.github/workflows/build-server.yml) · [桌面预览发布](.github/workflows/lan2wlan-release.yml)

## 目前的范围

当前桌面构建覆盖 Windows x64 与 macOS Intel / Apple Silicon。Windows 可自动应用系统代理，macOS 可在应用中手动配置代理。IPv4 和 IPv6 目标已进行代理转发测试。真实公网直连、各平台组合、IPv6 公网出口及断线后的实机表现需要分别验收。macOS 发布包使用临时签名，未做 Apple 公证。

## 开源与致谢

lan2wlan 基于 [P2WLAN](https://github.com/yhan-sun/p2wlan) 改造，保留原版权声明并继续采用 [MIT 许可证](LICENSE)。感谢 P2WLAN 项目及其贡献者提供的组网、直连和中继基础。
