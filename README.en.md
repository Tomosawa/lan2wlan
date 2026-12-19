# lan2wlan

[简体中文](README.md) · [Downloads](https://github.com/Tomosawa/lan2wlan/releases) · [MIT License](LICENSE)

Use a remote Windows or Mac computer as your internet exit and reach web services on its LAN. For example, leave a PC at home, select it from a laptop while travelling, and open your NAS using its address on the home network. Windows and macOS can both act as the exit or the consumer.

## Quick start

1. Download the client for both computers and sign in to the same HTTPS Control server.
2. On the exit, open **Exits → Share this device**. Choose a connection password if needed and start sharing.
3. On the other computer, open **Exits → Use an exit**, choose a device and connect. An exit with a lock requires its connection password.
4. On Windows, choose **Use as Windows system proxy**, or configure a proxy-aware application with the loopback address shown in the client. The current macOS workflow uses that local address as an HTTP proxy.
5. Open websites or LAN web services through the proxy. Disconnect when finished. The Windows client restores the proxy configuration it took over.

| Choose an exit | See connected devices |
| --- | --- |
| ![Exit discovery in lan2wlan](assets/readme/lan2wlan-exits.png) | ![Connected devices and data paths in lan2wlan](assets/readme/lan2wlan-share.png) |

The screenshots render the current desktop UI with demonstration data.

## Sharing and routing

Control authenticates devices, lists shared exits, and grants access. Accounts sharing one Control can discover published exits. A connection password protects use of an exit. Private networking remains account-scoped, and sharing an exit does not add the consumer to that private network.

The encrypted path starts over TLS Relay. It can switch to UDP Direct after verifying the path and falls back to Relay when needed. The local proxy stops forwarding while the exit is unavailable and retries while authorization is valid.

HTTP and HTTPS requests sent through the proxy use the selected exit. Full-tunnel TUN routing is pending. Application traffic that ignores proxy settings follows its own routing policy. Real-device platform combinations and internet Direct paths are still awaiting acceptance.

## Install and self-host

[GitHub Releases](https://github.com/Tomosawa/lan2wlan/releases) contains the Windows x64 client, Apple Silicon and Intel Mac disk images, and the Windows x64 server installer. Use the checksums in `SHA256SUMS.txt` to verify the downloads. The macOS builds use ad-hoc signing.

The server installer includes Control, TLS Relay, and a Windows tray configuration tool. Configure a trusted HTTPS hostname and publish the selected Control and Relay ports. See the [Windows server guide](docs/guides/windows-server.md).

The full client release workflow also builds Linux desktop and CLI packages, Android APKs, unsigned iOS IPAs, and OpenWrt packages. The server workflow retains Linux x64 and arm64 archives, Docker source deployment, and optional GHCR images. See the [release contract](docs/reference/release-contract.md) and [Linux self-hosting guide](docs/guides/self-hosting.md).

## Acknowledgments

lan2wlan builds on [P2WLAN](https://github.com/yhan-sun/p2wlan). Thanks to the P2WLAN project and its contributors. This repository retains the original copyright notice and [MIT License](LICENSE).
