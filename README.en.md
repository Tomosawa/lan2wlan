# lan2wlan

[简体中文](README.md) · [Downloads](https://github.com/Tomosawa/lan2wlan/releases) · [MIT License](LICENSE)

Use a remote Windows or Mac computer as your internet exit and reach services on its LAN. For example, leave a PC at home, select it from a laptop while travelling, and open your NAS using its home address. Windows and macOS can both act as the exit or the consumer.

## Quick start

1. Download the client for both computers and sign in to the same HTTPS Control server.
2. On the exit, open **Exits → Share this device**. Choose a connection password if needed and start sharing.
3. On the other computer, open **Exits → Use an exit**, choose a mode and connect. An exit with a lock requires its connection password.
4. **Global TUN** is the default on Windows and macOS. It sets up a virtual adapter, routing, and DNS. **HTTP proxy** shows a local address and port. Windows can apply it as the system proxy from the app. On macOS, enter it in system network settings or a proxy-aware app.
5. Open websites or LAN services through the exit. Disconnect to release the TUN routes and DNS configuration or restore the Windows proxy settings applied by lan2wlan.

| Choose an exit | See connected devices |
| --- | --- |
| ![Exit discovery in lan2wlan](assets/readme/lan2wlan-exits.png) | ![Connected devices and data paths in lan2wlan](assets/readme/lan2wlan-share.png) |

The screenshots use demonstration devices and connection states.

## Sharing and routing

Control authenticates devices, lists shared exits, and grants access. Accounts sharing one Control can discover published exits. A connection password protects use of an exit. Private networking remains account-scoped, and sharing an exit does not add the consumer to that private network.

The encrypted path starts over TLS Relay. It can switch to UDP Direct after verifying the path and falls back to Relay when needed. TUN keeps the captured routes in place and pauses forwarding while the client reconnects.

Global TUN carries IPv4 and IPv6 TCP and UDP traffic. IPv6 destinations require IPv6 reachability from the exit. Captured LAN addresses go to the exit side when the LANs overlap. Same-account private networking retains its own routes. Control and Relay retain underlying connectivity. ICMP and LAN broadcasts fall outside exit forwarding. Real-device IPv6, overlapping LANs, and reconnect behavior still need acceptance testing.

## Install and self-host

[GitHub Releases](https://github.com/Tomosawa/lan2wlan/releases) provides the Windows x64 client, Apple Silicon and Intel Mac disk images, Linux x64 desktop and x64/arm64 CLI clients, the Windows x64 server installer, and Linux amd64/arm64 server archives. Use `SHA256SUMS.txt` to verify the downloads. The macOS builds use ad-hoc signing.

The server installer includes Control, TLS Relay, and a Windows tray configuration tool. Configure a trusted HTTPS hostname and publish the selected Control and Relay ports. See the [Windows server guide](docs/guides/windows-server.md).

The full client release workflow also builds Android APKs, unsigned iOS IPAs, and OpenWrt packages. The server workflow retains Docker source deployment and optional GHCR images. For a Linux preview deployment, download the native archive and its matching checksum and use `install-server.sh --archive`. See the [release contract](docs/reference/release-contract.md) and [Linux self-hosting guide](docs/guides/self-hosting.md).

## Acknowledgments

lan2wlan builds on [P2WLAN](https://github.com/yhan-sun/p2wlan). Thanks to the P2WLAN project and its contributors. This repository retains the original copyright notice and [MIT License](LICENSE).
