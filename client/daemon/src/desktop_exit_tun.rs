//! The consumer owns a separate packet interface for the entire connection,
//! including reconnects. Platform routes disappear when that interface closes.

use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use ipnet::IpNet;
use p2pnet_tun::{InterfaceConfig, TunDevice, VirtualInterface};
use thiserror::Error;

use crate::exit_tunnel::MAX_PACKET;

#[cfg(target_os = "macos")]
#[path = "desktop_exit_tun/macos.rs"]
mod platform;
#[cfg(target_os = "windows")]
#[path = "desktop_exit_tun/windows.rs"]
mod platform;

pub(crate) const ADDRESS_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
pub(crate) const ADDRESS_V6: Ipv6Addr = Ipv6Addr::new(0xfd42, 0x6567, 0x7265, 0x7373, 0, 0, 0, 2);
const ADAPTER: &str = "lan2wlan-exit";
const DNS: [&str; 2] = ["1.1.1.1", "2606:4700:4700::1111"];

#[derive(Debug, Error)]
pub(crate) enum TunExitError {
    #[error("exit adapter: {0}")]
    Device(#[from] p2pnet_tun::Error),
    #[error("exit network setup: {0}")]
    Network(#[from] io::Error),
}

pub(crate) struct TunExit {
    // Release DNS and owned physical exceptions before closing the adapter.
    _network: platform::Network,
    device: TunDevice,
}

impl TunExit {
    pub(crate) async fn open(
        personal_prefix: &str,
        personal_interface: &str,
        endpoints: &[SocketAddr],
    ) -> Result<Self, TunExitError> {
        let personal: IpNet = personal_prefix.parse().map_err(io::Error::other)?;
        let connected = if_addrs::get_if_addrs()?
            .into_iter()
            .filter_map(|interface| {
                let address = interface.ip();
                if !interface.is_oper_up()
                    || !crate::control::exit::usable_direct_ip(address)
                    || interface.name.eq_ignore_ascii_case(personal_interface)
                    || crate::netenv::is_virtual_capture_interface(&interface.name, &[])
                {
                    return None;
                }
                let netmask = match interface.addr {
                    if_addrs::IfAddr::V4(address) => IpAddr::V4(address.netmask),
                    if_addrs::IfAddr::V6(address) => IpAddr::V6(address.netmask),
                };
                IpNet::with_netmask(address, netmask)
                    .ok()
                    .map(|net| net.trunc())
            });
        let routes = capture_routes(personal.trunc(), connected)?;
        let mut network = platform::Network::prepare(endpoints)?;
        let config = InterfaceConfig::new(
            ADAPTER,
            &ADDRESS_V4.to_string(),
            "255.255.255.255",
            MAX_PACKET as u32,
        )?;
        // Wintun and utun configuration call privileged platform helpers.
        let device = tokio::task::spawn_blocking(move || TunDevice::create(&config))
            .await
            .map_err(io::Error::other)??;
        tokio::time::timeout(
            Duration::from_secs(24),
            network.install(device.name(), &routes),
        )
        .await
        .map_err(io::Error::from)??;
        Ok(Self {
            _network: network,
            device,
        })
    }

    pub(crate) async fn read(&mut self, packet: &mut [u8]) -> Result<usize, TunExitError> {
        Ok(self.device.read(packet).await?)
    }

    pub(crate) async fn write(&mut self, packet: &[u8]) -> Result<(), TunExitError> {
        match self.device.write(packet).await {
            Ok(written) if written == packet.len() => Ok(()),
            Ok(_) => Err(io::Error::from(io::ErrorKind::WriteZero).into()),
            Err(p2pnet_tun::Error::SendBufferFull) => {
                tracing::trace!("exit adapter receive queue saturated; dropping packet");
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }
}

pub(crate) async fn resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let addresses: Vec<_> = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((host, port)),
    )
    .await??
    .filter(|addr| !addr.ip().is_unspecified())
    .take(16)
    .collect();
    if addresses.is_empty() {
        return Err(io::Error::from(io::ErrorKind::AddrNotAvailable));
    }
    Ok(addresses)
}

fn capture_error(interface: &str) -> Option<io::Error> {
    DNS.into_iter().find_map(|address| {
        let route = address.parse().ok().and_then(p2pnet_netbind::resolve_route);
        let routes_into_exit = route
            .as_ref()
            .and_then(|route| route.interface_name.as_deref())
            .is_some_and(|selected| selected.eq_ignore_ascii_case(interface));
        (!routes_into_exit).then(|| {
            io::Error::other(format!(
                "exit interface {interface} did not capture the route to {address}: {route:?}"
            ))
        })
    })
}

/// More specific routes take priority over directly connected client LANs.
/// An overlapping personal-network prefix retains its own adapter.
fn capture_routes(
    personal: IpNet,
    connected: impl Iterator<Item = IpNet>,
) -> io::Result<BTreeSet<IpNet>> {
    let mut routes = BTreeSet::new();
    let defaults = ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"];
    for route in defaults.into_iter().map(str::parse::<IpNet>) {
        add_capture(route.map_err(io::Error::other)?, personal, &mut routes);
    }
    for route in connected {
        if route.prefix_len() == 0 || route.prefix_len() == route.max_prefix_len() {
            continue;
        }
        for child in route
            .subnets(route.prefix_len() + 1)
            .map_err(io::Error::other)?
        {
            add_capture(child, personal, &mut routes);
            if routes.len() > 256 {
                return Err(io::Error::other("too many exit capture routes"));
            }
        }
    }
    Ok(routes)
}

fn add_capture(route: IpNet, personal: IpNet, routes: &mut BTreeSet<IpNet>) {
    if personal.contains(&route) {
        return;
    }
    if route.contains(&personal) {
        if let Ok(children) = route.subnets(route.prefix_len() + 1) {
            for child in children {
                add_capture(child, personal, routes);
            }
        }
    } else {
        routes.insert(route);
    }
}

#[cfg(test)]
mod tests;
