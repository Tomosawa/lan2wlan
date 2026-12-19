//! A single desktop exit path. The service supplies the selected
//! physical interface and runs one path for each current consumer grant.

use std::time::{Duration, Instant};

use p2pnet_crypto::NodeIdentity;
use p2pnet_tun::IpPacket;
use thiserror::Error;

use crate::control::exit::{ExitControl, ExitControlError, ExitGrant};
use crate::desktop_exit_tun::{TunExit, TunExitError, ADDRESS_V4, ADDRESS_V6};
use crate::exit_forwarder::{ExitForwarder, ExitForwarderError, ForwardingNetwork};
use crate::exit_tunnel::{ExitRelayEndpoint, ExitRelayTunnel, ExitTunnelError, MAX_PACKET};

const RENEW_POLL: Duration = Duration::from_secs(3);

#[derive(Debug, Error)]
pub(crate) enum DesktopExitError {
    #[error("exit control: {0}")]
    Control(#[from] ExitControlError),
    #[error("exit relay: {0}")]
    Relay(#[from] ExitTunnelError),
    #[error("exit worker: {0}")]
    Forwarder(#[from] ExitForwarderError),
    #[error("exit TUN: {0}")]
    Tun(#[from] TunExitError),
    #[error("exit grant is no longer active")]
    Unauthorized,
}

/// Report only authenticated path state to the desktop owner.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct ExitPathState {
    pub connected: bool,
    pub direct: bool,
    pub proxy_port: Option<u16>,
}

pub(crate) async fn serve_exit_grant(
    control: &ExitControl,
    identity: NodeIdentity,
    mut grant: ExitGrant,
    endpoint: &ExitRelayEndpoint,
    network: &ForwardingNetwork,
    state: &tokio::sync::watch::Sender<ExitPathState>,
    tun: Option<&mut TunExit>,
) -> Result<(), DesktopExitError> {
    let gateway = grant.is_gateway();
    let (mut port, proxy_port) = if let Some(tun) = tun {
        (PacketPort::Tun(tun), None)
    } else if gateway {
        (
            PacketPort::Worker(Box::new(
                ExitForwarder::start(network, grant.clone()).await?,
            )),
            None,
        )
    } else {
        let (worker, port) = ExitForwarder::start_proxy(grant.clone()).await?;
        (PacketPort::Worker(Box::new(worker)), Some(port))
    };
    let mut tunnel = ExitRelayTunnel::new(grant.clone(), identity)?;
    tunnel.attach_relay(control, endpoint).await?;
    if let Some(uplink) = network
        .ipv4_uplink
        .as_ref()
        .or(network.ipv6_uplink.as_ref())
    {
        if tunnel.attach_direct(uplink.source, endpoint).await.is_ok() {
            let _ = tunnel.refresh_direct(control).await;
        }
    }
    let mut status_tick = tokio::time::interval(Duration::from_millis(400));
    status_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut refresh_at = Instant::now() + RENEW_POLL;
    let mut read_buffer = [0; MAX_PACKET + 1];
    loop {
        let relay_at = tunnel
            .relay_renew_at()
            .ok_or(DesktopExitError::Unauthorized)?;
        tokio::select! {
            _ = grant.expired_or_replaced() => return Err(DesktopExitError::Unauthorized),
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(refresh_at)) => {
                let current = if gateway {
                    control.grants().await?.into_iter().find(|candidate| candidate.id()==grant.id())
                        .ok_or(DesktopExitError::Unauthorized)?
                } else {
                    control.renew_grant(grant.id()).await?
                };
                if let PacketPort::Worker(worker) = &mut port {
                    worker.renew(current.clone()).await?;
                }
                tunnel.replace_grant(current.clone())?;
                grant = current;
                if let Err(error) = tunnel.refresh_direct(control).await {
                    tracing::debug!(?error, "exit direct rendezvous refresh failed");
                }
                refresh_at = Instant::now() + RENEW_POLL;
            }
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(relay_at)) => {
                tunnel.attach_relay(control, endpoint).await?;
            }
            _ = status_tick.tick() => {
                let next = ExitPathState {
                    connected: tunnel.has_session_keys(),
                    direct: tunnel.direct_active(),
                    proxy_port,
                };
                state.send_if_modified(|value| {
                    if *value==next { return false; }
                    *value=next;
                    true
                });
            }
            packet = tunnel.receive_packet() => port.deliver(&packet?, &grant).await?,
            packet = port.receive(&mut read_buffer) => {
                let packet = packet?;
                if !packet.is_empty() && tunnel.has_session_keys() {
                    tunnel.send_packet(&packet).await?;
                }
            }
        }
    }
}

enum PacketPort<'a> {
    Worker(Box<ExitForwarder>),
    Tun(&'a mut TunExit),
}

impl PacketPort<'_> {
    async fn deliver(&mut self, packet: &[u8], grant: &ExitGrant) -> Result<(), DesktopExitError> {
        match self {
            Self::Worker(worker) => worker.send_packet(packet).await?,
            Self::Tun(tun) if addressed_to_tun(packet, false) => {
                tokio::select! {
                    biased;
                    _ = grant.expired_or_replaced() => return Err(DesktopExitError::Unauthorized),
                    result = tun.write(packet) => result?,
                }
            }
            Self::Tun(_) => tracing::trace!("discarded exit packet for another local address"),
        }
        Ok(())
    }

    async fn receive<'p>(
        &mut self,
        buffer: &'p mut [u8],
    ) -> Result<std::borrow::Cow<'p, [u8]>, DesktopExitError> {
        match self {
            Self::Worker(worker) => Ok(std::borrow::Cow::Owned(worker.receive_packet().await?)),
            Self::Tun(tun) => {
                let length = tun.read(buffer).await?;
                let received = &buffer[..length];
                if addressed_to_tun(received, true) {
                    return Ok(std::borrow::Cow::Borrowed(received));
                }
                Ok(std::borrow::Cow::Borrowed(&[]))
            }
        }
    }
}

fn addressed_to_tun(bytes: &[u8], outbound: bool) -> bool {
    let Ok(packet) = IpPacket::new(bytes) else {
        return false;
    };
    if bytes.len() > MAX_PACKET || packet.total_len() != bytes.len() {
        return false;
    }
    match (packet, outbound) {
        (IpPacket::V4(packet), true) => packet.src_addr() == ADDRESS_V4,
        (IpPacket::V4(packet), false) => packet.dst_addr() == ADDRESS_V4,
        (IpPacket::V6(packet), true) => packet.src_addr() == ADDRESS_V6,
        (IpPacket::V6(packet), false) => packet.dst_addr() == ADDRESS_V6,
    }
}
