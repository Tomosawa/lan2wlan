//! A single desktop exit path. The service supplies the selected
//! physical interface and runs one path for each current consumer grant.

use std::time::{Duration, Instant};

use p2pnet_crypto::NodeIdentity;
use thiserror::Error;

use crate::control::exit::{ExitControl, ExitControlError, ExitGrant};
use crate::exit_forwarder::{ExitForwarder, ExitForwarderError, ForwardingNetwork};
use crate::exit_tunnel::{ExitRelayEndpoint, ExitRelayTunnel, ExitTunnelError};

const RENEW_POLL: Duration = Duration::from_secs(3);

#[derive(Debug, Error)]
pub enum DesktopExitError {
    #[error("exit control: {0}")]
    Control(#[from] ExitControlError),
    #[error("exit relay: {0}")]
    Relay(#[from] ExitTunnelError),
    #[error("exit worker: {0}")]
    Forwarder(#[from] ExitForwarderError),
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
) -> Result<(), DesktopExitError> {
    let gateway = grant.is_gateway();
    let (mut worker, proxy_port) = if gateway {
        (ExitForwarder::start(network, grant.clone()).await?, None)
    } else {
        let (worker, port) = ExitForwarder::start_proxy(grant.clone()).await?;
        (worker, Some(port))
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
    loop {
        let relay_at = tunnel
            .relay_renew_at()
            .ok_or(DesktopExitError::Unauthorized)?;
        tokio::select! {
            biased;
            _ = grant.expired_or_replaced() => return Err(DesktopExitError::Unauthorized),
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(refresh_at)) => {
                let current = if gateway {
                    control.grants().await?.into_iter().find(|candidate| candidate.id()==grant.id())
                        .ok_or(DesktopExitError::Unauthorized)?
                } else {
                    control.renew_grant(grant.id()).await?
                };
                worker.renew(current.clone()).await?;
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
            packet = tunnel.receive_packet() => worker.send_packet(&packet?).await?,
            packet = worker.receive_packet() => tunnel.send_packet(&packet?).await?,
        }
    }
}
