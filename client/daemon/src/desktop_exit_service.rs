//! The desktop service owns the selected exit role. UI calls use its existing
//! authenticated loopback listener and cannot outlive the daemon.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::time::Duration;

use p2pnet_crypto::NodeIdentity;
use serde::Serialize;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use zeroize::Zeroizing;

use crate::control::exit::{ExitControl, ExitControlError, ExitGrant};
use crate::control::{ControlClient, RelayCatalogEntry};
use crate::desktop_exit::{serve_exit_grant, ExitPathState};
use crate::desktop_exit_proxy::StableExitProxy;
use crate::exit_forwarder::{ExitForwarder, ForwardingNetwork, PhysicalUplink};
use crate::exit_tunnel::ExitRelayEndpoint;

const POLL: Duration = Duration::from_secs(2);
type Result<T> = std::result::Result<T, &'static str>;

pub(crate) enum ExitAction {
    Status,
    Catalog(Option<String>),
    Publish(Zeroizing<String>),
    Connect {
        gateway: String,
        password: Zeroizing<String>,
    },
    Stop,
}

#[derive(Clone, Default, Serialize)]
struct Status {
    role: &'static str,
    phase: &'static str,
    gateway: Option<String>,
    proxy_port: Option<u16>,
    direct: bool,
    peers: Vec<Peer>,
}

#[derive(Clone, Serialize)]
struct Peer {
    id: String,
    connected: bool,
    direct: bool,
}

type Command = (ExitAction, oneshot::Sender<Result<serde_json::Value>>);

#[derive(Clone)]
pub(crate) struct ExitDesktopHandle(mpsc::Sender<Command>);

pub(crate) struct ExitDesktop {
    control: ControlClient,
    identity: NodeIdentity,
    relays: Vec<RelayCatalogEntry>,
    relay_ca: Option<PathBuf>,
    personal_prefix: String,
    tun: String,
    input: mpsc::Receiver<Command>,
    active: Option<Active>,
}

enum Selection {
    Gateway,
    Client { grant_id: String },
}

struct Active {
    selection: Selection,
    view: watch::Receiver<Status>,
    task: JoinHandle<()>,
}

impl Drop for Active {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ExitDesktopHandle {
    pub(crate) async fn request(&self, action: ExitAction) -> Result<serde_json::Value> {
        let (reply, wait) = oneshot::channel();
        self.0.try_send((action, reply)).map_err(|_| "exit_busy")?;
        tokio::time::timeout(Duration::from_secs(12), wait)
            .await
            .map_err(|_| "exit_timeout")?
            .map_err(|_| "exit_offline")?
    }
}

impl ExitDesktop {
    pub(crate) fn new(
        control: ControlClient,
        identity: NodeIdentity,
        relays: Vec<RelayCatalogEntry>,
        relay_ca: Option<PathBuf>,
        personal_prefix: String,
        tun: String,
    ) -> (ExitDesktopHandle, Self) {
        let (tx, input) = mpsc::channel(8);
        (
            ExitDesktopHandle(tx),
            Self {
                control,
                identity,
                relays,
                relay_ca,
                personal_prefix,
                tun,
                input,
                active: None,
            },
        )
    }

    pub(crate) async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
        while !*shutdown.borrow() {
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                next = self.input.recv() => {
                    let Some((action, reply)) = next else { break; };
                    if !reply.is_closed() {
                        let _ = reply.send(self.execute(action).await);
                    }
                }
            }
        }
        let _ = self.stop().await;
    }

    async fn execute(&mut self, action: ExitAction) -> Result<serde_json::Value> {
        match action {
            ExitAction::Status => {}
            ExitAction::Stop => self.stop().await?,
            ExitAction::Catalog(after) => {
                let page = self
                    .control
                    .exit_control()
                    .map_err(control_reason)?
                    .catalog(after.as_deref())
                    .await
                    .map_err(control_reason)?;
                let nodes: Vec<_> = page.nodes.into_iter().map(|node| serde_json::json!({
                    "id": node.device_id, "name": node.name, "requires_password": node.requires_password
                })).collect();
                return Ok(serde_json::json!({"nodes":nodes,"next":page.next}));
            }
            ExitAction::Publish(password) => self.publish(password).await?,
            ExitAction::Connect { gateway, password } => self.connect(gateway, password).await?,
        }
        let status = self
            .active
            .as_ref()
            .map(|active| active.view.borrow().clone())
            .unwrap_or_else(|| Status {
                role: "idle",
                phase: "idle",
                ..Status::default()
            });
        serde_json::to_value(status).map_err(|_| "exit_internal")
    }

    async fn publish(&mut self, password: Zeroizing<String>) -> Result<()> {
        let (endpoint, network) = self.environment()?;
        self.stop().await?;
        let control = self.control.exit_control().map_err(control_reason)?;
        control.publish(&password).await.map_err(control_reason)?;
        let (update, view) = watch::channel(Status {
            role: "gateway",
            phase: "ready",
            ..Status::default()
        });
        let task = tokio::spawn(run_gateway(
            control,
            self.identity.clone(),
            endpoint,
            network,
            update,
        ));
        self.active = Some(Active {
            selection: Selection::Gateway,
            view,
            task,
        });
        Ok(())
    }

    async fn connect(&mut self, gateway: String, password: Zeroizing<String>) -> Result<()> {
        let (endpoint, network) = self.environment()?;
        let proxy = StableExitProxy::bind()
            .await
            .map_err(|_| "exit_proxy_unavailable")?;
        self.stop().await?;
        let control = self.control.exit_control().map_err(control_reason)?;
        let grant = control
            .connect(&gateway, &password)
            .await
            .map_err(control_reason)?;
        let selection = Selection::Client {
            grant_id: grant.id().into(),
        };
        let (update, view) = watch::channel(Status {
            role: "consumer",
            phase: "connecting",
            gateway: Some(gateway),
            proxy_port: Some(proxy.port()),
            ..Status::default()
        });
        let identity = self.identity.clone();
        let task = tokio::spawn(async move {
            let (target, listener) = watch::channel(None);
            tokio::select! {
                _ = run_consumer(control, identity, grant, endpoint, network, &update, target) => {}
                result = proxy.run(listener) => {
                    tracing::debug!(?result, "exit loopback proxy stopped");
                    update.send_modify(|status| {
                        status.phase = "proxy_unavailable";
                        status.proxy_port = None;
                        status.direct = false;
                    });
                }
            }
        });
        self.active = Some(Active {
            selection,
            view,
            task,
        });
        Ok(())
    }

    async fn stop(&mut self) -> Result<()> {
        let Some(active) = self.active.take() else {
            return Ok(());
        };
        active.task.abort();
        let Ok(control) = self.control.exit_control() else {
            return Ok(());
        };
        let result = match &active.selection {
            Selection::Gateway => control.withdraw().await,
            Selection::Client { grant_id } => control.revoke_grant(grant_id).await,
        };
        match result {
            Ok(()) | Err(ExitControlError::Unavailable) => Ok(()),
            Err(err) => Err(control_reason(err)),
        }
    }

    fn environment(&self) -> Result<(ExitRelayEndpoint, ForwardingNetwork)> {
        if !ExitForwarder::is_installed() {
            return Err("exit_worker_missing");
        }
        let pick = |destination| -> Option<(String, PhysicalUplink)> {
            let route = p2pnet_netbind::resolve_route(destination)?;
            let name = route.interface_name?;
            if crate::netenv::is_virtual_capture_interface(&name, std::slice::from_ref(&self.tun)) {
                return None;
            }
            let source = route.preferred_source?;
            if !crate::control::exit::usable_direct_ip(source) {
                return None;
            }
            Some((
                name,
                PhysicalUplink {
                    interface: route.interface_index?,
                    source,
                },
            ))
        };
        let v4 = pick(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        let v6 = pick(IpAddr::V6(Ipv6Addr::new(
            0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111,
        )));
        let (interface, _) = v4.as_ref().or(v6.as_ref()).ok_or("exit_uplink_missing")?;
        let relay = self
            .relays
            .iter()
            .find(|relay| relay.endpoint.starts_with("tls://"))
            .ok_or("exit_relay_missing")?;
        let lan = v4
            .iter()
            .chain(v6.iter())
            .filter_map(|(_, link)| p2pnet_netbind::connected_prefix(link.source))
            .collect();
        let network = ForwardingNetwork {
            client_ipv4: Some(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))),
            client_ipv6: Some(IpAddr::V6(Ipv6Addr::new(
                0xfd42, 0x6567, 0x7265, 0x7373, 0, 0, 0, 2,
            ))),
            ipv4_uplink: v4.as_ref().map(|(_, link)| link.clone()),
            ipv6_uplink: v6.as_ref().map(|(_, link)| link.clone()),
            lan,
            denied: vec![self.personal_prefix.clone()],
        };
        let endpoint = ExitRelayEndpoint {
            address: relay.endpoint.clone(),
            audience: relay.audience.clone(),
            physical_interface: interface.clone(),
            ca_certificate: self.relay_ca.clone(),
            stun_observer: relay
                .udp_observer_endpoint
                .as_deref()
                .and_then(|addr| addr.parse().ok()),
        };
        Ok((endpoint, network))
    }
}

async fn run_gateway(
    control: ExitControl,
    identity: NodeIdentity,
    endpoint: ExitRelayEndpoint,
    network: ForwardingNetwork,
    update: watch::Sender<Status>,
) {
    let control = std::sync::Arc::new(control);
    let endpoint = std::sync::Arc::new(endpoint);
    let network = std::sync::Arc::new(network);
    let mut jobs = JoinSet::new();
    let mut states = HashMap::new();
    let mut refresh = tokio::time::interval(POLL);
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = jobs.join_next(), if !jobs.is_empty() => {}
            _ = refresh.tick() => {
                if !control.is_current() {
                    update.send_modify(|status|{status.phase="registration_changed";status.peers.clear();});
                    return;
                }
                let grants=match control.renew_publication().await {
                    Ok(())=>control.grants().await.ok(),
                    Err(_)=>None,
                };
                let Some(grants)=grants else {
                    jobs.abort_all();
                    states.clear();
                    update.send_modify(|status|{status.phase="reconnecting";status.peers.clear();});
                    continue;
                };
                states.retain(|id,(job,_,_) : &mut (tokio::task::AbortHandle,watch::Receiver<ExitPathState>,String)| {
                    let keep=!job.is_finished() && grants.iter().any(|grant|grant.id()==id);
                    if !keep{job.abort();}
                    keep
                });
                for grant in grants.into_iter().filter(ExitGrant::is_gateway) {
                    if jobs.len()>=16 || states.contains_key(grant.id()) {continue;}
                    let id=grant.id().to_string();
                    let peer=grant.peer_id().to_string();
                    let (state,rx)=watch::channel(ExitPathState::default());
                    let (c,e,n,i)=(control.clone(),endpoint.clone(),network.clone(),identity.clone());
                    let job=jobs.spawn(async move {
                        if let Err(error)=serve_exit_grant(&c,i,grant,&e,&n,&state).await {
                            tracing::debug!(?error,"exit consumer session stopped");
                        }
                    });
                    states.insert(id,(job,rx,peer));
                }
                let mut peers: Vec<_>=states.values().map(|(_,state,id)|{
                    let state=*state.borrow();
                    Peer{id:id.clone(),connected:state.connected,direct:state.direct}
                }).collect();
                peers.sort_by(|a,b|a.id.cmp(&b.id));
                update.send_modify(|status|{status.phase="ready";status.peers=peers;});
            }
        }
    }
}

async fn run_consumer(
    control: ExitControl,
    identity: NodeIdentity,
    mut grant: ExitGrant,
    endpoint: ExitRelayEndpoint,
    network: ForwardingNetwork,
    update: &watch::Sender<Status>,
    target: watch::Sender<Option<u16>>,
) {
    loop {
        let (state, mut view) = watch::channel(ExitPathState::default());
        let result = {
            let mut session = std::pin::pin!(serve_exit_grant(
                &control,
                identity.clone(),
                grant.clone(),
                &endpoint,
                &network,
                &state
            ));
            loop {
                tokio::select! {
                    result=&mut session=>break result,
                    changed=view.changed()=> {
                        if changed.is_err(){break Ok(());}
                        let next=*view.borrow_and_update();
                        let port = next.proxy_port.filter(|_| next.connected);
                        target.send_if_modified(|current| {
                            if *current == port { return false; }
                            *current = port;
                            true
                        });
                        update.send_modify(|status|{
                            status.phase=if next.connected {"connected"}else{"connecting"};
                            status.direct=next.direct;
                        });
                    }
                }
            }
        };
        if let Err(error) = result {
            tracing::debug!(?error, "exit access path stopped");
        }
        target.send_replace(None);
        update.send_modify(|status| {
            status.phase = "reconnecting";
            status.direct = false;
        });
        loop {
            tokio::time::sleep(POLL).await;
            match control.renew_grant(grant.id()).await {
                Ok(current) => {
                    grant = current;
                    break;
                }
                Err(_) if grant.with_current(|| ()).is_some() => {}
                Err(_) => {
                    update.send_modify(|status| status.phase = "authorization_ended");
                    return;
                }
            }
        }
    }
}

fn control_reason(error: ExitControlError) -> &'static str {
    match error {
        ExitControlError::Password => "exit_password_incorrect",
        ExitControlError::Forbidden => "exit_forbidden",
        ExitControlError::RegistrationChanged => "exit_registration_changed",
        ExitControlError::RateLimited => "exit_rate_limited",
        ExitControlError::Capacity => "exit_capacity",
        ExitControlError::InsecureControl => "exit_https_required",
        _ => "exit_unavailable",
    }
}
