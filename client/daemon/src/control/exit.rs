//! Device-authenticated exit discovery and authorization. A grant is a
//! control-plane lease, independent of whether a data path is usable.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use reqwest::{Method, Response, StatusCode, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use thiserror::Error;

use super::device_control_session::{valid_id, valid_seq, DeviceControlSession};
use super::http::{control_http_client_for_server, with_registration_sequence};
use super::{normalize_http_base_url, ControlClient};
use crate::config::ControlProxyMode;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(4);
const BODY_LIMIT: usize = 128 * 1024;
const MAX_NODES: usize = 64;
const MAX_GRANTS: usize = 17;
const MAX_LEASE: u64 = 30;

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum ExitControlError {
    #[error("device registration changed")]
    RegistrationChanged,
    #[error("exit control requires HTTPS")]
    InsecureControl,
    #[error("invalid exit request or response")]
    Invalid,
    #[error("exit access denied")]
    Forbidden,
    #[error("an exit password is required or incorrect")]
    Password,
    #[error("exit lease is unavailable")]
    Unavailable,
    #[error("exit connection capacity reached")]
    Capacity,
    #[error("exit requests are rate limited")]
    RateLimited,
    #[error("exit relay service unavailable")]
    RelayUnavailable,
    #[error("exit control request failed")]
    ControlFailed,
}

type Result<T> = std::result::Result<T, ExitControlError>;

pub struct ExitControl {
    session: DeviceControlSession,
    client: reqwest::Client,
    base: Url,
}

#[derive(Debug)]
pub struct ExitCatalog {
    pub nodes: Vec<ExitNode>,
    pub next: Option<String>,
}

#[derive(Debug)]
pub struct ExitNode {
    pub device_id: String,
    pub name: String,
    pub requires_password: bool,
    pub expires_at: Instant,
}

#[derive(Clone)]
pub struct ExitGrant {
    wire: GrantWire,
    deadline: Instant,
    session: DeviceControlSession,
}

#[derive(Clone, Deserialize)]
struct GrantWire {
    id: String,
    gateway_id: String,
    client_id: String,
    peer_id: String,
    peer_registration_seq: u64,
    peer_public_key: String,
    peer_identity_key: String,
    remaining_seconds: u64,
}

impl ExitGrant {
    pub fn id(&self) -> &str {
        &self.wire.id
    }

    pub fn gateway_id(&self) -> &str {
        &self.wire.gateway_id
    }

    pub fn is_gateway(&self) -> bool {
        self.session.node_id() == self.wire.gateway_id
    }

    pub fn client_id(&self) -> &str {
        &self.wire.client_id
    }

    pub fn peer_id(&self) -> &str {
        &self.wire.peer_id
    }

    pub fn peer_keys(&self) -> (&str, &str) {
        (&self.wire.peer_public_key, &self.wire.peer_identity_key)
    }

    pub fn peer_registration_seq(&self) -> u64 {
        self.wire.peer_registration_seq
    }

    pub fn expires_at(&self) -> Instant {
        self.deadline
    }

    pub async fn expired_or_replaced(&self) {
        tokio::select! {
            _ = self.session.changed() => {},
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(self.deadline)) => {},
        }
    }

    /// Revalidate at the actual state-change boundary. Keep the closure
    /// synchronous and short, with no I/O or callbacks into control.
    pub fn with_current<T>(&self, commit: impl FnOnce() -> T) -> Option<T> {
        self.session
            .with_current(|| (Instant::now() < self.deadline).then(commit))
            .flatten()
    }
}

// Deliberately does not implement Debug. A signed Relay token is a credential.
#[derive(Deserialize)]
pub struct ExitRelayTicket {
    pub ticket: String,
    pub expires_at: u64,
    pub audience: String,
    pub region: String,
}

impl ControlClient {
    pub fn exit_control(&self) -> Result<ExitControl> {
        let session = self
            .device_control_session()
            .ok_or(ExitControlError::RegistrationChanged)?;
        ExitControl::new(session)
    }
}

impl ExitControl {
    fn new(session: DeviceControlSession) -> Result<Self> {
        let raw = session
            .with_auth(|auth| normalize_http_base_url(&auth.base_url))
            .ok_or(ExitControlError::RegistrationChanged)?;
        let base = secure_base(&raw)?;
        let client = control_http_client_for_server(ControlProxyMode::Direct, Some(&raw))
            .map_err(|_| ExitControlError::ControlFailed)?;
        session
            .with_current(|| ())
            .ok_or(ExitControlError::RegistrationChanged)?;
        Ok(Self {
            session,
            client,
            base,
        })
    }

    pub fn is_current(&self) -> bool {
        self.session.is_current()
    }

    #[cfg(any(target_os = "windows", target_os = "macos"))]
    pub(crate) async fn pin_addresses(&mut self) -> Result<Vec<SocketAddr>> {
        let host = self.base.host_str().ok_or(ExitControlError::Invalid)?;
        let port = self
            .base
            .port_or_known_default()
            .ok_or(ExitControlError::Invalid)?;
        let addresses = crate::desktop_exit_tun::resolve(host, port)
            .await
            .map_err(|_| ExitControlError::ControlFailed)?;
        let builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .resolve_to_addrs(host, &addresses);
        #[cfg(target_os = "macos")]
        let interface = addresses
            .iter()
            .find(|address| !address.ip().is_loopback())
            .and_then(|address| p2pnet_netbind::resolve_route(address.ip()))
            .and_then(|route| route.interface_name)
            .filter(|name| !crate::netenv::is_virtual_capture_interface(name, &[]));
        #[cfg(target_os = "macos")]
        let builder = if let Some(interface) = interface {
            builder.interface(&interface)
        } else {
            builder
        };
        self.client = builder
            .build()
            .map_err(|_| ExitControlError::ControlFailed)?;
        Ok(addresses)
    }

    pub async fn catalog(&self, after: Option<&str>) -> Result<ExitCatalog> {
        if after.is_some_and(|id| !valid_id(id)) {
            return Err(ExitControlError::Invalid);
        }
        let mut url = self.url(&["exit-nodes"])?;
        if let Some(id) = after {
            url.query_pairs_mut().append_pair("after", id);
        }
        let started = Instant::now();
        let page: CatalogWire = self.json(Method::GET, url, None::<&()>).await?;
        page.into_catalog(started)
    }

    pub async fn publish(&self, password: &str) -> Result<()> {
        let url = self.url(&["exit-nodes", "self"])?;
        self.exchange(
            Method::PUT,
            url,
            Some(&Password { password }),
            StatusCode::NO_CONTENT,
        )
        .await
        .map(|_| ())
    }

    pub async fn renew_publication(&self) -> Result<()> {
        let url = self.url(&["exit-nodes", "self", "renew"])?;
        self.exchange(Method::POST, url, None::<&()>, StatusCode::NO_CONTENT)
            .await
            .map(|_| ())
    }

    pub async fn withdraw(&self) -> Result<()> {
        let url = self.url(&["exit-nodes", "self"])?;
        self.exchange(Method::DELETE, url, None::<&()>, StatusCode::NO_CONTENT)
            .await
            .map(|_| ())
    }

    pub async fn connect(&self, gateway: &str, password: &str) -> Result<ExitGrant> {
        let started = Instant::now();
        let url = self.url(&["exit-nodes", gateway, "grants"])?;
        let wire = self
            .json(Method::POST, url, Some(&Password { password }))
            .await?;
        self.grant(wire, started)
    }

    pub async fn grants(&self) -> Result<Vec<ExitGrant>> {
        #[derive(Deserialize)]
        struct Grants {
            grants: Vec<GrantWire>,
        }
        let started = Instant::now();
        let url = self.url(&["exit-grants"])?;
        let reply: Grants = self.json(Method::GET, url, None::<&()>).await?;
        if reply.grants.len() > MAX_GRANTS {
            return Err(ExitControlError::Invalid);
        }
        reply
            .grants
            .into_iter()
            .map(|wire| self.grant(wire, started))
            .collect()
    }

    pub async fn renew_grant(&self, id: &str) -> Result<ExitGrant> {
        let started = Instant::now();
        let url = self.url(&["exit-grants", id, "renew"])?;
        let wire = self.json(Method::POST, url, None::<&()>).await?;
        self.grant(wire, started)
    }

    pub async fn revoke_grant(&self, id: &str) -> Result<()> {
        let url = self.url(&["exit-grants", id])?;
        self.exchange(Method::DELETE, url, None::<&()>, StatusCode::NO_CONTENT)
            .await
            .map(|_| ())
    }

    pub async fn relay_ticket(&self, id: &str, audience: &str) -> Result<ExitRelayTicket> {
        #[derive(Serialize)]
        struct TicketRequest<'a> {
            audience: &'a str,
        }
        if audience.trim().is_empty() || audience.len() > 128 {
            return Err(ExitControlError::Invalid);
        }
        let url = self.url(&["exit-grants", id, "relay-ticket"])?;
        self.json(Method::POST, url, Some(&TicketRequest { audience }))
            .await
    }

    pub(crate) async fn exchange_direct_address(
        &self,
        grant: &ExitGrant,
        local: SocketAddr,
    ) -> Result<Option<(SocketAddr, Instant)>> {
        #[derive(Deserialize)]
        struct AddressReply {
            address: Option<SocketAddr>,
            remaining_seconds: Option<u64>,
        }
        let started = Instant::now();
        let url = self.url(&["exit-grants", grant.id(), "direct"])?;
        let reply: AddressReply = self
            .json(
                Method::PUT,
                url,
                Some(&serde_json::json!({"address": local})),
            )
            .await?;
        grant
            .with_current(|| ())
            .ok_or(ExitControlError::RegistrationChanged)?;
        match (reply.address, reply.remaining_seconds) {
            (None, None) => Ok(None),
            (Some(address), Some(ttl)) if address.port() != 0 && usable_direct_ip(address.ip()) => {
                Ok(Some((address, valid_lease(started, ttl)?)))
            }
            _ => Err(ExitControlError::Invalid),
        }
    }

    fn grant(&self, wire: GrantWire, started: Instant) -> Result<ExitGrant> {
        let own = self.session.node_id();
        let peer = if own == wire.gateway_id {
            &wire.client_id
        } else if own == wire.client_id {
            &wire.gateway_id
        } else {
            return Err(ExitControlError::Invalid);
        };
        if !valid_id(&wire.id)
            || !valid_id(&wire.peer_id)
            || wire.peer_id != *peer
            || wire.peer_id == own
            || !valid_seq(wire.peer_registration_seq)
            || wire.peer_public_key.is_empty()
            || wire.peer_public_key.len() > 128
            || wire.peer_identity_key.len() > 128
        {
            return Err(ExitControlError::Invalid);
        }
        let deadline = valid_lease(started, wire.remaining_seconds)?;
        let session = self.session.clone();
        self.session
            .with_current(|| ExitGrant {
                wire,
                deadline,
                session,
            })
            .ok_or(ExitControlError::RegistrationChanged)
    }

    fn url(&self, segments: &[&str]) -> Result<Url> {
        if segments.iter().any(|segment| !valid_id(segment)) {
            return Err(ExitControlError::Invalid);
        }
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| ExitControlError::Invalid)?
            .pop_if_empty()
            .extend(["api", "v1"])
            .extend(segments.iter().copied());
        Ok(url)
    }

    async fn json<T: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        payload: Option<&impl Serialize>,
    ) -> Result<T> {
        let bytes = self.exchange(method, url, payload, StatusCode::OK).await?;
        self.session
            .with_current(|| serde_json::from_slice(&bytes).map_err(|_| ExitControlError::Invalid))
            .ok_or(ExitControlError::RegistrationChanged)?
    }

    async fn exchange(
        &self,
        method: Method,
        url: Url,
        payload: Option<&impl Serialize>,
        expected: StatusCode,
    ) -> Result<Vec<u8>> {
        let mut request = self
            .session
            .with_auth(|auth| {
                with_registration_sequence(
                    self.client
                        .request(method, url)
                        .timeout(REQUEST_TIMEOUT)
                        .bearer_auth(&auth.token),
                    Some(self.session.registration_seq()),
                )
            })
            .ok_or(ExitControlError::RegistrationChanged)?;
        if let Some(payload) = payload {
            request = request.json(payload);
        }
        tokio::select! {
            biased;
            _ = self.session.changed() => Err(ExitControlError::RegistrationChanged),
            result = async {
                let response = request.send().await.map_err(|_| ExitControlError::ControlFailed)?;
                read_reply(response, expected).await
            } => self.session.with_current(|| result).ok_or(ExitControlError::RegistrationChanged)?,
        }
    }
}

pub(crate) fn usable_direct_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_link_local()
                && !ip.is_broadcast()
        }
        IpAddr::V6(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_unicast_link_local()
                && ip.to_ipv4_mapped().is_none()
        }
    }
}

#[derive(Serialize)]
struct Password<'a> {
    password: &'a str,
}

#[derive(Deserialize)]
struct CatalogWire {
    nodes: Vec<NodeWire>,
    next: Option<String>,
}

#[derive(Deserialize)]
struct NodeWire {
    device_id: String,
    name: String,
    requires_password: bool,
    remaining_seconds: u64,
}

impl CatalogWire {
    fn into_catalog(self, started: Instant) -> Result<ExitCatalog> {
        if self.nodes.len() > MAX_NODES || self.next.as_deref().is_some_and(|next| !valid_id(next))
        {
            return Err(ExitControlError::Invalid);
        }
        let mut nodes = Vec::with_capacity(self.nodes.len());
        for node in self.nodes {
            if !valid_id(&node.device_id) || node.name.len() > 1024 {
                return Err(ExitControlError::Invalid);
            }
            nodes.push(ExitNode {
                device_id: node.device_id,
                name: node.name,
                requires_password: node.requires_password,
                expires_at: valid_lease(started, node.remaining_seconds)?,
            });
        }
        Ok(ExitCatalog {
            nodes,
            next: self.next,
        })
    }
}

fn valid_lease(started: Instant, remaining: u64) -> Result<Instant> {
    if remaining == 0 || remaining > MAX_LEASE {
        return Err(ExitControlError::Invalid);
    }
    let deadline = started + Duration::from_secs(remaining);
    (deadline > Instant::now())
        .then_some(deadline)
        .ok_or(ExitControlError::Unavailable)
}

fn secure_base(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| ExitControlError::InsecureControl)?;
    let loopback = url
        .host_str()
        .and_then(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback());
    if !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.host_str().is_none()
    {
        return Err(ExitControlError::InsecureControl);
    }
    Ok(url)
}

async fn read_reply(mut response: Response, expected: StatusCode) -> Result<Vec<u8>> {
    let status = response.status();
    if status == expected && status == StatusCode::NO_CONTENT {
        return Ok(Vec::new());
    }
    if response
        .content_length()
        .is_some_and(|length| length > BODY_LIMIT as u64)
    {
        return Err(ExitControlError::Invalid);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| ExitControlError::ControlFailed)?
    {
        if chunk.len() > BODY_LIMIT - body.len() {
            return Err(ExitControlError::Invalid);
        }
        body.extend_from_slice(&chunk);
    }
    if status == expected {
        return Ok(body);
    }
    let code = serde_json::from_slice::<ErrorWire>(&body)
        .ok()
        .map(|error| error.error_code);
    Err(match (status, code.as_deref()) {
        (StatusCode::UNAUTHORIZED, _) | (_, Some("registration_lifecycle_conflict")) => {
            ExitControlError::RegistrationChanged
        }
        (_, Some("exit_invalid")) => ExitControlError::Invalid,
        (_, Some("exit_forbidden")) => ExitControlError::Forbidden,
        (_, Some("exit_password_required_or_incorrect")) => ExitControlError::Password,
        (StatusCode::NOT_FOUND, _) => ExitControlError::Unavailable,
        (_, Some("exit_capacity")) => ExitControlError::Capacity,
        (StatusCode::TOO_MANY_REQUESTS, _) => ExitControlError::RateLimited,
        (_, Some("exit_relay_unavailable")) => ExitControlError::RelayUnavailable,
        _ => ExitControlError::ControlFailed,
    })
}

#[derive(Deserialize)]
struct ErrorWire {
    error_code: String,
}

#[cfg(test)]
mod tests;
