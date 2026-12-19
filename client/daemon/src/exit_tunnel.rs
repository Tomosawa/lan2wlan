//! Encrypted per-grant transport over the existing authenticated TLS Relay.
//! Exit sessions never enter the personal-network peer table.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use p2pnet_crypto::NodeIdentity;
use p2pnet_relay::{RelayClient, RelayClientConfig, RelayMessage};
use p2pnet_wireguard::{
    HandshakeInitiator, HandshakeResponder, MessageInitiation, MessageResponse, TransportSession,
    INITIALIZATION_MSG_SIZE, RESPONSE_MSG_SIZE, TYPE_INITIALIZATION, TYPE_RESPONSE, TYPE_TRANSPORT,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::mpsc;

use crate::control::exit::{ExitControl, ExitControlError, ExitGrant};

mod direct;
use direct::ExitDirect;

pub(crate) const MAX_PACKET: usize = 1280;
const MAX_CIPHERTEXT: usize = MAX_PACKET + 32;
const RELAY_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const RETRY_INTERVAL: Duration = Duration::from_millis(600);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(2);
const PEER_TIMEOUT: Duration = Duration::from_secs(9);
const KEEPALIVE: [u8; 4] = [0xf7, b'E', b'X', 2];

#[derive(Debug, Error)]
pub enum ExitTunnelError {
    #[error("exit control: {0}")]
    Control(#[from] ExitControlError),
    #[error("exit authorization expired or was replaced")]
    Unauthorized,
    #[error("exit peer key or packet is invalid")]
    InvalidPacket,
    #[error("exit relay requires a valid TLS endpoint and a physical interface")]
    RelayConfiguration,
    #[error("exit relay delivery unavailable")]
    Relay,
    #[error("exit direct UDP path unavailable")]
    Direct,
    #[error("exit encrypted path is not ready")]
    NotReady,
    #[error("exit peer did not renew liveness")]
    PeerTimeout,
}

type Result<T> = std::result::Result<T, ExitTunnelError>;

pub struct ExitRelayEndpoint {
    pub address: String,
    pub tls_server_name: Option<String>,
    pub audience: String,
    pub physical_interface: String,
    pub ca_certificate: Option<PathBuf>,
    pub stun_observer: Option<SocketAddr>,
}

pub struct ExitRelayTunnel {
    grant: ExitGrant,
    cipher: ExitCipher,
    connection: Option<RelayConnection>,
    direct: Option<ExitDirect>,
    last_authenticated: Option<Instant>,
    next_keepalive: Instant,
}

struct RelayConnection {
    relay: RelayClient,
    incoming: mpsc::Receiver<RelayMessage>,
    ticket_deadline: Instant,
    renew_at: Instant,
}

impl ExitRelayTunnel {
    pub fn new(grant: ExitGrant, identity: NodeIdentity) -> Result<Self> {
        let mut peer_key = [0; 32];
        hex::decode_to_slice(grant.peer_keys().0, &mut peer_key)
            .map_err(|_| ExitTunnelError::InvalidPacket)?;
        let cipher = grant
            .with_current(|| ExitCipher::new(identity, peer_key, grant.id(), grant.is_gateway()))
            .ok_or(ExitTunnelError::Unauthorized)?;
        Ok(Self {
            grant,
            cipher,
            connection: None,
            direct: None,
            last_authenticated: None,
            next_keepalive: Instant::now(),
        })
    }

    pub fn replace_grant(&mut self, current: ExitGrant) -> Result<()> {
        if self.grant.id() != current.id()
            || self.grant.gateway_id() != current.gateway_id()
            || self.grant.client_id() != current.client_id()
            || self.grant.peer_registration_seq() != current.peer_registration_seq()
            || self.grant.peer_keys() != current.peer_keys()
        {
            return Err(ExitTunnelError::Unauthorized);
        }
        current
            .with_current(|| ())
            .ok_or(ExitTunnelError::Unauthorized)?;
        self.grant = current;
        Ok(())
    }

    /// Open or rotate the scoped Relay socket independently of the wire keys.
    pub async fn attach_relay(
        &mut self,
        control: &ExitControl,
        endpoint: &ExitRelayEndpoint,
    ) -> Result<()> {
        if !endpoint.address.starts_with("tls://") || endpoint.physical_interface.is_empty() {
            return Err(ExitTunnelError::RelayConfiguration);
        }
        let ticket = control
            .relay_ticket(self.grant.id(), &endpoint.audience)
            .await?;
        if ticket.audience != endpoint.audience {
            return Err(ExitTunnelError::RelayConfiguration);
        }
        let now_seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ExitTunnelError::RelayConfiguration)?
            .as_secs();
        let lifetime = ticket
            .expires_at
            .saturating_sub(now_seconds)
            .saturating_sub(1);
        if !(1..=60).contains(&lifetime) {
            return Err(ExitTunnelError::Unauthorized);
        }
        let issued = Instant::now();
        let ticket_deadline = issued + Duration::from_secs(lifetime);
        let renew_at = issued + Duration::from_millis(lifetime * 750);
        let own_node = if self.grant.is_gateway() {
            self.grant.gateway_id()
        } else {
            self.grant.client_id()
        };
        let config = RelayClientConfig {
            relay_ticket: Some(ticket.ticket),
            outbound_interface: Some(endpoint.physical_interface.clone()),
            tls_server_name: endpoint.tls_server_name.clone(),
            tls_ca_cert_path: endpoint.ca_certificate.clone(),
            max_frame_payload: 4096,
            cmd_queue_capacity: 32,
            inbound_queue_capacity: 64,
            ..RelayClientConfig::default()
        };
        let deadline = tokio::time::Instant::from_std(self.grant.expires_at().min(ticket_deadline));
        let (relay, incoming) = tokio::time::timeout_at(
            deadline,
            RelayClient::connect_with_endpoint(&endpoint.address, own_node, config),
        )
        .await
        .map_err(|_| ExitTunnelError::Unauthorized)?
        .map_err(|_| ExitTunnelError::Relay)?;
        self.grant
            .with_current(|| ())
            .ok_or(ExitTunnelError::Unauthorized)?;
        self.connection = Some(RelayConnection {
            relay,
            incoming,
            ticket_deadline,
            renew_at,
        });
        Ok(())
    }

    pub fn relay_renew_at(&self) -> Option<Instant> {
        self.connection
            .as_ref()
            .map(|connection| connection.renew_at)
    }

    pub async fn attach_direct(
        &mut self,
        local: IpAddr,
        endpoint: &ExitRelayEndpoint,
    ) -> Result<()> {
        let direct =
            ExitDirect::open(local, &endpoint.physical_interface, endpoint.stun_observer).await?;
        self.grant
            .with_current(|| ())
            .ok_or(ExitTunnelError::Unauthorized)?;
        self.direct = Some(direct);
        Ok(())
    }

    pub async fn refresh_direct(&mut self, control: &ExitControl) -> Result<()> {
        if let Some(direct) = self.direct.as_mut() {
            direct.refresh(control, &self.grant).await?;
        }
        Ok(())
    }

    pub fn direct_active(&self) -> bool {
        self.grant
            .with_current(|| self.direct.as_ref()?.active(Instant::now()))
            .flatten()
            .is_some()
    }

    pub fn has_session_keys(&self) -> bool {
        self.grant
            .with_current(|| self.cipher.ready())
            .unwrap_or(false)
    }

    pub async fn send_packet(&mut self, packet: &[u8]) -> Result<()> {
        let ciphertext = self
            .grant
            .with_current(|| self.cipher.encrypt(packet))
            .ok_or(ExitTunnelError::Unauthorized)??;
        if let Some(direct) = &self.direct {
            if direct.active(Instant::now()).is_some() {
                let _ =
                    tokio::time::timeout(Duration::from_millis(20), direct.socket.writable()).await;
                if direct.send(&self.grant, &ciphertext) {
                    return Ok(());
                }
            }
        }
        self.send_frame(&ciphertext).await
    }

    pub async fn receive_packet(&mut self) -> Result<Vec<u8>> {
        let mut retry = tokio::time::interval(RETRY_INTERVAL);
        retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut datagram = [0; MAX_CIPHERTEXT + 1];
        loop {
            let conn = self.connection.as_mut().ok_or(ExitTunnelError::Relay)?;
            let expiry = self.grant.expires_at().min(conn.ticket_deadline);
            let retry_handshake = !self.grant.is_gateway() && !self.cipher.ready();
            let peer_deadline = self.last_authenticated.map(|seen| seen + PEER_TIMEOUT);
            let event = tokio::select! {
                biased;
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(expiry)) => {
                    return Err(ExitTunnelError::Unauthorized);
                }
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(
                    peer_deadline.unwrap_or(expiry))), if peer_deadline.is_some() => {
                    return Err(ExitTunnelError::PeerTimeout);
                }
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(self.next_keepalive)),
                    if self.cipher.ready() => ExitEvent::Keepalive,
                _ = retry.tick(), if retry_handshake || self.direct.is_some() => ExitEvent::Tick,
                msg = conn.incoming.recv() => ExitEvent::Relay(msg.ok_or(ExitTunnelError::Relay)?),
                received = async {
                    match &self.direct {
                        Some(direct) => direct.socket.recv_from(&mut datagram).await,
                        None => std::future::pending().await,
                    }
                } => ExitEvent::Direct(received),
            };
            let message = match event {
                ExitEvent::Keepalive => {
                    self.next_keepalive = Instant::now() + KEEPALIVE_INTERVAL;
                    let frame = self
                        .grant
                        .with_current(|| self.cipher.encrypt(&KEEPALIVE))
                        .ok_or(ExitTunnelError::Unauthorized)??;
                    self.send_frame(&frame).await?;
                    continue;
                }
                ExitEvent::Tick => {
                    if retry_handshake {
                        let initiation = self
                            .grant
                            .with_current(|| self.cipher.initiation())
                            .ok_or(ExitTunnelError::Unauthorized)??;
                        self.send_frame(&initiation).await?;
                    } else if let Some(direct) = self.direct.as_mut() {
                        let _ = tokio::time::timeout(
                            Duration::from_millis(20),
                            direct.socket.writable(),
                        )
                        .await;
                        direct.probe(&mut self.cipher, &self.grant, Instant::now());
                    }
                    continue;
                }
                ExitEvent::Direct(Ok((count, source))) => {
                    let Some(direct) = self.direct.as_mut() else {
                        continue;
                    };
                    if datagram.first() != Some(&TYPE_TRANSPORT)
                        || !direct.expects(source, Instant::now())
                    {
                        continue;
                    }
                    let decoded = self
                        .grant
                        .with_current(|| self.cipher.receive(&datagram[..count]))
                        .ok_or(ExitTunnelError::Unauthorized)?;
                    if let Ok(Incoming::Packet(packet)) = decoded {
                        if let Some(packet) = direct.accept(
                            &mut self.cipher,
                            &self.grant,
                            source,
                            packet,
                            Instant::now(),
                        ) {
                            self.last_authenticated = Some(Instant::now());
                            return Ok(packet);
                        }
                    }
                    continue;
                }
                ExitEvent::Direct(Err(_)) => {
                    self.direct = None;
                    continue;
                }
                ExitEvent::Relay(message) => message,
            };
            match message {
                RelayMessage::Data { from_node, data } if from_node == self.grant.peer_id() => {
                    let decoded = self
                        .grant
                        .with_current(|| self.cipher.receive(&data))
                        .ok_or(ExitTunnelError::Unauthorized)?;
                    let decoded = decoded?;
                    self.last_authenticated = Some(Instant::now());
                    match decoded {
                        Incoming::Handshake(reply) => self.send_frame(&reply).await?,
                        Incoming::Packet(packet)
                            if packet != KEEPALIVE && !direct::is_control(&packet) =>
                        {
                            return Ok(packet)
                        }
                        Incoming::Packet(_) => {}
                        Incoming::Established => {}
                    }
                }
                RelayMessage::Closed { .. } => return Err(ExitTunnelError::Relay),
                RelayMessage::Error { .. } if !retry_handshake => {
                    return Err(ExitTunnelError::Relay)
                }
                _ => {}
            }
        }
    }

    async fn send_frame(&self, data: &[u8]) -> Result<()> {
        let connection = self.connection.as_ref().ok_or(ExitTunnelError::Relay)?;
        let expiry = self.grant.expires_at().min(connection.ticket_deadline);
        let deadline =
            tokio::time::Instant::from_std(expiry.min(Instant::now() + RELAY_WRITE_TIMEOUT));
        let permit = self.grant.clone();
        tokio::time::timeout_at(
            deadline,
            connection.relay.send_data_with_write_boundary(
                self.grant.peer_id(),
                data,
                move |now| now < expiry && permit.with_current(|| ()).is_some(),
            ),
        )
        .await
        .map_err(|_| ExitTunnelError::Relay)?
        .map_err(|_| ExitTunnelError::Relay)
    }
}

enum ExitEvent {
    Tick,
    Keepalive,
    Relay(RelayMessage),
    Direct(std::io::Result<(usize, SocketAddr)>),
}

enum Incoming {
    Handshake(Vec<u8>),
    Packet(Vec<u8>),
    Established,
}

struct ExitCipher {
    identity: NodeIdentity,
    peer_key: [u8; 32],
    grant_prologue: [u8; 32],
    gateway: bool,
    pending: Option<(HandshakeInitiator, Vec<u8>)>,
    response: Option<(Vec<u8>, Vec<u8>)>,
    timestamp_floor: Option<[u8; 12]>,
    transport: Option<TransportSession>,
}

impl ExitCipher {
    fn new(identity: NodeIdentity, peer_key: [u8; 32], grant_id: &str, gateway: bool) -> Self {
        let mut domain = Sha256::new();
        domain.update(b"p2wlan exit grant v1\x00");
        domain.update(grant_id.as_bytes());
        Self {
            identity,
            peer_key,
            grant_prologue: domain.finalize().into(),
            gateway,
            pending: None,
            response: None,
            timestamp_floor: None,
            transport: None,
        }
    }

    fn ready(&self) -> bool {
        self.transport
            .as_ref()
            .is_some_and(|session| !session.is_expired())
    }

    fn initiation(&mut self) -> Result<Vec<u8>> {
        if self.gateway {
            return Err(ExitTunnelError::InvalidPacket);
        }
        if let Some((_, frame)) = &self.pending {
            return Ok(frame.clone());
        }
        let mut handshake = HandshakeInitiator::new(
            self.identity.clone(),
            self.peer_key,
            Some(self.grant_prologue),
        );
        let frame = handshake
            .create_initiation()
            .map_err(|_| ExitTunnelError::InvalidPacket)?
            .to_bytes();
        self.pending = Some((handshake, frame.clone()));
        Ok(frame)
    }

    fn receive(&mut self, frame: &[u8]) -> Result<Incoming> {
        match frame.first().copied() {
            Some(TYPE_INITIALIZATION) if self.gateway && frame.len() == INITIALIZATION_MSG_SIZE => {
                self.accept_initiation(frame)
            }
            Some(TYPE_RESPONSE) if !self.gateway && frame.len() == RESPONSE_MSG_SIZE => {
                if self.pending.is_none() && self.ready() {
                    return Ok(Incoming::Established);
                }
                let response = MessageResponse::from_bytes(frame)
                    .map_err(|_| ExitTunnelError::InvalidPacket)?;
                let (handshake, _) = self
                    .pending
                    .as_mut()
                    .ok_or(ExitTunnelError::InvalidPacket)?;
                let keys = handshake
                    .consume_response(&response)
                    .map_err(|_| ExitTunnelError::InvalidPacket)?;
                self.transport = Some(TransportSession::new(keys));
                self.pending = None;
                Ok(Incoming::Established)
            }
            Some(TYPE_TRANSPORT) if frame.len() <= MAX_CIPHERTEXT => {
                let plaintext = self
                    .transport
                    .as_mut()
                    .ok_or(ExitTunnelError::NotReady)?
                    .decrypt_from_bytes(frame)
                    .map_err(|_| ExitTunnelError::InvalidPacket)?;
                if plaintext.is_empty() || plaintext.len() > MAX_PACKET {
                    return Err(ExitTunnelError::InvalidPacket);
                }
                Ok(Incoming::Packet(plaintext))
            }
            _ => Err(ExitTunnelError::InvalidPacket),
        }
    }

    fn accept_initiation(&mut self, frame: &[u8]) -> Result<Incoming> {
        if let Some((previous, reply)) = &self.response {
            if frame == previous.as_slice() && self.ready() {
                return Ok(Incoming::Handshake(reply.clone()));
            }
        }
        let initiation =
            MessageInitiation::from_bytes(frame).map_err(|_| ExitTunnelError::InvalidPacket)?;
        let mut responder = HandshakeResponder::new_with_timestamp_floor(
            self.identity.clone(),
            Some(self.grant_prologue),
            self.timestamp_floor,
        );
        let (reply, keys) = responder
            .consume_initiation_and_respond(&initiation)
            .map_err(|_| ExitTunnelError::InvalidPacket)?;
        if responder.initiator_public_key() != Some(&self.peer_key) {
            return Err(ExitTunnelError::InvalidPacket);
        }
        self.timestamp_floor = responder.latest_timestamp();
        self.transport = Some(TransportSession::new(keys));
        let reply = reply.to_bytes();
        self.response = Some((frame.to_vec(), reply.clone()));
        Ok(Incoming::Handshake(reply))
    }

    fn encrypt(&mut self, packet: &[u8]) -> Result<Vec<u8>> {
        if packet.is_empty() || packet.len() > MAX_PACKET {
            return Err(ExitTunnelError::InvalidPacket);
        }
        self.transport
            .as_mut()
            .ok_or(ExitTunnelError::NotReady)?
            .encrypt_to_bytes(packet)
            .map_err(|_| ExitTunnelError::NotReady)
    }
}

#[cfg(test)]
mod tests;
