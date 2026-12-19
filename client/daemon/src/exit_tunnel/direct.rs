use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use rand::RngCore;
use tokio::net::UdpSocket;

use super::{ExitCipher, ExitTunnelError, Result};
use crate::control::exit::{usable_direct_ip, ExitControl, ExitGrant};

const PROBE_INTERVAL: Duration = Duration::from_secs(2);
const PATH_LIFETIME: Duration = Duration::from_secs(7);
const PROBE: u8 = 241;
const ACK: u8 = 242;
const MARKER: [u8; 4] = [0xf7, b'E', b'X', 1];
const PROBE_LEN: usize = 17;

pub(super) struct ExitDirect {
    pub(super) socket: UdpSocket,
    local: SocketAddr,
    candidate: Option<(SocketAddr, Instant)>,
    verified: Option<(SocketAddr, Instant)>,
    outstanding: Option<(SocketAddr, [u8; 12])>,
    last_probe: Option<Instant>,
}

impl ExitDirect {
    pub(super) async fn open(
        local: IpAddr,
        physical: &str,
        stun: Option<SocketAddr>,
    ) -> Result<Self> {
        if !usable_direct_ip(local) || physical.is_empty() {
            return Err(ExitTunnelError::Direct);
        }
        let socket = p2pnet_netbind::bind_udp(SocketAddr::new(local, 0), Some(physical))
            .await
            .map_err(|_| ExitTunnelError::Direct)?;
        let bound = socket.local_addr().map_err(|_| ExitTunnelError::Direct)?;
        let mut endpoint = bound;
        if let Some(observer) = stun.filter(|address| address.is_ipv4() == bound.is_ipv4()) {
            let binding = p2pnet_nat::StunClient::with_timeout(Duration::from_secs(1))
                .binding_request(&socket, observer)
                .await;
            if let Ok(binding) = binding {
                if let Some(mapped) = binding.reflexive_address.filter(|candidate| {
                    candidate.is_ipv4() == bound.is_ipv4()
                        && usable_direct_ip(candidate.ip())
                        && candidate.port() != 0
                }) {
                    endpoint = mapped;
                }
            }
        }
        Ok(Self {
            socket,
            local: endpoint,
            candidate: None,
            verified: None,
            outstanding: None,
            last_probe: None,
        })
    }

    pub(super) async fn refresh(&mut self, control: &ExitControl, grant: &ExitGrant) -> Result<()> {
        let old = self.candidate.map(|(address, _)| address);
        self.candidate = control
            .exchange_direct_address(grant, self.local)
            .await?
            .filter(|(address, _)| address.is_ipv4() == self.local.is_ipv4());
        if self.candidate.map(|(address, _)| address) != old {
            self.verified = None;
            self.outstanding = None;
            self.last_probe = None;
        }
        Ok(())
    }

    pub(super) fn active(&self, now: Instant) -> Option<SocketAddr> {
        self.verified
            .filter(|(_, expires)| *expires > now)
            .and_then(|(address, _)| {
                self.candidate
                    .filter(|(candidate, expires)| *candidate == address && *expires > now)
                    .map(|_| address)
            })
    }

    pub(super) fn probe(&mut self, cipher: &mut ExitCipher, grant: &ExitGrant, now: Instant) {
        let Some((peer, expires)) = self.candidate else {
            return;
        };
        if expires <= now
            || self
                .last_probe
                .is_some_and(|last| now - last < PROBE_INTERVAL)
            || !cipher.ready()
        {
            return;
        }
        let mut nonce = [0; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let Some(Ok(frame)) = grant.with_current(|| cipher.encrypt(&control_frame(PROBE, nonce)))
        else {
            return;
        };
        self.last_probe = Some(now);
        if send(&self.socket, grant, peer, &frame) {
            self.outstanding = Some((peer, nonce));
        }
    }

    /// A packet delivered by recv_from is not a usable path until the specific
    /// address answers a fresh, encrypted challenge for this grant.
    pub(super) fn accept(
        &mut self,
        cipher: &mut ExitCipher,
        grant: &ExitGrant,
        from: SocketAddr,
        plaintext: Vec<u8>,
        now: Instant,
    ) -> Option<Vec<u8>> {
        if !self
            .candidate
            .is_some_and(|(candidate, expiry)| candidate == from && expiry > now)
        {
            return None;
        }
        if plaintext.starts_with(&MARKER) {
            let Ok(frame) = <[u8; PROBE_LEN]>::try_from(plaintext.as_slice()) else {
                return None;
            };
            let mut nonce = [0; 12];
            nonce.copy_from_slice(&frame[5..]);
            match frame[4] {
                PROBE => {
                    if let Some(Ok(reply)) =
                        grant.with_current(|| cipher.encrypt(&control_frame(ACK, nonce)))
                    {
                        send(&self.socket, grant, from, &reply);
                    }
                }
                ACK if self.outstanding == Some((from, nonce)) => {
                    self.outstanding = None;
                    self.verified = Some((from, now + PATH_LIFETIME));
                }
                _ => {}
            }
            return None;
        }
        (self.active(now) == Some(from)).then_some(plaintext)
    }

    pub(super) fn send(&self, grant: &ExitGrant, frame: &[u8]) -> bool {
        self.active(Instant::now())
            .is_some_and(|peer| send(&self.socket, grant, peer, frame))
    }

    pub(super) fn expects(&self, peer: SocketAddr, now: Instant) -> bool {
        self.candidate
            .is_some_and(|(address, expiry)| address == peer && expiry > now)
    }
}

fn control_frame(kind: u8, nonce: [u8; 12]) -> [u8; PROBE_LEN] {
    let mut frame = [0; PROBE_LEN];
    frame[..4].copy_from_slice(&MARKER);
    frame[4] = kind;
    frame[5..].copy_from_slice(&nonce);
    frame
}

fn send(socket: &UdpSocket, grant: &ExitGrant, peer: SocketAddr, frame: &[u8]) -> bool {
    grant
        .with_current(|| socket.try_send_to(frame, peer))
        .is_some_and(|result| result.is_ok_and(|count| count == frame.len()))
}

pub(super) fn is_control(packet: &[u8]) -> bool {
    packet.starts_with(&MARKER)
}
