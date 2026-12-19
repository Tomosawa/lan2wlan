//! Desktop process bridge for the userspace exit stack. Each worker belongs
//! to one device registration and exit grant. It has no listening socket.

use std::future::{poll_fn, Future};
use std::net::IpAddr;
use std::process::Stdio;
use std::task::Poll;
use std::time::{Duration, Instant};

use serde::Serialize;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

use crate::control::exit::ExitGrant;

#[cfg(target_os = "windows")]
const FORWARDER: &str = "exit-forwarder.exe";
#[cfg(target_os = "macos")]
const FORWARDER: &str = "exit-forwarder";
const SETUP: u8 = 1;
const PACKET: u8 = 2;
const RENEW: u8 = 3;
const READY: u8 = 4;
const MAX_FRAME: usize = 8192;
const MAX_PACKET: usize = 1280;
const PIPE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Error)]
pub enum ExitForwarderError {
    #[error("exit forwarding authorization expired")]
    Unauthorized,
    #[error("invalid exit forwarding frame")]
    InvalidFrame,
    #[error("exit forwarding worker pipe is unavailable")]
    WorkerUnavailable,
    #[error("exit forwarding worker timed out")]
    Timeout,
    #[error("exit forwarding worker I/O failed")]
    Io(#[from] std::io::Error),
}

type Result<T> = std::result::Result<T, ExitForwarderError>;

#[derive(Clone, Serialize)]
pub struct PhysicalUplink {
    pub interface: u32,
    pub source: IpAddr,
}

#[derive(Serialize)]
pub struct ForwardingNetwork {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ipv4: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ipv6: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4_uplink: Option<PhysicalUplink>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6_uplink: Option<PhysicalUplink>,
    pub lan: Vec<String>,
    pub denied: Vec<String>,
}

pub struct ExitForwarder {
    child: Child,
    input: ChildStdin,
    output: ChildStdout,
    decoder: PacketDecoder,
    grant: ExitGrant,
}

impl ExitForwarder {
    pub async fn start(network: &ForwardingNetwork, grant: ExitGrant) -> Result<Self> {
        if !grant.is_gateway() {
            return Err(ExitForwarderError::Unauthorized);
        }
        let mut setup =
            serde_json::to_value(network).map_err(|_| ExitForwarderError::InvalidFrame)?;
        setup["role"] = serde_json::json!("gateway");
        let (worker, ready) = Self::start_process(grant, setup).await?;
        if !ready.is_empty() {
            return Err(ExitForwarderError::InvalidFrame);
        }
        Ok(worker)
    }

    pub async fn start_proxy(grant: ExitGrant) -> Result<(Self, u16)> {
        if grant.is_gateway() {
            return Err(ExitForwarderError::Unauthorized);
        }
        let (worker, ready) =
            Self::start_process(grant, serde_json::json!({"role":"consumer"})).await?;
        let bytes =
            <[u8; 2]>::try_from(ready.as_slice()).map_err(|_| ExitForwarderError::InvalidFrame)?;
        let port = u16::from_be_bytes(bytes);
        if port == 0 {
            return Err(ExitForwarderError::InvalidFrame);
        }
        Ok((worker, port))
    }

    fn command_path() -> std::io::Result<std::path::PathBuf> {
        Ok(std::env::current_exe()?.with_file_name(FORWARDER))
    }

    pub fn is_installed() -> bool {
        Self::command_path().is_ok_and(|path| path.is_file())
    }

    async fn start_process(
        grant: ExitGrant,
        mut setup: serde_json::Value,
    ) -> Result<(Self, Vec<u8>)> {
        setup["lease_deadline_ms"] = serde_json::json!(lease_deadline_ms(&grant)?);
        let worker = Self::command_path()?;
        // The worker is inert until it receives the fenced setup frame. Do
        // not hold a registration watch borrow across process creation.
        let mut command = Command::new(worker);
        #[cfg(target_os = "windows")]
        command.creation_flags(0x08000000);
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let input = child
            .stdin
            .take()
            .ok_or(ExitForwarderError::WorkerUnavailable)?;
        let output = child
            .stdout
            .take()
            .ok_or(ExitForwarderError::WorkerUnavailable)?;
        let mut forwarder = Self {
            child,
            input,
            output,
            decoder: PacketDecoder::new(),
            grant,
        };
        let setup = serde_json::to_vec(&setup).map_err(|_| ExitForwarderError::InvalidFrame)?;
        write_packet(&mut forwarder.input, &forwarder.grant, SETUP, &setup).await?;
        let frame =
            tokio::time::timeout(PIPE_TIMEOUT, forwarder.decoder.read(&mut forwarder.output))
                .await
                .map_err(|_| ExitForwarderError::Timeout)??;
        if frame.kind != READY {
            return Err(ExitForwarderError::InvalidFrame);
        }
        forwarder
            .grant
            .with_current(|| ())
            .ok_or(ExitForwarderError::Unauthorized)?;
        Ok((forwarder, frame.payload))
    }

    pub async fn send_packet(&mut self, packet: &[u8]) -> Result<()> {
        if packet.is_empty() || packet.len() > MAX_PACKET {
            return Err(ExitForwarderError::InvalidFrame);
        }
        let result = write_packet(&mut self.input, &self.grant, PACKET, packet).await;
        if result.is_err() {
            let _ = self.child.start_kill();
        }
        result
    }

    pub async fn receive_packet(&mut self) -> Result<Vec<u8>> {
        lease_deadline_ms(&self.grant)?;
        let deadline = tokio::time::Instant::from_std(self.grant.expires_at());
        let result = tokio::time::timeout_at(deadline, self.decoder.read(&mut self.output))
            .await
            .map_err(|_| ExitForwarderError::Unauthorized)
            .and_then(|result| result)
            .and_then(|frame| {
                if frame.kind != PACKET || frame.payload.is_empty() {
                    return Err(ExitForwarderError::InvalidFrame);
                }
                self.grant
                    .with_current(|| frame.payload)
                    .ok_or(ExitForwarderError::Unauthorized)
            });
        if result.is_err() {
            let _ = self.child.start_kill();
        }
        result
    }

    pub async fn renew(&mut self, grant: ExitGrant) -> Result<()> {
        if grant.is_gateway() != self.grant.is_gateway()
            || self.grant.id() != grant.id()
            || self.grant.peer_id() != grant.peer_id()
            || self.grant.peer_registration_seq() != grant.peer_registration_seq()
            || self.grant.peer_keys() != grant.peer_keys()
        {
            return Err(ExitForwarderError::Unauthorized);
        }
        lease_deadline_ms(&self.grant)?;
        let lease = lease_deadline_ms(&grant)?.to_be_bytes();
        let result = write_packet(&mut self.input, &grant, RENEW, &lease).await;
        match result {
            Ok(()) => {
                self.grant = grant;
                Ok(())
            }
            Err(err) => {
                let _ = self.child.start_kill();
                Err(err)
            }
        }
    }
}

fn lease_deadline_ms(grant: &ExitGrant) -> Result<u64> {
    grant
        .with_current(|| {
            // System uptime is shared with the child. An absolute deadline
            // prevents a buffered IPC frame from extending the lease.
            let tick = platform_tick_ms()?;
            let remaining = grant
                .expires_at()
                .saturating_duration_since(Instant::now())
                .as_millis()
                .saturating_sub(16)
                .min(30_000) as u64;
            Some(tick.saturating_add(remaining))
        })
        .flatten()
        .ok_or(ExitForwarderError::Unauthorized)
}

#[cfg(target_os = "windows")]
fn platform_tick_ms() -> Option<u64> {
    Some(unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() })
}

#[cfg(target_os = "macos")]
fn platform_tick_ms() -> Option<u64> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_RAW, &mut now) } != 0 {
        return None;
    }
    Some((now.tv_sec as u64) * 1000 + (now.tv_nsec as u64) / 1_000_000)
}

async fn write_packet(
    input: &mut ChildStdin,
    grant: &ExitGrant,
    kind: u8,
    payload: &[u8],
) -> Result<()> {
    let length = payload.len() + 1;
    if length > MAX_FRAME {
        return Err(ExitForwarderError::InvalidFrame);
    }
    let mut frame = Vec::with_capacity(length + 4);
    frame.extend_from_slice(&(length as u32).to_be_bytes());
    frame.push(kind);
    frame.extend_from_slice(payload);
    let mut write = std::pin::pin!(input.write_all(&frame));
    tokio::time::timeout(
        PIPE_TIMEOUT,
        poll_fn(|cx| {
            grant
                .with_current(|| write.as_mut().poll(cx).map_err(ExitForwarderError::from))
                .unwrap_or(Poll::Ready(Err(ExitForwarderError::Unauthorized)))
        }),
    )
    .await
    .map_err(|_| ExitForwarderError::Timeout)?
}

struct PacketDecoder {
    bytes: [u8; MAX_PACKET + 5],
    filled: usize,
}

struct WorkerFrame {
    kind: u8,
    payload: Vec<u8>,
}

impl PacketDecoder {
    fn new() -> Self {
        Self {
            bytes: [0; MAX_PACKET + 5],
            filled: 0,
        }
    }

    // Persist partial reads over select! cancellation and lease refresh.
    async fn read(&mut self, output: &mut (impl AsyncRead + Unpin)) -> Result<WorkerFrame> {
        loop {
            if self.filled >= 4 {
                let length = u32::from_be_bytes([
                    self.bytes[0],
                    self.bytes[1],
                    self.bytes[2],
                    self.bytes[3],
                ]) as usize;
                if !(1..=MAX_PACKET + 1).contains(&length) {
                    return Err(ExitForwarderError::InvalidFrame);
                }
                let end = 4 + length;
                if self.filled >= end {
                    let frame = WorkerFrame {
                        kind: self.bytes[4],
                        payload: self.bytes[5..end].to_vec(),
                    };
                    self.bytes.copy_within(end..self.filled, 0);
                    self.filled -= end;
                    return Ok(frame);
                }
            }
            let count = output.read(&mut self.bytes[self.filled..]).await?;
            if count == 0 {
                return Err(ExitForwarderError::WorkerUnavailable);
            }
            self.filled += count;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn worker_decoder_keeps_partial_frame_when_a_read_is_canceled() {
        let (mut writer, mut reader) = tokio::io::duplex(128);
        writer.write_all(&[0, 0, 0, 3, PACKET, 4]).await.unwrap();
        let mut decoder = PacketDecoder::new();
        assert!(
            tokio::time::timeout(Duration::from_millis(5), decoder.read(&mut reader))
                .await
                .is_err()
        );
        writer.write_all(&[7]).await.unwrap();
        let frame = decoder.read(&mut reader).await.unwrap();
        assert_eq!(frame.kind, PACKET);
        assert_eq!(frame.payload, [4, 7]);
    }
}
