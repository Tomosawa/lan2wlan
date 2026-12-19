//! A connection keeps one loopback port while an authorized path reconnects.

use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;

const MAX_STREAMS: usize = 128;

pub(crate) struct StableExitProxy {
    listener: TcpListener,
    port: u16,
}

impl StableExitProxy {
    pub(crate) async fn bind() -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        Ok(Self { listener, port })
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    pub(crate) async fn run(self, mut target: watch::Receiver<Option<u16>>) -> io::Result<()> {
        let mut streams = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                changed = target.changed() => {
                    streams.abort_all();
                    changed.map_err(|_| io::ErrorKind::BrokenPipe)?;
                }
                _ = streams.join_next(), if !streams.is_empty() => {}
                accepted = self.listener.accept() => {
                    let (local, _) = accepted?;
                    if streams.len() < MAX_STREAMS {
                        if let Some(port) = *target.borrow() {
                            streams.spawn(bridge(local, port, target.clone()));
                        }
                    }
                }
            }
        }
    }
}

async fn bridge(mut input: TcpStream, port: u16, mut owner: watch::Receiver<Option<u16>>) {
    let witness = owner.clone();
    tokio::select! {
        biased;
        _ = owner.changed() => {}
        _ = async {
            let output = tokio::time::timeout(
                Duration::from_secs(2), TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            ).await;
            if let Ok(Ok(mut output)) = output {
                if matches!(witness.has_changed(), Ok(false)) && *witness.borrow() == Some(port) {
                    let _ = copy_bidirectional(&mut input, &mut output).await;
                }
            }
        } => {}
    }
}
