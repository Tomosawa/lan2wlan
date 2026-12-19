//! Registration-bound device requests shared by subnet and exit control.

use tokio::sync::watch;

use super::{ControlClient, CriticalControlAuth};

/// A watch version, not a second source of authentication. Reject even an
/// A -> None -> A replacement with identical strings and sequence number.
#[derive(Clone)]
pub(crate) struct DeviceControlSession {
    registration: watch::Receiver<Option<CriticalControlAuth>>,
    shutdown: watch::Receiver<bool>,
    node_id: String,
    registration_seq: u64,
}

impl ControlClient {
    pub(crate) fn device_control_session(&self) -> Option<DeviceControlSession> {
        DeviceControlSession::capture(
            self.registration_rx.clone(),
            self.shutdown_lifecycle.as_ref()?.requested.subscribe(),
        )
    }
}

impl DeviceControlSession {
    pub(super) fn capture(
        mut registration: watch::Receiver<Option<CriticalControlAuth>>,
        shutdown: watch::Receiver<bool>,
    ) -> Option<Self> {
        let (node_id, registration_seq) = {
            let current = registration.borrow_and_update();
            let auth = current.as_ref()?;
            if !auth.wake_device_credential
                || auth.token.trim().is_empty()
                || !valid_id(&auth.self_node_id)
            {
                return None;
            }
            let seq = auth.registration_seq.filter(|seq| valid_seq(*seq))?;
            (auth.self_node_id.clone(), seq)
        };
        let session = Self {
            registration,
            shutdown,
            node_id,
            registration_seq,
        };
        session.is_current().then_some(session)
    }

    pub(crate) fn node_id(&self) -> &str {
        &self.node_id
    }

    pub(crate) fn registration_seq(&self) -> u64 {
        self.registration_seq
    }

    pub(super) fn with_auth<T>(&self, action: impl FnOnce(&CriticalControlAuth) -> T) -> Option<T> {
        let stopped = self.shutdown.borrow();
        let current = self.registration.borrow();
        if *stopped
            || self.shutdown.has_changed().is_err()
            || !matches!(self.registration.has_changed(), Ok(false))
        {
            return None;
        }
        Some(action(current.as_ref()?))
    }

    /// Synchronous, non-blocking commit only. Do not perform I/O here.
    pub(crate) fn with_current<T>(&self, action: impl FnOnce() -> T) -> Option<T> {
        self.with_auth(|_| action())
    }

    pub(crate) fn is_current(&self) -> bool {
        self.with_current(|| ()).is_some()
    }

    pub(crate) async fn changed(&self) {
        let mut registration = self.registration.clone();
        let mut shutdown = self.shutdown.clone();
        if !self.is_current() {
            return;
        }
        tokio::select! {
            _ = registration.changed() => {},
            _ = shutdown.changed() => {},
        }
    }
}

pub(super) fn valid_seq(seq: u64) -> bool {
    seq > 0 && seq <= i64::MAX as u64
}

pub(super) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
