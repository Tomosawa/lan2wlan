use super::*;

pub(super) struct Consumer {
    pub(super) control: ExitControl,
    pub(super) identity: NodeIdentity,
    pub(super) endpoint: ExitRelayEndpoint,
    pub(super) network: ForwardingNetwork,
    pub(super) update: watch::Sender<Status>,
    pub(super) target: watch::Sender<Option<u16>>,
    pub(super) current_grant: watch::Sender<String>,
    pub(super) gateway: String,
    pub(super) password: Zeroizing<String>,
}

impl Consumer {
    pub(super) async fn run(&mut self, mut grant: ExitGrant, mut tun: Option<&mut TunExit>) {
        loop {
            let (state, mut view) = watch::channel(ExitPathState::default());
            let result = {
                let mut session = std::pin::pin!(serve_exit_grant(
                    &self.control,
                    self.identity.clone(),
                    grant.clone(),
                    &self.endpoint,
                    &self.network,
                    &state,
                    tun.as_deref_mut(),
                ));
                loop {
                    tokio::select! {
                        result = &mut session => break result,
                        changed = view.changed() => {
                            if changed.is_err() { break Ok(()); }
                            let next = *view.borrow_and_update();
                            let port = next.proxy_port.filter(|_| next.connected);
                            self.target.send_if_modified(|current| {
                                if *current == port { return false; }
                                *current = port;
                                true
                            });
                            self.update.send_modify(|status| {
                                status.phase = if next.connected { "connected" } else { "connecting" };
                                status.direct = next.direct;
                            });
                        }
                    }
                }
            };
            self.target.send_replace(None);
            if let Err(error) = result {
                tracing::debug!(?error, "exit access path stopped");
                if matches!(error, crate::desktop_exit::DesktopExitError::Tun(_)) {
                    self.pause("tun_unavailable", tun).await;
                    return;
                }
            }
            self.update.send_modify(|status| {
                status.phase = "reconnecting";
                status.direct = false;
            });
            let Some(current) = self.reconnect(&grant, tun.as_deref_mut()).await else {
                self.pause("authorization_ended", tun).await;
                return;
            };
            self.current_grant.send_replace(current.id().to_owned());
            grant = current;
        }
    }

    async fn reconnect(
        &self,
        grant: &ExitGrant,
        mut tun: Option<&mut TunExit>,
    ) -> Option<ExitGrant> {
        loop {
            // Keep the live adapter installed. During repair consume packets
            // without replaying queued traffic into a new session.
            let attempt = async {
                tokio::time::sleep(POLL).await;
                if !self.control.is_current() {
                    return Err(ExitControlError::RegistrationChanged);
                }
                match self.control.renew_grant(grant.id()).await {
                    Ok(current) => Ok(current),
                    Err(error) if grant.with_current(|| ()).is_some() => Err(error),
                    Err(_) => self.control.connect(&self.gateway, &self.password).await,
                }
            };
            let current = tokio::select! {
                biased;
                current = attempt => current,
                _ = discard(tun.as_deref_mut()) => return None,
            };
            match current {
                Ok(current) => return Some(current),
                Err(
                    ExitControlError::RegistrationChanged
                    | ExitControlError::Password
                    | ExitControlError::Forbidden,
                ) => return None,
                Err(_) => {}
            }
        }
    }

    async fn pause(&self, phase: &'static str, tun: Option<&mut TunExit>) {
        self.update.send_modify(|status| {
            status.phase = phase;
            status.direct = false;
        });
        if tun.is_some() {
            discard(tun).await;
            // Preserve capture even if the adapter can no longer deliver data.
            // Only explicit stop (or daemon shutdown) releases owned routes.
            std::future::pending::<()>().await;
        }
    }
}

async fn discard(tun: Option<&mut TunExit>) {
    if let Some(tun) = tun {
        let mut buffer = [0; crate::exit_tunnel::MAX_PACKET + 1];
        while tun.read(&mut buffer).await.is_ok() {}
    } else {
        std::future::pending::<()>().await;
    }
}
