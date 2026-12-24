use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::mesh::{MeshControl, MeshPing, MeshStatus};
use tokio::sync::watch;

use super::Mesh;
use crate::launch::blocking_until;
use crate::multi::ActiveAccounts;

#[async_trait]
impl MeshControl for Mesh {
    async fn status(&self) -> MeshStatus {
        self.status_for(None).await
    }

    async fn status_for(&self, id: Option<&str>) -> MeshStatus {
        let active = self.inner.active.load();
        match active.find_for_status(id) {
            Some(acc) => ActiveAccounts::status_of(acc),
            None => ActiveAccounts::stopped_status(id),
        }
    }

    async fn list_statuses(&self) -> Vec<MeshStatus> {
        self.inner
            .active
            .load()
            .accounts
            .iter()
            .map(ActiveAccounts::status_of)
            .collect()
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.watch()
    }

    async fn set_exit_node(&self, exit_node: &str) -> io::Result<()> {
        self.set_exit_node_for(None, exit_node).await
    }

    async fn set_exit_node_for(&self, id: Option<&str>, exit_node: &str) -> io::Result<()> {
        let trimmed = exit_node.trim().to_string();
        let serial = self.inner.exit_node_mu.clone().lock_owned().await;
        let slot = self.inner.active.load().find_for_mutation(id)?.slot.clone();
        let (generation, launch) = slot.controllable()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let inner = self.inner.clone();
        let tasks = self.tasks.clone();
        self.tasks.spawn_detached(async move {
            let _serial = serial;
            let res = launch
                .control(&tasks, crate::control::set_exit_node(&trimmed))
                .await
                .map(|_| inner.commit_exit_node(&slot, generation, &trimmed));
            let _ = tx.send(res);
        });
        rx.await
            .unwrap_or_else(|_| Err(io::Error::from(io::ErrorKind::BrokenPipe)))
    }

    async fn logout(&self) -> io::Result<()> {
        self.logout_for(None).await
    }

    async fn logout_for(&self, id: Option<&str>) -> io::Result<()> {
        let right = Arc::clone(&self.inner.commit_right).lock_owned().await;
        let slot = self.inner.active.load().find_for_mutation(id)?.slot.clone();
        let (_, launch) = slot.controllable()?;
        slot.set_inbound(None);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let tasks = self.tasks.clone();
        self.tasks.spawn_detached(async move {
            let _right = right;
            let res = launch.logout(&tasks).await;
            if res.is_ok() {
                launch.leave_run();
            }
            let _ = tx.send(res);
        });
        match tokio::time::timeout(concord_common::mesh::CONTROL_TIMEOUT, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
            Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut)),
        }
    }

    async fn login(&self) -> io::Result<()> {
        self.login_for(None).await
    }

    async fn login_for(&self, id: Option<&str>) -> io::Result<()> {
        let launch = self
            .inner
            .active
            .load()
            .find_for_mutation(id)?
            .slot
            .awaiting_login()?;
        launch
            .control(&self.tasks, crate::control::LOGIN.into())
            .await?;
        Ok(())
    }

    async fn ping(&self, peer: IpAddr, deadline: tokio::time::Instant) -> io::Result<MeshPing> {
        self.ping_for(None, peer, deadline).await
    }

    async fn ping_for(
        &self,
        id: Option<&str>,
        peer: IpAddr,
        deadline: tokio::time::Instant,
    ) -> io::Result<MeshPing> {
        let slot = self.inner.active.load().find_for_mutation(id)?.slot.clone();
        let (_, launch) =
            blocking_until(&self.tasks, deadline, move || slot.controllable()).await?;
        let reply = launch
            .control_until(&self.tasks, deadline, move |left| {
                crate::control::ping(peer, left)
            })
            .await?;
        crate::control::ping_reply(&reply)
    }
}
