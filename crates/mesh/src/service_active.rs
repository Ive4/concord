//! The active slot read through `Mesh`; a core reads the slot of the generation it staged.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::mesh::{MeshClaims, NameClaim};
use concord_common::sync::lock;

use super::Mesh;
use crate::multi::MultiScopedClaims;
use crate::tailnet::Snapshot;

impl Mesh {
    pub fn link_changed(&self) {
        for acc in &self.inner.active.load().accounts {
            acc.slot.link_changed(&*self.platform);
        }
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.inner
            .active
            .load()
            .accounts
            .first()
            .map(|acc| acc.slot.snapshot())
            .unwrap_or_default()
    }

    pub fn configured(&self) -> bool {
        !lock(&self.inner.current).specs.is_empty()
    }

    pub fn running(&self) -> bool {
        self.inner
            .active
            .load()
            .accounts
            .iter()
            .any(|acc| acc.slot.is_running())
    }

    fn claims_view(&self) -> MultiScopedClaims {
        MultiScopedClaims::new(self.inner.active.load().accounts.clone())
    }
}

#[async_trait]
impl MeshClaims for Mesh {
    fn name(&self, host: &str) -> NameClaim {
        self.claims_view().name(host)
    }

    fn outbound_for_name(&self, host: &str) -> Option<Arc<str>> {
        self.claims_view().outbound_for_name(host)
    }

    fn addr(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.claims_view().addr(ip)
    }

    fn outbound_for_addr(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.claims_view().outbound_for_addr(ip)
    }

    fn subnet(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.claims_view().subnet(ip)
    }

    fn outbound_for_subnet(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.claims_view().outbound_for_subnet(ip)
    }

    fn has_subnets(&self) -> bool {
        self.claims_view().has_subnets()
    }

    fn completions(&self, host: &str) -> Vec<String> {
        self.claims_view().completions(host)
    }

    async fn answer(&self, host: &str, query: &[u8]) -> io::Result<Vec<u8>> {
        self.claims_view().answer(host, query).await
    }

    async fn settled(&self) {
        self.claims_view().settled().await;
    }

    async fn settled_for(&self, host: &str) {
        self.claims_view().settled_for(host).await;
    }

    fn is_mesh_outbound(&self, name: &str) -> bool {
        self.claims_view().is_mesh_outbound(name)
    }

    fn outbound_names(&self) -> Vec<Arc<str>> {
        self.claims_view().outbound_names()
    }
}
