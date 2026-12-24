use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::task::Poll;

use async_trait::async_trait;
use concord_common::mesh::{DEFAULT_TAILSCALE_ID, MeshClaims, MeshState, MeshStatus, NameClaim};
use concord_common::{IpVersion, Outbound, OutboundInfo, OutboundKind};
use concord_config::mesh::TailscaleMesh;
use concord_platform::Platform;

use crate::outbound::TailscaleOutbound;
use crate::remembered::StateFile;
use crate::service::Mesh;
use crate::service_start::StagedToken;
use crate::slot::TailnetSlot;
use crate::slot_view::canonical_dir_key;

pub struct AccountStageInput<'a> {
    pub id: String,
    pub outbound: String,
    pub config: &'a TailscaleMesh,
    pub state_dir: &'a Path,
    pub custom_root_cas: &'a [Vec<u8>],
    pub remembered: Option<Arc<dyn StateFile>>,
}

pub struct StagedAccounts {
    pub tokens: Vec<StagedToken>,
    pub claims: Option<Arc<dyn MeshClaims>>,
    pub outbounds: Vec<Arc<dyn Outbound>>,
}

#[derive(Clone)]
pub(crate) struct ActiveAccount {
    pub(crate) id: String,
    pub(crate) outbound: Arc<str>,
    pub(crate) auto_claim_ip: bool,
    pub(crate) slot: TailnetSlot,
}

#[derive(Clone, Default)]
pub(crate) struct ActiveAccounts {
    pub(crate) accounts: Vec<ActiveAccount>,
}

impl ActiveAccounts {
    pub(crate) fn find_for_status(&self, id: Option<&str>) -> Option<&ActiveAccount> {
        match id {
            Some(target) => self.accounts.iter().find(|acc| acc.id == target),
            None => self
                .accounts
                .iter()
                .find(|acc| acc.id == DEFAULT_TAILSCALE_ID)
                .or_else(|| self.accounts.first()),
        }
    }

    pub(crate) fn find_for_mutation(&self, id: Option<&str>) -> io::Result<&ActiveAccount> {
        match id {
            Some(target) => self
                .accounts
                .iter()
                .find(|acc| acc.id == target)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotConnected,
                        format!("tailscale account {target:?} is not configured"),
                    )
                }),
            None => {
                if let Some(default) = self
                    .accounts
                    .iter()
                    .find(|acc| acc.id == DEFAULT_TAILSCALE_ID)
                {
                    return Ok(default);
                }
                match self.accounts.as_slice() {
                    [] => Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "tailscale mesh is not configured",
                    )),
                    [only] => Ok(only),
                    _ => Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "multiple tailscale accounts are configured without a default; specify id",
                    )),
                }
            }
        }
    }

    pub(crate) fn status_of(acc: &ActiveAccount) -> MeshStatus {
        let (mut status, sample) = acc.slot.status();
        status.id.clone_from(&acc.id);
        status.outbound = acc.outbound.to_string();
        if let Some(generation) = sample {
            acc.slot.request_traffic_sample(generation);
        }
        status
    }

    pub(crate) fn stopped_status(id: Option<&str>) -> MeshStatus {
        MeshStatus {
            id: id.unwrap_or_default().to_string(),
            state: MeshState::Stopped,
            ..Default::default()
        }
    }
}

pub(crate) struct MultiScopedClaims {
    accounts: Vec<ActiveAccount>,
}

impl MultiScopedClaims {
    pub(crate) fn new(accounts: Vec<ActiveAccount>) -> Self {
        Self { accounts }
    }

    fn matching_name_indices(&self, host: &str) -> Vec<usize> {
        let mut exact = Vec::new();
        let mut other = Vec::new();
        for (idx, acc) in self.accounts.iter().enumerate() {
            if acc.slot.name(host) == NameClaim::No {
                continue;
            }
            if acc.slot.has_exact_host(host) {
                exact.push(idx);
            } else {
                other.push(idx);
            }
        }
        exact.extend(other);
        exact
    }

    fn owner_for_name(&self, host: &str) -> Option<(&ActiveAccount, NameClaim)> {
        let idx = self.matching_name_indices(host).into_iter().next()?;
        let acc = &self.accounts[idx];
        Some((acc, acc.slot.name(host)))
    }

    fn unique_ip_match(
        &self,
        ip: IpAddr,
        kind: &str,
        get: fn(&TailnetSlot, IpAddr) -> Option<Arc<str>>,
    ) -> Option<(&ActiveAccount, Arc<str>)> {
        let mut found: Option<(&ActiveAccount, Arc<str>)> = None;
        let mut collided: Option<Vec<&str>> = None;
        for acc in &self.accounts {
            if !acc.auto_claim_ip {
                continue;
            }
            let Some(label) = get(&acc.slot, ip) else {
                continue;
            };
            match &mut found {
                None => found = Some((acc, label)),
                Some((first, _)) => {
                    collided
                        .get_or_insert_with(|| vec![first.id.as_str()])
                        .push(acc.id.as_str());
                }
            }
        }
        if let Some(ids) = collided {
            tracing::warn!(
                "[Tailscale] {kind} {ip} matched multiple accounts ({}); skipping auto-claim",
                ids.join(", ")
            );
            return None;
        }
        found
    }
}

fn has_noerror_records(wire: &[u8]) -> bool {
    wire.len() >= 12 && (wire[3] & 0x0f) == 0 && u16::from_be_bytes([wire[6], wire[7]]) > 0
}

#[async_trait]
impl MeshClaims for MultiScopedClaims {
    fn name(&self, host: &str) -> NameClaim {
        self.owner_for_name(host)
            .map_or(NameClaim::No, |(_, claim)| claim)
    }

    fn outbound_for_name(&self, host: &str) -> Option<Arc<str>> {
        self.owner_for_name(host)
            .map(|(acc, _)| acc.outbound.clone())
    }

    fn addr(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.unique_ip_match(ip, "IP", TailnetSlot::addr)
            .map(|(_, label)| label)
    }

    fn outbound_for_addr(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.unique_ip_match(ip, "IP", TailnetSlot::addr)
            .map(|(acc, _)| acc.outbound.clone())
    }

    fn subnet(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.unique_ip_match(ip, "subnet IP", TailnetSlot::subnet)
            .map(|(_, label)| label)
    }

    fn outbound_for_subnet(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.unique_ip_match(ip, "subnet IP", TailnetSlot::subnet)
            .map(|(acc, _)| acc.outbound.clone())
    }

    fn has_subnets(&self) -> bool {
        self.accounts
            .iter()
            .any(|acc| acc.auto_claim_ip && acc.slot.has_subnets())
    }

    fn completions(&self, host: &str) -> Vec<String> {
        let mut out = Vec::new();
        for idx in self.matching_name_indices(host) {
            for name in self.accounts[idx].slot.completions(host) {
                if !out.contains(&name) {
                    out.push(name);
                }
            }
        }
        out
    }

    async fn answer(&self, host: &str, query: &[u8]) -> io::Result<Vec<u8>> {
        let indices = self.matching_name_indices(host);
        if indices.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "tailnet no longer claims this name",
            ));
        }
        let mut last_ok = None;
        let mut last_err = None;
        for idx in indices {
            match self.accounts[idx].slot.answer(host, query).await {
                Ok(reply) if has_noerror_records(&reply) => return Ok(reply),
                Ok(reply) => last_ok = Some(reply),
                Err(err) => last_err = Some(err),
            }
        }
        if let Some(reply) = last_ok {
            return Ok(reply);
        }
        Err(last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "tailnet no longer claims this name",
            )
        }))
    }

    async fn settled(&self) {
        for acc in &self.accounts {
            acc.slot.settled().await;
        }
    }

    async fn settled_for(&self, host: &str) {
        let mut waiters: Vec<_> = self
            .accounts
            .iter()
            .filter(|acc| {
                matches!(
                    acc.slot.name(host),
                    NameClaim::Unsettled | NameClaim::Guarded
                )
            })
            .map(|acc| Box::pin(acc.slot.settled()))
            .collect();
        if waiters.is_empty() {
            return;
        }
        std::future::poll_fn(|cx| {
            for fut in &mut waiters {
                if fut.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(());
                }
            }
            Poll::Pending
        })
        .await;
    }

    fn is_mesh_outbound(&self, name: &str) -> bool {
        self.accounts
            .iter()
            .any(|acc| acc.outbound.as_ref() == name)
    }

    fn outbound_names(&self) -> Vec<Arc<str>> {
        self.accounts
            .iter()
            .map(|acc| acc.outbound.clone())
            .collect()
    }
}

pub(crate) fn outbound_for(
    slot: TailnetSlot,
    name: Arc<str>,
    config: &TailscaleMesh,
    platform: Arc<dyn Platform>,
) -> Arc<dyn Outbound> {
    Arc::new(TailscaleOutbound {
        slot,
        dialer_proxy: (!config.dialer_proxy.is_empty())
            .then(|| Arc::from(config.dialer_proxy.as_str())),
        platform,
        info: OutboundInfo {
            name,
            kind: OutboundKind::Tailscale,
            addr: Arc::from("tailscale"),
            udp: true,
            provider: None,
            ip_version: IpVersion::Dual,
        },
    })
}

pub(crate) fn validate_stage_inputs(inputs: &[AccountStageInput<'_>]) -> io::Result<()> {
    let mut seen_ids = HashSet::new();
    let mut seen_outbounds = HashSet::new();
    let mut seen_dirs = HashSet::new();
    for input in inputs {
        if !seen_ids.insert(input.id.as_str()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("duplicate tailscale account id {:?}", input.id),
            ));
        }
        if !seen_outbounds.insert(input.outbound.as_str()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("duplicate tailscale outbound {:?}", input.outbound),
            ));
        }
        if !input.config.ephemeral {
            let dir = canonical_dir_key(input.state_dir);
            if !seen_dirs.insert(dir.clone()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("duplicate persistent tailscale state dir {}", dir.display()),
                ));
            }
        }
    }
    Ok(())
}

impl Mesh {
    pub async fn stage_accounts(
        self: &Arc<Self>,
        inputs: &[AccountStageInput<'_>],
    ) -> io::Result<StagedAccounts> {
        validate_stage_inputs(inputs)?;
        if inputs.is_empty() {
            return Ok(StagedAccounts {
                tokens: Vec::new(),
                claims: None,
                outbounds: Vec::new(),
            });
        }
        let mut tokens = Vec::with_capacity(inputs.len());
        let mut accounts = Vec::with_capacity(inputs.len());
        let mut outbounds = Vec::with_capacity(inputs.len());
        for input in inputs {
            let staged = self
                .stage_account(
                    &input.id,
                    &input.outbound,
                    input.config,
                    input.state_dir,
                    input.custom_root_cas,
                    input.remembered.clone(),
                )
                .await?;
            accounts.push(ActiveAccount {
                id: input.id.clone(),
                outbound: staged.token.outbound.clone(),
                auto_claim_ip: input.config.auto_claim_ip,
                slot: staged.token.slot.clone(),
            });
            outbounds.push(staged.outbound);
            tokens.push(staged.token);
        }
        let claims: Arc<dyn MeshClaims> = Arc::new(MultiScopedClaims::new(accounts));
        Ok(StagedAccounts {
            tokens,
            claims: Some(claims),
            outbounds,
        })
    }
}

#[cfg(test)]
#[path = "multi_tests.rs"]
mod tests;
