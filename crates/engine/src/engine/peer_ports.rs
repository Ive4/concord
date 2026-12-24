//! The ports a config lets tailnet peers reach on the device's loopback. A core that owns its
//! profile takes them from the profile; one that a host drives takes them from the host's
//! request and from nothing else.

use std::collections::BTreeMap;

use concord_common::mesh::{DEFAULT_TAILSCALE_ID, InboundPorts};
use concord_config::general::General;
use concord_config::{ConfigError, Profile};
use concord_inbound::{HeldPort, held_ports};

use crate::apply::{Applied, listen_spec};
use crate::error::Failure;
use crate::views::WarningView;

#[cfg(test)]
#[path = "peer_ports_tests.rs"]
mod tests;

/// What an apply's request says about peer ports.
#[derive(Default)]
pub struct PeerAdmission {
    /// Legacy single-account table of a host that drives the core.
    pub host_ports: InboundPorts,
    /// Per-account tables of a host that drives the core.
    pub host_ports_by_id: BTreeMap<String, InboundPorts>,
    /// Keeps the global ports and LAN settings in force, as mihomo's reload without `force`
    /// does (`hub/executor/executor.go:186-204`).
    pub keep_listener_settings: bool,
    /// What a host's request changes of where its controller listens and the secret it opens
    /// with; saved with the apply but for the secret. A replay's opens with the secret it gives.
    pub host_controller: crate::accepted::ControllerPatch,
}

impl PeerAdmission {
    pub(super) fn resolved_host_ports(&self) -> BTreeMap<String, InboundPorts> {
        let mut out = self.host_ports_by_id.clone();
        if !self.host_ports.is_empty() && !out.contains_key(DEFAULT_TAILSCALE_ID) {
            out.insert(DEFAULT_TAILSCALE_ID.to_string(), self.host_ports.clone());
        }
        out
    }
}

pub(super) enum Source<'a> {
    Profile,
    Host(&'a BTreeMap<String, InboundPorts>),
}

impl Source<'_> {
    pub(super) fn of(standalone: bool, host: &BTreeMap<String, InboundPorts>) -> Source<'_> {
        if standalone {
            Source::Profile
        } else {
            Source::Host(host)
        }
    }

    pub(super) fn ports(
        &self,
        profile: &Profile,
    ) -> Result<BTreeMap<String, InboundPorts>, ConfigError> {
        match self {
            Source::Profile => profile.mesh.inbound_ports_by_account(),
            Source::Host(ports) => Ok((*ports).clone()),
        }
    }

    pub(super) fn ignored(&self, profile: &Profile) -> Vec<WarningView> {
        if !matches!(self, Source::Host(_)) {
            return Vec::new();
        }
        let mut warnings = Vec::new();
        if !profile.mesh.inbound.is_null() {
            warnings.push(WarningView::info(
                "host_owned_key",
                "mesh.tailscale.inbound",
                "the host sets this; the profile's value is ignored",
            ));
        }
        for account in &profile.mesh.tailnets {
            if !account.inbound.is_null() {
                warnings.push(WarningView::info(
                    "host_owned_key",
                    format!("mesh.tailnets.{}.inbound", account.id),
                    "the host sets this; the profile's value is ignored",
                ));
            }
        }
        warnings
    }
}

/// Refuses a table that lists a port this core's own listeners hold: peers would reach the
/// core itself, as a client on loopback. Every commit asks it of what it puts in force: an
/// apply of its candidate, a patch of `applied` with the settings it patched into `general`,
/// and both of the controller address that stands once they commit.
pub(super) fn refuse_own_ports(
    applied: &Applied,
    general: &General,
    controller: &str,
) -> Result<(), Failure> {
    if applied.peer_ports.is_empty() || applied.mesh.is_empty() {
        return Ok(());
    }
    let mut held = held_ports(&listen_spec(general), &applied.inbounds.listeners);
    let named = |label: &str, address: &str, udp: bool| {
        let port = address.rsplit_once(':')?.1.parse::<u16>().ok()?;
        (port != 0).then(|| HeldPort {
            label: label.to_owned(),
            port,
            tcp: true,
            udp,
        })
    };
    held.extend(named("dns.listen", &applied.dns_listen, true));
    held.extend(named("external-controller", controller, false));
    for (id, listed) in &applied.peer_ports {
        if listed.is_empty() {
            continue;
        }
        for holder in &held {
            let protocol = if holder.tcp && listed.tcp.contains(&holder.port) {
                "tcp"
            } else if holder.udp && listed.udp.contains(&holder.port) {
                "udp"
            } else {
                continue;
            };
            let prefix = if id == DEFAULT_TAILSCALE_ID {
                "tailscale".to_string()
            } else {
                format!("tailscale ({id})")
            };
            return Err(Failure::config_kept(ConfigError::new(format!(
                "{prefix} inbound {protocol} port {} is where this core's {} listens",
                holder.port, holder.label
            ))));
        }
    }
    Ok(())
}
