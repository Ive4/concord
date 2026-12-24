use std::path::PathBuf;
use std::sync::Arc;

use concord_common::mesh::{DEFAULT_TAILSCALE_ID, MeshClaims, StateFile, TAILSCALE};
use concord_common::{DialEnv, NodeDialer, Outbound, SockOpts};
use concord_config::general::General;
use concord_config::mesh::{TailscaleAccount, TailscaleMesh};
use concord_config::{ConfigError, Profile};
use concord_dns::Resolver;
use concord_group::EnvFactory;
use concord_mesh::{AccountStageInput, SUFFIXES_FILE, StagedToken, TailscaleSpec};
use concord_platform::HomeDir;
use concord_tls::TrustStore;

use super::{ApplyError, Globals, Shared, sock_opts};
use crate::mesh_state::HomeFile;

pub(super) struct StagedMesh {
    tokens: Vec<StagedToken>,
    pub(super) outbounds: Vec<Arc<dyn Outbound>>,
}

pub(super) type StagedClaims = (Option<StagedMesh>, Option<Arc<dyn MeshClaims>>);

fn account_key(account: &TailscaleAccount, field: &str) -> String {
    if account.id == DEFAULT_TAILSCALE_ID {
        format!("mesh.tailscale.{field}")
    } else {
        format!("mesh.tailnets.{}.{field}", account.id)
    }
}

fn default_state_dir(account: &TailscaleAccount) -> String {
    if account.id == DEFAULT_TAILSCALE_ID {
        "tailscale".to_string()
    } else {
        format!("tailscale/{}", account.id)
    }
}

/// Validates and stages all enabled tailnet accounts without disturbing active claims.
/// Tests using `Engine::with_mesh` may stand in when no accounts are configured and a
/// `TAILSCALE` policy is present.
pub(super) async fn stage_mesh(
    shared: &Shared,
    home: &Arc<HomeDir>,
    profile: &Profile,
    trust: &TrustStore,
) -> Result<StagedClaims, ApplyError> {
    let accounts = profile.mesh.accounts();
    if !accounts.is_empty() {
        let custom_root_cas: Vec<Vec<u8>> =
            trust.custom().iter().map(|c| c.as_ref().to_vec()).collect();
        let mut dirs: Vec<PathBuf> = Vec::with_capacity(accounts.len());
        let mut files: Vec<Option<Arc<dyn StateFile>>> = Vec::with_capacity(accounts.len());
        for account in &accounts {
            let dir = if account.mesh.state_dir.is_empty() {
                default_state_dir(account)
            } else {
                account.mesh.state_dir.clone()
            };
            let state_dir = home.confine_profile_subdir(&dir).map_err(|err| {
                ApplyError::Config(ConfigError::new(format!(
                    "{}: {err}",
                    account_key(account, "state-dir")
                )))
            })?;
            let remembered = (!account.mesh.ephemeral).then(|| {
                let path = state_dir.join(SUFFIXES_FILE);
                Arc::new(HomeFile::new(home.clone(), path)) as Arc<dyn StateFile>
            });
            dirs.push(state_dir);
            files.push(remembered);
        }
        let inputs: Vec<AccountStageInput<'_>> = accounts
            .iter()
            .zip(dirs.iter())
            .zip(files.iter())
            .map(|((account, dir), file)| AccountStageInput {
                id: account.id.clone(),
                outbound: account.outbound.clone(),
                config: &account.mesh,
                state_dir: dir,
                custom_root_cas: &custom_root_cas,
                remembered: file.clone(),
            })
            .collect();
        let staged = shared
            .mesh
            .stage_accounts(&inputs)
            .await
            .map_err(|err| ApplyError::Config(ConfigError::new(format!("mesh: {err}"))))?;
        return Ok((
            Some(StagedMesh {
                tokens: staged.tokens,
                outbounds: staged.outbounds,
            }),
            staged.claims,
        ));
    }
    let named = |name: &String| name == TAILSCALE;
    let carried = profile.proxies.iter().map(|proxy| &proxy.name).any(named)
        || profile.groups.iter().map(|group| &group.name).any(named);
    Ok((None, shared.test_mesh.clone().filter(|_| carried)))
}

pub(super) fn mesh_sock_opts(general: &General, ts: &TailscaleMesh) -> SockOpts {
    let mut opts = sock_opts(general);
    if !ts.interface_name.is_empty() {
        opts.interface = Some(Arc::from(ts.interface_name.as_str()));
    }
    if ts.routing_mark != 0 {
        opts.routing_mark = Some(ts.routing_mark);
    }
    opts
}

pub(super) fn tailscale_specs(
    shared: &Shared,
    home: &Arc<HomeDir>,
    profile: &Profile,
    staged: Option<StagedMesh>,
    dns: &Arc<Resolver>,
    nodes: Arc<dyn NodeDialer>,
) -> Result<Vec<TailscaleSpec>, ApplyError> {
    let Some(staged) = staged else {
        return Ok(Vec::new());
    };
    let accounts = profile.mesh.accounts();
    let mut specs = Vec::with_capacity(staged.tokens.len());
    for token in staged.tokens {
        let Some(account) = accounts.iter().find(|account| account.id == token.id()) else {
            continue;
        };
        home.create_dir_all(token.state_dir()).map_err(|err| {
            ApplyError::Config(ConfigError::new(format!(
                "{}: {err}",
                account_key(account, "state-dir")
            )))
        })?;
        let opts = mesh_sock_opts(&profile.general, &account.mesh);
        let env = DialEnv {
            sockets: shared.sockets.clone(),
            resolver: dns.outside_mesh(),
            nodes: nodes.clone(),
            events: shared.events.clone(),
            sock_opts: opts.clone(),
            tcp_concurrent: profile.general.tcp_concurrent,
            ipv6: profile.general.ipv6,
            mesh: None,
        };
        specs.push(token.into_spec(env, opts));
    }
    Ok(specs)
}

pub(super) fn dial_env(
    shared: &Shared,
    globals: &Globals,
    profile: &Profile,
    dns: &Arc<Resolver>,
    opts: &SockOpts,
) -> EnvFactory {
    let sockets = shared.sockets.clone();
    let resolver = dns.for_dial(Some(shared.tunnel.live_dns()));
    let events = shared.events.clone();
    let opts = opts.clone();
    let mesh = globals.mesh.clone();
    let (tcp_concurrent, ipv6) = (profile.general.tcp_concurrent, profile.general.ipv6);
    Arc::new(move |nodes: Arc<dyn NodeDialer>| DialEnv {
        sockets: sockets.clone(),
        resolver: resolver.clone(),
        nodes,
        events: events.clone(),
        sock_opts: opts.clone(),
        tcp_concurrent,
        ipv6,
        mesh: mesh.clone(),
    })
}
