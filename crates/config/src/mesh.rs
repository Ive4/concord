//! `mesh`: the networks this device joins. Their traffic and names are theirs before any mode
//! or rule is asked, so a network is not a proxy and has no place among `proxies`.

use std::collections::{BTreeMap, HashSet};

use concord_common::mesh::{DEFAULT_TAILSCALE_ID, InboundPorts, PEERAPI_PORT, TAILSCALE};
use serde_json::Value;

use crate::Map;
use crate::error::{ConfigError, Result};
use crate::lenient::Fields;

const RESERVED_OUTBOUNDS: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "COMPATIBLE",
    "GLOBAL",
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TailscaleAccount {
    pub id: String,
    pub outbound: String,
    pub enable: bool,
    pub mesh: TailscaleMesh,
    pub inbound: Value,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeshConfig {
    pub tailscale: Option<TailscaleMesh>,
    /// `tailscale.inbound` as written. Only a core that owns its profile reads it, so nothing
    /// in it is refused before [`MeshConfig::inbound_ports`].
    pub inbound: Value,
    pub tailnets: Vec<TailscaleAccount>,
}

/// mihomo's tailscale node keys, less the ones only a proxy has (`name`, `udp`, `ip-version`).
/// `state_dir` is as written; the engine resolves it against the home directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailscaleMesh {
    pub hostname: String,
    pub auth_key: String,
    pub control_url: String,
    pub state_dir: String,
    pub ephemeral: bool,
    pub accept_routes: bool,
    pub auto_claim_ip: bool,
    pub exit_node: String,
    pub exit_node_allow_lan_access: bool,
    pub dialer_proxy: String,
    pub interface_name: String,
    pub routing_mark: u32,
}

impl Default for TailscaleMesh {
    fn default() -> Self {
        Self {
            hostname: String::new(),
            auth_key: String::new(),
            control_url: String::new(),
            state_dir: String::new(),
            ephemeral: false,
            accept_routes: false,
            auto_claim_ip: true,
            exit_node: String::new(),
            exit_node_allow_lan_access: false,
            dialer_proxy: String::new(),
            interface_name: String::new(),
            routing_mark: 0,
        }
    }
}

fn valid_account_id(id: &str) -> bool {
    let mut bytes = id.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && id.len() <= 64
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn read_account_id(f: &mut Fields<'_>, at: &str) -> Result<String> {
    let id = f.string("id")?.trim().to_string();
    if id.is_empty() || !valid_account_id(&id) {
        return Err(ConfigError::new(format!(
            "'{at}.id' must match ^[A-Za-z0-9][A-Za-z0-9_-]{{0,63}}$, got {id:?}"
        )));
    }
    Ok(id)
}

fn read_account_outbound(f: &mut Fields<'_>, at: &str, id: &str) -> Result<String> {
    let written = f.string("outbound")?.trim().to_string();
    let outbound = if written.is_empty() {
        format!("TAILSCALE-{}", id.to_ascii_uppercase())
    } else {
        written
    };
    if RESERVED_OUTBOUNDS.contains(&outbound.as_str()) {
        return Err(ConfigError::new(format!(
            "'{at}.outbound' cannot be reserved built-in {outbound:?}"
        )));
    }
    Ok(outbound)
}

fn tailnet_items(map: &Map) -> Result<&[Value]> {
    match map.get("tailnets") {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(items)) => Ok(items),
        Some(_) => Err(ConfigError::new("'mesh.tailnets' must be a list")),
    }
}

impl MeshConfig {
    pub fn read(map: &Map) -> Result<MeshConfig> {
        let joins = Self::legacy_joins(map)?;
        let mut f = Fields::new(map, "mesh", false);
        let tailscale = match f.sub("tailscale")? {
            Some(mut fields) => {
                let mesh = TailscaleMesh::read(&mut fields, "mesh.tailscale")?;
                joins.then_some(mesh)
            }
            None => None,
        };
        let inbound = map
            .get("tailscale")
            .and_then(|tailscale| tailscale.get("inbound"))
            .cloned()
            .unwrap_or_default();
        let mut tailnets = Vec::new();
        for (index, item) in tailnet_items(map)?.iter().enumerate() {
            let at = format!("mesh.tailnets[{index}]");
            let obj = item
                .as_object()
                .ok_or_else(|| ConfigError::new(format!("'{at}' must be a map")))?;
            let mut fields = Fields::new(obj, &at, false);
            let id = read_account_id(&mut fields, &at)?;
            let enable = fields.boolean("enable")?;
            let outbound = read_account_outbound(&mut fields, &at, &id)?;
            let mesh = TailscaleMesh::read(&mut fields, &at)?;
            let inbound = obj.get("inbound").cloned().unwrap_or_default();
            tailnets.push(TailscaleAccount {
                id,
                outbound,
                enable,
                mesh,
                inbound,
            });
        }
        let cfg = MeshConfig {
            tailscale,
            inbound,
            tailnets,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        let mut seen_ids = HashSet::new();
        if self.tailscale.is_some() {
            seen_ids.insert(DEFAULT_TAILSCALE_ID);
        }
        for account in &self.tailnets {
            if !seen_ids.insert(account.id.as_str()) {
                return Err(ConfigError::new(format!(
                    "'mesh.tailnets': duplicate account id {:?}",
                    account.id
                )));
            }
        }
        let enabled = self.accounts();
        let mut seen_outbounds = HashSet::new();
        for account in &enabled {
            if !seen_outbounds.insert(account.outbound.as_str()) {
                return Err(ConfigError::new(format!(
                    "mesh: duplicate outbound name {:?} for account {:?}",
                    account.outbound, account.id
                )));
            }
        }
        for account in &enabled {
            let dialer = account.mesh.dialer_proxy.as_str();
            if !dialer.is_empty() && seen_outbounds.contains(dialer) {
                if account.id == DEFAULT_TAILSCALE_ID && dialer == TAILSCALE {
                    return Err(ConfigError::new(
                        "'mesh.tailscale.dialer-proxy' cannot be TAILSCALE: the tailnet cannot carry itself",
                    ));
                }
                let at = if account.id == DEFAULT_TAILSCALE_ID {
                    "mesh.tailscale".to_string()
                } else {
                    format!("mesh.tailnets.{}", account.id)
                };
                return Err(ConfigError::new(format!(
                    "'{at}.dialer-proxy' cannot be mesh outbound {dialer:?}"
                )));
            }
        }
        Ok(())
    }

    pub fn accounts(&self) -> Vec<TailscaleAccount> {
        let mut out = Vec::new();
        if let Some(ts) = &self.tailscale {
            out.push(TailscaleAccount {
                id: DEFAULT_TAILSCALE_ID.to_string(),
                outbound: TAILSCALE.to_string(),
                enable: true,
                mesh: ts.clone(),
                inbound: self.inbound.clone(),
            });
        }
        out.extend(self.tailnets.iter().filter(|a| a.enable).cloned());
        out
    }

    pub(crate) fn enabled_outbounds(&self) -> Vec<&str> {
        let mut out = Vec::new();
        if self.tailscale.is_some() {
            out.push(TAILSCALE);
        }
        out.extend(
            self.tailnets
                .iter()
                .filter(|a| a.enable)
                .map(|a| a.outbound.as_str()),
        );
        out
    }

    fn legacy_joins(map: &Map) -> Result<bool> {
        match Fields::new(map, "mesh", false).sub("tailscale")? {
            Some(mut fields) => fields.boolean("enable"),
            None => Ok(false),
        }
    }

    pub(crate) fn outbound_names(map: &Map) -> Result<Vec<String>> {
        let mut out = Vec::new();
        if Self::legacy_joins(map)? {
            out.push(TAILSCALE.to_string());
        }
        for (index, item) in tailnet_items(map)?.iter().enumerate() {
            let at = format!("mesh.tailnets[{index}]");
            let obj = item
                .as_object()
                .ok_or_else(|| ConfigError::new(format!("'{at}' must be a map")))?;
            let mut fields = Fields::new(obj, &at, false);
            if !fields.boolean("enable")? {
                continue;
            }
            let id = read_account_id(&mut fields, &at)?;
            let outbound = read_account_outbound(&mut fields, &at, &id)?;
            out.push(outbound);
        }
        Ok(out)
    }

    /// Whether `mesh` joins any tailnet, from `enable` alone, so that a field a patch has yet to
    /// resolve leaves the answer as written.
    pub fn joins(map: &Map) -> Result<bool> {
        Ok(!Self::outbound_names(map)?.is_empty())
    }

    pub fn has_written_inbounds(&self) -> bool {
        !self.inbound.is_null() || self.tailnets.iter().any(|a| !a.inbound.is_null())
    }

    pub fn inbound_ports(&self) -> Result<InboundPorts> {
        parse_inbound_value("mesh.tailscale.inbound", &self.inbound)
    }

    pub fn inbound_ports_by_account(&self) -> Result<BTreeMap<String, InboundPorts>> {
        let mut out = BTreeMap::new();
        if self.tailscale.is_some() {
            let ports = parse_inbound_value("mesh.tailscale.inbound", &self.inbound)?;
            if !ports.is_empty() {
                out.insert(DEFAULT_TAILSCALE_ID.to_string(), ports);
            }
        }
        for account in self.tailnets.iter().filter(|a| a.enable) {
            let at = format!("mesh.tailnets.{}.inbound", account.id);
            let ports = parse_inbound_value(&at, &account.inbound)?;
            if !ports.is_empty() {
                out.insert(account.id.clone(), ports);
            }
        }
        Ok(out)
    }
}

fn parse_inbound_value(at: &str, value: &Value) -> Result<InboundPorts> {
    let table = match value {
        Value::Null => return Ok(InboundPorts::default()),
        Value::Object(table) => table,
        _ => {
            return Err(ConfigError::new(format!(
                "'{at}' must be a map of 'tcp' and 'udp' port lists"
            )));
        }
    };
    if let Some(key) = table
        .keys()
        .find(|key| !matches!(key.as_str(), "tcp" | "udp"))
    {
        return Err(ConfigError::new(format!(
            "'{at}' takes 'tcp' and 'udp', not {key:?}"
        )));
    }
    let list = |key: &str| -> Result<Vec<i64>> {
        let written = match table.get(key) {
            None | Some(Value::Null) => return Ok(Vec::new()),
            Some(Value::Array(ports)) => ports,
            Some(_) => {
                return Err(ConfigError::new(format!(
                    "'{at}.{key}' must be a list of ports"
                )));
            }
        };
        let port = |value: &Value| {
            value
                .as_i64()
                .ok_or_else(|| ConfigError::new(format!("'{at}.{key}': {value} is not a port")))
        };
        written.iter().map(port).collect()
    };
    inbound_table(at, &list("tcp")?, &list("udp")?)
}

/// Checks a port table as a profile or a host wrote it, naming it `at` in what it refuses.
pub fn inbound_table(at: &str, tcp: &[i64], udp: &[i64]) -> Result<InboundPorts> {
    let read = |key: &str, ports: &[i64]| {
        let mut read = std::collections::BTreeSet::new();
        for &written in ports {
            let port = u16::try_from(written).ok().filter(|port| *port != 0);
            let Some(port) = port else {
                return Err(ConfigError::new(format!(
                    "'{at}.{key}': {written} is not a port from 1 to 65535"
                )));
            };
            if !read.insert(port) {
                return Err(ConfigError::new(format!(
                    "'{at}.{key}' lists port {port} twice"
                )));
            }
        }
        Ok(read)
    };
    let ports = InboundPorts {
        tcp: read("tcp", tcp)?,
        udp: read("udp", udp)?,
    };
    if ports.tcp.contains(&PEERAPI_PORT) {
        return Err(ConfigError::new(format!(
            "'{at}.tcp': port {PEERAPI_PORT} is the node's own PeerAPI"
        )));
    }
    Ok(ports)
}

/// Whether `url` is an http or https URL whose authority is a host and, at most, a port.
fn names_a_server(url: &str) -> bool {
    let Ok(uri) = url.parse::<http::Uri>() else {
        return false;
    };
    let (Some(scheme), Some(authority), Some(host)) =
        (uri.scheme_str(), uri.authority(), uri.host())
    else {
        return false;
    };
    let port = authority.as_str().strip_prefix(host);
    let bracketed = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'));
    let host_ok = match bracketed {
        Some(inner) => inner.parse::<std::net::Ipv6Addr>().is_ok(),
        None => !host.is_empty() && !host.contains(['[', ']']),
    };
    matches!(scheme, "http" | "https")
        && host_ok
        && port.is_some_and(|port| port.is_empty() || uri.port_u16().is_some())
}

impl TailscaleMesh {
    fn read(f: &mut Fields<'_>, at: &str) -> Result<TailscaleMesh> {
        let mesh = TailscaleMesh {
            hostname: f.string("hostname")?,
            auth_key: f.string("auth-key")?,
            control_url: f.string("control-url")?,
            state_dir: f.string("state-dir")?,
            ephemeral: f.boolean("ephemeral")?,
            accept_routes: f.boolean("accept-routes")?,
            auto_claim_ip: f.opt_bool("auto-claim-ip")?.unwrap_or(true),
            exit_node: f.string("exit-node")?.trim().to_string(),
            exit_node_allow_lan_access: f.boolean("exit-node-allow-lan-access")?,
            dialer_proxy: f.string("dialer-proxy")?,
            interface_name: f.string("interface-name")?,
            routing_mark: f.mark("routing-mark")?,
        };
        let url = mesh.control_url.as_str();
        if !url.is_empty() && !names_a_server(url) {
            if url
                .split_once("://")
                .is_none_or(|(scheme, _)| scheme.is_empty())
            {
                return Err(ConfigError::new(format!(
                    "'{at}.control-url' is missing the http:// or https:// prefix"
                )));
            }
            return Err(ConfigError::new(format!(
                "'{at}.control-url' must be an http or https URL, got {url:?}"
            )));
        }
        Ok(mesh)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn read(value: serde_json::Value) -> Result<MeshConfig> {
        MeshConfig::read(value.as_object().unwrap())
    }

    #[test]
    fn tailscale_joins_only_when_enable_is_true() {
        for disabled in [
            json!({}),
            json!({"tailscale": {}}),
            json!({"tailscale": null}),
            json!({"tailscale": {"hostname": "laptop", "state-dir": "ts"}}),
            json!({"tailscale": {"enable": false, "hostname": "laptop", "state-dir": "ts"}}),
        ] {
            assert_eq!(
                read(disabled.clone()).unwrap().tailscale,
                None,
                "{disabled}"
            );
        }
        let mesh = read(json!({"tailscale": {"enable": true}}))
            .unwrap()
            .tailscale
            .unwrap();
        assert_eq!(mesh, TailscaleMesh::default());
        assert!(!mesh.accept_routes && !mesh.ephemeral);
    }

    fn inbound(table: serde_json::Value) -> Result<InboundPorts> {
        read(json!({"tailscale": {"enable": true, "inbound": table}}))
            .unwrap()
            .inbound_ports()
    }

    #[test]
    fn a_profile_without_a_port_table_opens_nothing() {
        for value in [
            json!({}),
            json!({"tailscale": {"enable": true}}),
            json!({"tailscale": {"enable": true, "inbound": null}}),
            json!({"tailscale": {"enable": true, "inbound": {}}}),
            json!({"tailscale": {"enable": true, "inbound": {"tcp": [], "udp": null}}}),
        ] {
            let ports = read(value.clone()).unwrap().inbound_ports().unwrap();
            assert!(ports.is_empty(), "{value}");
        }
    }

    #[test]
    fn tcp_and_udp_ports_are_listed_separately() {
        let ports = inbound(json!({"tcp": [22, 3389], "udp": [3389, 65535, 1]})).unwrap();
        assert_eq!(ports.tcp.into_iter().collect::<Vec<_>>(), [22, 3389]);
        assert_eq!(ports.udp.into_iter().collect::<Vec<_>>(), [1, 3389, 65535]);
    }

    #[test]
    fn a_port_table_that_is_wrong_anywhere_is_refused_whole() {
        for bad in [
            json!([22]),
            json!({"tcp": 22}),
            json!({"tcp": ["22"]}),
            json!({"tcp": [22.5]}),
            json!({"tcp": [0]}),
            json!({"tcp": [65536]}),
            json!({"udp": [-1]}),
            json!({"tcp": [22, 22]}),
            json!({"tcp": [22, 1]}),
            json!({"tcp": [22], "sctp": [9]}),
        ] {
            assert!(inbound(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_wrong_port_table_does_not_stop_the_section_from_being_read() {
        let mesh = read(json!({"tailscale": {"enable": true, "inbound": {"tcp": "no"}}}));
        assert!(mesh.unwrap().tailscale.is_some());
    }

    #[test]
    fn the_keys_are_read_as_written() {
        let mesh = read(json!({"tailscale": {
            "enable": true,
            "hostname": "laptop", "auth-key": "tskey-auth-k", "control-url": "https://hs.test",
            "state-dir": "ts", "ephemeral": true, "accept-routes": true,
            "exit-node": " auto:any ", "exit-node-allow-lan-access": true,
            "dialer-proxy": "hop", "interface-name": "en0", "routing-mark": 7,
        }}))
        .unwrap()
        .tailscale
        .unwrap();
        assert_eq!(
            (
                mesh.hostname.as_str(),
                mesh.auth_key.as_str(),
                mesh.control_url.as_str()
            ),
            ("laptop", "tskey-auth-k", "https://hs.test")
        );
        assert_eq!(
            (mesh.state_dir.as_str(), mesh.exit_node.as_str()),
            ("ts", "auto:any")
        );
        assert!(mesh.ephemeral && mesh.accept_routes && mesh.exit_node_allow_lan_access);
        assert_eq!(
            (
                mesh.dialer_proxy.as_str(),
                mesh.interface_name.as_str(),
                mesh.routing_mark
            ),
            ("hop", "en0", 7)
        );
    }

    #[test]
    fn a_wrong_type_or_value_refuses_the_profile() {
        for bad in [
            json!({"tailscale": []}),
            json!({"tailscale": {"enable": "maybe"}}),
            json!({"tailscale": {"accept-routes": "maybe"}}),
            json!({"tailscale": {"enable": false, "hostname": {"a": 1}}}),
            json!({"tailscale": {"control-url": "hs.test"}}),
            json!({"tailscale": {"enable": true, "dialer-proxy": "TAILSCALE"}}),
        ] {
            assert!(read(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_control_url_without_a_scheme_names_the_missing_prefix() {
        for url in [
            "://hs.test/token",
            "hs.test",
            "alice:secret@hs.test/token?key=value",
        ] {
            let err = read(json!({"tailscale": {"control-url": url}})).unwrap_err();
            assert_eq!(
                err.to_string(),
                "'mesh.tailscale.control-url' is missing the http:// or https:// prefix"
            );
        }
    }

    #[test]
    fn a_rejected_control_url_is_quoted_in_full() {
        let url = "https://alice:secret@[fd7a::1]:8443/private?key=value#fragment";
        let err = read(json!({"tailscale": {"control-url": url}})).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("'mesh.tailscale.control-url' must be an http or https URL, got {url:?}")
        );
    }

    #[test]
    fn a_control_url_has_to_name_a_server() {
        let with = |url: &str| read(json!({"tailscale": {"control-url": url}}));
        for bad in [
            "https://",
            "https:///path",
            "https://:8443",
            "https://hs.test:port",
            "https://hs.test:70000",
            "https://hs .test",
            "ftp://hs.test",
            "HS.test",
            "https://[::1",
            "https://[::1]x",
            "https://[hs.test]",
            "https://hs.test:",
            "https://user@hs.test",
        ] {
            assert!(with(bad).is_err(), "{bad}");
        }
        for good in [
            "https://hs.test",
            "http://127.0.0.1:8080",
            "https://[fd7a::1]:8443/base",
            "https://[fd7a::1]",
            "https://hs.test/path?x=1",
        ] {
            assert!(with(good).is_ok(), "{good}");
        }
    }

    #[test]
    fn tailnets_parse_defaults_and_validate_multi_account_rules() {
        let cfg = read(json!({
            "tailscale": {"enable": true},
            "tailnets": [
                {"id": "work", "enable": true, "auto-claim-ip": false, "inbound": {"tcp": [22]}},
                {"id": "home", "enable": false, "outbound": "HOME-TS"},
                {"id": "lab", "enable": true, "outbound": "LAB-NET", "auto-claim-ip": null}
            ]
        }))
        .unwrap();
        assert!(cfg.has_written_inbounds());
        let accounts = cfg.accounts();
        assert_eq!(accounts.len(), 3);
        assert_eq!(
            (
                accounts[0].id.as_str(),
                accounts[0].outbound.as_str(),
                accounts[0].mesh.auto_claim_ip
            ),
            ("default", "TAILSCALE", true)
        );
        assert_eq!(
            (
                accounts[1].id.as_str(),
                accounts[1].outbound.as_str(),
                accounts[1].mesh.auto_claim_ip
            ),
            ("work", "TAILSCALE-WORK", false)
        );
        assert_eq!(
            (
                accounts[2].id.as_str(),
                accounts[2].outbound.as_str(),
                accounts[2].mesh.auto_claim_ip
            ),
            ("lab", "LAB-NET", true)
        );
        let ports = cfg.inbound_ports_by_account().unwrap();
        assert_eq!(ports["work"].tcp.iter().copied().collect::<Vec<_>>(), [22]);

        let names = MeshConfig::outbound_names(
            json!({
                "tailscale": {"enable": true},
                "tailnets": [
                    {"id": "work", "enable": true},
                    {"id": "off", "enable": false}
                ]
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        assert_eq!(names, ["TAILSCALE", "TAILSCALE-WORK"]);
        assert!(
            MeshConfig::joins(
                json!({"tailnets": [{"id": "work", "enable": true}]})
                    .as_object()
                    .unwrap()
            )
            .unwrap()
        );

        for bad in [
            json!({"tailnets": [{"id": "bad id", "enable": true}]}),
            json!({"tailnets": [{"id": "work", "enable": true, "outbound": "DIRECT"}]}),
            json!({"tailscale": {"enable": true}, "tailnets": [{"id": "default", "enable": true}]}),
            json!({"tailnets": [{"id": "a", "enable": true}, {"id": "a", "enable": false}]}),
            json!({"tailnets": [{"id": "a", "enable": true, "outbound": "SAME"}, {"id": "b", "enable": true, "outbound": "SAME"}]}),
            json!({"tailnets": [{"id": "a", "enable": true, "dialer-proxy": "TAILSCALE-B"}, {"id": "b", "enable": true}]}),
            json!({"tailscale": {"enable": true, "dialer-proxy": "TAILSCALE-WORK"}, "tailnets": [{"id": "work", "enable": true}]}),
        ] {
            assert!(read(bad.clone()).is_err(), "{bad}");
        }
    }
}
