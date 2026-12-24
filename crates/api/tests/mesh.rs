use std::sync::Arc;

use concord_api::{Control, ControlOptions, ControlService, EventBus};
use concord_engine::{Engine, EngineConfig};
use concord_platform::NativePlatform;
use concord_proto::ErrorData;
use concord_proto::types::*;
use serde_json::json;

const TAILSCALE: MeshParams = MeshParams {
    network: MeshNetwork::Tailscale,
    id: None,
};

fn watching() -> MeshWatchParams {
    MeshWatchParams {
        network: MeshNetwork::Tailscale,
        id: None,
        watch: WatchOptions::default(),
    }
}

#[tokio::test]
async fn an_unconfigured_core_reports_stopped_for_status_and_watch_and_rejects_controls() {
    let bus = EventBus::new();
    let engine = Engine::new(EngineConfig {
        sink: bus.clone(),
        host: concord_engine::HostProfile::native(),
        platform: Arc::new(NativePlatform::new()),
    });
    let control = Control::new(engine, bus, ControlOptions::default());

    let status = control.mesh_status(TAILSCALE).await.unwrap();
    assert_eq!(status.network, MeshNetwork::Tailscale);
    assert_eq!(status.state, MeshState::Stopped);

    let sub = control.mesh_watch(watching()).await.unwrap();
    assert_eq!(sub.snapshot.unwrap().state, MeshState::Stopped);

    let set_err = control
        .mesh_set_exit_node(MeshExitNodeParams {
            network: MeshNetwork::Tailscale,
            id: None,
            exit_node: "router".into(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(&set_err.data, ErrorData::Unsupported { capability: Some(capability), .. } if capability == "exit_node_live"),
        "a host sets the exit node with an apply: {set_err:?}"
    );
    let logout_err = control.mesh_logout(TAILSCALE).await.unwrap_err();
    assert!(
        matches!(&logout_err.data, ErrorData::Unavailable { target } if target.as_deref() == Some("mesh.tailscale"))
    );
    let ping_err = control
        .mesh_ping(MeshPingParams {
            network: MeshNetwork::Tailscale,
            id: None,
            addr: "100.64.0.2".into(),
            timeout_ms: 1000,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(&ping_err.data, ErrorData::Unavailable { target } if target.as_deref() == Some("100.64.0.2"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preview_and_apply_switch_from_legacy_tailscale_to_two_tailnets() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.yaml");
    std::fs::write(&source, "mode: rule\nrules:\n  - MATCH,DIRECT\n").unwrap();
    let bus = EventBus::new();
    let engine = Engine::new(EngineConfig {
        sink: bus.clone(),
        host: concord_engine::HostProfile::native(),
        platform: Arc::new(NativePlatform::new()),
    });
    let control = Control::new(engine, bus, ControlOptions::default());
    control
        .core_init(CoreInitParams {
            home: dir.path().to_str().unwrap().to_string(),
            sdk_int: None,
        })
        .await
        .unwrap();

    let single = json!({
        "source": {"path": "source.yaml"},
        "patch": [
            {"op": "replace", "path": "/mesh", "value": {"tailscale": {
                "enable": true,
                "hostname": "default-node",
            }}},
        ],
    });
    control
        .config_apply(ConfigApplyParams {
            source: ApplySource::Compose {
                compose: single,
                setup: ApplySetup::default(),
            },
        })
        .await
        .unwrap();
    let first = control.mesh_list(TAILSCALE).await.unwrap();
    assert_eq!(first.accounts.len(), 1);
    assert_eq!(first.accounts[0].id, "default");
    assert_eq!(first.accounts[0].outbound, "TAILSCALE");
    assert!(dir.path().join("tailscale").is_dir());

    let dual = json!({
        "source": {"path": "source.yaml"},
        "patch": [
            {"op": "replace", "path": "/mesh", "value": {"tailnets": [
                {
                    "id": "default",
                    "outbound": "TAILSCALE",
                    "enable": true,
                    "hostname": "default-node",
                    "state-dir": "tailscale",
                },
                {
                    "id": "work",
                    "outbound": "TAILSCALE-WORK",
                    "enable": true,
                    "hostname": "work-node",
                    "state-dir": "tailscale/work",
                },
            ]}},
            {"op": "prepend", "path": "/rules", "value": [
                {"rule": "DOMAIN,work.example", "outbound": ["TAILSCALE-WORK"], "otherwise": "REJECT"},
            ]},
        ],
    });
    let preview = control
        .profile_preview(ProfilePreviewParams {
            compose: dual.clone(),
            sections: vec!["general".into()],
            document: true,
        })
        .await
        .unwrap();
    assert!(
        preview.report.unresolved.is_empty(),
        "{:?}",
        preview.report.unresolved
    );
    assert_eq!(preview.rules, 2);
    let rendered = preview.document.as_deref().unwrap();
    assert!(rendered.contains("TAILSCALE-WORK"), "{rendered}");
    assert!(rendered.contains("tailscale/work"), "{rendered}");

    let applied = control
        .config_apply(ConfigApplyParams {
            source: ApplySource::Compose {
                compose: dual,
                setup: ApplySetup::default(),
            },
        })
        .await
        .unwrap();
    assert!(
        applied
            .warnings
            .iter()
            .all(|warning| warning.code.as_deref() != Some("unknown_key")),
        "{:?}",
        applied.warnings
    );
    assert!(dir.path().join("tailscale").is_dir());
    assert!(dir.path().join("tailscale").join("work").is_dir());

    let listed = control.mesh_list(TAILSCALE).await.unwrap();
    assert_eq!(listed.accounts.len(), 2);
    assert_eq!(listed.accounts[0].id, "default");
    assert_eq!(listed.accounts[0].outbound, "TAILSCALE");
    assert_eq!(listed.accounts[1].id, "work");
    assert_eq!(listed.accounts[1].outbound, "TAILSCALE-WORK");

    for (id, outbound) in [("default", "TAILSCALE"), ("work", "TAILSCALE-WORK")] {
        let status = control
            .mesh_status(MeshParams {
                network: MeshNetwork::Tailscale,
                id: Some(id.into()),
            })
            .await
            .unwrap();
        assert_eq!(status.id, id);
        assert_eq!(status.outbound, outbound);
        let sub = control
            .mesh_watch(MeshWatchParams {
                network: MeshNetwork::Tailscale,
                id: Some(id.into()),
                watch: WatchOptions::default(),
            })
            .await
            .unwrap();
        let snap = sub.snapshot.unwrap();
        assert_eq!(snap.id, id);
        assert_eq!(snap.outbound, outbound);
    }

    control.shutdown().await;
}
