use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use concord_common::SockOpts;
use concord_common::mesh::{MeshClaims, MeshControl, MeshState, NameClaim};
use concord_config::mesh::TailscaleMesh;

use super::*;
use crate::launch::ManagedNode;
use crate::service::{NodeStarter, ReconcileGoal, ReconcileOutcome};
use crate::slot::{SlotEvent, TailnetSlot};
use crate::tailnet::Tailnet;
use crate::testing::{test_env, test_platform};

fn mesh_cfg(control_url: &str, auto_claim_ip: bool) -> TailscaleMesh {
    TailscaleMesh {
        control_url: control_url.into(),
        ephemeral: true,
        auto_claim_ip,
        ..TailscaleMesh::default()
    }
}

fn stub_starter(starts: Arc<AtomicUsize>) -> NodeStarter {
    Arc::new(move |start, tasks, _cancel| {
        starts.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let (launch, _bridge) = crate::launch::Launch::spawn_with(start, &tasks, |_bridge| {
                Ok(ManagedNode::Stub {
                    _guard: Box::new(()),
                    sent_packets: None,
                    dns: None,
                })
            })?;
            Ok(launch)
        })
    })
}

#[test]
fn settled_for_waits_only_for_matching_unsettled_account() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        let slot_a = TailnetSlot::new_for_unit(Tailnet::ephemeral());
        slot_a.start_for_unit();
        let _ = slot_a.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"dns":{"forward":["a.ts"]}}"#,
            links: &[],
        });
        let slot_b = TailnetSlot::new_for_unit(Tailnet::ephemeral());
        slot_b.start_for_unit();
        let _ = slot_b.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"b","addrs":["100.64.0.2"]},"dns":{"forward":["b.ts"]}}"#,
            links: &[],
        });
        let _ = slot_b.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Starting","self":{"id":"b","addrs":["100.64.0.2"]}}"#,
            links: &[],
        });
        let claims = MultiScopedClaims::new(vec![
            ActiveAccount {
                id: "a".into(),
                outbound: Arc::from("TAILSCALE-A"),
                auto_claim_ip: true,
                slot: slot_a,
            },
            ActiveAccount {
                id: "b".into(),
                outbound: Arc::from("TAILSCALE-B"),
                auto_claim_ip: true,
                slot: slot_b,
            },
        ]);
        assert_eq!(claims.name("host.a.ts"), NameClaim::Yes);
        assert_eq!(
            claims.outbound_for_name("host.a.ts"),
            Some(Arc::from("TAILSCALE-A"))
        );
        tokio::time::timeout(Duration::from_millis(50), claims.settled_for("host.a.ts"))
            .await
            .expect("settled_for must not block on unrelated unsettled account b");
    });
}

#[tokio::test]
async fn ip_collision_guard_and_auto_claim_ip_false() {
    let slot_a = TailnetSlot::new_for_unit(Tailnet::ephemeral());
    slot_a.start_for_unit();
    let _ = slot_a.apply(SlotEvent::Netmap {
        generation: 1,
        json: r#"{"state":"Running","self":{"id":"s1","addrs":["100.64.1.1"]},"peers":[{"id":"p1","name":"shared","addrs":["100.64.0.5"]}]}"#,
        links: &[],
    });
    let slot_b = TailnetSlot::new_for_unit(Tailnet::ephemeral());
    slot_b.start_for_unit();
    let _ = slot_b.apply(SlotEvent::Netmap {
        generation: 1,
        json: r#"{"state":"Running","self":{"id":"s2","addrs":["100.64.2.1"]},"peers":[{"id":"p2","name":"shared","addrs":["100.64.0.5"]}]}"#,
        links: &[],
    });
    let shared_ip = Ipv4Addr::new(100, 64, 0, 5).into();

    let both_auto = MultiScopedClaims::new(vec![
        ActiveAccount {
            id: "a".into(),
            outbound: Arc::from("TAILSCALE-A"),
            auto_claim_ip: true,
            slot: slot_a.clone(),
        },
        ActiveAccount {
            id: "b".into(),
            outbound: Arc::from("TAILSCALE-B"),
            auto_claim_ip: true,
            slot: slot_b.clone(),
        },
    ]);
    assert_eq!(both_auto.addr(shared_ip), None);
    assert_eq!(both_auto.outbound_for_addr(shared_ip), None);
    assert_eq!(
        both_auto.outbound_names(),
        vec![Arc::from("TAILSCALE-A"), Arc::from("TAILSCALE-B")]
    );
    assert!(both_auto.is_mesh_outbound("TAILSCALE-B"));
    assert!(!both_auto.is_mesh_outbound("DIRECT"));

    let b_disabled = MultiScopedClaims::new(vec![
        ActiveAccount {
            id: "a".into(),
            outbound: Arc::from("TAILSCALE-A"),
            auto_claim_ip: true,
            slot: slot_a,
        },
        ActiveAccount {
            id: "b".into(),
            outbound: Arc::from("TAILSCALE-B"),
            auto_claim_ip: false,
            slot: slot_b,
        },
    ]);
    assert_eq!(b_disabled.addr(shared_ip).as_deref(), Some("shared"));
    assert_eq!(
        b_disabled.outbound_for_addr(shared_ip),
        Some(Arc::from("TAILSCALE-A"))
    );
}

#[tokio::test]
async fn editing_b_keeps_a_alive_and_control_routes_by_id() {
    let tracked = crate::testing::Tracked::new();
    let starts = Arc::new(AtomicUsize::new(0));
    let mesh = Mesh::with_starter(
        test_platform(),
        tracked.tasks.clone(),
        stub_starter(starts.clone()),
    );
    let cfg_a = mesh_cfg("https://a.test", true);
    let cfg_b1 = mesh_cfg("https://b1.test", true);
    let cfg_b2 = mesh_cfg("https://b2.test", true);
    let base = std::env::temp_dir().join(format!("concord-multi-{}", std::process::id()));
    let dir_a = base.join("a");
    let dir_b = base.join("b");

    let stage_pair = |cfg_b: &TailscaleMesh| {
        let mesh = mesh.clone();
        let cfg_a = cfg_a.clone();
        let cfg_b = cfg_b.clone();
        let pa = dir_a.clone();
        let pb = dir_b.clone();
        async move {
            let staged = mesh
                .stage_accounts(&[
                    AccountStageInput {
                        id: "work".into(),
                        outbound: "TAILSCALE-WORK".into(),
                        config: &cfg_a,
                        state_dir: &pa,
                        custom_root_cas: &[],
                        remembered: None,
                    },
                    AccountStageInput {
                        id: "home".into(),
                        outbound: "TAILSCALE-HOME".into(),
                        config: &cfg_b,
                        state_dir: &pb,
                        custom_root_cas: &[],
                        remembered: None,
                    },
                ])
                .await
                .unwrap();
            staged
                .tokens
                .into_iter()
                .map(|t| t.into_spec(test_env(), SockOpts::default()))
                .collect::<Vec<_>>()
        }
    };

    let specs1 = stage_pair(&cfg_b1).await;
    let slot_a = specs1[0].slot().clone();
    let slot_b1 = specs1[1].slot().clone();
    assert_eq!(
        mesh.reconcile(ReconcileGoal::EnsureRunningAll(specs1))
            .await,
        ReconcileOutcome::Applied
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while starts.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let gen_a = slot_a.view().generation;
    let list = mesh.list_statuses().await;
    assert_eq!(list.len(), 2);
    assert_eq!(
        (list[0].id.as_str(), list[0].outbound.as_str()),
        ("work", "TAILSCALE-WORK")
    );
    assert_eq!(
        (list[1].id.as_str(), list[1].outbound.as_str()),
        ("home", "TAILSCALE-HOME")
    );
    assert_eq!(mesh.status_for(Some("home")).await.id, "home");
    assert_eq!(mesh.status_for(None).await.id, "work");
    let err = mesh.logout_for(None).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    let specs2 = stage_pair(&cfg_b2).await;
    assert!(specs2[0].slot().same_slot(&slot_a));
    assert!(!specs2[1].slot().same_slot(&slot_b1));
    assert_eq!(
        mesh.reconcile(ReconcileGoal::EnsureRunningAll(specs2))
            .await,
        ReconcileOutcome::Applied
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while starts.load(Ordering::SeqCst) < 3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(slot_a.view().generation, gen_a);
    assert!(slot_b1.is_retired());

    mesh.halt();
    mesh.drained().await;
    let work = mesh.status_for(Some("work")).await;
    let home = mesh.status_for(Some("home")).await;
    assert_eq!(work.state, MeshState::Stopped, "work={work:?}");
    assert_eq!(home.state, MeshState::Failed, "home={home:?}");
    assert_eq!(home.error, "tailscale mesh halted", "home={home:?}");
}

#[tokio::test]
async fn persistent_nested_dirs_keep_default_alive_across_transitions() {
    let base = std::env::temp_dir().join(format!("concord-nested-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root_dir = base.join("tailscale");
    let work_dir = root_dir.join("work");
    let file_root: Arc<dyn crate::remembered::StateFile> =
        Arc::new(crate::remembered::testing::MemoryFile::default());
    let file_work: Arc<dyn crate::remembered::StateFile> =
        Arc::new(crate::remembered::testing::MemoryFile::default());
    let tracked = crate::testing::Tracked::new();
    let starts = Arc::new(AtomicUsize::new(0));
    let mesh = Mesh::with_starter(
        test_platform(),
        tracked.tasks.clone(),
        stub_starter(starts.clone()),
    );
    let default_legacy = TailscaleMesh {
        control_url: "https://default.test".into(),
        ..TailscaleMesh::default()
    };
    let default_explicit = TailscaleMesh {
        control_url: "https://default.test".into(),
        state_dir: "tailscale".into(),
        ..TailscaleMesh::default()
    };
    let work_cfg = TailscaleMesh {
        control_url: "https://work.test".into(),
        state_dir: "tailscale/work".into(),
        ..TailscaleMesh::default()
    };

    let first = mesh
        .stage_accounts(&[AccountStageInput {
            id: "default".into(),
            outbound: "TAILSCALE".into(),
            config: &default_legacy,
            state_dir: &root_dir,
            custom_root_cas: &[],
            remembered: Some(file_root.clone()),
        }])
        .await
        .unwrap();
    let slot_default = first.tokens[0].slot.clone();
    let specs1: Vec<_> = first
        .tokens
        .into_iter()
        .map(|t| t.into_spec(test_env(), SockOpts::default()))
        .collect();
    assert_eq!(
        mesh.reconcile(ReconcileGoal::EnsureRunningAll(specs1))
            .await,
        ReconcileOutcome::Applied
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while starts.load(Ordering::SeqCst) < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let gen_default = slot_default.view().generation;

    let dual = mesh
        .stage_accounts(&[
            AccountStageInput {
                id: "default".into(),
                outbound: "TAILSCALE".into(),
                config: &default_explicit,
                state_dir: &root_dir,
                custom_root_cas: &[],
                remembered: Some(file_root.clone()),
            },
            AccountStageInput {
                id: "work".into(),
                outbound: "TAILSCALE-WORK".into(),
                config: &work_cfg,
                state_dir: &work_dir,
                custom_root_cas: &[],
                remembered: Some(file_work),
            },
        ])
        .await
        .unwrap();
    assert!(dual.tokens[0].slot.same_slot(&slot_default));
    let slot_work = dual.tokens[1].slot.clone();
    let specs2: Vec<_> = dual
        .tokens
        .into_iter()
        .map(|t| t.into_spec(test_env(), SockOpts::default()))
        .collect();
    assert_eq!(
        mesh.reconcile(ReconcileGoal::EnsureRunningAll(specs2))
            .await,
        ReconcileOutcome::Applied
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while starts.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(slot_default.view().generation, gen_default);

    let back = mesh
        .stage_accounts(&[AccountStageInput {
            id: "default".into(),
            outbound: "TAILSCALE".into(),
            config: &default_legacy,
            state_dir: &root_dir,
            custom_root_cas: &[],
            remembered: Some(file_root),
        }])
        .await
        .unwrap();
    assert!(back.tokens[0].slot.same_slot(&slot_default));
    let specs3: Vec<_> = back
        .tokens
        .into_iter()
        .map(|t| t.into_spec(test_env(), SockOpts::default()))
        .collect();
    assert_eq!(
        mesh.reconcile(ReconcileGoal::EnsureRunningAll(specs3))
            .await,
        ReconcileOutcome::Applied
    );
    assert_eq!(slot_default.view().generation, gen_default);
    assert!(slot_work.is_retired());
    assert_eq!(starts.load(Ordering::SeqCst), 2);

    mesh.halt();
    mesh.drained().await;
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(windows)]
#[test]
fn validate_stage_inputs_rejects_case_insensitive_duplicate_missing_dirs() {
    let base = std::env::temp_dir().join(format!("concord-case-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let upper = base.join("tailscale").join("Work");
    let lower = base.join("tailscale").join("work");
    let cfg = TailscaleMesh::default();
    let err = validate_stage_inputs(&[
        AccountStageInput {
            id: "a".into(),
            outbound: "TAILSCALE-A".into(),
            config: &cfg,
            state_dir: &upper,
            custom_root_cas: &[],
            remembered: None,
        },
        AccountStageInput {
            id: "b".into(),
            outbound: "TAILSCALE-B".into(),
            config: &cfg,
            state_dir: &lower,
            custom_root_cas: &[],
            remembered: None,
        },
    ])
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
}
