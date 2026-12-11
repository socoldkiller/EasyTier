use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use k8s_openapi::api::core::v1::Secret;
use kube::{
    Api, ResourceExt,
    api::{DeleteParams, ListParams, ObjectMeta, Patch, PatchParams},
};
use tokio_util::sync::CancellationToken;

use crate::{
    crd::{
        EasyTierPeer, EasyTierPeerSpec, EasyTierPeerStatus,
        annotations::{FIELD_MANAGER, LABEL_MANAGED_BY, LABEL_MANAGED_BY_VALUE},
    },
    proxy_spec::{
        builder::{parse_state_secret, sanitize_name},
        config::{PeerSnapshot, ProxyStateReport},
    },
};

use super::OperatorContext;

const SYNC_INTERVAL: Duration = Duration::from_secs(15);
const INITIAL_DELAY: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregatedPeer {
    pub resource_name: String,
    pub snapshot: PeerSnapshot,
    pub reporter_pod: String,
    pub updated_at: String,
}

fn cost_rank(cost: &str) -> u8 {
    if cost == "local" {
        0
    } else if cost == "p2p" {
        1
    } else if cost.starts_with("relay") {
        2
    } else {
        3
    }
}

/// Aggregates peer snapshots reported across all managed proxy Pods into a deterministic
/// list of `EasyTierPeer` desired states.
pub fn aggregate_peers(reports: &[ProxyStateReport]) -> Vec<AggregatedPeer> {
    let mut by_peer_id: HashMap<u32, (PeerSnapshot, String, String)> = HashMap::new();

    for report in reports {
        if !report.ready || report.peers.is_empty() {
            continue;
        }
        for snap in &report.peers {
            let replace = match by_peer_id.get(&snap.peer_id) {
                None => true,
                Some((existing, existing_pod, existing_ts)) => {
                    let new_rank = cost_rank(&snap.cost);
                    let old_rank = cost_rank(&existing.cost);
                    (new_rank, existing_ts.as_str(), report.pod_name.as_str())
                        < (old_rank, report.updated_at.as_str(), existing_pod.as_str())
                }
            };
            if replace {
                by_peer_id.insert(
                    snap.peer_id,
                    (
                        snap.clone(),
                        report.pod_name.clone(),
                        report.updated_at.clone(),
                    ),
                );
            }
        }
    }

    // Count base DNS-1123 names to disambiguate duplicate hostnames deterministically.
    let mut name_counts: HashMap<String, usize> = HashMap::new();
    for (snap, _, _) in by_peer_id.values() {
        let base = sanitize_name(&snap.hostname);
        *name_counts.entry(base).or_insert(0) += 1;
    }

    let mut result: Vec<AggregatedPeer> = by_peer_id
        .into_values()
        .map(|(snapshot, reporter_pod, updated_at)| {
            let base = sanitize_name(&snapshot.hostname);
            let resource_name = if name_counts.get(&base).copied().unwrap_or(0) > 1 {
                format!("{base}-{}", snapshot.peer_id)
            } else {
                base
            };
            AggregatedPeer {
                resource_name,
                snapshot,
                reporter_pod,
                updated_at,
            }
        })
        .collect();

    result.sort_by(|a, b| a.resource_name.cmp(&b.resource_name));
    result
}

fn status_changed(existing: Option<&EasyTierPeerStatus>, desired: &EasyTierPeerStatus) -> bool {
    let Some(cur) = existing else {
        return true;
    };
    cur.hostname != desired.hostname
        || cur.virtual_ipv4 != desired.virtual_ipv4
        || cur.fqdn != desired.fqdn
        || cur.cost != desired.cost
        || cur.latency != desired.latency
        || cur.loss != desired.loss
        || cur.tunnel != desired.tunnel
        || cur.nat_type != desired.nat_type
        || cur.version != desired.version
        || cur.proxy_cidrs != desired.proxy_cidrs
        || cur.reporter_pod != desired.reporter_pod
}

/// Runs one reconciliation pass syncing `EasyTierPeer` CRs from managed proxy state Secrets.
pub async fn sync_once(ctx: &OperatorContext) -> anyhow::Result<()> {
    let secrets_api: Api<Secret> = Api::namespaced(ctx.client.clone(), &ctx.operator_namespace);
    let label_selector = format!("{LABEL_MANAGED_BY}={LABEL_MANAGED_BY_VALUE}");
    let secret_list = secrets_api
        .list(&ListParams::default().labels(&label_selector))
        .await?;

    let mut reports = Vec::new();
    for secret in &secret_list.items {
        if secret.name_any().ends_with("-state") {
            reports.extend(parse_state_secret(secret));
        }
    }

    let desired_peers = aggregate_peers(&reports);
    if desired_peers.is_empty() {
        // Do not prune existing EasyTierPeer CRs if no proxy has reported peers yet.
        return Ok(());
    }

    let peers_api: Api<EasyTierPeer> = Api::all(ctx.client.clone());
    let existing_list = peers_api
        .list(&ListParams::default().labels(&label_selector))
        .await?;
    let existing_map: HashMap<String, EasyTierPeer> = existing_list
        .items
        .into_iter()
        .map(|p| (p.name_any(), p))
        .collect();

    let pp = PatchParams::apply(FIELD_MANAGER).force();
    let mut desired_names = HashSet::with_capacity(desired_peers.len());

    for peer in desired_peers {
        desired_names.insert(peer.resource_name.clone());

        let desired_spec = EasyTierPeerSpec {
            peer_id: peer.snapshot.peer_id,
            network_name: peer.snapshot.network_name.clone(),
        };
        let desired_status = EasyTierPeerStatus {
            hostname: peer.snapshot.hostname,
            virtual_ipv4: peer.snapshot.virtual_ipv4,
            fqdn: peer.snapshot.fqdn,
            cost: peer.snapshot.cost,
            latency: peer.snapshot.latency,
            loss: peer.snapshot.loss,
            tunnel: peer.snapshot.tunnel,
            nat_type: peer.snapshot.nat_type,
            version: peer.snapshot.version,
            proxy_cidrs: peer.snapshot.proxy_cidrs,
            reporter_pod: peer.reporter_pod,
            updated_at: peer.updated_at,
        };

        let existing = existing_map.get(&peer.resource_name);
        if existing.is_none_or(|cur| cur.spec != desired_spec) {
            let mut labels = BTreeMap::new();
            labels.insert(
                LABEL_MANAGED_BY.to_owned(),
                LABEL_MANAGED_BY_VALUE.to_owned(),
            );
            if !desired_spec.network_name.is_empty() {
                labels.insert(
                    "easytier.io/network".to_owned(),
                    sanitize_name(&desired_spec.network_name),
                );
            }
            let obj = EasyTierPeer {
                metadata: ObjectMeta {
                    name: Some(peer.resource_name.clone()),
                    labels: Some(labels),
                    ..Default::default()
                },
                spec: desired_spec,
                status: None,
            };
            peers_api
                .patch(&peer.resource_name, &pp, &Patch::Apply(&obj))
                .await?;
        }

        if status_changed(
            existing.and_then(|cur| cur.status.as_ref()),
            &desired_status,
        ) {
            let status_patch = serde_json::json!({ "status": desired_status });
            peers_api
                .patch_status(
                    &peer.resource_name,
                    &PatchParams::apply(FIELD_MANAGER),
                    &Patch::Merge(&status_patch),
                )
                .await?;
        }
    }

    for stale_name in existing_map.keys() {
        if !desired_names.contains(stale_name)
            && let Err(err) = peers_api.delete(stale_name, &DeleteParams::default()).await
        {
            tracing::warn!(?err, peer = %stale_name, "failed to prune stale EasyTierPeer");
        }
    }

    Ok(())
}

/// Runs the periodic `EasyTierPeer` observation sync loop until `cancel` triggers.
pub async fn run(ctx: Arc<OperatorContext>, cancel: CancellationToken) {
    tokio::select! {
        _ = cancel.cancelled() => return,
        _ = tokio::time::sleep(INITIAL_DELAY) => {}
    }

    let mut tick = tokio::time::interval(SYNC_INTERVAL);
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tick.tick() => {
                if let Err(err) = sync_once(&ctx).await {
                    tracing::warn!(?err, "EasyTierPeer sync pass failed");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_peer(peer_id: u32, hostname: &str, cost: &str, latency: &str) -> PeerSnapshot {
        PeerSnapshot {
            peer_id,
            network_name: "zimaos".into(),
            hostname: hostname.into(),
            virtual_ipv4: format!("10.144.144.{}", peer_id % 250 + 1),
            fqdn: format!("{hostname}.zimaos.com"),
            cost: cost.into(),
            latency: latency.into(),
            loss: "0.0%".into(),
            tunnel: "tcp".into(),
            nat_type: "PortRestricted".into(),
            version: "2.6.4".into(),
            proxy_cidrs: vec![],
        }
    }

    #[test]
    fn aggregate_prefers_local_over_p2p_over_relay() {
        let reports = vec![
            ProxyStateReport {
                pod_name: "et-svc-a-0".into(),
                ready: true,
                updated_at: "2026-12-11T10:00:00Z".into(),
                peers: vec![
                    sample_peer(1, "master", "relay(2)", "25.0ms"),
                    sample_peer(2, "windy", "p2p", "1.2ms"),
                ],
                ..Default::default()
            },
            ProxyStateReport {
                pod_name: "et-svc-b-0".into(),
                ready: true,
                updated_at: "2026-12-11T10:00:05Z".into(),
                peers: vec![
                    sample_peer(1, "master", "p2p", "0.6ms"),
                    sample_peer(2, "windy", "local", "-"),
                ],
                ..Default::default()
            },
        ];

        let agg = aggregate_peers(&reports);
        assert_eq!(agg.len(), 2);
        assert_eq!(agg[0].resource_name, "master");
        assert_eq!(agg[0].snapshot.cost, "p2p");
        assert_eq!(agg[0].snapshot.latency, "0.6ms");
        assert_eq!(agg[1].resource_name, "windy");
        assert_eq!(agg[1].snapshot.cost, "local");
    }

    #[test]
    fn aggregate_disambiguates_duplicate_hostnames() {
        let reports = vec![ProxyStateReport {
            pod_name: "et-svc-a-0".into(),
            ready: true,
            updated_at: "2026-12-11T10:00:00Z".into(),
            peers: vec![
                sample_peer(101, "worker", "p2p", "1.0ms"),
                sample_peer(202, "worker", "p2p", "2.0ms"),
            ],
            ..Default::default()
        }];

        let agg = aggregate_peers(&reports);
        assert_eq!(agg.len(), 2);
        assert_eq!(agg[0].resource_name, "worker-101");
        assert_eq!(agg[1].resource_name, "worker-202");
    }
}
