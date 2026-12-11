pub mod core_runner;
pub mod l4_proxy;
pub mod state_reporter;

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::Context;
use easytier::proto::{
    api::instance::{NodeInfo, PeerInfo},
    common::{Ipv4Inet as PbIpv4Inet, NatType, StunInfo},
};
use kube::Client;
use tokio_util::sync::CancellationToken;

use crate::proxy_spec::config::{PeerSnapshot, ProxyRuntimeConfig, ProxyStateReport};

use self::{
    core_runner::{EmbeddedCoreDriver, PortForwardSpec, format_fqdn, parse_node_ipv4},
    l4_proxy::{L4IngressManager, resolve_and_sync_egress_rules},
    state_reporter::{HealthState, patch_state_secret, spawn_health_server},
};

/// Runtime options for `easytier-k8s-proxy`.
#[derive(Debug, Clone)]
pub struct ProxySupervisorOptions {
    pub config_path: PathBuf,
    pub rpc_portal: Option<SocketAddr>,
    pub pod_name: String,
    pub pod_namespace: String,
    pub state_secret: Option<String>,
    pub health_addr: SocketAddr,
}

/// Derives per-replica hostname for multi-replica StatefulSet pods (`<base>-1`, ...).
pub fn derive_effective_hostname(base_hostname: &str, pod_name: &str) -> String {
    if let Some((_, suffix)) = pod_name.rsplit_once('-')
        && !suffix.is_empty()
        && suffix.chars().all(|c| c.is_ascii_digit())
    {
        let ordinal: u32 = suffix.parse().unwrap_or(0);
        if ordinal > 0 {
            return format!("{base_hostname}-{ordinal}");
        }
    }
    base_hostname.to_owned()
}

fn load_config(path: &Path) -> anyhow::Result<ProxyRuntimeConfig> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read proxy config at {}", path.display()))?;
    serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse ProxyRuntimeConfig at {}", path.display()))
}

/// Runs the minimal L4 data-plane supervisor loop for one `easytier-k8s-proxy` Pod.
pub async fn run_proxy_supervisor(
    opts: ProxySupervisorOptions,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let health = HealthState::new();
    let (_health_addr, _health_task) =
        spawn_health_server(opts.health_addr, health.clone(), cancel.clone()).await?;

    let kube_client = if opts.state_secret.is_some() {
        Client::try_default().await.ok()
    } else {
        None
    };

    let mut current_cfg = load_config(&opts.config_path)?;
    let mut current_boot_hash = current_cfg.boot_config_hash();
    let mut effective_hostname = derive_effective_hostname(&current_cfg.hostname, &opts.pod_name);

    let mut driver =
        EmbeddedCoreDriver::start(&current_cfg, &effective_hostname, &[], opts.rpc_portal).await?;
    let l4_ingress = L4IngressManager::new(IpAddr::V4(Ipv4Addr::LOCALHOST));
    l4_ingress.reconcile(&current_cfg.l4_ingress).await?;

    let mut applied_forwards: Vec<PortForwardSpec> = Vec::new();
    let _ = resolve_and_sync_egress_rules(
        &driver,
        &current_cfg.l4_egress,
        &current_cfg.identity.dns_domain,
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        &mut applied_forwards,
    )
    .await;

    let mut tick = tokio::time::interval(Duration::from_secs(3));
    let mut tick_count: u64 = 0;
    let mut cached_peers: Vec<PeerSnapshot> = Vec::new();
    let mut last_reported: Option<ProxyStateReport> = None;
    let mut last_peer_report_at: Option<Instant> = None;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tick.tick() => {
                tick_count = tick_count.wrapping_add(1);
                // 1. Check mounted config Secret for hot updates
                if let Ok(next_cfg) = load_config(&opts.config_path) && next_cfg != current_cfg {
                    let next_boot_hash = next_cfg.boot_config_hash();
                    let next_hostname = derive_effective_hostname(&next_cfg.hostname, &opts.pod_name);

                    if next_boot_hash != current_boot_hash {
                        tracing::info!("immutable EasyTier boot config changed; restarting embedded core");
                        let _ = driver.shutdown().await;
                        drop(driver);
                        driver = EmbeddedCoreDriver::start(
                            &next_cfg,
                            &next_hostname,
                            &[],
                            opts.rpc_portal,
                        )
                        .await?;
                        applied_forwards.clear();
                        current_boot_hash = next_boot_hash;
                    } else {
                        if next_hostname != effective_hostname {
                            let _ = driver.patch_hostname(&next_hostname).await;
                        }
                        if next_cfg.advertise_routes != current_cfg.advertise_routes
                            || next_cfg.mapped_routes != current_cfg.mapped_routes
                        {
                            let _ = driver
                                .patch_proxy_networks(&next_cfg.advertise_routes, &next_cfg.mapped_routes)
                                .await;
                        }
                    }

                    effective_hostname = next_hostname;
                    if let Err(err) = l4_ingress.reconcile(&next_cfg.l4_ingress).await {
                        tracing::warn!(?err, "failed to reconcile L4 ingress forwarders");
                    }
                    current_cfg = next_cfg;
                }

                // 2. Sync dynamic Egress peer-fqdn port forwards
                if !current_cfg.l4_egress.is_empty()
                    && let Err(err) = resolve_and_sync_egress_rules(
                        &driver,
                        &current_cfg.l4_egress,
                        &current_cfg.identity.dns_domain,
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                        &mut applied_forwards,
                    )
                    .await
                {
                    tracing::debug!(?err, "egress port-forward sync deferred");
                }

                // 3. Query live EasyTier node info and update readiness + state Secret
                if let Ok(info) = driver.show_node_info().await {
                    let virtual_ipv4 = parse_node_ipv4(&info).map(|ip| ip.to_string());
                    let ready = virtual_ipv4.is_some();
                    health.set_ready(ready);

                    if ready && (cached_peers.is_empty() || tick_count.is_multiple_of(5)) {
                        cached_peers = collect_peer_snapshots(
                            &driver,
                            &info,
                            &effective_hostname,
                            &current_cfg,
                        )
                        .await;
                    }

                    let fqdn = format_fqdn(&effective_hostname, &current_cfg.identity.dns_domain);
                    let report = ProxyStateReport {
                        pod_name: opts.pod_name.clone(),
                        peer_id: Some(info.peer_id),
                        virtual_ipv4,
                        hostname: Some(effective_hostname.clone()),
                        fqdn: Some(fqdn),
                        ready,
                        updated_at: chrono::Utc::now().to_rfc3339(),
                        peers: cached_peers.clone(),
                    };

                    let identity_changed = last_reported.as_ref().is_none_or(|prev| {
                        prev.peer_id != report.peer_id
                            || prev.virtual_ipv4 != report.virtual_ipv4
                            || prev.hostname != report.hostname
                            || prev.ready != report.ready
                    });
                    let topology_changed = last_reported.as_ref().is_some_and(|prev| {
                        peer_topology_changed(&prev.peers, &report.peers)
                    });
                    let metrics_refresh = last_peer_report_at
                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(30))
                        && last_reported
                            .as_ref()
                            .is_some_and(|prev| prev.peers != report.peers);

                    if (identity_changed || topology_changed || metrics_refresh)
                        && let (Some(client), Some(secret_name)) =
                            (&kube_client, &opts.state_secret)
                    {
                        if let Err(err) =
                            patch_state_secret(client, &opts.pod_namespace, secret_name, &report)
                                .await
                        {
                            tracing::warn!(?err, secret_name, "failed to patch proxy state Secret");
                        } else {
                            last_reported = Some(report);
                            last_peer_report_at = Some(Instant::now());
                        }
                    }
                }
            }
        }
    }

    l4_ingress.shutdown().await;
    let _ = driver.shutdown().await;
    Ok(())
}

fn format_nat_type(stun: Option<&StunInfo>) -> String {
    let raw = stun.map(|s| s.udp_nat_type).unwrap_or(0);
    NatType::try_from(raw)
        .map(|n| format!("{n:?}"))
        .unwrap_or_else(|_| "Unknown".to_owned())
}

fn extract_route_ipv4(inet: Option<&PbIpv4Inet>) -> Option<String> {
    inet.and_then(|v| v.address)
        .map(|a| Ipv4Addr::from(a.addr).to_string())
}

fn peer_topology_changed(prev: &[PeerSnapshot], next: &[PeerSnapshot]) -> bool {
    if prev.len() != next.len() {
        return true;
    }
    prev.iter().zip(next.iter()).any(|(a, b)| {
        a.peer_id != b.peer_id
            || a.hostname != b.hostname
            || a.virtual_ipv4 != b.virtual_ipv4
            || a.cost != b.cost
            || a.tunnel != b.tunnel
            || a.nat_type != b.nat_type
            || a.version != b.version
            || a.proxy_cidrs != b.proxy_cidrs
    })
}

async fn collect_peer_snapshots(
    driver: &EmbeddedCoreDriver,
    my_info: &NodeInfo,
    effective_hostname: &str,
    cfg: &ProxyRuntimeConfig,
) -> Vec<PeerSnapshot> {
    let mut snapshots = Vec::new();
    let network_name = cfg.identity.network_name.clone();
    let dns_domain = &cfg.identity.dns_domain;

    if let Some(my_ip) = parse_node_ipv4(my_info) {
        snapshots.push(PeerSnapshot {
            peer_id: my_info.peer_id,
            network_name: network_name.clone(),
            hostname: effective_hostname.to_owned(),
            virtual_ipv4: my_ip.to_string(),
            fqdn: format_fqdn(effective_hostname, dns_domain),
            cost: "local".to_owned(),
            latency: "-".to_owned(),
            loss: "-".to_owned(),
            tunnel: "-".to_owned(),
            nat_type: format_nat_type(my_info.stun_info.as_ref()),
            version: my_info.version.clone(),
            proxy_cidrs: my_info.proxy_cidrs.clone(),
        });
    }

    let peer_resp = driver.list_peers().await.ok();
    let peer_map: HashMap<u32, &PeerInfo> = peer_resp
        .as_ref()
        .map(|r| r.peer_infos.iter().map(|p| (p.peer_id, p)).collect())
        .unwrap_or_default();

    if let Ok(route_resp) = driver.list_routes().await {
        for route in route_resp.routes {
            if route.peer_id == my_info.peer_id {
                continue;
            }
            let Some(virtual_ipv4) = extract_route_ipv4(route.ipv4_addr.as_ref()) else {
                continue;
            };
            let hostname = if route.hostname.is_empty() {
                format!("peer-{}", route.peer_id)
            } else {
                route.hostname.clone()
            };

            let active_conns: Vec<_> = peer_map
                .get(&route.peer_id)
                .map(|p| p.conns.iter().filter(|c| !c.is_closed).collect())
                .unwrap_or_default();

            let best_conn = active_conns.iter().copied().min_by_key(|c| {
                c.stats
                    .as_ref()
                    .map(|s| s.latency_us)
                    .filter(|&us| us > 0)
                    .unwrap_or(u64::MAX)
            });

            let cost = if route.cost <= 1 {
                "p2p".to_owned()
            } else {
                format!("relay({})", route.cost)
            };

            let latency = best_conn
                .and_then(|c| c.stats.as_ref())
                .map(|s| s.latency_us)
                .filter(|&us| us > 0)
                .map(|us| format!("{:.1}ms", us as f64 / 1000.0))
                .or_else(|| (route.path_latency > 0).then(|| format!("{}ms", route.path_latency)))
                .unwrap_or_else(|| "-".to_owned());

            let loss = best_conn
                .map(|c| format!("{:.1}%", c.loss_rate * 100.0))
                .unwrap_or_else(|| "-".to_owned());

            let mut tunnels: Vec<&str> = active_conns
                .iter()
                .filter_map(|c| c.tunnel.as_ref().map(|t| t.tunnel_type.as_str()))
                .filter(|t| !t.is_empty())
                .collect();
            tunnels.sort_unstable();
            tunnels.dedup();
            let tunnel = if tunnels.is_empty() {
                "-".to_owned()
            } else {
                tunnels.join(",")
            };

            snapshots.push(PeerSnapshot {
                peer_id: route.peer_id,
                network_name: network_name.clone(),
                fqdn: format_fqdn(&hostname, dns_domain),
                hostname,
                virtual_ipv4,
                cost,
                latency,
                loss,
                tunnel,
                nat_type: format_nat_type(route.stun_info.as_ref()),
                version: route.version,
                proxy_cidrs: route.proxy_cidrs,
            });
        }
    }

    snapshots.sort_by_key(|s| s.peer_id);
    snapshots
}
