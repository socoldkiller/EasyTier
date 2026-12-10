pub mod core_runner;
pub mod l4_proxy;
pub mod state_reporter;

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::Context;
use kube::Client;
use tokio_util::sync::CancellationToken;

use crate::proxy_spec::config::{ProxyRuntimeConfig, ProxyStateReport};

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
    let mut last_reported: Option<ProxyStateReport> = None;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tick.tick() => {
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

                    let fqdn = format_fqdn(&effective_hostname, &current_cfg.identity.dns_domain);
                    let report = ProxyStateReport {
                        pod_name: opts.pod_name.clone(),
                        peer_id: Some(info.peer_id),
                        virtual_ipv4,
                        hostname: Some(effective_hostname.clone()),
                        fqdn: Some(fqdn),
                        ready,
                        updated_at: chrono::Utc::now().to_rfc3339(),
                    };

                    let changed = last_reported.as_ref().is_none_or(|prev| {
                        prev.peer_id != report.peer_id
                            || prev.virtual_ipv4 != report.virtual_ipv4
                            || prev.hostname != report.hostname
                            || prev.ready != report.ready
                    });

                    if changed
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
