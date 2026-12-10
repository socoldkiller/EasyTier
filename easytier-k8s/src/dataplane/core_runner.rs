use std::{
    net::{Ipv4Addr, SocketAddr},
    str::FromStr,
    sync::Arc,
    time::Duration,
};

use anyhow::Context;
use async_trait::async_trait;
use cidr::Ipv4Inet;
use easytier::{
    common::config::{
        ConfigFileControl, ConfigFilePermission, ConfigLoader, NetworkIdentity, PeerConfig,
        PortForwardConfig, TomlConfigLoader,
    },
    instance::factory::{NativeInstanceManager, native_instance_manager_with_runtime},
    proto::{
        api::{
            config::{
                ConfigPatchAction, ConfigRpc, ConfigRpcClientFactory, InstanceConfigPatch,
                PatchConfigRequest, PortForwardPatch, ProxyNetworkPatch,
            },
            instance::{
                ListPeerRequest, ListPeerResponse, ListRouteRequest, ListRouteResponse, NodeInfo,
                PeerManageRpc, PeerManageRpcClientFactory, ShowNodeInfoRequest,
            },
        },
        common::{PortForwardConfigPb, SecureModeConfig, SocketType},
        rpc::standalone::RuntimeRpcListener,
        rpc_types::controller::BaseController,
    },
    rpc_service::ApiRpcServer,
};
use easytier_core::{
    config::normalize_secure_mode_config,
    rpc::bidirect::BidirectRpcManager,
    socket::SocketListener,
    tunnel::{Tunnel, ring::create_ring_tunnel_pair},
};
use tokio::sync::mpsc;
use url::Url;
use uuid::Uuid;

use crate::{
    auth::AuthMaterial,
    crd::MappedRouteSpec,
    proxy_spec::config::{L4Protocol, ProxyRuntimeConfig},
};

/// Desired `easytier-core` native PortForward entry (binds locally on pod `eth0` and tunnels to overlay peer).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PortForwardSpec {
    pub protocol: L4Protocol,
    pub bind_addr: SocketAddr,
    pub dst_addr: SocketAddr,
}

impl PortForwardSpec {
    pub fn to_pb(&self) -> PortForwardConfigPb {
        PortForwardConfigPb {
            bind_addr: Some(self.bind_addr.into()),
            dst_addr: Some(self.dst_addr.into()),
            socket_type: match self.protocol {
                L4Protocol::Tcp => SocketType::Tcp as i32,
                L4Protocol::Udp => SocketType::Udp as i32,
            },
        }
    }
}

/// Compiles a [`ProxyRuntimeConfig`] into an EasyTier [`TomlConfigLoader`].
pub fn compile_toml_config(
    cfg: &ProxyRuntimeConfig,
    effective_hostname: &str,
    initial_port_forwards: &[PortForwardSpec],
) -> anyhow::Result<TomlConfigLoader> {
    let loader = TomlConfigLoader::default();
    let instance_id = Uuid::new_v5(
        &Uuid::NAMESPACE_DNS,
        format!("{}:{}", cfg.identity.network_name, effective_hostname).as_bytes(),
    );
    loader.set_id(instance_id);
    loader.set_inst_name(effective_hostname.to_owned());
    loader.set_hostname(Some(effective_hostname.to_owned()));

    match &cfg.identity.auth {
        AuthMaterial::NetworkSecret {
            secret,
            secure_mode,
        } => {
            loader.set_network_identity(NetworkIdentity::new(
                cfg.identity.network_name.clone(),
                secret.clone(),
            ));
            if *secure_mode {
                let normalized = normalize_secure_mode_config(SecureModeConfig {
                    enabled: true,
                    local_private_key: None,
                    local_public_key: None,
                })?;
                loader.set_secure_mode(Some(normalized));
            }
        }
        AuthMaterial::Credential {
            credential_secret, ..
        } => {
            // Credential peers authenticate via X25519 key without knowing `network_secret`.
            loader.set_network_identity(NetworkIdentity::new(
                cfg.identity.network_name.clone(),
                String::new(),
            ));
            let normalized = normalize_secure_mode_config(SecureModeConfig {
                enabled: true,
                local_private_key: Some(credential_secret.clone()),
                local_public_key: None,
            })?;
            loader.set_secure_mode(Some(normalized));
        }
    }

    if let Some(raw_ip) = &cfg.static_virtual_ipv4 {
        let cidr_str = if raw_ip.contains('/') {
            raw_ip.clone()
        } else {
            format!("{raw_ip}/24")
        };
        let inet = Ipv4Inet::from_str(&cidr_str)
            .with_context(|| format!("invalid static_virtual_ipv4 '{raw_ip}'"))?;
        loader.set_ipv4(Some(inet));
        loader.set_dhcp(false);
    } else {
        loader.set_dhcp(true);
    }

    let peers: Vec<PeerConfig> = cfg
        .identity
        .bootstrap
        .peer_urls()
        .into_iter()
        .filter(|u| !u.trim().is_empty())
        .map(|raw| {
            Url::parse(&raw)
                .map(|uri| PeerConfig {
                    uri,
                    peer_public_key: None,
                })
                .with_context(|| format!("invalid bootstrap peer URL '{raw}'"))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    loader.set_peers(peers);

    if !cfg.listeners.is_empty() {
        let listeners: Vec<Url> = cfg
            .listeners
            .iter()
            .map(|raw| Url::parse(raw).with_context(|| format!("invalid listener URL '{raw}'")))
            .collect::<anyhow::Result<Vec<_>>>()?;
        loader.set_listeners(listeners);
    } else {
        loader.set_listeners(Vec::new());
    }

    // Configure subnet router proxy networks
    for raw_cidr in &cfg.advertise_routes {
        let cidr = cidr::Ipv4Cidr::from_str(raw_cidr)
            .with_context(|| format!("invalid advertise_route CIDR '{raw_cidr}'"))?;
        loader.add_proxy_cidr(cidr, None)?;
    }
    for mapped in &cfg.mapped_routes {
        let cidr = cidr::Ipv4Cidr::from_str(&mapped.cidr)
            .with_context(|| format!("invalid mapped route CIDR '{}'", mapped.cidr))?;
        let mapped_cidr = cidr::Ipv4Cidr::from_str(&mapped.mapped_cidr)
            .with_context(|| format!("invalid mapped_cidr '{}'", mapped.mapped_cidr))?;
        loader.add_proxy_cidr(cidr, Some(mapped_cidr))?;
    }

    // Configure initial Egress port forwards
    let pf_configs: Vec<PortForwardConfig> = initial_port_forwards
        .iter()
        .map(|pf| PortForwardConfig {
            bind_addr: pf.bind_addr,
            dst_addr: pf.dst_addr,
            proto: match pf.protocol {
                L4Protocol::Tcp => "tcp".to_owned(),
                L4Protocol::Udp => "udp".to_owned(),
            },
        })
        .collect();
    loader.set_port_forwards(pf_configs);

    let mut flags = loader.get_flags();
    flags.no_tun = !cfg.tun_enabled;
    flags.use_smoltcp = !cfg.tun_enabled;
    flags.bind_device = cfg.tun_enabled;
    flags.disable_upnp = true;
    if let Some(mtu) = cfg.mtu {
        flags.mtu = mtu;
    }
    flags.enable_exit_node = cfg.exit_node;
    flags.disable_relay_data = cfg.disable_relay_data;
    if cfg.enable_foreign_relay {
        flags.relay_network_whitelist = "*".to_owned();
    } else {
        flags.relay_network_whitelist = String::new();
    }
    flags.accept_dns = false;
    loader.set_flags(flags);

    Ok(loader)
}

/// Helper converting `NetworkConfig` parse checks or deriving FQDN from hostname and domain.
pub fn format_fqdn(hostname: &str, dns_domain: &str) -> String {
    let clean_domain = dns_domain.trim().trim_end_matches('.');
    let clean_host = hostname.trim().trim_end_matches('.');
    if clean_domain.is_empty() {
        clean_host.to_owned()
    } else {
        format!("{clean_host}.{clean_domain}")
    }
}

/// Helper parsing the IPv4 address from a `NodeInfo` (`"10.144.0.5/24"` -> `10.144.0.5`).
pub fn parse_node_ipv4(info: &NodeInfo) -> Option<Ipv4Addr> {
    let raw = info.ipv4_addr.trim();
    if raw.is_empty() {
        return None;
    }
    raw.split('/')
        .next()
        .and_then(|ip| ip.parse::<Ipv4Addr>().ok())
}

// --- Shared RPC client wrapper ---

struct RpcDriverClient {
    rpc: BidirectRpcManager,
}

impl RpcDriverClient {
    fn peer_client(&self) -> Box<dyn PeerManageRpc<Controller = BaseController> + Send> {
        self.rpc
            .rpc_client()
            .scoped_client::<PeerManageRpcClientFactory<BaseController>>(1, 1, String::new())
    }

    fn config_client(&self) -> Box<dyn ConfigRpc<Controller = BaseController> + Send> {
        self.rpc
            .rpc_client()
            .scoped_client::<ConfigRpcClientFactory<BaseController>>(1, 1, String::new())
    }

    async fn show_node_info(&self) -> anyhow::Result<NodeInfo> {
        let resp = self
            .peer_client()
            .show_node_info(BaseController::default(), ShowNodeInfoRequest::default())
            .await
            .map_err(|e| anyhow::anyhow!("ShowNodeInfo RPC failed: {e:?}"))?;
        resp.node_info
            .context("ShowNodeInfo returned empty node_info")
    }

    async fn list_peers(&self) -> anyhow::Result<ListPeerResponse> {
        self.peer_client()
            .list_peer(BaseController::default(), ListPeerRequest::default())
            .await
            .map_err(|e| anyhow::anyhow!("ListPeer RPC failed: {e:?}"))
    }

    async fn list_routes(&self) -> anyhow::Result<ListRouteResponse> {
        self.peer_client()
            .list_route(BaseController::default(), ListRouteRequest::default())
            .await
            .map_err(|e| anyhow::anyhow!("ListRoute RPC failed: {e:?}"))
    }

    async fn patch_port_forwards(&self, forwards: &[PortForwardSpec]) -> anyhow::Result<()> {
        let mut patches = vec![PortForwardPatch {
            action: ConfigPatchAction::Clear as i32,
            cfg: None,
        }];
        for pf in forwards {
            patches.push(PortForwardPatch {
                action: ConfigPatchAction::Add as i32,
                cfg: Some(pf.to_pb()),
            });
        }
        self.config_client()
            .patch_config(
                BaseController::default(),
                PatchConfigRequest {
                    instance: None,
                    patch: Some(InstanceConfigPatch {
                        port_forwards: patches,
                        ..Default::default()
                    }),
                },
            )
            .await
            .map_err(|e| anyhow::anyhow!("PatchConfig(port_forwards) RPC failed: {e:?}"))?;
        Ok(())
    }

    async fn patch_proxy_networks(
        &self,
        cidrs: &[String],
        mapped: &[MappedRouteSpec],
    ) -> anyhow::Result<()> {
        let mut patches = vec![ProxyNetworkPatch {
            action: ConfigPatchAction::Clear as i32,
            cidr: None,
            mapped_cidr: None,
        }];
        for raw in cidrs {
            let cidr = cidr::Ipv4Cidr::from_str(raw)?;
            let inet = Ipv4Inet::new(cidr.first_address(), cidr.network_length())?;
            patches.push(ProxyNetworkPatch {
                action: ConfigPatchAction::Add as i32,
                cidr: Some(inet.into()),
                mapped_cidr: None,
            });
        }
        for m in mapped {
            let cidr = cidr::Ipv4Cidr::from_str(&m.cidr)?;
            let mapped_cidr = cidr::Ipv4Cidr::from_str(&m.mapped_cidr)?;
            let inet = Ipv4Inet::new(cidr.first_address(), cidr.network_length())?;
            let mapped_inet =
                Ipv4Inet::new(mapped_cidr.first_address(), mapped_cidr.network_length())?;
            patches.push(ProxyNetworkPatch {
                action: ConfigPatchAction::Add as i32,
                cidr: Some(inet.into()),
                mapped_cidr: Some(mapped_inet.into()),
            });
        }
        self.config_client()
            .patch_config(
                BaseController::default(),
                PatchConfigRequest {
                    instance: None,
                    patch: Some(InstanceConfigPatch {
                        proxy_networks: patches,
                        ..Default::default()
                    }),
                },
            )
            .await
            .map_err(|e| anyhow::anyhow!("PatchConfig(proxy_networks) RPC failed: {e:?}"))?;
        Ok(())
    }

    async fn patch_hostname(&self, hostname: &str) -> anyhow::Result<()> {
        self.config_client()
            .patch_config(
                BaseController::default(),
                PatchConfigRequest {
                    instance: None,
                    patch: Some(InstanceConfigPatch {
                        hostname: Some(hostname.to_owned()),
                        ..Default::default()
                    }),
                },
            )
            .await
            .map_err(|e| anyhow::anyhow!("PatchConfig(hostname) RPC failed: {e:?}"))?;
        Ok(())
    }
}

// --- Embedded in-process CoreDriver (Operator in-process API proxy & E2E tests) ---

struct RingListener {
    accepted: mpsc::Receiver<Box<dyn Tunnel>>,
}

impl std::fmt::Debug for RingListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RingListener").finish()
    }
}

#[async_trait]
impl SocketListener for RingListener {
    type Accepted = Box<dyn Tunnel>;

    async fn listen(&mut self) -> anyhow::Result<()> {
        Ok(())
    }

    async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
        self.accepted
            .recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("ring listener closed"))
    }

    fn local_url(&self) -> Url {
        "ring://easytier-k8s-embedded".parse().unwrap()
    }
}

/// Runs a real native `easytier-core` instance in-process using `NativeInstanceManager`,
/// an in-memory ring RPC channel for internal control, and an optional localhost TCP RPC
/// portal (default `127.0.0.1:15888`) for `easytier-cli` debugging.
pub struct EmbeddedCoreDriver {
    manager: Arc<NativeInstanceManager>,
    instance_id: Uuid,
    _ring_tx: mpsc::Sender<Box<dyn Tunnel>>,
    _rpc_server: ApiRpcServer<RingListener>,
    _portal_rpc_server: Option<ApiRpcServer<RuntimeRpcListener>>,
    rpc: RpcDriverClient,
}

impl EmbeddedCoreDriver {
    pub async fn start(
        cfg: &ProxyRuntimeConfig,
        effective_hostname: &str,
        initial_port_forwards: &[PortForwardSpec],
        rpc_portal: Option<SocketAddr>,
    ) -> anyhow::Result<Self> {
        let loader = compile_toml_config(cfg, effective_hostname, initial_port_forwards)?;
        let instance_id = loader.get_id();
        let manager = Arc::new(native_instance_manager_with_runtime(
            tokio::runtime::Handle::current(),
        ));
        manager.run_network_instance(
            loader,
            ConfigFileControl::new(None, ConfigFilePermission::default()),
        )?;

        let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
        let (tx, rx) = mpsc::channel(1);
        tx.send(server_tunnel)
            .await
            .map_err(|_| anyhow::anyhow!("failed to deliver ring tunnel"))?;
        let rpc_server = ApiRpcServer::from_tunnel(RingListener { accepted: rx }, manager.clone())
            .serve()
            .await
            .map_err(|e| anyhow::anyhow!("failed to start embedded ApiRpcServer: {e:?}"))?;

        let portal_rpc_server = if let Some(addr) = rpc_portal {
            let server = ApiRpcServer::new(Some(addr.to_string()), None, manager.clone())?
                .serve()
                .await
                .map_err(|e| {
                    anyhow::anyhow!("failed to start debug RPC portal on {addr}: {e:?}")
                })?;
            tracing::info!(%addr, "started localhost EasyTier debug RPC portal (for easytier-cli)");
            Some(server)
        } else {
            None
        };

        let bidirect = BidirectRpcManager::new().set_rx_timeout(Some(Duration::from_secs(10)));
        bidirect.run_with_tunnel(client_tunnel);

        Ok(Self {
            manager,
            instance_id,
            _ring_tx: tx,
            _rpc_server: rpc_server,
            _portal_rpc_server: portal_rpc_server,
            rpc: RpcDriverClient { rpc: bidirect },
        })
    }

    pub fn manager(&self) -> &Arc<NativeInstanceManager> {
        &self.manager
    }

    pub fn instance_id(&self) -> Uuid {
        self.instance_id
    }

    pub async fn show_node_info(&self) -> anyhow::Result<NodeInfo> {
        self.rpc.show_node_info().await
    }

    pub async fn list_peers(&self) -> anyhow::Result<ListPeerResponse> {
        self.rpc.list_peers().await
    }

    pub async fn list_routes(&self) -> anyhow::Result<ListRouteResponse> {
        self.rpc.list_routes().await
    }

    pub async fn patch_port_forwards(&self, forwards: &[PortForwardSpec]) -> anyhow::Result<()> {
        self.rpc.patch_port_forwards(forwards).await
    }

    pub async fn patch_proxy_networks(
        &self,
        cidrs: &[String],
        mapped: &[MappedRouteSpec],
    ) -> anyhow::Result<()> {
        self.rpc.patch_proxy_networks(cidrs, mapped).await
    }

    pub async fn patch_hostname(&self, hostname: &str) -> anyhow::Result<()> {
        self.rpc.patch_hostname(hostname).await
    }

    pub async fn shutdown(&self) -> anyhow::Result<()> {
        let _ = self
            .manager
            .delete_network_instances(vec![self.instance_id])
            .await;
        Ok(())
    }
}
