use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    auth::ProvisionedIdentity,
    crd::{MappedRouteSpec, ProxyDeviceStatus},
};

/// Transport protocol for L4 Ingress/Egress proxy rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum L4Protocol {
    Tcp,
    Udp,
}

/// Optional TLS termination settings for an inbound TCP listener.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsTerminationConfig {
    pub cert_path: String,
    pub key_path: String,
}

/// Inbound rule forwarding overlay traffic (`<virtual_ipv4>:<listen_port>`) to a cluster target.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct L4IngressRule {
    pub protocol: L4Protocol,
    pub listen_port: u16,
    pub target_host: String,
    pub target_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsTerminationConfig>,
}

/// Destination of an Egress rule on the EasyTier overlay network.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "camelCase")]
pub enum EgressTarget {
    PeerIp(Ipv4Addr),
    PeerFqdn(String),
}

/// Outbound rule forwarding cluster traffic (`0.0.0.0:<listen_port>`) to a remote EasyTier peer.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct L4EgressRule {
    pub protocol: L4Protocol,
    pub listen_port: u16,
    pub target: EgressTarget,
    pub target_port: u16,
}

/// Desired runtime configuration serialized into `<proxy>-config` Secret and consumed
/// by `easytier-k8s-proxy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyRuntimeConfig {
    pub identity: ProvisionedIdentity,
    pub hostname: String,
    #[serde(default)]
    pub static_virtual_ipv4: Option<String>,
    #[serde(default)]
    pub tun_enabled: bool,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub listeners: Vec<String>,
    #[serde(default)]
    pub exit_node: bool,
    #[serde(default)]
    pub disable_relay_data: bool,
    #[serde(default)]
    pub enable_foreign_relay: bool,
    #[serde(default)]
    pub advertise_routes: Vec<String>,
    #[serde(default)]
    pub mapped_routes: Vec<MappedRouteSpec>,
    #[serde(default)]
    pub l4_ingress: Vec<L4IngressRule>,
    #[serde(default)]
    pub l4_egress: Vec<L4EgressRule>,
    /// Optional TLS Secret name (in `operator_namespace`) mounted at `/etc/easytier-k8s/tls`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_secret_name: Option<String>,
}

impl ProxyRuntimeConfig {
    /// Deterministic SHA-256 hash of immutable boot-level fields only.
    ///
    /// Hot-patchable fields (`l4_ingress`, `l4_egress`, `advertise_routes`, `mapped_routes`,
    /// `exit_node`, `disable_relay_data`) are excluded so route/port updates do not restart Pods.
    pub fn boot_config_hash(&self) -> String {
        let boot_tuple = serde_json::json!({
            "identity": &self.identity,
            "static_virtual_ipv4": &self.static_virtual_ipv4,
            "tun_enabled": self.tun_enabled,
            "mtu": self.mtu,
            "listeners": &self.listeners,
            "tls_secret_name": &self.tls_secret_name,
        });
        let mut hasher = Sha256::new();
        hasher.update(boot_tuple.to_string().as_bytes());
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

/// Lightweight peer observation snapshot included in a proxy Pod's state report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerSnapshot {
    pub peer_id: u32,
    pub network_name: String,
    pub hostname: String,
    pub virtual_ipv4: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fqdn: String,
    pub cost: String,
    pub latency: String,
    pub loss: String,
    pub tunnel: String,
    pub nat_type: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy_cidrs: Vec<String>,
}

/// Live state written by each `easytier-k8s-proxy` Pod into its `<proxy>-state` Secret.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyStateReport {
    pub pod_name: String,
    pub peer_id: Option<u32>,
    pub virtual_ipv4: Option<String>,
    pub hostname: Option<String>,
    pub fqdn: Option<String>,
    pub ready: bool,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<PeerSnapshot>,
}

impl From<ProxyStateReport> for ProxyDeviceStatus {
    fn from(value: ProxyStateReport) -> Self {
        Self {
            pod_name: value.pod_name,
            peer_id: value.peer_id,
            virtual_ipv4: value.virtual_ipv4,
            hostname: value.hostname,
            fqdn: value.fqdn,
            ready: value.ready,
        }
    }
}
