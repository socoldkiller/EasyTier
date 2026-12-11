use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Cluster-scoped read-only observation resource representing a live EasyTier mesh peer.
///
/// Populated automatically by `easytier-operator` from embedded proxy state reports so users
/// can inspect the mesh natively via `kubectl get etpeer` without plugins or `kubectl exec`.
#[derive(CustomResource, Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "easytier.io",
    version = "v1alpha1",
    kind = "EasyTierPeer",
    plural = "easytierpeers",
    singular = "easytierpeer",
    shortname = "etpeer",
    printcolumn = r#"{"name":"Hostname","type":"string","jsonPath":".status.hostname"}"#,
    printcolumn = r#"{"name":"IP","type":"string","jsonPath":".status.virtualIpv4"}"#,
    printcolumn = r#"{"name":"Cost","type":"string","jsonPath":".status.cost"}"#,
    printcolumn = r#"{"name":"Latency","type":"string","jsonPath":".status.latency"}"#,
    printcolumn = r#"{"name":"Loss","type":"string","jsonPath":".status.loss"}"#,
    printcolumn = r#"{"name":"Tunnel","type":"string","jsonPath":".status.tunnel"}"#,
    printcolumn = r#"{"name":"NAT","type":"string","jsonPath":".status.natType"}"#,
    printcolumn = r#"{"name":"Version","type":"string","jsonPath":".status.version"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#,
    status = "EasyTierPeerStatus"
)]
#[serde(rename_all = "camelCase")]
pub struct EasyTierPeerSpec {
    /// EasyTier peer identifier within the overlay network.
    pub peer_id: u32,
    /// EasyTier network name this peer belongs to.
    #[serde(default)]
    pub network_name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct EasyTierPeerStatus {
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub virtual_ipv4: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fqdn: String,
    /// Connection path cost (`local`, `p2p`, `relay(2)`, etc.).
    #[serde(default)]
    pub cost: String,
    /// Formatted RTT latency (e.g. `0.5ms`, `19.4ms`, `-`).
    #[serde(default)]
    pub latency: String,
    /// Formatted packet loss rate (e.g. `0.0%`, `-`).
    #[serde(default)]
    pub loss: String,
    /// Active tunnel protocol (`tcp`, `udp`, `wg`, `quic`, `-`).
    #[serde(default)]
    pub tunnel: String,
    /// Detected NAT type (`PortRestricted`, `Symmetric`, `FullCone`, etc.).
    #[serde(default)]
    pub nat_type: String,
    /// EasyTier binary version reported by this peer.
    #[serde(default)]
    pub version: String,
    /// Subnet CIDRs advertised by this peer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy_cidrs: Vec<String>,
    /// Managed proxy Pod that reported this peer snapshot.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reporter_pod: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub updated_at: String,
}
