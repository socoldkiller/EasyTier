use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{ProxyDeviceStatus, StatusCondition};

/// Cluster-scoped subnet router, exit node, and peer relay resource on the EasyTier network.
#[derive(CustomResource, Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "easytier.io",
    version = "v1alpha1",
    kind = "Connector",
    plural = "connectors",
    singular = "connector",
    shortname = "cn",
    status = "ConnectorStatus"
)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorSpec {
    /// Custom EasyTier hostname (defaults to the Connector resource name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,

    /// Number of proxy replicas (defaults to 1; multiple replicas provide OSPF HA).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replicas: Option<i32>,

    /// Enable kernel TUN device (`/dev/net/tun` + `NET_ADMIN`/`NET_RAW`).
    /// Defaults to `false`, running in unprivileged `--no-tun` userspace mode.
    #[serde(default)]
    pub tun: bool,

    /// Optional overlay MTU (valid range 576..=65535).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,

    /// EasyTier ACL groups granted to this Connector's credential.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acl_groups: Vec<String>,

    /// Subnet router configuration advertising cluster or external CIDRs into EasyTier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet_router: Option<SubnetRouterSpec>,

    /// Advertise this Connector as an EasyTier exit node (`enable_exit_node`).
    #[serde(default)]
    pub exit_node: bool,

    /// Peer relay configuration for this Connector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<ConnectorRelaySpec>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SubnetRouterSpec {
    /// IPv4 CIDRs advertised as EasyTier `proxy_network` routes (e.g. `10.42.0.0/16`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertise_routes: Vec<String>,

    /// 1:1 NAT mapped proxy routes (`cidr` -> `mappedCidr`), a native EasyTier capability.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mapped_routes: Vec<MappedRouteSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct MappedRouteSpec {
    /// Real target CIDR reachable from the Connector pod (e.g. `10.96.0.0/12`).
    pub cidr: String,
    /// Virtual CIDR advertised onto the EasyTier network (e.g. `10.200.0.0/12`).
    pub mapped_cidr: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorRelaySpec {
    /// Allow this Connector to relay data traffic for other peers in the same network.
    #[serde(default)]
    pub enabled: bool,

    /// Allow relaying traffic for foreign networks (`relay_network_whitelist = "*"`).
    #[serde(default)]
    pub foreign_network_relay: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorStatus {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<ProxyDeviceStatus>,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertised_routes: Vec<String>,

    #[serde(default)]
    pub is_exit_node: bool,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<StatusCondition>,
}
