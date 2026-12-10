/// API group for EasyTier Kubernetes CRDs.
pub const API_GROUP: &str = "easytier.io";

/// Finalizer attached to Operator-managed resources for credential and child resource cleanup.
pub const FINALIZER: &str = "easytier.io/finalizer";

/// Field manager name used for Server-Side Apply patches.
pub const FIELD_MANAGER: &str = "easytier-operator";

/// LoadBalancerClass handled by the EasyTier Service Ingress controller.
pub const LOAD_BALANCER_CLASS: &str = "easytier";

// --- Standard EasyTier-native annotations ---

/// Opt-in annotation to expose a Kubernetes Service onto the EasyTier network.
pub const ANN_EXPOSE: &str = "easytier.io/expose";

/// Custom EasyTier hostname for an exposed Service or Egress proxy.
pub const ANN_HOSTNAME: &str = "easytier.io/hostname";

/// Static EasyTier virtual IPv4 address request (e.g. `10.144.0.50` or `10.144.0.50/24`).
pub const ANN_VIRTUAL_IP: &str = "easytier.io/virtual-ip";

/// Comma-separated EasyTier ACL groups (mapped to `CredentialGrant.acl_groups`).
pub const ANN_ACL_GROUPS: &str = "easytier.io/acl-groups";

/// Opt-in kernel TUN mode (`"true"` mounts `/dev/net/tun` + `NET_ADMIN`; default `"false"` `--no-tun`).
pub const ANN_TUN: &str = "easytier.io/tun";

/// Optional TLS Secret name (`<name>` or `<namespace>/<name>`) for native HTTPS termination on port 443.
/// Set to `"none"` or `"false"` to opt out when `DEFAULT_TLS_SECRET` is configured on the operator.
pub const ANN_TLS_SECRET: &str = "easytier.io/tls-secret";

/// Egress annotation: target EasyTier peer virtual IPv4 address (e.g. `10.144.0.20`).
pub const ANN_PEER_IP: &str = "easytier.io/peer-ip";

/// Egress annotation: target EasyTier peer hostname or MagicDNS FQDN (e.g. `nas` or `nas.et.net`).
pub const ANN_PEER_FQDN: &str = "easytier.io/peer-fqdn";

/// Annotation stored on Pod templates containing SHA-256 of immutable boot configuration.
pub const ANN_CONFIG_HASH: &str = "easytier.io/config-hash";

// --- Standard tracking labels ---

pub const LABEL_MANAGED_BY: &str = "app.kubernetes.io/managed-by";
pub const LABEL_MANAGED_BY_VALUE: &str = "easytier-operator";
pub const LABEL_COMPONENT: &str = "app.kubernetes.io/component";
pub const LABEL_INSTANCE: &str = "app.kubernetes.io/instance";
pub const LABEL_PARENT_TYPE: &str = "easytier.io/parent-type";
pub const LABEL_PARENT_NAME: &str = "easytier.io/parent-name";
pub const LABEL_PARENT_NAMESPACE: &str = "easytier.io/parent-namespace";

/// Parse comma-separated ACL groups from an annotation value.
pub fn parse_acl_groups(raw: Option<&str>) -> Vec<String> {
    raw.map(|value| {
        value
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    })
    .unwrap_or_default()
}
