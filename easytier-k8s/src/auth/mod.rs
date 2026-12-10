pub mod central_web;
pub mod static_secret;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

pub use central_web::{CentralWebConfig, CentralWebProvider};
pub use static_secret::{StaticSecretConfig, StaticSecretProvider};

/// Request for provisioning or refreshing a proxy identity on the EasyTier network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityRequest {
    /// Deterministic identifier for this proxy / credential (e.g. `k8s-<cluster>-<owner>`).
    pub key: String,
    /// Advertised EasyTier hostname.
    pub hostname: String,
    /// Whether multiple pods (e.g. a multi-replica ProxyGroup or Connector) share this identity.
    pub reusable: bool,
    /// EasyTier ACL groups granted to this identity.
    pub acl_groups: Vec<String>,
    /// Whether this node is permitted to relay peer data traffic.
    pub allow_relay: bool,
    /// IPv4 CIDRs this node is authorized to advertise as `proxy_network` routes.
    pub allowed_proxy_cidrs: Vec<String>,
    /// Desired credential lifetime in seconds (Central Console mode).
    pub ttl_seconds: u32,
}

impl Default for IdentityRequest {
    fn default() -> Self {
        Self {
            key: String::new(),
            hostname: String::new(),
            reusable: false,
            acl_groups: Vec::new(),
            allow_relay: false,
            allowed_proxy_cidrs: Vec::new(),
            ttl_seconds: 7 * 24 * 3600,
        }
    }
}

/// How the EasyTier proxy discovers and connects to initial peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum BootstrapPeers {
    Manual { peer_urls: Vec<String> },
    PublicServer { url: String },
    Gateway { peer_url: String },
    Standalone,
}

impl BootstrapPeers {
    pub fn peer_urls(&self) -> Vec<String> {
        match self {
            BootstrapPeers::Manual { peer_urls } => peer_urls.clone(),
            BootstrapPeers::PublicServer { url } => vec![url.clone()],
            BootstrapPeers::Gateway { peer_url } => vec![peer_url.clone()],
            BootstrapPeers::Standalone => Vec::new(),
        }
    }
}

/// Cryptographic authentication material supplied to a proxy Pod.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthMaterial {
    /// Shared network secret (decentralized mode or non-secure central network).
    NetworkSecret { secret: String, secure_mode: bool },
    /// Least-privilege X25519 credential private key (Secure Mode without exposing `network_secret`).
    Credential {
        credential_id: String,
        credential_secret: String,
        expiry_unix: i64,
    },
}

impl AuthMaterial {
    pub fn credential_id(&self) -> Option<&str> {
        match self {
            AuthMaterial::Credential { credential_id, .. } => Some(credential_id.as_str()),
            AuthMaterial::NetworkSecret { .. } => None,
        }
    }
}

/// Complete network identity returned by a [`NetworkAuthProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionedIdentity {
    pub network_name: String,
    pub bootstrap: BootstrapPeers,
    pub virtual_cidr: Option<String>,
    pub dns_domain: String,
    pub auth: AuthMaterial,
}

/// Control-plane abstraction unifying decentralized Secret mode and `easytier-web` Central Console mode.
#[async_trait]
pub trait NetworkAuthProvider: Send + Sync {
    async fn ensure_identity(&self, req: &IdentityRequest) -> anyhow::Result<ProvisionedIdentity>;

    async fn revoke_identity(&self, credential_id: Option<&str>) -> anyhow::Result<()>;
}
