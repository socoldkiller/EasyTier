use std::collections::BTreeMap;

use anyhow::{Context, bail};
use async_trait::async_trait;
use k8s_openapi::api::core::v1::Secret;

use super::{
    AuthMaterial, BootstrapPeers, IdentityRequest, NetworkAuthProvider, ProvisionedIdentity,
};

/// Static / decentralized EasyTier network configuration loaded from a Kubernetes Secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticSecretConfig {
    pub network_name: String,
    pub network_secret: Option<String>,
    pub credential_secret: Option<String>,
    pub secure_mode: bool,
    pub peers: Vec<String>,
    pub public_server_url: Option<String>,
    pub virtual_cidr: Option<String>,
    pub dns_domain: String,
}

impl StaticSecretConfig {
    /// Parses a Kubernetes `Secret` containing decentralized EasyTier network settings.
    ///
    /// Recognized keys (in `data` or `stringData`):
    /// - `network_name` (required)
    /// - `network_secret` or `credential` (at least one required unless standalone open network)
    /// - `secure_mode` (`"true"` / `"false"`, default `"false"`)
    /// - `peers` (comma or newline separated peer URLs, e.g. `tcp://1.2.3.4:11010`)
    /// - `public_server_url` (optional public server URL)
    /// - `virtual_cidr` (optional IPv4 CIDR)
    /// - `dns_domain` (optional, defaults to `et.net.`)
    pub fn from_k8s_secret(secret: &Secret) -> anyhow::Result<Self> {
        let mut map = BTreeMap::<String, String>::new();
        if let Some(data) = &secret.data {
            for (k, v) in data {
                let s = String::from_utf8(v.0.clone())
                    .with_context(|| format!("secret key '{k}' is not valid UTF-8"))?;
                map.insert(k.clone(), s.trim().to_owned());
            }
        }
        if let Some(string_data) = &secret.string_data {
            for (k, v) in string_data {
                map.insert(k.clone(), v.trim().to_owned());
            }
        }
        Self::from_map(&map)
    }

    pub fn from_map(map: &BTreeMap<String, String>) -> anyhow::Result<Self> {
        let network_name = map
            .get("network_name")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .context("static network auth secret missing 'network_name'")?;

        let network_secret = map
            .get("network_secret")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let credential_secret = map
            .get("credential")
            .or_else(|| map.get("credential_secret"))
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let secure_mode = map
            .get("secure_mode")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
            .unwrap_or(credential_secret.is_some());

        let peers: Vec<String> = map
            .get("peers")
            .map(|raw| {
                raw.split([',', '\n', ';'])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let public_server_url = map
            .get("public_server_url")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let virtual_cidr = map
            .get("virtual_cidr")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let dns_domain = map
            .get("dns_domain")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "et.net.".to_owned());

        if network_secret.is_none() && credential_secret.is_none() && secure_mode {
            bail!("secure_mode requires either 'network_secret' or 'credential' in static secret");
        }

        Ok(Self {
            network_name,
            network_secret,
            credential_secret,
            secure_mode,
            peers,
            public_server_url,
            virtual_cidr,
            dns_domain,
        })
    }
}

/// Decentralized EasyTier control-plane provider requiring no `easytier-web` server.
#[derive(Debug, Clone)]
pub struct StaticSecretProvider {
    config: StaticSecretConfig,
}

impl StaticSecretProvider {
    pub fn new(config: StaticSecretConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl NetworkAuthProvider for StaticSecretProvider {
    async fn ensure_identity(&self, req: &IdentityRequest) -> anyhow::Result<ProvisionedIdentity> {
        let bootstrap = if !self.config.peers.is_empty() {
            BootstrapPeers::Manual {
                peer_urls: self.config.peers.clone(),
            }
        } else if let Some(url) = &self.config.public_server_url {
            BootstrapPeers::PublicServer { url: url.clone() }
        } else {
            BootstrapPeers::Standalone
        };

        let auth = if let Some(cred_secret) = &self.config.credential_secret {
            AuthMaterial::Credential {
                credential_id: format!("static-{}", req.key),
                credential_secret: cred_secret.clone(),
                expiry_unix: 0,
            }
        } else {
            AuthMaterial::NetworkSecret {
                secret: self.config.network_secret.clone().unwrap_or_default(),
                secure_mode: self.config.secure_mode,
            }
        };

        Ok(ProvisionedIdentity {
            network_name: self.config.network_name.clone(),
            bootstrap,
            virtual_cidr: self.config.virtual_cidr.clone(),
            dns_domain: self.config.dns_domain.clone(),
            auth,
        })
    }

    async fn revoke_identity(&self, _credential_id: Option<&str>) -> anyhow::Result<()> {
        // Decentralized mode has no central control-plane state to revoke.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn static_secret_provider_builds_manual_and_credential_identities() {
        let mut map = BTreeMap::new();
        map.insert("network_name".into(), "k8s-mesh".into());
        map.insert("network_secret".into(), "super-secret".into());
        map.insert(
            "peers".into(),
            "tcp://10.0.0.1:11010, udp://10.0.0.2:11010".into(),
        );
        map.insert("secure_mode".into(), "true".into());
        map.insert("dns_domain".into(), "corp.et.".into());

        let cfg = StaticSecretConfig::from_map(&map).unwrap();
        let provider = StaticSecretProvider::new(cfg);
        let id = provider
            .ensure_identity(&IdentityRequest {
                key: "svc-web".into(),
                hostname: "web".into(),
                ..Default::default()
            })
            .await
            .unwrap();

        assert_eq!(id.network_name, "k8s-mesh");
        assert_eq!(id.dns_domain, "corp.et.");
        assert_eq!(
            id.bootstrap,
            BootstrapPeers::Manual {
                peer_urls: vec!["tcp://10.0.0.1:11010".into(), "udp://10.0.0.2:11010".into(),]
            }
        );
        assert_eq!(
            id.auth,
            AuthMaterial::NetworkSecret {
                secret: "super-secret".into(),
                secure_mode: true
            }
        );
        provider.revoke_identity(None).await.unwrap();
    }
}
