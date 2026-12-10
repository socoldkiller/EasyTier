use std::sync::Arc;

use anyhow::{Context, bail};
use async_trait::async_trait;
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use super::{
    AuthMaterial, BootstrapPeers, IdentityRequest, NetworkAuthProvider, ProvisionedIdentity,
};

/// Configuration for connecting `easytier-operator` to an `easytier-web` Central Console.
#[derive(Debug, Clone)]
pub struct CentralWebConfig {
    pub base_url: String,
    pub network_id: String,
    pub username: String,
    pub password: String,
    pub dns_domain: String,
}

#[derive(Debug, Deserialize)]
struct NetworkDetailResp {
    network_name: String,
    network_secret: String,
    networking_method: String,
    virtual_cidr: Option<String>,
    secure_mode: bool,
    public_server_url: Option<String>,
    #[serde(default)]
    peer_urls: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct GatewayInfoResp {
    enabled: bool,
    peer_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ListCredentialsResp {
    credentials: Vec<CredentialInfoResp>,
}

#[derive(Debug, Clone, Deserialize)]
struct CredentialInfoResp {
    credential_id: String,
    credential_secret: String,
    expiry_unix: i64,
    reusable: bool,
    #[serde(default)]
    acl_groups: Vec<String>,
    #[serde(default)]
    allow_relay: bool,
    #[serde(default)]
    allowed_proxy_cidrs: Vec<String>,
}

#[derive(Debug, Serialize)]
struct GenerateCredentialBody<'a> {
    ttl_seconds: u32,
    credential_id: &'a str,
    reusable: bool,
    acl_groups: &'a [String],
    allow_relay: bool,
    allowed_proxy_cidrs: &'a [String],
}

/// Control-plane provider integrating with `easytier-web`'s Central Network REST API.
///
/// In Secure Mode networks, mints scoped temporary X25519 credentials per workload
/// (with `acl_groups`, `allow_relay`, and `allowed_proxy_cidrs`), renews credentials
/// automatically before expiry, and revokes them on resource deletion.
pub struct CentralWebProvider {
    config: CentralWebConfig,
    client: Client,
    auth_lock: Arc<Mutex<bool>>,
}

impl CentralWebProvider {
    pub fn new(config: CentralWebConfig) -> anyhow::Result<Self> {
        let client = Client::builder()
            .cookie_store(true)
            .build()
            .context("failed to build reqwest client for easytier-web")?;
        Ok(Self {
            config: CentralWebConfig {
                base_url: config.base_url.trim_end_matches('/').to_owned(),
                ..config
            },
            client,
            auth_lock: Arc::new(Mutex::new(false)),
        })
    }

    async fn login(&self) -> anyhow::Result<()> {
        let url = format!("{}/api/v1/auth/login", self.config.base_url);
        let resp = self
            .client
            .post(&url)
            .json(&serde_json::json!({
                "username": self.config.username,
                "password": self.config.password,
            }))
            .send()
            .await
            .with_context(|| format!("failed to connect to easytier-web at {url}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("easytier-web login failed ({status}): {body}");
        }
        Ok(())
    }

    async fn ensure_logged_in(&self) -> anyhow::Result<()> {
        let mut logged_in = self.auth_lock.lock().await;
        if !*logged_in {
            self.login().await?;
            *logged_in = true;
        }
        Ok(())
    }

    async fn send_authed<F, Fut>(&self, make_req: F) -> anyhow::Result<reqwest::Response>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<reqwest::Response, reqwest::Error>>,
    {
        self.ensure_logged_in().await?;
        let resp = make_req().await?;
        if resp.status() == StatusCode::UNAUTHORIZED {
            let mut logged_in = self.auth_lock.lock().await;
            self.login().await?;
            *logged_in = true;
            drop(logged_in);
            return Ok(make_req().await?);
        }
        Ok(resp)
    }

    async fn fetch_network_detail(&self) -> anyhow::Result<NetworkDetailResp> {
        let url = format!(
            "{}/api/v1/networks/{}",
            self.config.base_url, self.config.network_id
        );
        let resp = self.send_authed(|| self.client.get(&url).send()).await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("GET {url} failed ({status}): {body}");
        }
        Ok(resp.json().await?)
    }

    async fn fetch_gateway_info(&self) -> anyhow::Result<Option<String>> {
        let url = format!("{}/api/v1/networks/gateway-info", self.config.base_url);
        let resp = self.send_authed(|| self.client.get(&url).send()).await?;
        if !resp.status().is_success() {
            return Ok(None);
        }
        let info: GatewayInfoResp = resp.json().await?;
        Ok(info.enabled.then_some(info.peer_url).flatten())
    }

    async fn list_credentials(&self) -> anyhow::Result<Vec<CredentialInfoResp>> {
        let url = format!(
            "{}/api/v1/networks/{}/credentials",
            self.config.base_url, self.config.network_id
        );
        let resp = self.send_authed(|| self.client.get(&url).send()).await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("GET {url} failed ({status}): {body}");
        }
        let parsed: ListCredentialsResp = resp.json().await?;
        Ok(parsed.credentials)
    }

    async fn create_credential(&self, req: &IdentityRequest) -> anyhow::Result<CredentialInfoResp> {
        let url = format!(
            "{}/api/v1/networks/{}/credentials",
            self.config.base_url, self.config.network_id
        );
        let body = GenerateCredentialBody {
            ttl_seconds: req.ttl_seconds.max(60),
            credential_id: &req.key,
            reusable: req.reusable,
            acl_groups: &req.acl_groups,
            allow_relay: req.allow_relay,
            allowed_proxy_cidrs: &req.allowed_proxy_cidrs,
        };
        let resp = self
            .send_authed(|| self.client.post(&url).json(&body).send())
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("POST {url} failed ({status}): {text}");
        }
        Ok(resp.json().await?)
    }

    async fn delete_credential(&self, credential_id: &str) -> anyhow::Result<()> {
        let url = format!(
            "{}/api/v1/networks/{}/credentials/{}",
            self.config.base_url, self.config.network_id, credential_id
        );
        let resp = self.send_authed(|| self.client.delete(&url).send()).await?;
        if resp.status() == StatusCode::NOT_FOUND || resp.status().is_success() {
            return Ok(());
        }
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        bail!("DELETE {url} failed ({status}): {text}");
    }

    fn credential_matches_and_fresh(existing: &CredentialInfoResp, req: &IdentityRequest) -> bool {
        let now = chrono::Utc::now().timestamp();
        let renew_margin = (i64::from(req.ttl_seconds) / 5).max(30);
        if existing.expiry_unix <= now + renew_margin {
            return false;
        }
        existing.reusable == req.reusable
            && existing.allow_relay == req.allow_relay
            && existing.acl_groups == req.acl_groups
            && existing.allowed_proxy_cidrs == req.allowed_proxy_cidrs
    }
}

#[async_trait]
impl NetworkAuthProvider for CentralWebProvider {
    async fn ensure_identity(&self, req: &IdentityRequest) -> anyhow::Result<ProvisionedIdentity> {
        let detail = self.fetch_network_detail().await?;
        let bootstrap = match detail.networking_method.as_str() {
            "gateway" => {
                let peer_url = self
                    .fetch_gateway_info()
                    .await?
                    .or_else(|| detail.peer_urls.first().cloned())
                    .context("central network is in gateway mode but gateway peer_url is absent")?;
                BootstrapPeers::Gateway { peer_url }
            }
            "public_server" => BootstrapPeers::PublicServer {
                url: detail
                    .public_server_url
                    .clone()
                    .or_else(|| detail.peer_urls.first().cloned())
                    .unwrap_or_default(),
            },
            "manual" => BootstrapPeers::Manual {
                peer_urls: detail.peer_urls.clone(),
            },
            _ => BootstrapPeers::Standalone,
        };

        let auth = if detail.secure_mode {
            let credentials = self.list_credentials().await?;
            let chosen =
                if let Some(existing) = credentials.iter().find(|c| c.credential_id == req.key) {
                    if Self::credential_matches_and_fresh(existing, req) {
                        existing.clone()
                    } else {
                        self.delete_credential(&req.key).await?;
                        self.create_credential(req).await?
                    }
                } else {
                    self.create_credential(req).await?
                };
            AuthMaterial::Credential {
                credential_id: chosen.credential_id,
                credential_secret: chosen.credential_secret,
                expiry_unix: chosen.expiry_unix,
            }
        } else {
            AuthMaterial::NetworkSecret {
                secret: detail.network_secret,
                secure_mode: false,
            }
        };

        Ok(ProvisionedIdentity {
            network_name: detail.network_name,
            bootstrap,
            virtual_cidr: detail.virtual_cidr,
            dns_domain: self.config.dns_domain.clone(),
            auth,
        })
    }

    async fn revoke_identity(&self, credential_id: Option<&str>) -> anyhow::Result<()> {
        if let Some(id) = credential_id {
            self.delete_credential(id).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Json, Router,
        extract::{Path, State},
        http::HeaderMap,
        routing::{delete, get, post},
    };
    use parking_lot::Mutex as SyncMutex;

    #[derive(Default)]
    struct MockState {
        login_calls: usize,
        next_secret_id: usize,
        force_unauth_once: bool,
        credentials: Vec<CredentialInfoResp>,
    }

    #[tokio::test]
    async fn central_web_provider_handles_login_mint_drift_rotation_and_revoke() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let state = Arc::new(SyncMutex::new(MockState {
            login_calls: 0,
            next_secret_id: 0,
            force_unauth_once: true,
            credentials: Vec::new(),
        }));

        let app = Router::new()
            .route(
                "/api/v1/auth/login",
                post(|State(st): State<Arc<SyncMutex<MockState>>>| async move {
                    st.lock().login_calls += 1;
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        axum::http::header::SET_COOKIE,
                        "et_session=ok; Path=/".parse().unwrap(),
                    );
                    (headers, StatusCode::OK)
                }),
            )
            .route(
                "/api/v1/networks/{id}",
                get(|State(st): State<Arc<SyncMutex<MockState>>>| async move {
                    let mut guard = st.lock();
                    if guard.force_unauth_once {
                        guard.force_unauth_once = false;
                        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({})));
                    }
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "network_name": "central-mesh",
                            "network_secret": "ignored-in-secure-mode",
                            "networking_method": "gateway",
                            "virtual_cidr": "10.144.0.0/24",
                            "secure_mode": true,
                            "public_server_url": null,
                            "peer_urls": []
                        })),
                    )
                }),
            )
            .route(
                "/api/v1/networks/gateway-info",
                get(|| async {
                    Json(serde_json::json!({
                        "enabled": true,
                        "peer_url": "tcp://gw.example.com:11010"
                    }))
                }),
            )
            .route(
                "/api/v1/networks/{id}/credentials",
                get(|State(st): State<Arc<SyncMutex<MockState>>>| async move {
                    let list: Vec<_> = st
                        .lock()
                        .credentials
                        .iter()
                        .map(|c| {
                            serde_json::json!({
                                "credential_id": c.credential_id,
                                "credential_secret": c.credential_secret,
                                "expiry_unix": c.expiry_unix,
                                "reusable": c.reusable,
                                "acl_groups": c.acl_groups,
                                "allow_relay": c.allow_relay,
                                "allowed_proxy_cidrs": c.allowed_proxy_cidrs,
                            })
                        })
                        .collect();
                    Json(serde_json::json!({ "credentials": list }))
                })
                .post(
                    |State(st): State<Arc<SyncMutex<MockState>>>,
                     Json(body): Json<serde_json::Value>| async move {
                        let mut guard = st.lock();
                        guard.next_secret_id += 1;
                        let secret_id = guard.next_secret_id;
                        let cred = CredentialInfoResp {
                            credential_id: body["credential_id"].as_str().unwrap().to_owned(),
                            credential_secret: format!("secret-{secret_id}"),
                            expiry_unix: chrono::Utc::now().timestamp()
                                + body["ttl_seconds"].as_i64().unwrap(),
                            reusable: body["reusable"].as_bool().unwrap(),
                            acl_groups: serde_json::from_value(body["acl_groups"].clone())
                                .unwrap_or_default(),
                            allow_relay: body["allow_relay"].as_bool().unwrap_or(false),
                            allowed_proxy_cidrs: serde_json::from_value(
                                body["allowed_proxy_cidrs"].clone(),
                            )
                            .unwrap_or_default(),
                        };
                        guard.credentials.push(cred.clone());
                        Json(serde_json::json!({
                            "credential_id": cred.credential_id,
                            "credential_secret": cred.credential_secret,
                            "expiry_unix": cred.expiry_unix,
                            "reusable": cred.reusable,
                            "acl_groups": cred.acl_groups,
                            "allow_relay": cred.allow_relay,
                            "allowed_proxy_cidrs": cred.allowed_proxy_cidrs,
                        }))
                    },
                ),
            )
            .route(
                "/api/v1/networks/{id}/credentials/{cid}",
                delete(
                    |State(st): State<Arc<SyncMutex<MockState>>>,
                     Path((_, cid)): Path<(String, String)>| async move {
                        st.lock().credentials.retain(|c| c.credential_id != cid);
                        StatusCode::NO_CONTENT
                    },
                ),
            )
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let provider = CentralWebProvider::new(CentralWebConfig {
            base_url: format!("http://{addr}"),
            network_id: "00000000-0000-0000-0000-000000000001".into(),
            username: "admin".into(),
            password: "pw".into(),
            dns_domain: "et.net.".into(),
        })
        .unwrap();

        let mut req = IdentityRequest {
            key: "k8s-cn-1".into(),
            hostname: "cn-1".into(),
            reusable: false,
            acl_groups: vec!["k8s".into()],
            allow_relay: false,
            allowed_proxy_cidrs: vec!["10.42.0.0/16".into()],
            ttl_seconds: 3600,
        };
        // First call triggers initial login + 401 re-login + credential creation
        let id1 = provider.ensure_identity(&req).await.unwrap();
        assert_eq!(state.lock().login_calls, 2);
        assert_eq!(
            id1.bootstrap,
            BootstrapPeers::Gateway {
                peer_url: "tcp://gw.example.com:11010".into()
            }
        );
        let secret1 = match &id1.auth {
            AuthMaterial::Credential {
                credential_secret, ..
            } => credential_secret.clone(),
            _ => panic!("expected credential"),
        };

        // Second call with identical request reuses credential
        let id2 = provider.ensure_identity(&req).await.unwrap();
        assert_eq!(id1.auth, id2.auth);

        // Grant drift rotates credential
        req.allow_relay = true;
        let id3 = provider.ensure_identity(&req).await.unwrap();
        match &id3.auth {
            AuthMaterial::Credential {
                credential_secret, ..
            } => assert_ne!(credential_secret, &secret1),
            _ => panic!("expected credential"),
        }

        // Revoke deletes credential cleanly
        provider
            .revoke_identity(id3.auth.credential_id())
            .await
            .unwrap();
        assert!(state.lock().credentials.is_empty());
    }
}
