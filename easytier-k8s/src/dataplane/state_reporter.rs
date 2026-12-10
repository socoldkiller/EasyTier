use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use base64::Engine as _;
use k8s_openapi::api::core::v1::Secret;
use kube::{
    Api, Client,
    api::{Patch, PatchParams},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

use crate::proxy_spec::config::ProxyStateReport;

/// Shared liveness/readiness flags for the `/healthz` and `/readyz` HTTP probe server.
#[derive(Debug, Default)]
pub struct HealthState {
    alive: AtomicBool,
    ready: AtomicBool,
}

impl HealthState {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            alive: AtomicBool::new(true),
            ready: AtomicBool::new(false),
        })
    }

    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }
}

/// Spawns a dependency-free HTTP/1.1 probe server serving `/healthz` and `/readyz`.
pub async fn spawn_health_server(
    bind_addr: SocketAddr,
    state: Arc<HealthState>,
    cancel: CancellationToken,
) -> anyhow::Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break; };
                    let state = state.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 512];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        let req_line = String::from_utf8_lossy(&buf[..n]);
                        let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                        let (status_line, body) = match path {
                            "/healthz" if state.is_alive() => ("200 OK", "ok\n"),
                            "/healthz" => ("503 Service Unavailable", "not alive\n"),
                            "/readyz" if state.is_ready() => ("200 OK", "ready\n"),
                            "/readyz" => ("503 Service Unavailable", "not ready\n"),
                            _ => ("404 Not Found", "not found\n"),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    });
                }
            }
        }
    });
    Ok((local_addr, handle))
}

/// Patches `<state-secret>` `data["state-<pod_name>.json"]` with this Pod's live EasyTier identity.
pub async fn patch_state_secret(
    client: &Client,
    namespace: &str,
    secret_name: &str,
    report: &ProxyStateReport,
) -> anyhow::Result<()> {
    let api: Api<Secret> = Api::namespaced(client.clone(), namespace);
    let key = format!("state-{}.json", report.pod_name);
    let json_bytes = serde_json::to_vec(report)?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(json_bytes);
    let patch = serde_json::json!({
        "data": {
            key: b64
        }
    });
    api.patch(secret_name, &PatchParams::default(), &Patch::Merge(&patch))
        .await?;
    Ok(())
}
