use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use anyhow::Context;
use dashmap::DashMap;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Mutex, watch},
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::proxy_spec::config::{
    EgressTarget, L4EgressRule, L4IngressRule, L4Protocol, TlsTerminationConfig,
};

use super::core_runner::{EmbeddedCoreDriver, PortForwardSpec};

const PROXY_BUF_SIZE: usize = 64 * 1024;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const TLS_RELOAD_INTERVAL: Duration = Duration::from_secs(60);

struct ActiveForwarder {
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

/// Manages live TCP and UDP L4 Ingress listeners (`127.0.0.1:<port>` -> K8s Service ClusterIP)
/// with zero-downtime reconciliation when rules change.
pub struct L4IngressManager {
    bind_ip: IpAddr,
    active: Mutex<HashMap<L4IngressRule, ActiveForwarder>>,
}

impl L4IngressManager {
    pub fn new(bind_ip: IpAddr) -> Self {
        Self {
            bind_ip,
            active: Mutex::new(HashMap::new()),
        }
    }

    pub async fn reconcile(&self, desired: &[L4IngressRule]) -> anyhow::Result<()> {
        let desired_set: HashSet<L4IngressRule> = desired.iter().cloned().collect();
        let mut active = self.active.lock().await;

        // Stop removed rules
        let to_remove: Vec<L4IngressRule> = active
            .keys()
            .filter(|rule| !desired_set.contains(*rule))
            .cloned()
            .collect();
        for rule in to_remove {
            if let Some(entry) = active.remove(&rule) {
                entry.cancel.cancel();
                entry.task.abort();
            }
        }

        // Start newly added rules
        for rule in desired_set {
            if active.contains_key(&rule) {
                continue;
            }
            let bind_addr = SocketAddr::new(self.bind_ip, rule.listen_port);
            let cancel = CancellationToken::new();
            let task = match rule.protocol {
                L4Protocol::Tcp => {
                    let listener = TcpListener::bind(bind_addr).await?;
                    if let Some(tls) = &rule.tls {
                        spawn_tls_forwarder(
                            listener,
                            rule.target_host.clone(),
                            rule.target_port,
                            tls.clone(),
                            cancel.clone(),
                        )?
                    } else {
                        spawn_tcp_forwarder(
                            listener,
                            rule.target_host.clone(),
                            rule.target_port,
                            cancel.clone(),
                        )
                    }
                }
                L4Protocol::Udp => {
                    let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
                    spawn_udp_forwarder(
                        socket,
                        rule.target_host.clone(),
                        rule.target_port,
                        cancel.clone(),
                    )
                }
            };
            active.insert(rule, ActiveForwarder { cancel, task });
        }

        Ok(())
    }

    pub async fn shutdown(&self) {
        let mut active = self.active.lock().await;
        for (_, entry) in active.drain() {
            entry.cancel.cancel();
            entry.task.abort();
        }
    }
}

fn spawn_tcp_forwarder(
    listener: TcpListener,
    target_host: String,
    target_port: u16,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let target = format!("{target_host}:{target_port}");
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut inbound, _peer)) = accepted else {
                        break;
                    };
                    let _ = inbound.set_nodelay(true);
                    let target = target.clone();
                    tokio::spawn(async move {
                        if let Ok(mut outbound) = TcpStream::connect(&target).await {
                            let _ = outbound.set_nodelay(true);
                            let _ = tokio::io::copy_bidirectional_with_sizes(
                                &mut inbound,
                                &mut outbound,
                                PROXY_BUF_SIZE,
                                PROXY_BUF_SIZE,
                            )
                            .await;
                        }
                    });
                }
            }
        }
    })
}

pub(crate) fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> anyhow::Result<TlsAcceptor> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .with_context(|| format!("failed to open TLS certificate at {}", cert_path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("failed to parse TLS certificate at {}", cert_path.display()))?;
    anyhow::ensure!(
        !certs.is_empty(),
        "TLS certificate file {} contains no certificates",
        cert_path.display()
    );

    let key = PrivateKeyDer::from_pem_file(key_path)
        .with_context(|| format!("failed to load TLS private key at {}", key_path.display()))?;

    let mut server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("failed to build rustls ServerConfig")?;
    // Terminate HTTPS as HTTP/1.1 since upstream forwarding is transparent L4 to HTTP/1.1 + WS backends.
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CertStamp {
    cert_target: Option<PathBuf>,
    cert_mtime: Option<SystemTime>,
    key_target: Option<PathBuf>,
    key_mtime: Option<SystemTime>,
}

fn read_cert_stamp(cert_path: &Path, key_path: &Path) -> CertStamp {
    CertStamp {
        cert_target: std::fs::canonicalize(cert_path).ok(),
        cert_mtime: std::fs::metadata(cert_path).and_then(|m| m.modified()).ok(),
        key_target: std::fs::canonicalize(key_path).ok(),
        key_mtime: std::fs::metadata(key_path).and_then(|m| m.modified()).ok(),
    }
}

fn spawn_tls_forwarder(
    listener: TcpListener,
    target_host: String,
    target_port: u16,
    tls: TlsTerminationConfig,
    cancel: CancellationToken,
) -> anyhow::Result<JoinHandle<()>> {
    let cert_path = PathBuf::from(&tls.cert_path);
    let key_path = PathBuf::from(&tls.key_path);
    let initial = Arc::new(load_tls_acceptor(&cert_path, &key_path)?);
    let (tx, rx) = watch::channel(initial);

    let cancel_reload = cancel.clone();
    tokio::spawn(async move {
        let mut last_stamp = read_cert_stamp(&cert_path, &key_path);
        let mut tick = tokio::time::interval(TLS_RELOAD_INTERVAL);
        tick.tick().await;
        loop {
            tokio::select! {
                _ = cancel_reload.cancelled() => break,
                _ = tick.tick() => {
                    let stamp = read_cert_stamp(&cert_path, &key_path);
                    if stamp != last_stamp {
                        match load_tls_acceptor(&cert_path, &key_path) {
                            Ok(next) => {
                                tx.send_replace(Arc::new(next));
                                last_stamp = stamp;
                                tracing::info!(
                                    cert = %cert_path.display(),
                                    "reloaded TLS certificate for L4 ingress listener"
                                );
                            }
                            Err(err) => {
                                tracing::warn!(
                                    ?err,
                                    cert = %cert_path.display(),
                                    "failed to reload rotated TLS certificate; keeping previous acceptor"
                                );
                            }
                        }
                    }
                }
            }
        }
    });

    Ok(tokio::spawn(async move {
        let target = format!("{target_host}:{target_port}");
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((inbound, _peer)) = accepted else {
                        break;
                    };
                    let _ = inbound.set_nodelay(true);
                    let acceptor = rx.borrow().clone();
                    let target = target.clone();
                    tokio::spawn(async move {
                        let Ok(Ok(mut tls_stream)) =
                            tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(inbound))
                                .await
                        else {
                            return;
                        };
                        if let Ok(mut outbound) = TcpStream::connect(&target).await {
                            let _ = outbound.set_nodelay(true);
                            let _ = tokio::io::copy_bidirectional_with_sizes(
                                &mut tls_stream,
                                &mut outbound,
                                PROXY_BUF_SIZE,
                                PROXY_BUF_SIZE,
                            )
                            .await;
                        }
                    });
                }
            }
        }
    }))
}

fn spawn_udp_forwarder(
    front: Arc<UdpSocket>,
    target_host: String,
    target_port: u16,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        struct UdpSession {
            upstream: Arc<UdpSocket>,
            last_seen: Instant,
        }
        let sessions: Arc<DashMap<SocketAddr, UdpSession>> = Arc::new(DashMap::new());
        let target = format!("{target_host}:{target_port}");
        let mut buf = vec![0u8; 65535];

        let sessions_gc = sessions.clone();
        let cancel_gc = cancel.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tokio::select! {
                    _ = cancel_gc.cancelled() => break,
                    _ = tick.tick() => {
                        let now = Instant::now();
                        sessions_gc.retain(|_, s: &mut UdpSession| now.duration_since(s.last_seen) < Duration::from_secs(120));
                    }
                }
            }
        });

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                recv = front.recv_from(&mut buf) => {
                    let Ok((len, client_addr)) = recv else {
                        break;
                    };
                    let payload = &buf[..len];
                    let upstream = if let Some(mut entry) = sessions.get_mut(&client_addr) {
                        entry.last_seen = Instant::now();
                        entry.upstream.clone()
                    } else {
                        let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
                            continue;
                        };
                        if sock.connect(&target).await.is_err() {
                            continue;
                        }
                        let sock = Arc::new(sock);
                        sessions.insert(client_addr, UdpSession {
                            upstream: sock.clone(),
                            last_seen: Instant::now(),
                        });
                        let front_clone = front.clone();
                        let sock_clone = sock.clone();
                        let cancel_clone = cancel.clone();
                        tokio::spawn(async move {
                            let mut rbuf = vec![0u8; 65535];
                            loop {
                                tokio::select! {
                                    _ = cancel_clone.cancelled() => break,
                                    res = tokio::time::timeout(Duration::from_secs(120), sock_clone.recv(&mut rbuf)) => {
                                        match res {
                                            Ok(Ok(n)) => {
                                                let _ = front_clone.send_to(&rbuf[..n], client_addr).await;
                                            }
                                            _ => break,
                                        }
                                    }
                                }
                            }
                        });
                        sock
                    };
                    let _ = upstream.send(payload).await;
                }
            }
        }
    })
}

/// Resolves Egress rules (both static `peer-ip` and dynamic `peer-fqdn` against EasyTier's
/// live OSPF route table) into concrete `PortForwardSpec` entries and hot-patches `easytier-core`.
pub async fn resolve_and_sync_egress_rules(
    driver: &EmbeddedCoreDriver,
    rules: &[L4EgressRule],
    dns_domain: &str,
    bind_ip: IpAddr,
    last_applied: &mut Vec<PortForwardSpec>,
) -> anyhow::Result<Vec<PortForwardSpec>> {
    let routes = if rules
        .iter()
        .any(|r| matches!(r.target, EgressTarget::PeerFqdn(_)))
    {
        driver.list_routes().await?.routes
    } else {
        Vec::new()
    };

    let clean_domain = dns_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut resolved = Vec::new();

    for rule in rules {
        let target_ip: Option<Ipv4Addr> = match &rule.target {
            EgressTarget::PeerIp(ip) => Some(*ip),
            EgressTarget::PeerFqdn(fqdn) => {
                let normalized = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
                let short_name = if !clean_domain.is_empty()
                    && normalized.ends_with(&format!(".{clean_domain}"))
                {
                    normalized
                        .trim_end_matches(&format!(".{clean_domain}"))
                        .to_owned()
                } else {
                    normalized
                };
                routes.iter().find_map(|route| {
                    if route.hostname.trim().to_ascii_lowercase() == short_name {
                        route
                            .ipv4_addr
                            .as_ref()
                            .and_then(|inet| inet.address)
                            .map(Ipv4Addr::from)
                    } else {
                        None
                    }
                })
            }
        };

        if let Some(ip) = target_ip {
            resolved.push(PortForwardSpec {
                protocol: rule.protocol,
                bind_addr: SocketAddr::new(bind_ip, rule.listen_port),
                dst_addr: SocketAddr::new(IpAddr::V4(ip), rule.target_port),
            });
        }
    }

    if &resolved != last_applied {
        driver.patch_port_forwards(&resolved).await?;
        *last_applied = resolved.clone();
    }

    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBnTCCAUKgAwIBAgIUUB2U3HPv7jDXg7vmn5FnXPe8RR4wCgYIKoZIzj0EAwIw\n\
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIxMDE4MDU1NloYDzIxMjYxMTE2\n\
MTgwNTU2WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO\n\
PQMBBwNCAAQArvk6He6aaE2VyVS+cKc+f1RvMCfR+jwUv71NdaKLBgt5kdW8FKsN\n\
1vjQXZCioB+7WJBUSZTsPm3vLF8mvJ33o3AwbjAdBgNVHQ4EFgQUz/OBLDUYFaHd\n\
7n3hc+aYT0tn3ywwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0l\n\
BAwwCgYIKwYBBQUHAwEwGgYDVR0RBBMwEYIJbG9jYWxob3N0hwR/AAABMAoGCCqG\n\
SM49BAMCA0kAMEYCIQC1uDk80vCymUjXiEfx9i+euXHgmjezNgSHikfPriOj+gIh\n\
APsetPSHjS5xS/UiHCWyy1Eg2ezVo1Q7x+TKZxKLay5b\n\
-----END CERTIFICATE-----\n";

    const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg7xROfepRMimwEbm7\n\
eDx4a/MYX6eYrV8r1laowOqVtoehRANCAAQArvk6He6aaE2VyVS+cKc+f1RvMCfR\n\
+jwUv71NdaKLBgt5kdW8FKsN1vjQXZCioB+7WJBUSZTsPm3vLF8mvJ33\n\
-----END PRIVATE KEY-----\n";

    #[tokio::test]
    async fn tls_termination_forwards_bidirectional_traffic() {
        let _ = rustls::crypto::ring::default_provider().install_default();

        let dir = std::env::temp_dir().join(format!("et-k8s-tls-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("tls.crt");
        let key_path = dir.join("tls.key");
        std::fs::write(&cert_path, TEST_CERT_PEM).unwrap();
        std::fs::write(&key_path, TEST_KEY_PEM).unwrap();

        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_port = backend.local_addr().unwrap().port();
        let backend_task = tokio::spawn(async move {
            let (mut sock, _) = backend.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
        });

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tls_port = probe.local_addr().unwrap().port();
        drop(probe);

        let mgr = L4IngressManager::new(IpAddr::V4(Ipv4Addr::LOCALHOST));
        mgr.reconcile(&[L4IngressRule {
            protocol: L4Protocol::Tcp,
            listen_port: tls_port,
            target_host: "127.0.0.1".to_owned(),
            target_port: backend_port,
            tls: Some(TlsTerminationConfig {
                cert_path: cert_path.to_string_lossy().into_owned(),
                key_path: key_path.to_string_lossy().into_owned(),
            }),
        }])
        .await
        .unwrap();

        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(TEST_CERT_PEM.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let client_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let tcp = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = connector.connect(server_name, tcp).await.unwrap();

        tls.write_all(b"hello-easytier-tls").await.unwrap();
        let mut resp = [0u8; 18];
        tls.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"hello-easytier-tls");

        mgr.shutdown().await;
        backend_task.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
