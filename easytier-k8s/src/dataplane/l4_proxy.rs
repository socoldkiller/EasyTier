use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use dashmap::DashMap;
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Mutex,
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

use crate::proxy_spec::config::{EgressTarget, L4EgressRule, L4IngressRule, L4Protocol};

use super::core_runner::{EmbeddedCoreDriver, PortForwardSpec};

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
                    spawn_tcp_forwarder(
                        listener,
                        rule.target_host.clone(),
                        rule.target_port,
                        cancel.clone(),
                    )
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
                    let target = target.clone();
                    tokio::spawn(async move {
                        if let Ok(mut outbound) = TcpStream::connect(&target).await {
                            let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                        }
                    });
                }
            }
        }
    })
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
