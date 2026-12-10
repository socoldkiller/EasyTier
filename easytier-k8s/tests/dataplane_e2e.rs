use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use easytier::proto::{
    api::instance::{PeerManageRpc, PeerManageRpcClientFactory, ShowNodeInfoRequest},
    rpc::standalone::runtime_rpc_dialer,
    rpc_types::controller::BaseController,
};
use easytier_core::{connectivity::protocol::raw::TunnelDialer, rpc::bidirect::BidirectRpcManager};
use easytier_k8s::{
    auth::{AuthMaterial, BootstrapPeers, ProvisionedIdentity},
    crd::MappedRouteSpec,
    dataplane::{
        core_runner::{EmbeddedCoreDriver, PortForwardSpec, parse_node_ipv4},
        l4_proxy::{L4IngressManager, resolve_and_sync_egress_rules},
    },
    proxy_spec::config::{
        EgressTarget, L4EgressRule, L4IngressRule, L4Protocol, ProxyRuntimeConfig,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

fn find_free_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn build_node_config(
    network_name: &str,
    network_secret: &str,
    hostname: &str,
    virtual_ipv4: &str,
    listeners: Vec<String>,
    peers: Vec<String>,
) -> ProxyRuntimeConfig {
    let bootstrap = if peers.is_empty() {
        BootstrapPeers::Standalone
    } else {
        BootstrapPeers::Manual { peer_urls: peers }
    };
    ProxyRuntimeConfig {
        identity: ProvisionedIdentity {
            network_name: network_name.to_owned(),
            bootstrap,
            virtual_cidr: Some("10.144.0.0/24".to_owned()),
            dns_domain: "et.net.".to_owned(),
            auth: AuthMaterial::NetworkSecret {
                secret: network_secret.to_owned(),
                secure_mode: true,
            },
        },
        hostname: hostname.to_owned(),
        static_virtual_ipv4: Some(virtual_ipv4.to_owned()),
        tun_enabled: false,
        mtu: Some(1380),
        listeners,
        exit_node: false,
        disable_relay_data: false,
        enable_foreign_relay: false,
        advertise_routes: Vec::new(),
        mapped_routes: Vec::new(),
        l4_ingress: Vec::new(),
        l4_egress: Vec::new(),
        tls_secret_name: None,
    }
}

async fn wait_for_route(driver: &EmbeddedCoreDriver, target_hostname: &str) {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(resp) = driver.list_routes().await
                && resp
                    .routes
                    .iter()
                    .any(|r| r.hostname == target_hostname && r.ipv4_addr.is_some())
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for EasyTier route to '{target_hostname}'"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_node_secure_overlay_l4_and_connector_e2e() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let net_name = format!("k8s-e2e-{}", uuid::Uuid::new_v4());
    let net_secret = "k8s-e2e-secret-1234";
    let listen_port = find_free_tcp_port();
    let listen_url = format!("tcp://127.0.0.1:{listen_port}");

    let debug_rpc_port = find_free_tcp_port();
    let debug_rpc_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, debug_rpc_port));

    // Node A: K8s Proxy Pod (10.144.0.10/24) with localhost debug RPC portal enabled
    let proxy_cfg = build_node_config(
        &net_name,
        net_secret,
        "k8s-proxy",
        "10.144.0.10/24",
        vec![listen_url.clone()],
        Vec::new(),
    );
    let proxy_node = Arc::new(
        EmbeddedCoreDriver::start(&proxy_cfg, "k8s-proxy", &[], Some(debug_rpc_addr))
            .await
            .expect("start proxy EasyTier node"),
    );

    // Node B: Remote EasyTier Peer (10.144.0.20/24)
    let peer_cfg = build_node_config(
        &net_name,
        net_secret,
        "remote-laptop",
        "10.144.0.20/24",
        Vec::new(),
        vec![listen_url],
    );
    let peer_node = Arc::new(
        EmbeddedCoreDriver::start(&peer_cfg, "remote-laptop", &[], None)
            .await
            .expect("start peer EasyTier node"),
    );

    wait_for_route(proxy_node.as_ref(), "remote-laptop").await;
    wait_for_route(peer_node.as_ref(), "k8s-proxy").await;

    let proxy_info = proxy_node.show_node_info().await.unwrap();
    assert_eq!(
        parse_node_ipv4(&proxy_info),
        Some(Ipv4Addr::new(10, 144, 0, 10))
    );

    // Verify localhost TCP debug RPC portal responds to external easytier-cli-style clients
    {
        let rpc_url: url::Url = format!("tcp://{debug_rpc_addr}").parse().unwrap();
        let tunnel = runtime_rpc_dialer(rpc_url)
            .connect()
            .await
            .expect("connect to localhost debug RPC portal");
        let bidirect = BidirectRpcManager::new().set_rx_timeout(Some(Duration::from_secs(5)));
        bidirect.run_with_tunnel(tunnel);
        let peer_cli = bidirect
            .rpc_client()
            .scoped_client::<PeerManageRpcClientFactory<BaseController>>(0, 0, "".to_owned());
        let cli_info = peer_cli
            .show_node_info(BaseController::default(), ShowNodeInfoRequest::default())
            .await
            .expect("show_node_info via TCP debug RPC portal")
            .node_info
            .expect("node_info present");
        assert_eq!(
            parse_node_ipv4(&cli_info),
            Some(Ipv4Addr::new(10, 144, 0, 10))
        );
    }

    // --- 1. L4 Service Ingress (Remote Peer -> Proxy Virtual IP -> Local Mock K8s Service / Nginx) ---
    let mock_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = mock_backend.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = mock_backend.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let ingress_svc_port = find_free_tcp_port();
    let l4_mgr = L4IngressManager::new(IpAddr::V4(Ipv4Addr::LOCALHOST));
    l4_mgr
        .reconcile(&[L4IngressRule {
            protocol: L4Protocol::Tcp,
            listen_port: ingress_svc_port,
            target_host: "127.0.0.1".to_owned(),
            target_port: backend_port,
            tls: None,
        }])
        .await
        .unwrap();

    // Dial from remote peer into proxy's EasyTier virtual IP using peer_node's PortForward
    let client_ingress_pf_port = find_free_tcp_port();
    peer_node
        .patch_port_forwards(&[PortForwardSpec {
            protocol: L4Protocol::Tcp,
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), client_ingress_pf_port),
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 144, 0, 10)), ingress_svc_port),
        }])
        .await
        .unwrap();

    let mut conn = TcpStream::connect(("127.0.0.1", client_ingress_pf_port))
        .await
        .unwrap();
    conn.write_all(b"hello-l4-ingress").await.unwrap();
    let mut reply = [0u8; 16];
    conn.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"hello-l4-ingress");

    // --- 2. L4 Service Egress + Dynamic peer-fqdn Resolution ---
    let remote_service_port = find_free_tcp_port();
    let remote_service_listener = TcpListener::bind(("127.0.0.1", remote_service_port))
        .await
        .unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = remote_service_listener.accept().await {
            tokio::spawn(async move {
                let _ = s.write_all(b"from-remote-peer").await;
            });
        }
    });

    let egress_local_port = find_free_tcp_port();
    let mut applied_pf = Vec::new();
    let resolved = resolve_and_sync_egress_rules(
        proxy_node.as_ref(),
        &[L4EgressRule {
            protocol: L4Protocol::Tcp,
            listen_port: egress_local_port,
            target: EgressTarget::PeerFqdn("remote-laptop.et.net".to_owned()),
            target_port: remote_service_port,
        }],
        "et.net.",
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        &mut applied_pf,
    )
    .await
    .unwrap();
    assert_eq!(resolved.len(), 1);
    assert_eq!(
        resolved[0].dst_addr,
        SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 144, 0, 20)),
            remote_service_port
        )
    );

    let mut egress_stream = TcpStream::connect(("127.0.0.1", egress_local_port))
        .await
        .unwrap();
    let mut egress_buf = [0u8; 16];
    egress_stream.read_exact(&mut egress_buf).await.unwrap();
    assert_eq!(&egress_buf, b"from-remote-peer");

    // --- 3. Connector Subnet Router: advertiseRoutes + EasyTier 1:1 mappedRoutes ---
    proxy_node
        .patch_proxy_networks(
            &["10.42.0.0/16".to_owned()],
            &[MappedRouteSpec {
                cidr: "10.43.0.0/16".to_owned(),
                mapped_cidr: "10.243.0.0/16".to_owned(),
            }],
        )
        .await
        .unwrap();

    // Verify remote peer observes both advertised and mapped CIDRs in its route table
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(routes) = peer_node.list_routes().await
                && let Some(proxy_route) = routes.routes.iter().find(|r| r.hostname == "k8s-proxy")
            {
                let has_plain = proxy_route
                    .proxy_cidrs
                    .iter()
                    .any(|c| c.contains("10.42.0.0/16"));
                let has_mapped = proxy_route
                    .proxy_cidrs
                    .iter()
                    .any(|c| c.contains("10.243.0.0/16"));
                if has_plain && has_mapped {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    })
    .await
    .expect("timed out waiting for Connector proxy_cidrs propagation to remote peer");

    // Clean shutdown
    l4_mgr.shutdown().await;
    peer_node.shutdown().await.unwrap();
    proxy_node.shutdown().await.unwrap();
}
