use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
};

use anyhow::Context;
use clap::{Args, Parser, Subcommand, ValueEnum};
use easytier_k8s::{
    auth::{
        CentralWebConfig, CentralWebProvider, NetworkAuthProvider, StaticSecretConfig,
        StaticSecretProvider,
    },
    controller::{OperatorContext, run_all_controllers},
    crd::render_crds_yaml,
    dataplane::{
        ProxySupervisorOptions, run_proxy_supervisor,
        state_reporter::{HealthState, spawn_health_server},
    },
};
use k8s_openapi::api::core::v1::Secret;
use kube::{Api, Client};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum AuthMode {
    Static,
    CentralWeb,
}

#[derive(Parser, Debug)]
#[command(
    name = "easytier-operator",
    about = "Minimal Kubernetes Operator & embedded proxy runtime for EasyTier overlay networks."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Operator namespace where managed proxy workloads and Secrets are created.
    #[arg(long, env = "OPERATOR_NAMESPACE", default_value = "easytier-system")]
    operator_namespace: String,

    /// Container image used for managed proxy Pods.
    #[arg(
        long,
        env = "PROXY_IMAGE",
        default_value = "ghcr.io/socoldkiller/easytier-k8s:latest"
    )]
    proxy_image: String,

    /// Logical cluster identifier used when naming credentials in `easytier-web`.
    #[arg(long, env = "CLUSTER_ID", default_value = "default")]
    cluster_id: String,

    /// Default DNS domain suffix used for overlay FQDN display and peer-fqdn matching.
    #[arg(long, env = "DEFAULT_DNS_DOMAIN", default_value = "et.net.")]
    default_dns_domain: String,

    /// Optional cluster-wide default TLS Secret (`<name>` or `<namespace>/<name>`) for Service HTTPS termination.
    #[arg(long, env = "DEFAULT_TLS_SECRET")]
    default_tls_secret: Option<String>,

    /// Control-plane mode (`static` decentralized Secret or `central-web` easytier-web API).
    #[arg(long, env = "ET_AUTH_MODE", value_enum, default_value = "static")]
    auth_mode: AuthMode,

    /// Kubernetes Secret name (in `operator_namespace`) storing EasyTier network auth config.
    #[arg(long, env = "ET_AUTH_SECRET", default_value = "easytier-network-auth")]
    auth_secret: String,

    /// Health probe bind address (`/healthz` & `/readyz`).
    #[arg(long, env = "OPERATOR_HEALTH_ADDR", default_value = "0.0.0.0:9002")]
    health_addr: SocketAddr,
}

#[derive(Args, Debug)]
struct ProxyArgs {
    /// Path to the JSON ProxyRuntimeConfig mounted from the config Secret.
    #[arg(
        long,
        env = "ET_CONFIG_PATH",
        default_value = "/etc/easytier-k8s/config.json"
    )]
    config_path: PathBuf,

    /// Localhost TCP RPC portal port for `easytier-cli` debugging (set to 0 to disable).
    #[arg(long, env = "ET_RPC_PORT", default_value_t = 15888)]
    rpc_port: u16,

    /// Kubernetes Pod name (injected via Downward API).
    #[arg(long, env = "POD_NAME", default_value = "easytier-proxy-0")]
    pod_name: String,

    /// Kubernetes Pod namespace (injected via Downward API).
    #[arg(long, env = "POD_NAMESPACE", default_value = "easytier-system")]
    pod_namespace: String,

    /// Kubernetes Secret name where this Pod reports live status.
    #[arg(long, env = "ET_STATE_SECRET")]
    state_secret: Option<String>,

    /// Bind address for `/healthz` and `/readyz`.
    #[arg(long, env = "ET_HEALTH_ADDR", default_value = "0.0.0.0:9002")]
    health_addr: SocketAddr,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Print EasyTier Kubernetes CustomResourceDefinition (`Connector`) manifest as YAML to stdout.
    PrintCrds,
    /// Run the EasyTier Kubernetes Operator controllers.
    Run,
    /// Run the embedded EasyTier data-plane proxy inside a managed proxy Pod.
    Proxy(ProxyArgs),
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();

    if matches!(cli.command, Some(Commands::PrintCrds)) {
        print!("{}", render_crds_yaml()?);
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cancel = CancellationToken::new();
    let cancel_sig = cancel.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        cancel_sig.cancel();
    });

    if let Some(Commands::Proxy(args)) = cli.command {
        let rpc_portal =
            (args.rpc_port != 0).then(|| SocketAddr::from((Ipv4Addr::LOCALHOST, args.rpc_port)));
        let opts = ProxySupervisorOptions {
            config_path: args.config_path,
            rpc_portal,
            pod_name: args.pod_name,
            pod_namespace: args.pod_namespace,
            state_secret: args.state_secret,
            health_addr: args.health_addr,
        };
        return run_proxy_supervisor(opts, cancel).await;
    }

    let client = Client::try_default()
        .await
        .context("failed to initialize Kubernetes client")?;

    let auth_provider = build_auth_provider(&client, &cli).await?;
    let ctx = Arc::new(OperatorContext {
        client: client.clone(),
        operator_namespace: cli.operator_namespace.clone(),
        proxy_image: cli.proxy_image.clone(),
        cluster_id: cli.cluster_id.clone(),
        default_tls_secret: cli
            .default_tls_secret
            .clone()
            .filter(|s| !s.trim().is_empty()),
        auth_provider,
    });

    let health = HealthState::new();
    let (_health_addr, _health_task) =
        spawn_health_server(cli.health_addr, health.clone(), cancel.clone()).await?;

    health.set_ready(true);
    tracing::info!(
        namespace = %cli.operator_namespace,
        cluster_id = %cli.cluster_id,
        auth_mode = ?cli.auth_mode,
        "easytier-operator started"
    );

    run_all_controllers(ctx, cancel).await;
    Ok(())
}

async fn build_auth_provider(
    client: &Client,
    cli: &Cli,
) -> anyhow::Result<Arc<dyn NetworkAuthProvider>> {
    let secrets: Api<Secret> = Api::namespaced(client.clone(), &cli.operator_namespace);
    let secret = secrets.get(&cli.auth_secret).await.with_context(|| {
        format!(
            "failed to load auth Secret '{}/{}'",
            cli.operator_namespace, cli.auth_secret
        )
    })?;

    match cli.auth_mode {
        AuthMode::Static => {
            let cfg = StaticSecretConfig::from_k8s_secret(&secret)?;
            Ok(Arc::new(StaticSecretProvider::new(cfg)))
        }
        AuthMode::CentralWeb => {
            let get_str = |key: &str| -> anyhow::Result<String> {
                if let Some(bytes) = secret.data.as_ref().and_then(|d| d.get(key)) {
                    return Ok(String::from_utf8(bytes.0.clone())?.trim().to_owned());
                }
                if let Some(val) = secret.string_data.as_ref().and_then(|d| d.get(key)) {
                    return Ok(val.trim().to_owned());
                }
                anyhow::bail!("central-web auth Secret missing required key '{key}'")
            };
            let cfg = CentralWebConfig {
                base_url: get_str("base_url")?,
                network_id: get_str("network_id")?,
                username: get_str("username")?,
                password: get_str("password")?,
                dns_domain: get_str("dns_domain")
                    .unwrap_or_else(|_| cli.default_dns_domain.clone()),
            };
            Ok(Arc::new(CentralWebProvider::new(cfg)?))
        }
    }
}
