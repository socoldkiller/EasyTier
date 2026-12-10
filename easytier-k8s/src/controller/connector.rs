use std::{str::FromStr, sync::Arc, time::Duration};

use futures::StreamExt;
use kube::{
    Api, Resource, ResourceExt,
    api::{Patch, PatchParams},
    runtime::{
        Controller,
        controller::Action,
        finalizer::{self, Event as FinalizerEvent},
        watcher,
    },
};

use crate::{
    auth::IdentityRequest,
    crd::{
        Connector, ConnectorStatus, StatusCondition,
        annotations::{FIELD_MANAGER, FINALIZER},
    },
    proxy_spec::{
        builder::{ParentRef, sanitize_name},
        config::ProxyRuntimeConfig,
    },
};

use super::context::OperatorContext;

#[derive(Debug, thiserror::Error)]
pub enum ConnectorError {
    #[error("kubernetes error: {0}")]
    Kube(#[from] kube::Error),
    #[error("{0}")]
    Other(#[from] anyhow::Error),
}

pub fn connector_base_name(name: &str) -> String {
    sanitize_name(&format!("et-cn-{name}"))
}

pub async fn reconcile_connector(
    cn: Arc<Connector>,
    ctx: Arc<OperatorContext>,
) -> Result<Action, finalizer::Error<ConnectorError>> {
    let api: Api<Connector> = Api::all(ctx.client.clone());
    finalizer::finalizer(&api, FINALIZER, cn, |event| async {
        match event {
            FinalizerEvent::Apply(cn) => apply_connector(cn, ctx.clone()).await,
            FinalizerEvent::Cleanup(cn) => cleanup_connector(cn, ctx.clone()).await,
        }
    })
    .await
}

async fn apply_connector(
    cn: Arc<Connector>,
    ctx: Arc<OperatorContext>,
) -> Result<Action, ConnectorError> {
    let name = cn.name_any();
    let api: Api<Connector> = Api::all(ctx.client.clone());

    let advertise_routes = cn
        .spec
        .subnet_router
        .as_ref()
        .map(|sr| sr.advertise_routes.clone())
        .unwrap_or_default();
    let mapped_routes = cn
        .spec
        .subnet_router
        .as_ref()
        .map(|sr| sr.mapped_routes.clone())
        .unwrap_or_default();

    for raw in &advertise_routes {
        if cidr::Ipv4Cidr::from_str(raw).is_err() {
            patch_connector_status(
                &api,
                &name,
                ConnectorStatus {
                    conditions: vec![StatusCondition::not_ready(
                        "InvalidRoute",
                        format!("invalid advertiseRoute CIDR '{raw}'"),
                    )],
                    ..Default::default()
                },
            )
            .await?;
            return Ok(Action::await_change());
        }
    }
    for m in &mapped_routes {
        if cidr::Ipv4Cidr::from_str(&m.cidr).is_err()
            || cidr::Ipv4Cidr::from_str(&m.mapped_cidr).is_err()
        {
            patch_connector_status(
                &api,
                &name,
                ConnectorStatus {
                    conditions: vec![StatusCondition::not_ready(
                        "InvalidMappedRoute",
                        format!("invalid mappedRoute '{}' -> '{}'", m.cidr, m.mapped_cidr),
                    )],
                    ..Default::default()
                },
            )
            .await?;
            return Ok(Action::await_change());
        }
    }

    let base_name = connector_base_name(&name);
    let replicas = cn.spec.replicas.unwrap_or(1).max(1);
    let hostname = cn.spec.hostname.clone().unwrap_or_else(|| name.clone());
    let allow_relay = cn.spec.relay.as_ref().is_some_and(|r| r.enabled);
    let foreign_relay = cn
        .spec
        .relay
        .as_ref()
        .is_some_and(|r| r.foreign_network_relay);

    let mut allowed_proxy_cidrs = advertise_routes.clone();
    allowed_proxy_cidrs.extend(mapped_routes.iter().map(|m| m.mapped_cidr.clone()));

    let cred_key = format!("k8s-{}-cn-{name}", ctx.cluster_id);
    let identity = ctx
        .auth_provider
        .ensure_identity(&IdentityRequest {
            key: cred_key,
            hostname: hostname.clone(),
            reusable: replicas > 1,
            acl_groups: cn.spec.acl_groups.clone(),
            allow_relay,
            allowed_proxy_cidrs,
            ttl_seconds: 7 * 24 * 3600,
        })
        .await?;

    let cfg = ProxyRuntimeConfig {
        identity: identity.clone(),
        hostname,
        static_virtual_ipv4: None,
        tun_enabled: cn.spec.tun,
        mtu: cn.spec.mtu,
        listeners: Vec::new(),
        exit_node: cn.spec.exit_node,
        disable_relay_data: !allow_relay,
        enable_foreign_relay: foreign_relay,
        advertise_routes: advertise_routes.clone(),
        mapped_routes: mapped_routes.clone(),
        l4_ingress: Vec::new(),
        l4_egress: Vec::new(),
        tls_secret_name: None,
    };

    let parent = ParentRef {
        kind: "Connector".to_owned(),
        name: name.clone(),
        namespace: None,
        owner_reference: cn.controller_owner_ref(&()),
    };

    let devices = ctx
        .reconcile_proxy_statefulset(&base_name, "connector", &parent, replicas, &cfg)
        .await?;

    let ready_count = devices.iter().filter(|d| d.ready).count();
    let condition = if ready_count > 0 {
        StatusCondition::ready(
            "ConnectorReady",
            format!("{ready_count}/{replicas} connector proxy replica(s) ready"),
        )
    } else {
        StatusCondition::not_ready(
            "ConnectorProvisioning",
            "Waiting for connector proxy Pod(s) to join EasyTier network",
        )
    };

    let mut all_routes = advertise_routes;
    all_routes.extend(
        mapped_routes
            .iter()
            .map(|m| format!("{}->{}", m.cidr, m.mapped_cidr)),
    );

    patch_connector_status(
        &api,
        &name,
        ConnectorStatus {
            devices,
            advertised_routes: all_routes,
            is_exit_node: cn.spec.exit_node,
            credential_id: identity.auth.credential_id().map(ToOwned::to_owned),
            conditions: vec![condition],
        },
    )
    .await?;

    Ok(Action::requeue(Duration::from_secs(15)))
}

async fn cleanup_connector(
    cn: Arc<Connector>,
    ctx: Arc<OperatorContext>,
) -> Result<Action, ConnectorError> {
    let name = cn.name_any();
    let base_name = connector_base_name(&name);
    ctx.cleanup_managed_workload(&base_name).await?;
    let cred_id = cn
        .status
        .as_ref()
        .and_then(|s| s.credential_id.as_deref())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("k8s-{}-cn-{name}", ctx.cluster_id));
    ctx.auth_provider.revoke_identity(Some(&cred_id)).await?;
    Ok(Action::await_change())
}

async fn patch_connector_status(
    api: &Api<Connector>,
    name: &str,
    status: ConnectorStatus,
) -> Result<(), kube::Error> {
    let patch = serde_json::json!({ "status": status });
    api.patch_status(
        name,
        &PatchParams::apply(FIELD_MANAGER),
        &Patch::Merge(&patch),
    )
    .await?;
    Ok(())
}

pub async fn run(ctx: Arc<OperatorContext>, cancel: tokio_util::sync::CancellationToken) {
    let api: Api<Connector> = Api::all(ctx.client.clone());
    Controller::new(api, watcher::Config::default())
        .graceful_shutdown_on(async move { cancel.cancelled().await })
        .run(
            reconcile_connector,
            |obj, err, _| {
                tracing::warn!(name = %obj.name_any(), ?err, "Connector reconcile failed");
                Action::requeue(Duration::from_secs(15))
            },
            ctx,
        )
        .for_each(|res| async move {
            if let Err(err) = res {
                tracing::debug!(?err, "Connector controller stream error");
            }
        })
        .await;
}
