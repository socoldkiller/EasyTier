use std::{collections::BTreeMap, sync::Arc, time::Duration};

use futures::StreamExt;
use k8s_openapi::api::core::v1::{LoadBalancerIngress, Service};
use kube::{
    Api, ResourceExt,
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
    crd::annotations::{
        ANN_ACL_GROUPS, ANN_EXPOSE, ANN_HOSTNAME, ANN_PEER_FQDN, ANN_PEER_IP, ANN_TLS_SECRET,
        ANN_TUN, ANN_VIRTUAL_IP, FIELD_MANAGER, FINALIZER, LOAD_BALANCER_CLASS, parse_acl_groups,
    },
    proxy_spec::{
        builder::{
            ParentRef, TLS_CERT_FILE, TLS_KEY_FILE, TLS_MOUNT_PATH, build_egress_backing_service,
            egress_service_name, sanitize_name,
        },
        config::{
            EgressTarget, L4EgressRule, L4IngressRule, L4Protocol, ProxyRuntimeConfig,
            TlsTerminationConfig,
        },
    },
};

use super::context::OperatorContext;

#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("kubernetes error: {0}")]
    Kube(#[from] kube::Error),
    #[error("{0}")]
    Other(#[from] anyhow::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceRole {
    Ingress,
    Egress,
}

/// Determines whether a Kubernetes `Service` should be managed by `easytier-operator`.
pub fn classify_service(svc: &Service) -> Option<ServiceRole> {
    let anns = svc.metadata.annotations.as_ref();
    if let Some(anns) = anns
        && (anns.contains_key(ANN_PEER_IP) || anns.contains_key(ANN_PEER_FQDN))
    {
        if svc.spec.as_ref().and_then(|s| s.type_.as_deref()) == Some("ExternalName") {
            return Some(ServiceRole::Egress);
        }
        tracing::warn!(
            name = svc.metadata.name.as_deref().unwrap_or_default(),
            "ignoring EasyTier Egress annotations on non-ExternalName Service (spec.type must be ExternalName)"
        );
        return None;
    }

    let lb_class_match = svc
        .spec
        .as_ref()
        .and_then(|s| s.load_balancer_class.as_deref())
        == Some(LOAD_BALANCER_CLASS);
    let expose_match = anns
        .and_then(|a| a.get(ANN_EXPOSE))
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));

    if lb_class_match || expose_match {
        return Some(ServiceRole::Ingress);
    }

    None
}

pub fn service_base_name(namespace: &str, name: &str) -> String {
    sanitize_name(&format!("et-svc-{namespace}-{name}"))
}

fn parse_tun_annotation(anns: Option<&BTreeMap<String, String>>) -> bool {
    anns.and_then(|a| a.get(ANN_TUN))
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

pub async fn reconcile_service(
    svc: Arc<Service>,
    ctx: Arc<OperatorContext>,
) -> Result<Action, finalizer::Error<ServiceError>> {
    let role = classify_service(&svc);
    let has_finalizer = svc.finalizers().iter().any(|f| f == FINALIZER);
    if role.is_none() && !has_finalizer {
        return Ok(Action::await_change());
    }

    let ns = svc.namespace().unwrap_or_else(|| "default".to_owned());
    let api: Api<Service> = Api::namespaced(ctx.client.clone(), &ns);

    if role.is_none() && has_finalizer {
        cleanup_service(svc.clone(), ctx.clone())
            .await
            .map_err(finalizer::Error::ApplyFailed)?;
        let remaining: Vec<String> = svc
            .finalizers()
            .iter()
            .filter(|f| *f != FINALIZER)
            .cloned()
            .collect();
        let patch = serde_json::json!({ "metadata": { "finalizers": remaining } });
        api.patch(
            &svc.name_any(),
            &PatchParams::default(),
            &Patch::Merge(&patch),
        )
        .await
        .map_err(finalizer::Error::RemoveFinalizer)?;
        return Ok(Action::await_change());
    }

    finalizer::finalizer(&api, FINALIZER, svc, |event| async {
        match event {
            FinalizerEvent::Apply(svc) => match classify_service(&svc) {
                Some(ServiceRole::Ingress) => apply_ingress_service(svc, ctx.clone()).await,
                Some(ServiceRole::Egress) => apply_egress_service(svc, ctx.clone()).await,
                None => Ok(Action::await_change()),
            },
            FinalizerEvent::Cleanup(svc) => cleanup_service(svc, ctx.clone()).await,
        }
    })
    .await
}

fn parse_tls_secret_ref(
    anns: Option<&BTreeMap<String, String>>,
    default_tls_secret: Option<&str>,
) -> Option<String> {
    if let Some(raw) = anns.and_then(|a| a.get(ANN_TLS_SECRET)) {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("false")
        {
            return None;
        }
        return Some(trimmed.to_owned());
    }
    default_tls_secret
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn select_tls_backend_port(rules: &[L4IngressRule]) -> Option<u16> {
    rules
        .iter()
        .find(|r| r.protocol == L4Protocol::Tcp && r.target_port == 80)
        .or_else(|| {
            rules
                .iter()
                .find(|r| r.protocol == L4Protocol::Tcp && r.target_port != 443)
        })
        .or_else(|| rules.iter().find(|r| r.protocol == L4Protocol::Tcp))
        .map(|r| r.target_port)
}

async fn apply_ingress_service(
    svc: Arc<Service>,
    ctx: Arc<OperatorContext>,
) -> Result<Action, ServiceError> {
    let ns = svc.namespace().unwrap_or_else(|| "default".to_owned());
    let name = svc.name_any();
    let anns = svc.metadata.annotations.as_ref();

    let Some(spec) = &svc.spec else {
        return Ok(Action::await_change());
    };
    let Some(cluster_ip) = spec
        .cluster_ip
        .as_deref()
        .filter(|ip| !ip.is_empty() && *ip != "None")
    else {
        return Ok(Action::requeue(Duration::from_secs(5)));
    };

    let mut l4_ingress: Vec<L4IngressRule> = spec
        .ports
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|p| L4IngressRule {
            protocol: match p.protocol.as_deref() {
                Some("UDP") => L4Protocol::Udp,
                _ => L4Protocol::Tcp,
            },
            listen_port: p.port as u16,
            target_host: cluster_ip.to_owned(),
            target_port: p.port as u16,
            tls: None,
        })
        .collect();

    let base_name = service_base_name(&ns, &name);
    let parent = ParentRef {
        kind: "Service".to_owned(),
        name: name.clone(),
        namespace: Some(ns.clone()),
        owner_reference: None,
    };

    let tls_secret_name =
        if let Some(secret_ref) = parse_tls_secret_ref(anns, ctx.default_tls_secret.as_deref()) {
            if let Some(backend_port) = select_tls_backend_port(&l4_ingress) {
                let mounted_secret = ctx
                    .reconcile_tls_secret(&secret_ref, &ns, &base_name, "service-ingress", &parent)
                    .await?;
                let tls_cfg = TlsTerminationConfig {
                    cert_path: format!("{TLS_MOUNT_PATH}/{TLS_CERT_FILE}"),
                    key_path: format!("{TLS_MOUNT_PATH}/{TLS_KEY_FILE}"),
                };
                if let Some(existing_443) = l4_ingress
                    .iter_mut()
                    .find(|r| r.protocol == L4Protocol::Tcp && r.listen_port == 443)
                {
                    existing_443.tls = Some(tls_cfg);
                } else {
                    l4_ingress.push(L4IngressRule {
                        protocol: L4Protocol::Tcp,
                        listen_port: 443,
                        target_host: cluster_ip.to_owned(),
                        target_port: backend_port,
                        tls: Some(tls_cfg),
                    });
                }
                Some(mounted_secret)
            } else {
                None
            }
        } else {
            None
        };

    let hostname = anns
        .and_then(|a| a.get(ANN_HOSTNAME))
        .cloned()
        .unwrap_or_else(|| format!("{ns}-{name}"));
    let acl_groups = parse_acl_groups(anns.and_then(|a| a.get(ANN_ACL_GROUPS)).map(String::as_str));
    let static_virtual_ipv4 = anns.and_then(|a| a.get(ANN_VIRTUAL_IP)).cloned();

    let cred_key = format!("k8s-{}-svc-{ns}-{name}", ctx.cluster_id);
    let identity = ctx
        .auth_provider
        .ensure_identity(&IdentityRequest {
            key: cred_key,
            hostname: hostname.clone(),
            reusable: false,
            acl_groups,
            allow_relay: false,
            allowed_proxy_cidrs: Vec::new(),
            ttl_seconds: 7 * 24 * 3600,
        })
        .await?;

    let cfg = ProxyRuntimeConfig {
        identity,
        hostname,
        static_virtual_ipv4,
        tun_enabled: parse_tun_annotation(anns),
        mtu: None,
        listeners: Vec::new(),
        exit_node: false,
        disable_relay_data: true,
        enable_foreign_relay: false,
        advertise_routes: Vec::new(),
        mapped_routes: Vec::new(),
        l4_ingress,
        l4_egress: Vec::new(),
        tls_secret_name,
    };

    let devices = ctx
        .reconcile_proxy_statefulset(&base_name, "service-ingress", &parent, 1, &cfg)
        .await?;

    let ingresses: Vec<LoadBalancerIngress> = devices
        .into_iter()
        .filter(|d| d.virtual_ipv4.is_some() || d.fqdn.is_some())
        .map(|d| LoadBalancerIngress {
            ip: d.virtual_ipv4,
            hostname: d.fqdn,
            ..Default::default()
        })
        .collect();
    if !ingresses.is_empty() {
        patch_service_lb_status(&ctx.client, &ns, &name, ingresses).await?;
    }

    Ok(Action::requeue(Duration::from_secs(15)))
}

async fn apply_egress_service(
    svc: Arc<Service>,
    ctx: Arc<OperatorContext>,
) -> Result<Action, ServiceError> {
    let ns = svc.namespace().unwrap_or_else(|| "default".to_owned());
    let name = svc.name_any();
    let anns = svc.metadata.annotations.as_ref();

    let target = if let Some(raw_ip) = anns.and_then(|a| a.get(ANN_PEER_IP)) {
        let ip = raw_ip
            .trim()
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid {ANN_PEER_IP} '{raw_ip}': {e}"))?;
        EgressTarget::PeerIp(ip)
    } else if let Some(fqdn) = anns.and_then(|a| a.get(ANN_PEER_FQDN)) {
        EgressTarget::PeerFqdn(fqdn.trim().to_owned())
    } else {
        return Ok(Action::await_change());
    };

    let svc_ports = svc
        .spec
        .as_ref()
        .and_then(|s| s.ports.as_deref())
        .unwrap_or(&[]);

    let l4_egress: Vec<L4EgressRule> = svc_ports
        .iter()
        .map(|p| L4EgressRule {
            protocol: match p.protocol.as_deref() {
                Some("UDP") => L4Protocol::Udp,
                _ => L4Protocol::Tcp,
            },
            listen_port: p.port as u16,
            target: target.clone(),
            target_port: p.port as u16,
        })
        .collect();

    let base_name = service_base_name(&ns, &name);
    let hostname = anns
        .and_then(|a| a.get(ANN_HOSTNAME))
        .cloned()
        .unwrap_or_else(|| format!("egress-{ns}-{name}"));
    let acl_groups = parse_acl_groups(anns.and_then(|a| a.get(ANN_ACL_GROUPS)).map(String::as_str));
    let static_virtual_ipv4 = anns.and_then(|a| a.get(ANN_VIRTUAL_IP)).cloned();

    let cred_key = format!("k8s-{}-egress-{ns}-{name}", ctx.cluster_id);
    let identity = ctx
        .auth_provider
        .ensure_identity(&IdentityRequest {
            key: cred_key,
            hostname: hostname.clone(),
            reusable: false,
            acl_groups,
            allow_relay: false,
            allowed_proxy_cidrs: Vec::new(),
            ttl_seconds: 7 * 24 * 3600,
        })
        .await?;

    let cfg = ProxyRuntimeConfig {
        identity,
        hostname,
        static_virtual_ipv4,
        tun_enabled: parse_tun_annotation(anns),
        mtu: None,
        listeners: Vec::new(),
        exit_node: false,
        disable_relay_data: true,
        enable_foreign_relay: false,
        advertise_routes: Vec::new(),
        mapped_routes: Vec::new(),
        l4_ingress: Vec::new(),
        l4_egress: l4_egress.clone(),
        tls_secret_name: None,
    };

    let parent = ParentRef {
        kind: "Service".to_owned(),
        name: name.clone(),
        namespace: Some(ns.clone()),
        owner_reference: None,
    };

    let _ = ctx
        .reconcile_proxy_statefulset(&base_name, "service-egress", &parent, 1, &cfg)
        .await?;

    let backing_svc = build_egress_backing_service(
        &ctx.operator_namespace,
        &base_name,
        "service-egress",
        &parent,
        &cfg,
    );
    ctx.apply_namespaced(
        &ctx.operator_namespace,
        &egress_service_name(&base_name),
        &backing_svc,
    )
    .await?;

    let external_fqdn = format!(
        "{}.{}.svc.cluster.local",
        egress_service_name(&base_name),
        ctx.operator_namespace
    );
    let current = svc.spec.as_ref().and_then(|s| s.external_name.as_deref());
    if current != Some(external_fqdn.as_str()) {
        let api: Api<Service> = Api::namespaced(ctx.client.clone(), &ns);
        let patch = serde_json::json!({
            "spec": { "externalName": external_fqdn }
        });
        api.patch(&name, &PatchParams::default(), &Patch::Merge(&patch))
            .await?;
    }

    Ok(Action::requeue(Duration::from_secs(15)))
}

async fn cleanup_service(
    svc: Arc<Service>,
    ctx: Arc<OperatorContext>,
) -> Result<Action, ServiceError> {
    let ns = svc.namespace().unwrap_or_else(|| "default".to_owned());
    let name = svc.name_any();
    let base_name = service_base_name(&ns, &name);
    ctx.cleanup_managed_workload(&base_name).await?;
    let ingress_cred = format!("k8s-{}-svc-{ns}-{name}", ctx.cluster_id);
    let egress_cred = format!("k8s-{}-egress-{ns}-{name}", ctx.cluster_id);
    let _ = ctx.auth_provider.revoke_identity(Some(&ingress_cred)).await;
    let _ = ctx.auth_provider.revoke_identity(Some(&egress_cred)).await;

    Ok(Action::await_change())
}

async fn patch_service_lb_status(
    client: &kube::Client,
    namespace: &str,
    name: &str,
    ingress: Vec<LoadBalancerIngress>,
) -> Result<(), kube::Error> {
    let api: Api<Service> = Api::namespaced(client.clone(), namespace);
    let patch = serde_json::json!({
        "status": {
            "loadBalancer": {
                "ingress": ingress
            }
        }
    });
    api.patch_status(
        name,
        &PatchParams::apply(FIELD_MANAGER),
        &Patch::Merge(&patch),
    )
    .await?;
    Ok(())
}

pub async fn run(ctx: Arc<OperatorContext>, cancel: tokio_util::sync::CancellationToken) {
    let api: Api<Service> = Api::all(ctx.client.clone());
    Controller::new(api, watcher::Config::default())
        .graceful_shutdown_on(async move { cancel.cancelled().await })
        .run(
            reconcile_service,
            |obj, err, _| {
                tracing::warn!(
                    ns = %obj.namespace().unwrap_or_default(),
                    name = %obj.name_any(),
                    ?err,
                    "Service reconcile failed"
                );
                Action::requeue(Duration::from_secs(15))
            },
            ctx,
        )
        .for_each(|res| async move {
            if let Err(err) = res {
                tracing::debug!(?err, "Service controller stream error");
            }
        })
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::api::core::v1::ServiceSpec;

    #[test]
    fn classify_service_detects_ingress_and_egress_using_easytier_annotations() {
        let lb_svc = Service {
            spec: Some(ServiceSpec {
                load_balancer_class: Some(LOAD_BALANCER_CLASS.into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(classify_service(&lb_svc), Some(ServiceRole::Ingress));

        let mut ann_svc = Service::default();
        ann_svc.metadata.annotations = Some(BTreeMap::from([(ANN_EXPOSE.into(), "true".into())]));
        assert_eq!(classify_service(&ann_svc), Some(ServiceRole::Ingress));

        let mut egress_svc = Service::default();
        egress_svc.metadata.annotations = Some(BTreeMap::from([(
            ANN_PEER_FQDN.into(),
            "nas.et.net".into(),
        )]));
        egress_svc.spec = Some(ServiceSpec {
            type_: Some("ExternalName".into()),
            ..Default::default()
        });
        assert_eq!(classify_service(&egress_svc), Some(ServiceRole::Egress));

        let mut invalid_egress = Service::default();
        invalid_egress.metadata.annotations = Some(BTreeMap::from([(
            ANN_PEER_FQDN.into(),
            "nas.et.net".into(),
        )]));
        invalid_egress.spec = Some(ServiceSpec {
            type_: Some("ClusterIP".into()),
            ..Default::default()
        });
        assert_eq!(classify_service(&invalid_egress), None);

        assert_eq!(classify_service(&Service::default()), None);
    }
}
