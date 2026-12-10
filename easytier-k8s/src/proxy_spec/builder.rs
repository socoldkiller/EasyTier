use std::collections::BTreeMap;

use k8s_openapi::{
    ByteString,
    api::{
        apps::v1::{StatefulSet, StatefulSetSpec},
        core::v1::{
            Capabilities, Container, ContainerPort, EnvVar, EnvVarSource, HTTPGetAction,
            HostPathVolumeSource, ObjectFieldSelector, PodSpec, PodTemplateSpec, Probe, Secret,
            SecretVolumeSource, SecurityContext, Service, ServiceAccount, ServicePort, ServiceSpec,
            Volume, VolumeMount,
        },
        rbac::v1::{PolicyRule, Role, RoleBinding, RoleRef, Subject},
    },
    apimachinery::pkg::{
        apis::meta::v1::{LabelSelector, ObjectMeta, OwnerReference},
        util::intstr::IntOrString,
    },
};

use crate::crd::{
    ProxyDeviceStatus,
    annotations::{
        ANN_CONFIG_HASH, LABEL_COMPONENT, LABEL_INSTANCE, LABEL_MANAGED_BY, LABEL_MANAGED_BY_VALUE,
        LABEL_PARENT_NAME, LABEL_PARENT_NAMESPACE, LABEL_PARENT_TYPE,
    },
};

use super::config::{L4Protocol, ProxyRuntimeConfig, ProxyStateReport};

pub const CONFIG_MOUNT_PATH: &str = "/etc/easytier-k8s";
pub const CONFIG_FILE_NAME: &str = "config.json";
pub const TLS_MOUNT_PATH: &str = "/etc/easytier-k8s/tls";
pub const TLS_CERT_FILE: &str = "tls.crt";
pub const TLS_KEY_FILE: &str = "tls.key";
pub const HEALTH_PORT: i32 = 9002;

/// Identifying metadata for the Kubernetes resource that owns a managed proxy workload.
#[derive(Debug, Clone)]
pub struct ParentRef {
    pub kind: String,
    pub name: String,
    pub namespace: Option<String>,
    pub owner_reference: Option<OwnerReference>,
}

/// Sanitize an arbitrary Kubernetes identifier into a DNS-1123 compatible name (<= 50 chars).
pub fn sanitize_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() || c == '-' {
            out.push(c);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    let mut res = if trimmed.is_empty() {
        "easytier".to_owned()
    } else {
        trimmed.to_owned()
    };
    if res.len() > 50 {
        res.truncate(50);
        res = res.trim_end_matches('-').to_owned();
    }
    res
}

pub fn config_secret_name(base_name: &str) -> String {
    format!("{base_name}-config")
}

pub fn state_secret_name(base_name: &str) -> String {
    format!("{base_name}-state")
}

pub fn tls_secret_copy_name(base_name: &str) -> String {
    format!("{base_name}-tls")
}

pub fn egress_service_name(base_name: &str) -> String {
    format!("{base_name}-egress")
}

pub fn base_labels(
    base_name: &str,
    component: &str,
    parent: &ParentRef,
) -> BTreeMap<String, String> {
    let mut labels = BTreeMap::new();
    labels.insert(
        LABEL_MANAGED_BY.to_owned(),
        LABEL_MANAGED_BY_VALUE.to_owned(),
    );
    labels.insert(LABEL_COMPONENT.to_owned(), component.to_owned());
    labels.insert(LABEL_INSTANCE.to_owned(), base_name.to_owned());
    labels.insert(LABEL_PARENT_TYPE.to_owned(), parent.kind.clone());
    labels.insert(LABEL_PARENT_NAME.to_owned(), parent.name.clone());
    if let Some(ns) = &parent.namespace {
        labels.insert(LABEL_PARENT_NAMESPACE.to_owned(), ns.clone());
    }
    labels
}

fn object_meta(
    namespace: &str,
    name: String,
    labels: BTreeMap<String, String>,
    owner_reference: Option<OwnerReference>,
) -> ObjectMeta {
    ObjectMeta {
        name: Some(name),
        namespace: Some(namespace.to_owned()),
        labels: Some(labels),
        owner_references: owner_reference.map(|r| vec![r]),
        ..Default::default()
    }
}

/// Builds least-privilege RBAC for one managed proxy workload:
/// - Read-only access to `<base_name>-config` Secret
/// - Read/Patch/Update access to `<base_name>-state` Secret
pub fn build_proxy_rbac(
    operator_ns: &str,
    base_name: &str,
    component: &str,
    parent: &ParentRef,
) -> (ServiceAccount, Role, RoleBinding) {
    let labels = base_labels(base_name, component, parent);
    let sa = ServiceAccount {
        metadata: object_meta(
            operator_ns,
            base_name.to_owned(),
            labels.clone(),
            parent.owner_reference.clone(),
        ),
        ..Default::default()
    };

    let role = Role {
        metadata: object_meta(
            operator_ns,
            base_name.to_owned(),
            labels.clone(),
            parent.owner_reference.clone(),
        ),
        rules: Some(vec![
            PolicyRule {
                api_groups: Some(vec![String::new()]),
                resources: Some(vec!["secrets".to_owned()]),
                resource_names: Some(vec![config_secret_name(base_name)]),
                verbs: vec!["get".to_owned(), "list".to_owned(), "watch".to_owned()],
                ..Default::default()
            },
            PolicyRule {
                api_groups: Some(vec![String::new()]),
                resources: Some(vec!["secrets".to_owned()]),
                resource_names: Some(vec![state_secret_name(base_name)]),
                verbs: vec!["get".to_owned(), "patch".to_owned(), "update".to_owned()],
                ..Default::default()
            },
        ]),
    };

    let binding = RoleBinding {
        metadata: object_meta(
            operator_ns,
            base_name.to_owned(),
            labels,
            parent.owner_reference.clone(),
        ),
        role_ref: RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "Role".to_owned(),
            name: base_name.to_owned(),
        },
        subjects: Some(vec![Subject {
            kind: "ServiceAccount".to_owned(),
            name: base_name.to_owned(),
            namespace: Some(operator_ns.to_owned()),
            ..Default::default()
        }]),
    };

    (sa, role, binding)
}

pub fn build_config_secret(
    operator_ns: &str,
    base_name: &str,
    component: &str,
    parent: &ParentRef,
    cfg: &ProxyRuntimeConfig,
) -> anyhow::Result<Secret> {
    let labels = base_labels(base_name, component, parent);
    let json = serde_json::to_vec_pretty(cfg)?;
    let mut data = BTreeMap::new();
    data.insert(CONFIG_FILE_NAME.to_owned(), ByteString(json));

    Ok(Secret {
        metadata: object_meta(
            operator_ns,
            config_secret_name(base_name),
            labels,
            parent.owner_reference.clone(),
        ),
        data: Some(data),
        type_: Some("Opaque".to_owned()),
        ..Default::default()
    })
}

pub fn build_state_secret(
    operator_ns: &str,
    base_name: &str,
    component: &str,
    parent: &ParentRef,
) -> Secret {
    let labels = base_labels(base_name, component, parent);
    Secret {
        metadata: object_meta(
            operator_ns,
            state_secret_name(base_name),
            labels,
            parent.owner_reference.clone(),
        ),
        type_: Some("Opaque".to_owned()),
        ..Default::default()
    }
}

pub fn build_tls_secret_copy(
    operator_ns: &str,
    base_name: &str,
    component: &str,
    parent: &ParentRef,
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
) -> Secret {
    let labels = base_labels(base_name, component, parent);
    let mut data = BTreeMap::new();
    data.insert(TLS_CERT_FILE.to_owned(), ByteString(cert_pem));
    data.insert(TLS_KEY_FILE.to_owned(), ByteString(key_pem));
    Secret {
        metadata: object_meta(
            operator_ns,
            tls_secret_copy_name(base_name),
            labels,
            parent.owner_reference.clone(),
        ),
        data: Some(data),
        type_: Some("kubernetes.io/tls".to_owned()),
        ..Default::default()
    }
}

pub fn parse_state_secret(secret: &Secret) -> Vec<ProxyStateReport> {
    let mut reports = Vec::new();
    if let Some(data) = &secret.data {
        for (key, bytes) in data {
            if key.starts_with("state-")
                && key.ends_with(".json")
                && let Ok(report) = serde_json::from_slice::<ProxyStateReport>(&bytes.0)
            {
                reports.push(report);
            }
        }
    }
    reports.sort_by(|a, b| a.pod_name.cmp(&b.pod_name));
    reports
}

pub fn device_statuses_from_secret(secret: &Secret) -> Vec<ProxyDeviceStatus> {
    parse_state_secret(secret)
        .into_iter()
        .map(ProxyDeviceStatus::from)
        .collect()
}

fn build_pod_template(
    base_name: &str,
    component: &str,
    parent: &ParentRef,
    proxy_image: &str,
    cfg: &ProxyRuntimeConfig,
) -> PodTemplateSpec {
    let labels = base_labels(base_name, component, parent);
    let mut annotations = BTreeMap::new();
    annotations.insert(ANN_CONFIG_HASH.to_owned(), cfg.boot_config_hash());

    let mut volume_mounts = vec![VolumeMount {
        name: "config".to_owned(),
        mount_path: CONFIG_MOUNT_PATH.to_owned(),
        read_only: Some(true),
        ..Default::default()
    }];
    let mut volumes = vec![Volume {
        name: "config".to_owned(),
        secret: Some(SecretVolumeSource {
            secret_name: Some(config_secret_name(base_name)),
            ..Default::default()
        }),
        ..Default::default()
    }];

    if let Some(tls_secret) = &cfg.tls_secret_name {
        volume_mounts.push(VolumeMount {
            name: "tls".to_owned(),
            mount_path: TLS_MOUNT_PATH.to_owned(),
            read_only: Some(true),
            ..Default::default()
        });
        volumes.push(Volume {
            name: "tls".to_owned(),
            secret: Some(SecretVolumeSource {
                secret_name: Some(tls_secret.clone()),
                ..Default::default()
            }),
            ..Default::default()
        });
    }

    let security_context = if cfg.tun_enabled {
        volume_mounts.push(VolumeMount {
            name: "dev-net-tun".to_owned(),
            mount_path: "/dev/net/tun".to_owned(),
            ..Default::default()
        });
        volumes.push(Volume {
            name: "dev-net-tun".to_owned(),
            host_path: Some(HostPathVolumeSource {
                path: "/dev/net/tun".to_owned(),
                type_: Some("CharDevice".to_owned()),
            }),
            ..Default::default()
        });
        Some(SecurityContext {
            capabilities: Some(Capabilities {
                add: Some(vec!["NET_ADMIN".to_owned(), "NET_RAW".to_owned()]),
                ..Default::default()
            }),
            ..Default::default()
        })
    } else {
        Some(SecurityContext {
            allow_privilege_escalation: Some(false),
            capabilities: Some(Capabilities {
                add: Some(vec!["NET_BIND_SERVICE".to_owned()]),
                drop: Some(vec!["ALL".to_owned()]),
            }),
            ..Default::default()
        })
    };

    let container = Container {
        name: "easytier-k8s-proxy".to_owned(),
        image: Some(proxy_image.to_owned()),
        command: Some(vec!["easytier-operator".to_owned(), "proxy".to_owned()]),
        env: Some(vec![
            EnvVar {
                name: "POD_NAME".to_owned(),
                value_from: Some(EnvVarSource {
                    field_ref: Some(ObjectFieldSelector {
                        field_path: "metadata.name".to_owned(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
            EnvVar {
                name: "POD_NAMESPACE".to_owned(),
                value_from: Some(EnvVarSource {
                    field_ref: Some(ObjectFieldSelector {
                        field_path: "metadata.namespace".to_owned(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
            EnvVar {
                name: "ET_CONFIG_PATH".to_owned(),
                value: Some(format!("{CONFIG_MOUNT_PATH}/{CONFIG_FILE_NAME}")),
                ..Default::default()
            },
            EnvVar {
                name: "ET_STATE_SECRET".to_owned(),
                value: Some(state_secret_name(base_name)),
                ..Default::default()
            },
        ]),
        ports: Some(vec![ContainerPort {
            name: Some("health".to_owned()),
            container_port: HEALTH_PORT,
            protocol: Some("TCP".to_owned()),
            ..Default::default()
        }]),
        volume_mounts: Some(volume_mounts),
        security_context,
        readiness_probe: Some(Probe {
            http_get: Some(HTTPGetAction {
                path: Some("/readyz".to_owned()),
                port: IntOrString::Int(HEALTH_PORT),
                ..Default::default()
            }),
            initial_delay_seconds: Some(2),
            period_seconds: Some(5),
            ..Default::default()
        }),
        liveness_probe: Some(Probe {
            http_get: Some(HTTPGetAction {
                path: Some("/healthz".to_owned()),
                port: IntOrString::Int(HEALTH_PORT),
                ..Default::default()
            }),
            initial_delay_seconds: Some(5),
            period_seconds: Some(15),
            ..Default::default()
        }),
        ..Default::default()
    };

    PodTemplateSpec {
        metadata: Some(ObjectMeta {
            labels: Some(labels),
            annotations: Some(annotations),
            ..Default::default()
        }),
        spec: Some(PodSpec {
            service_account_name: Some(base_name.to_owned()),
            containers: vec![container],
            volumes: Some(volumes),
            ..Default::default()
        }),
    }
}

pub fn build_proxy_statefulset(
    operator_ns: &str,
    base_name: &str,
    component: &str,
    parent: &ParentRef,
    replicas: i32,
    proxy_image: &str,
    cfg: &ProxyRuntimeConfig,
) -> StatefulSet {
    let labels = base_labels(base_name, component, parent);
    let mut match_labels = BTreeMap::new();
    match_labels.insert(LABEL_INSTANCE.to_owned(), base_name.to_owned());
    match_labels.insert(LABEL_COMPONENT.to_owned(), component.to_owned());

    StatefulSet {
        metadata: object_meta(
            operator_ns,
            base_name.to_owned(),
            labels,
            parent.owner_reference.clone(),
        ),
        spec: Some(StatefulSetSpec {
            replicas: Some(replicas.max(1)),
            service_name: Some(base_name.to_owned()),
            selector: LabelSelector {
                match_labels: Some(match_labels),
                ..Default::default()
            },
            template: build_pod_template(base_name, component, parent, proxy_image, cfg),
            ..Default::default()
        }),
        ..Default::default()
    }
}

pub fn build_egress_backing_service(
    operator_ns: &str,
    base_name: &str,
    component: &str,
    parent: &ParentRef,
    cfg: &ProxyRuntimeConfig,
) -> Service {
    let labels = base_labels(base_name, component, parent);
    let mut selector = BTreeMap::new();
    selector.insert(LABEL_INSTANCE.to_owned(), base_name.to_owned());
    selector.insert(LABEL_COMPONENT.to_owned(), component.to_owned());

    let ports: Vec<ServicePort> = cfg
        .l4_egress
        .iter()
        .enumerate()
        .map(|(idx, rule)| ServicePort {
            name: Some(format!("p-{idx}-{}", rule.listen_port)),
            port: i32::from(rule.listen_port),
            target_port: Some(IntOrString::Int(i32::from(rule.listen_port))),
            protocol: Some(match rule.protocol {
                L4Protocol::Tcp => "TCP".to_owned(),
                L4Protocol::Udp => "UDP".to_owned(),
            }),
            ..Default::default()
        })
        .collect();

    Service {
        metadata: object_meta(
            operator_ns,
            egress_service_name(base_name),
            labels,
            parent.owner_reference.clone(),
        ),
        spec: Some(ServiceSpec {
            type_: Some("ClusterIP".to_owned()),
            selector: Some(selector),
            ports: Some(ports),
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::{AuthMaterial, BootstrapPeers, ProvisionedIdentity},
        proxy_spec::config::L4IngressRule,
    };

    fn sample_cfg(tun: bool) -> ProxyRuntimeConfig {
        ProxyRuntimeConfig {
            identity: ProvisionedIdentity {
                network_name: "mesh".into(),
                bootstrap: BootstrapPeers::Standalone,
                virtual_cidr: Some("10.144.0.0/24".into()),
                dns_domain: "et.net.".into(),
                auth: AuthMaterial::NetworkSecret {
                    secret: "sec".into(),
                    secure_mode: true,
                },
            },
            hostname: "web".into(),
            static_virtual_ipv4: None,
            tun_enabled: tun,
            mtu: Some(1380),
            listeners: Vec::new(),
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

    #[test]
    fn builder_distinguishes_unprivileged_no_tun_vs_tun_and_preserves_boot_hash() {
        let parent = ParentRef {
            kind: "Service".into(),
            name: "nginx".into(),
            namespace: Some("default".into()),
            owner_reference: None,
        };
        let mut cfg = sample_cfg(false);
        let h1 = cfg.boot_config_hash();
        cfg.l4_ingress.push(L4IngressRule {
            protocol: L4Protocol::Tcp,
            listen_port: 80,
            target_host: "10.96.0.10".into(),
            target_port: 80,
            tls: None,
        });
        assert_eq!(h1, cfg.boot_config_hash());

        let sts_no_tun = build_proxy_statefulset(
            "easytier-system",
            "et-svc-nginx",
            "service-ingress",
            &parent,
            1,
            "easytier-k8s:dev",
            &cfg,
        );
        let pod_spec = sts_no_tun.spec.unwrap().template.spec.unwrap();
        assert_eq!(pod_spec.volumes.unwrap().len(), 1);
        assert_eq!(
            pod_spec.containers[0].command,
            Some(vec!["easytier-operator".to_owned(), "proxy".to_owned()])
        );
        let sc = pod_spec.containers[0].security_context.as_ref().unwrap();
        assert_eq!(sc.allow_privilege_escalation, Some(false));

        let sts_tun = build_proxy_statefulset(
            "easytier-system",
            "et-svc-nginx",
            "service-ingress",
            &parent,
            1,
            "easytier-k8s:dev",
            &sample_cfg(true),
        );
        let pod_spec_tun = sts_tun.spec.unwrap().template.spec.unwrap();
        assert_eq!(pod_spec_tun.volumes.unwrap().len(), 2);
        let caps = pod_spec_tun.containers[0]
            .security_context
            .as_ref()
            .unwrap()
            .capabilities
            .as_ref()
            .unwrap()
            .add
            .as_ref()
            .unwrap();
        assert!(caps.contains(&"NET_ADMIN".to_owned()));
    }
}
