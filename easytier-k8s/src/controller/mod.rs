pub mod connector;
pub mod context;
pub mod peer_sync;
pub mod service;

use std::sync::Arc;

use tokio_util::sync::CancellationToken;

pub use context::OperatorContext;

/// Runs all Kubernetes controllers (`Connector`, `Service`, and `EasyTierPeer` sync) concurrently
/// until `cancel` triggers.
pub async fn run_all_controllers(ctx: Arc<OperatorContext>, cancel: CancellationToken) {
    tokio::join!(
        connector::run(ctx.clone(), cancel.clone()),
        service::run(ctx.clone(), cancel.clone()),
        peer_sync::run(ctx, cancel),
    );
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use base64::Engine as _;
    use http::{Method, Request, Response, StatusCode};
    use http_body_util::BodyExt;
    use k8s_openapi::api::core::v1::{Service, ServicePort, ServiceSpec};
    use kube::{Client, client::Body};
    use parking_lot::Mutex;

    use crate::{
        auth::{StaticSecretConfig, StaticSecretProvider},
        crd::{
            Connector, ConnectorSpec, MappedRouteSpec, SubnetRouterSpec,
            annotations::{ANN_PEER_FQDN, FINALIZER, LOAD_BALANCER_CLASS},
        },
        proxy_spec::config::ProxyStateReport,
    };

    use super::*;

    #[derive(Clone)]
    struct RecordedCall {
        method: Method,
        path: String,
        body: String,
    }

    fn build_mock_context(
        state_secret_report: Option<ProxyStateReport>,
    ) -> (Arc<OperatorContext>, Arc<Mutex<Vec<RecordedCall>>>) {
        let recorded = Arc::new(Mutex::new(Vec::<RecordedCall>::new()));
        let recorded_clone = recorded.clone();

        let svc = tower::service_fn(move |req: Request<Body>| {
            let recorded = recorded_clone.clone();
            let report = state_secret_report.clone();
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_owned();
                let bytes = req
                    .into_body()
                    .collect()
                    .await
                    .map(|c| c.to_bytes())
                    .unwrap_or_default();
                let body_str = String::from_utf8_lossy(&bytes).into_owned();
                recorded.lock().push(RecordedCall {
                    method: method.clone(),
                    path: path.clone(),
                    body: body_str.clone(),
                });

                // Return pre-populated state Secret when GETting *-state Secret
                if method == Method::GET && path.ends_with("-state") {
                    if let Some(rep) = report {
                        let b64 = base64::engine::general_purpose::STANDARD
                            .encode(serde_json::to_vec(&rep).unwrap());
                        let json = serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Secret",
                            "metadata": { "name": path.rsplit('/').next().unwrap(), "namespace": "easytier-system" },
                            "data": { format!("state-{}.json", rep.pod_name): b64 }
                        });
                        return Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Body::from(serde_json::to_vec(&json).unwrap()))
                                .unwrap(),
                        );
                    } else {
                        let json = serde_json::json!({
                            "kind": "Status",
                            "apiVersion": "v1",
                            "status": "Failure",
                            "reason": "NotFound",
                            "code": 404
                        });
                        return Ok(Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&json).unwrap()))
                            .unwrap());
                    }
                }

                // Return valid Connector envelope for status patches
                if path.contains("/connectors/") && path.ends_with("/status") {
                    let status_val: serde_json::Value =
                        serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::json!({}));
                    let json = serde_json::json!({
                        "apiVersion": "easytier.io/v1alpha1",
                        "kind": "Connector",
                        "metadata": { "name": "mock" },
                        "spec": {},
                        "status": status_val.get("status").cloned().unwrap_or_default()
                    });
                    return Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&json).unwrap()))
                        .unwrap());
                }

                // Echo patched JSON or minimal valid object
                let resp_bytes = if !bytes.is_empty() && bytes[0] == b'{' {
                    bytes.to_vec()
                } else {
                    b"{}".to_vec()
                };
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Body::from(resp_bytes))
                    .unwrap())
            }
        });

        let client = Client::new(svc, "default");
        let auth = Arc::new(StaticSecretProvider::new(StaticSecretConfig {
            network_name: "k8s-mesh".into(),
            network_secret: Some("secret".into()),
            credential_secret: None,
            secure_mode: true,
            peers: vec!["tcp://10.0.0.1:11010".into()],
            public_server_url: None,
            virtual_cidr: Some("10.144.0.0/24".into()),
            dns_domain: "et.net.".into(),
        }));

        let ctx = Arc::new(OperatorContext {
            client,
            operator_namespace: "easytier-system".into(),
            proxy_image: "easytier/easytier-k8s:test".into(),
            cluster_id: "test-cluster".into(),
            default_tls_secret: None,
            auth_provider: auth,
        });
        (ctx, recorded)
    }

    #[tokio::test]
    async fn reconcile_connector_provisions_statefulset_and_patches_status() {
        let report = ProxyStateReport {
            pod_name: "et-cn-cluster-router-0".into(),
            peer_id: Some(101),
            virtual_ipv4: Some("10.144.0.10".into()),
            hostname: Some("cluster-router".into()),
            fqdn: Some("cluster-router.et.net".into()),
            ready: true,
            updated_at: "2026-12-10T00:00:00Z".into(),
            peers: Vec::new(),
        };
        let (ctx, recorded) = build_mock_context(Some(report));

        let mut cn = Connector::new(
            "cluster-router",
            ConnectorSpec {
                hostname: Some("cluster-router".into()),
                replicas: None,
                tun: false,
                mtu: None,
                acl_groups: Vec::new(),
                subnet_router: Some(SubnetRouterSpec {
                    advertise_routes: vec!["10.42.0.0/16".into()],
                    mapped_routes: vec![MappedRouteSpec {
                        cidr: "10.43.0.0/16".into(),
                        mapped_cidr: "10.243.0.0/16".into(),
                    }],
                }),
                exit_node: false,
                relay: None,
            },
        );
        cn.metadata.finalizers = Some(vec![FINALIZER.to_owned()]);

        connector::reconcile_connector(Arc::new(cn), ctx)
            .await
            .unwrap();

        let calls = recorded.lock();
        assert!(
            calls
                .iter()
                .any(|c| c.path.contains("/statefulsets/et-cn-cluster-router")),
            "expected Connector StatefulSet apply"
        );
        let status_patch = calls
            .iter()
            .find(|c| c.path == "/apis/easytier.io/v1alpha1/connectors/cluster-router/status")
            .expect("expected Connector status patch");
        assert!(status_patch.body.contains("\"status\":\"True\""));
        assert!(status_patch.body.contains("10.144.0.10"));
    }

    #[tokio::test]
    async fn reconcile_ingress_service_provisions_proxy_and_patches_lb_status() {
        let report = ProxyStateReport {
            pod_name: "et-svc-default-web-0".into(),
            peer_id: Some(77),
            virtual_ipv4: Some("10.144.0.55".into()),
            hostname: Some("default-web".into()),
            fqdn: Some("default-web.et.net".into()),
            ready: true,
            updated_at: "2026-12-10T00:00:00Z".into(),
            peers: Vec::new(),
        };
        let (ctx, recorded) = build_mock_context(Some(report));

        let mut svc = Service::default();
        svc.metadata.name = Some("web".into());
        svc.metadata.namespace = Some("default".into());
        svc.metadata.finalizers = Some(vec![FINALIZER.to_owned()]);
        svc.spec = Some(ServiceSpec {
            type_: Some("LoadBalancer".into()),
            load_balancer_class: Some(LOAD_BALANCER_CLASS.into()),
            cluster_ip: Some("10.96.0.10".into()),
            ports: Some(vec![ServicePort {
                port: 80,
                protocol: Some("TCP".into()),
                ..Default::default()
            }]),
            ..Default::default()
        });

        service::reconcile_service(Arc::new(svc), ctx)
            .await
            .unwrap();

        let calls = recorded.lock();
        assert!(
            calls
                .iter()
                .any(|c| c.path.contains("/statefulsets/et-svc-default-web")),
            "expected StatefulSet apply"
        );
        let status_patch = calls
            .iter()
            .find(|c| c.path == "/api/v1/namespaces/default/services/web/status")
            .expect("expected Service status patch");
        assert!(status_patch.body.contains("10.144.0.55"));
        assert!(status_patch.body.contains("default-web.et.net"));
    }

    #[tokio::test]
    async fn reconcile_egress_externalname_service_patches_backing_fqdn() {
        let (ctx, recorded) = build_mock_context(None);

        let mut svc = Service::default();
        svc.metadata.name = Some("nas".into());
        svc.metadata.namespace = Some("default".into());
        svc.metadata.finalizers = Some(vec![FINALIZER.to_owned()]);
        svc.metadata.annotations = Some(BTreeMap::from([(
            ANN_PEER_FQDN.to_owned(),
            "nas.et.net".to_owned(),
        )]));
        svc.spec = Some(ServiceSpec {
            type_: Some("ExternalName".into()),
            external_name: Some("placeholder.invalid".into()),
            ports: Some(vec![ServicePort {
                port: 445,
                protocol: Some("TCP".into()),
                ..Default::default()
            }]),
            ..Default::default()
        });

        service::reconcile_service(Arc::new(svc), ctx)
            .await
            .unwrap();

        let calls = recorded.lock();
        let ext_patch = calls
            .iter()
            .find(|c| {
                c.method == Method::PATCH && c.path == "/api/v1/namespaces/default/services/nas"
            })
            .expect("expected ExternalName Service patch");
        assert!(
            ext_patch
                .body
                .contains("et-svc-default-nas-egress.easytier-system.svc.cluster.local"),
            "unexpected patch body: {}",
            ext_patch.body
        );
    }
}
