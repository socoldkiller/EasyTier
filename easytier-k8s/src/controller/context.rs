use std::sync::Arc;

use k8s_openapi::api::{
    apps::v1::StatefulSet,
    core::v1::{Secret, Service, ServiceAccount},
    rbac::v1::{Role, RoleBinding},
};
use kube::{
    Api, Client, Resource,
    api::{DeleteParams, Patch, PatchParams},
};
use serde::{Serialize, de::DeserializeOwned};

use crate::{
    auth::NetworkAuthProvider,
    crd::{ProxyDeviceStatus, annotations::FIELD_MANAGER},
    proxy_spec::{
        builder::{
            ParentRef, build_config_secret, build_proxy_rbac, build_proxy_statefulset,
            build_state_secret, config_secret_name, device_statuses_from_secret,
            egress_service_name, state_secret_name,
        },
        config::ProxyRuntimeConfig,
    },
};

/// Shared runtime state injected into `Connector` and `Service` reconcilers.
pub struct OperatorContext {
    pub client: Client,
    pub operator_namespace: String,
    pub proxy_image: String,
    pub cluster_id: String,
    pub auth_provider: Arc<dyn NetworkAuthProvider>,
}

impl OperatorContext {
    /// Server-Side Apply for a namespaced Kubernetes resource.
    pub async fn apply_namespaced<K>(
        &self,
        namespace: &str,
        name: &str,
        obj: &K,
    ) -> anyhow::Result<K>
    where
        K: Resource<Scope = k8s_openapi::NamespaceResourceScope>
            + Clone
            + Serialize
            + DeserializeOwned
            + std::fmt::Debug,
        K::DynamicType: Default,
    {
        let api: Api<K> = Api::namespaced(self.client.clone(), namespace);
        let pp = PatchParams::apply(FIELD_MANAGER).force();
        let patched = api.patch(name, &pp, &Patch::Apply(obj)).await?;
        Ok(patched)
    }

    /// Reconciles least-privilege RBAC, Config Secret, State Secret, and StatefulSet for one proxy.
    pub async fn reconcile_proxy_statefulset(
        &self,
        base_name: &str,
        component: &str,
        parent: &ParentRef,
        replicas: i32,
        cfg: &ProxyRuntimeConfig,
    ) -> anyhow::Result<Vec<ProxyDeviceStatus>> {
        let ns = &self.operator_namespace;
        let (sa, role, binding) = build_proxy_rbac(ns, base_name, component, parent);
        self.apply_namespaced(ns, base_name, &sa).await?;
        self.apply_namespaced(ns, base_name, &role).await?;
        self.apply_namespaced(ns, base_name, &binding).await?;

        let config_secret = build_config_secret(ns, base_name, component, parent, cfg)?;
        self.apply_namespaced(ns, &config_secret_name(base_name), &config_secret)
            .await?;

        let secrets_api: Api<Secret> = Api::namespaced(self.client.clone(), ns);
        let state_name = state_secret_name(base_name);
        let existing_state = secrets_api.get_opt(&state_name).await?;
        let devices = if let Some(secret) = &existing_state {
            device_statuses_from_secret(secret)
        } else {
            let state_secret = build_state_secret(ns, base_name, component, parent);
            self.apply_namespaced(ns, &state_name, &state_secret)
                .await?;
            Vec::new()
        };

        let sts = build_proxy_statefulset(
            ns,
            base_name,
            component,
            parent,
            replicas,
            &self.proxy_image,
            cfg,
        );
        self.apply_namespaced(ns, base_name, &sts).await?;

        Ok(devices)
    }

    /// Deletes all managed Kubernetes resources created for `base_name` in `operator_namespace`.
    pub async fn cleanup_managed_workload(&self, base_name: &str) -> anyhow::Result<()> {
        let ns = &self.operator_namespace;
        let dp = DeleteParams::default();

        let _ = Api::<StatefulSet>::namespaced(self.client.clone(), ns)
            .delete(base_name, &dp)
            .await;
        let _ = Api::<Service>::namespaced(self.client.clone(), ns)
            .delete(&egress_service_name(base_name), &dp)
            .await;
        let _ = Api::<Secret>::namespaced(self.client.clone(), ns)
            .delete(&config_secret_name(base_name), &dp)
            .await;
        let _ = Api::<Secret>::namespaced(self.client.clone(), ns)
            .delete(&state_secret_name(base_name), &dp)
            .await;
        let _ = Api::<RoleBinding>::namespaced(self.client.clone(), ns)
            .delete(base_name, &dp)
            .await;
        let _ = Api::<Role>::namespaced(self.client.clone(), ns)
            .delete(base_name, &dp)
            .await;
        let _ = Api::<ServiceAccount>::namespaced(self.client.clone(), ns)
            .delete(base_name, &dp)
            .await;
        Ok(())
    }
}
