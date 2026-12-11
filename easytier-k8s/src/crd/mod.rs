pub mod annotations;
pub mod connector;
pub mod peer;

use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use kube::CustomResourceExt;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use connector::{
    Connector, ConnectorRelaySpec, ConnectorSpec, ConnectorStatus, MappedRouteSpec,
    SubnetRouterSpec,
};
pub use peer::{EasyTierPeer, EasyTierPeerSpec, EasyTierPeerStatus};

/// Standard condition entry following Kubernetes API conventions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct StatusCondition {
    #[serde(rename = "type")]
    pub condition_type: String,
    pub status: String,
    pub reason: String,
    pub message: String,
    pub last_transition_time: String,
}

impl StatusCondition {
    pub fn ready(reason: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            condition_type: "Ready".to_owned(),
            status: "True".to_owned(),
            reason: reason.into(),
            message: message.into(),
            last_transition_time: chrono::Utc::now().to_rfc3339(),
        }
    }

    pub fn not_ready(reason: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            condition_type: "Ready".to_owned(),
            status: "False".to_owned(),
            reason: reason.into(),
            message: message.into(),
            last_transition_time: chrono::Utc::now().to_rfc3339(),
        }
    }
}

/// Live EasyTier identity reported by a managed proxy Pod.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProxyDeviceStatus {
    pub pod_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_ipv4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<String>,
    #[serde(default)]
    pub ready: bool,
}

/// Returns all EasyTier Kubernetes CustomResourceDefinitions.
pub fn all_crds() -> Vec<CustomResourceDefinition> {
    vec![Connector::crd(), EasyTierPeer::crd()]
}

/// Renders all CRDs as a YAML document stream.
pub fn render_crds_yaml() -> anyhow::Result<String> {
    let mut out = String::new();
    for (idx, crd) in all_crds().iter().enumerate() {
        if idx > 0 {
            out.push_str("---\n");
        }
        out.push_str(&serde_norway::to_string(crd)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connector_crd_generates_valid_openapi_schema() {
        let crds = all_crds();
        assert_eq!(crds.len(), 2);
        assert_eq!(
            crds[0].metadata.name.as_deref(),
            Some("connectors.easytier.io")
        );
        assert_eq!(
            crds[1].metadata.name.as_deref(),
            Some("easytierpeers.easytier.io")
        );
        for crd in &crds {
            assert_eq!(crd.spec.group, annotations::API_GROUP);
            assert!(
                crd.spec.versions[0]
                    .schema
                    .as_ref()
                    .and_then(|s| s.open_api_v3_schema.as_ref())
                    .is_some()
            );
        }
        let yaml = render_crds_yaml().expect("render CRD YAML");
        assert!(yaml.contains("kind: Connector"));
        assert!(yaml.contains("kind: EasyTierPeer"));
        assert!(yaml.contains("- etpeer"));
        assert!(!yaml.to_ascii_lowercase().contains("tailnet"));
    }

    #[test]
    fn committed_crd_manifests_match_generated_yaml() {
        let expected = render_crds_yaml().expect("render CRDs");
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let standalone = std::fs::read_to_string(manifest_dir.join("deploy/manifests/crds.yaml"))
            .expect("read deploy/manifests/crds.yaml");
        let helm = std::fs::read_to_string(
            manifest_dir.join("deploy/helm/easytier-operator/crds/crds.yaml"),
        )
        .expect("read helm crds.yaml");
        assert_eq!(standalone, expected, "deploy/manifests/crds.yaml drifted");
        assert_eq!(helm, expected, "helm crds/crds.yaml drifted");
    }
}
