//! Typed request and response DTOs for `/api/*` `CommanderService` endpoints.
//!
//! Lenient field deserializers match existing wire tolerances (for example,
//! tab IDs supplied as either JSON integers or decimal strings, and invalid
//! scalar types falling back to empty/None so handlers emit their domain-specific
//! validation diagnostics).

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::{FileEntry, LocalRootEntry, TabSummary, UserPreferences};

fn lenient_opt_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    Ok(match val {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => s.parse::<u64>().ok(),
        _ => None,
    })
}

fn lenient_u64<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    Ok(match val {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        _ => 0,
    })
}

fn lenient_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    Ok(match val {
        Some(Value::String(s)) => s,
        _ => String::new(),
    })
}

fn lenient_opt_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    Ok(match val {
        Some(Value::String(s)) => Some(s),
        _ => None,
    })
}

fn lenient_bool<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    Ok(match val {
        Some(Value::Bool(b)) => b,
        _ => false,
    })
}

fn lenient_opt_string_vec<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    Ok(match val {
        Some(Value::Array(items)) => Some(
            items
                .into_iter()
                .filter_map(|v| match v {
                    Value::String(s) => Some(s),
                    _ => None,
                })
                .collect(),
        ),
        _ => None,
    })
}

/// Parse an `/api/*` JSON request body into a typed DTO, falling back to `T::default()`
/// when `body` is null or non-object so domain validation messages stay unchanged.
pub fn parse_api_request<T: Default + for<'de> Deserialize<'de>>(body: Value) -> T {
    match body {
        Value::Object(_) => serde_json::from_value::<T>(body).unwrap_or_default(),
        _ => T::default(),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabIdRequest {
    #[serde(default, deserialize_with = "lenient_opt_u64")]
    pub tab: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenLocalTabRequest {
    #[serde(default, deserialize_with = "lenient_opt_string")]
    pub left_dir: Option<String>,
    #[serde(default, deserialize_with = "lenient_opt_string")]
    pub local_dir: Option<String>,
    #[serde(default, deserialize_with = "lenient_opt_string")]
    pub remote_dir: Option<String>,
    #[serde(default, deserialize_with = "lenient_opt_string")]
    pub right_dir: Option<String>,
    #[serde(default, deserialize_with = "lenient_opt_string")]
    pub other_local_dir: Option<String>,
}

impl OpenLocalTabRequest {
    pub fn resolved_left(&self) -> String {
        self.local_dir
            .clone()
            .or_else(|| self.left_dir.clone())
            .unwrap_or_default()
    }

    pub fn resolved_right(&self) -> String {
        self.remote_dir
            .clone()
            .or_else(|| self.other_local_dir.clone())
            .or_else(|| self.right_dir.clone())
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalMkdirRequest {
    #[serde(default, deserialize_with = "lenient_opt_u64")]
    pub tab: Option<u64>,
    #[serde(default, deserialize_with = "lenient_string")]
    pub name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalLinkRequest {
    #[serde(default, deserialize_with = "lenient_opt_u64")]
    pub tab: Option<u64>,
    #[serde(default, deserialize_with = "lenient_string")]
    pub target: String,
    #[serde(default, deserialize_with = "lenient_string")]
    pub name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalDeleteRequest {
    #[serde(default, deserialize_with = "lenient_opt_u64")]
    pub tab: Option<u64>,
    #[serde(default, deserialize_with = "lenient_opt_string_vec")]
    pub names: Option<Vec<String>>,
    #[serde(default, deserialize_with = "lenient_opt_string")]
    pub name: Option<String>,
}

impl LocalDeleteRequest {
    pub fn selected_names(self) -> Vec<String> {
        self.names
            .unwrap_or_else(|| self.name.into_iter().collect())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalRenameRequest {
    #[serde(default, deserialize_with = "lenient_opt_u64")]
    pub tab: Option<u64>,
    #[serde(default, deserialize_with = "lenient_string")]
    pub old_name: String,
    #[serde(default, deserialize_with = "lenient_string")]
    pub new_name: String,
    #[serde(default, deserialize_with = "lenient_bool")]
    pub overwrite: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictDecisionRequest {
    #[serde(default, deserialize_with = "lenient_opt_string")]
    pub operation_id: Option<String>,
    #[serde(default, deserialize_with = "lenient_opt_string")]
    pub decision: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingConflictSummary {
    pub operation_id: String,
    pub tab_id: u64,
    pub direction: String,
    pub conflicts: Vec<String>,
    pub can_rename: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransfersListResponse {
    pub transfers: Vec<Value>,
    pub paused: bool,
    pub pending_conflicts: Vec<PendingConflictSummary>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueTaskIdRequest {
    #[serde(default, deserialize_with = "lenient_u64")]
    pub task_id: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueRetryRequest {
    #[serde(default, deserialize_with = "lenient_bool")]
    pub all: bool,
    #[serde(default, deserialize_with = "lenient_u64")]
    pub task_id: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuePriorityRequest {
    #[serde(default, deserialize_with = "lenient_u64")]
    pub task_id: u64,
    #[serde(default, deserialize_with = "lenient_opt_string")]
    pub position: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandExecRequest {
    #[serde(default, deserialize_with = "lenient_string")]
    pub command: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutomationStepResult {
    pub line: usize,
    pub action: String,
    pub status: u16,
    pub payload: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutomationRunResponse {
    pub success: bool,
    pub results: Vec<AutomationStepResult>,
    pub stopped_at: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceStatusResponse {
    pub connected: bool,
    pub active_tab: Option<u64>,
    pub tabs: Vec<TabSummary>,
    pub local_dir: String,
    pub local_roots: Vec<LocalRootEntry>,
    pub remote_dir: String,
    pub other_local_dir: String,
    pub is_local: bool,
    pub binary: String,
    pub paused: bool,
    pub vault: String,
    pub preferences: UserPreferences,
    pub sessions_file: String,
    pub gssapi_available: bool,
    pub supported_encodings: Vec<String>,
    pub external_editor_supported: bool,
    pub protocol_default_ports: std::collections::BTreeMap<String, u16>,
}

/// Capabilities reported by the native Tauri host, not inferred by the WebView.
/// Field names are camelCase to match the shared TypeScript `HostCapabilities`
/// view model. Android-only integrations reflect registered runtime bridges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostCapabilitiesResponse {
    pub transport: String,
    pub platform: HostPlatform,
    pub native_ipc: bool,
    pub local_roots: bool,
    pub saf_trees: bool,
    pub share_intents: bool,
    pub foreground_transfers: bool,
    pub file_drop: bool,
    pub native_file_drop: bool,
    pub desktop_launchers: bool,
    pub terminal: bool,
    pub background_transfers: bool,
    pub ssh_agent: bool,
    pub gssapi: bool,
    pub gssapi_kex: bool,
    pub biometrics: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostPlatform {
    Linux,
    Windows,
    Android,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalRootsResponse {
    pub roots: Vec<LocalRootEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalListResponse {
    pub success: bool,
    pub path: String,
    pub entries: Vec<FileEntry>,
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;
    use crate::TransferQueueItem;

    #[test]
    fn status_contract_fixture_matches_the_typed_rust_wire_shape() {
        let contract: Value =
            serde_json::from_str(include_str!("../../../fixtures/api/status-contract.json"))
                .expect("status contract fixture");
        for key in ["user_preferences", "tab_summary", "status_response"] {
            assert!(contract.get(key).is_some(), "fixture is missing {key}");
        }
        let preferences: UserPreferences =
            serde_json::from_value(contract["user_preferences"].clone()).expect("preferences");
        assert_eq!(
            serde_json::to_value(preferences).unwrap(),
            contract["user_preferences"]
        );

        let tab: TabSummary = serde_json::from_value(contract["tab_summary"].clone()).expect("tab");
        assert_eq!(serde_json::to_value(tab).unwrap(), contract["tab_summary"]);

        let status: ServiceStatusResponse =
            serde_json::from_value(contract["status_response"].clone()).expect("status");
        assert_eq!(
            serde_json::to_value(status).unwrap(),
            contract["status_response"]
        );
    }

    #[test]
    fn local_files_contract_fixture_matches_typed_rust_responses() {
        let contract: Value = serde_json::from_str(include_str!(
            "../../../fixtures/api/local-files-contract.json"
        ))
        .expect("local files contract fixture");

        let roots: LocalRootsResponse =
            serde_json::from_value(contract["roots_response"].clone()).expect("local roots");
        assert_eq!(serde_json::to_value(roots).unwrap(), contract["roots_response"]);

        let listing: LocalListResponse = serde_json::from_value(
            contract["local_list_response"].clone(),
        )
        .expect("local listing");
        assert_eq!(
            serde_json::to_value(listing).unwrap(),
            contract["local_list_response"]
        );
    }

    #[test]
    fn transfers_contract_fixture_matches_the_typed_rust_wire_shape() {
        let contract: Value = serde_json::from_str(include_str!(
            "../../../fixtures/api/transfers-contract.json"
        ))
        .expect("transfers contract fixture");
        let response: TransfersListResponse = serde_json::from_value(
            contract["transfers_response"].clone(),
        )
        .expect("transfers response");
        assert_eq!(
            serde_json::to_value(&response).unwrap(),
            contract["transfers_response"]
        );

        let item: TransferQueueItem =
            serde_json::from_value(response.transfers[0].clone()).expect("transfer item");
        assert_eq!(
            serde_json::to_value(item).unwrap(),
            contract["transfers_response"]["transfers"][0]
        );
    }

    #[test]
    fn tab_id_request_accepts_numeric_and_string_ids_and_ignores_invalid_scalars() {
        assert_eq!(parse_api_request::<TabIdRequest>(json!({"tab": 7})).tab, Some(7));
        assert_eq!(parse_api_request::<TabIdRequest>(json!({"tab": "42"})).tab, Some(42));
        assert_eq!(parse_api_request::<TabIdRequest>(json!({"tab": "bad"})).tab, None);
        assert_eq!(parse_api_request::<TabIdRequest>(json!({})).tab, None);
        assert_eq!(parse_api_request::<TabIdRequest>(json!(null)).tab, None);
    }

    #[test]
    fn delete_and_conflict_requests_preserve_lenient_validation_semantics() {
        let single = parse_api_request::<LocalDeleteRequest>(json!({"tab": "3", "name": "a.txt"}));
        assert_eq!(single.tab, Some(3));
        assert_eq!(single.selected_names(), vec!["a.txt".to_string()]);

        let batch = parse_api_request::<LocalDeleteRequest>(json!({"names": ["x", 99, "y"]}));
        assert_eq!(batch.selected_names(), vec!["x".to_string(), "y".to_string()]);

        let decision = parse_api_request::<ConflictDecisionRequest>(
            json!({"operation_id": "op-1", "decision": "cancel"}),
        );
        assert_eq!(decision.operation_id.as_deref(), Some("op-1"));
        assert_eq!(decision.decision.as_deref(), Some("cancel"));
    }
}
