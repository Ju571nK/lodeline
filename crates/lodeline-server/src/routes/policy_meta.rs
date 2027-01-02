//! GET /v1/policy/meta — lightweight policy metadata (no full envelope).
//! Reads policy_bundle_path and extracts version + signing fields without
//! re-validating the signature. Auth: bearer.
use super::error_response;
use crate::{app::SharedState, regular_file};
use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use lodeline_fleet_api::PolicyMeta;
use serde_json::Value;

pub async fn get_policy_meta(State(state): State<SharedState>) -> impl IntoResponse {
    let (bytes, _permit) = match regular_file::read_off_runtime(&state.policy_bundle_path).await {
        Ok(read) => read,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return error_response(
                StatusCode::NOT_FOUND,
                "not_found",
                "no policy bundle on disk",
            );
        }
        Err(e) => {
            tracing::error!(error = ?e, "read policy bundle failed");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "bundle read failed",
            );
        }
    };
    let v: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "bundle parse failed",
            );
        }
    };
    Json(bundle_meta(&v)).into_response()
}

/// The envelope wins over top-level keys of the same name: it is the part that
/// the signature covers and that agents apply.
pub(super) fn bundle_meta(bundle: &Value) -> PolicyMeta {
    let field = |v: &Value, k: &str| v.get(k).cloned().unwrap_or(Value::Null);
    let (signed, signed_at) = match bundle.get("signed_envelope").filter(|e| e.is_object()) {
        Some(envelope) => (envelope, "issued_at"),
        None => (bundle, "signed_at"),
    };
    PolicyMeta {
        policy_version: field(signed, "policy_version"),
        signed_at: field(signed, signed_at),
        signing_pubkey_id: field(bundle, "signing_pubkey_id"),
        valid_until: field(signed, "valid_until"),
    }
}
