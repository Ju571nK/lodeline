//! `POST /v1/events` — accept a batch, validate, dedup, persist, ack.
//!
//! Spec §3.8.2 reject reasons: `malformed_payload`, `schema_mismatch`,
//! `host_id_payload_mismatch`. `high_water_event_id` in the response is the
//! last `event_id` in submission order regardless of accept/reject/dup.

use crate::allowlist;
use crate::app::{AppState, SharedState};
use crate::persist::{append_events, is_single_path_component, PersistError, PersistEvent};
use crate::tls_accept::PeerIdentity;
use axum::{extract::State, http::StatusCode, response::IntoResponse, Extension, Json};
use lodeline_core::event::{Event, SCHEMA_VERSION};
use serde_json::{json, Value as JsonValue};
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

/// Wire shapes — kept local rather than depending on lodeline-sender's `wire`
/// module, so the server doesn't pull the sender's HTTP-client deps.
#[derive(serde::Deserialize)]
pub struct EventsRequest {
    pub envelope: Envelope,
    pub events: Vec<EventEntry>,
}

#[derive(serde::Deserialize)]
pub struct Envelope {
    pub host_id: String,
    #[allow(dead_code)]
    #[serde(default)]
    pub schema_version: u32,
}

#[derive(serde::Deserialize)]
pub struct EventEntry {
    pub event_id: Uuid,
    pub sequence: u64,
    pub payload: JsonValue,
}

#[derive(serde::Serialize)]
struct EventsAccepted {
    accepted: Vec<Uuid>,
    rejected: Vec<EventRejection>,
    high_water_event_id: Uuid,
}

#[derive(serde::Serialize)]
struct EventRejection {
    event_id: Uuid,
    reason: &'static str,
    detail: Option<String>,
}

fn validate(payload: &JsonValue, envelope_host_id: &str) -> Result<(), &'static str> {
    let event: Event = match serde_json::from_value(payload.clone()) {
        Ok(e) => e,
        Err(_) => return Err("malformed_payload"),
    };
    if event.schema_version != SCHEMA_VERSION {
        return Err("schema_mismatch");
    }
    if event.host_id != envelope_host_id {
        return Err("host_id_payload_mismatch");
    }
    Ok(())
}

/// Write one validated batch to the JSONL and apply what was written to the
/// live fleet index. `between` runs after the write and before the apply; it
/// is a test seam, and the handler passes a no-op.
fn ingest_batch(
    state: &AppState,
    host_id: &str,
    to_persist: &[PersistEvent<'_>],
    received: OffsetDateTime,
    between: impl FnOnce(),
) -> Result<(), PersistError> {
    // The guard stays held through the apply so a second batch for the same
    // host cannot write after this one yet reach the index before it. Lock
    // order is `high_water`, then the fleet index's own lock; the index never
    // takes `high_water`.
    let mut hw = match state.high_water.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(), // poisoned: recover, this is a reference server
    };
    let written = append_events(
        &state.events_out_dir,
        host_id,
        to_persist,
        &mut hw,
        received,
    )?;
    if let Err(e) = hw.store(&state.high_water_path) {
        tracing::warn!(error = ?e, "high_water store failed (non-fatal)");
    }

    between();

    // Phase 3b.4: update in-memory fleet index for each event just written,
    // so live ingest and boot rebuild count the same stored events (#441).
    // Best-effort: a parse failure here should not roll back the persist,
    // since the JSONL is the source of truth.
    for e in written {
        match serde_json::from_value::<lodeline_core::event::Event>(e.payload.clone()) {
            Ok(event) => state.fleet_index.apply_event(&event, received),
            Err(err) => {
                tracing::warn!(error = ?err, sequence = e.sequence, "fleet_index apply skipped")
            }
        }
    }
    Ok(())
}

pub async fn post_events(
    State(state): State<SharedState>,
    // #194 — injected per-connection by `tls_accept::PeerCertAcceptor`.
    // Absent over plain HTTP (dev mode) or if rustls reported no peer cert.
    peer: Option<Extension<Arc<PeerIdentity>>>,
    Json(req): Json<EventsRequest>,
) -> impl IntoResponse {
    // The host_id names a folder under the events directory, so a value that
    // is not one plain path component stops here, before the cert match, the
    // allowlist and any write. The value is neither echoed nor logged, only
    // its length and who sent it.
    if !is_single_path_component(&req.envelope.host_id) {
        let peer = peer.as_ref().map(|Extension(p)| p);
        tracing::warn!(
            host_id_len = req.envelope.host_id.len(),
            peer_fingerprint = peer.map(|p| p.fingerprint.as_str()).unwrap_or(""),
            peer_cn = peer.and_then(|p| p.cn.as_deref()).unwrap_or(""),
            "events: host_id is not one plain path component; rejecting"
        );
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_host_id"})),
        )
            .into_response();
    }

    // #194.2 — cert↔host_id binding, checked BEFORE the allowlist so a
    // mismatched cert can never even probe allowlist membership. The response
    // is byte-identical to the allowlist rejection (no oracle distinguishing
    // "not allowlisted" from "wrong cert"); the fingerprint is logged for
    // operators. Boot validation guarantees mTLS is on when this flag is set.
    // Matching is ASCII-case-insensitive (codex review): DNS names are
    // case-insensitive and UUID host_ids appear in both hex cases in the wild;
    // hex case carries no identity, so folding removes false rejects without
    // weakening the binding. (Known limit, deliberate: this gate runs after
    // axum's Json extraction, so a malformed body still 400s before the 404 —
    // a parser-level oracle only, not a token/allowlist oracle.)
    if state.events_require_cert_host_match {
        let peer = peer.as_ref().map(|Extension(p)| p);
        let host_id = req.envelope.host_id.as_str();
        let matches = peer.is_some_and(|p| {
            p.cn.as_deref()
                .is_some_and(|cn| cn.eq_ignore_ascii_case(host_id))
                || p.san_dns.iter().any(|d| d.eq_ignore_ascii_case(host_id))
        });
        if !matches {
            tracing::warn!(
                host_id = %req.envelope.host_id,
                peer_fingerprint = peer.map(|p| p.fingerprint.as_str()).unwrap_or(""),
                peer_cn = peer.and_then(|p| p.cn.as_deref()).unwrap_or(""),
                "events: client cert does not match envelope host_id; rejecting"
            );
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "host_unknown", "host_id": req.envelope.host_id})),
            )
                .into_response();
        }
    }

    if !allowlist::permits(&state.allowlist.read(), &req.envelope.host_id) {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "host_unknown", "host_id": req.envelope.host_id})),
        )
            .into_response();
    }

    let high_water_event_id = req
        .events
        .last()
        .map(|e| e.event_id)
        .unwrap_or_else(Uuid::nil);

    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    let mut to_persist: Vec<PersistEvent<'_>> = Vec::new();
    for entry in &req.events {
        match validate(&entry.payload, &req.envelope.host_id) {
            Ok(()) => {
                accepted.push(entry.event_id);
                to_persist.push(PersistEvent {
                    sequence: entry.sequence,
                    payload: &entry.payload,
                });
            }
            Err(reason) => rejected.push(EventRejection {
                event_id: entry.event_id,
                reason,
                detail: None,
            }),
        }
    }

    let received = OffsetDateTime::now_utc();
    if let Err(e) = ingest_batch(&state, &req.envelope.host_id, &to_persist, received, || {}) {
        tracing::error!(error = ?e, host_id = %req.envelope.host_id, "persist failed");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "persist_failed"})),
        )
            .into_response();
    }

    let resp = EventsAccepted {
        accepted,
        rejected,
        high_water_event_id,
    };
    (StatusCode::OK, Json(serde_json::to_value(resp).unwrap())).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot_rebuild::rebuild_from_jsonl;
    use crate::fleet_index::FleetIndex;
    use crate::persist::HighWater;
    use std::collections::HashSet;
    use std::sync::Mutex;

    const HID: &str = "0190b8a0-1111-7abc-8def-000000000001";

    fn state_in(dir: &std::path::Path) -> AppState {
        AppState {
            events_out_dir: dir.to_path_buf(),
            policy_bundle_path: dir.join("p.json"),
            high_water_path: dir.join(".hw.json"),
            allowlist: parking_lot::RwLock::new(None::<HashSet<String>>),
            high_water: Mutex::new(HighWater::default()),
            fleet_index: FleetIndex::new(),
            read_token: crate::auth::ReadToken(None),
            active_window_days: 7,
            audit_key: None,
            rule_packs_bundle_path: None,
            artifacts_dir: None,
            audit_head: Mutex::new(None),
            allowlist_path: None,
            enroll: None,
            events_require_cert_host_match: false,
        }
    }

    fn host_meta(hostname: &str) -> JsonValue {
        json!({
            "schema_version": 1,
            "event_id": Uuid::now_v7().to_string(),
            "ts": "2026-05-17T12:00:00Z",
            "host_id": HID,
            "agent_version": "0.5.0",
            "severity": "info",
            "source": {"kind": "agent"},
            "subject": {"kind": "self"},
            "evidence": {
                "kind": "host_meta_snapshot",
                "snapshot": {
                    "hostname": hostname,
                    "os_name": null, "os_version": null, "kernel_version": null,
                    "architecture": null, "interfaces": [],
                    "default_gateway_v4": null, "default_gateway_v6": null,
                    "dns_servers": []
                },
                "is_reattestation": false
            },
            "target_id": null
        })
    }

    fn hostname_of(idx: &FleetIndex) -> Option<String> {
        idx.get_host(HID)?.latest_host_meta?.hostname
    }

    #[test]
    fn concurrent_batches_apply_in_write_order() {
        let dir = tempfile::tempdir().unwrap();
        let state = state_in(dir.path());
        let first = host_meta("first");
        let second = host_meta("second");
        let batch_a = [PersistEvent {
            sequence: 1,
            payload: &first,
        }];
        let batch_b = [PersistEvent {
            sequence: 2,
            payload: &second,
        }];
        let now = OffsetDateTime::now_utc();
        let (done_tx, done_rx) = std::sync::mpsc::channel();

        std::thread::scope(|s| {
            ingest_batch(&state, HID, &batch_a, now, || {
                s.spawn(|| {
                    ingest_batch(&state, HID, &batch_b, now, || {}).unwrap();
                    done_tx.send(()).unwrap();
                });
                // Batch B finishes here only if A no longer holds the guard
                // between its write and its apply.
                let _ = done_rx.recv_timeout(std::time::Duration::from_millis(300));
            })
            .unwrap();
        });

        let rebuilt = FleetIndex::new();
        rebuilt.replace(rebuild_from_jsonl(dir.path()).unwrap());
        assert_eq!(hostname_of(&rebuilt).as_deref(), Some("second"));
        assert_eq!(hostname_of(&state.fleet_index), hostname_of(&rebuilt));
    }
}
