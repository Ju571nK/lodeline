//! Per-evidence-variant update mapping. Spec §3.3 table. Pure function so it
//! can be exercised by unit tests without spinning up a FleetIndex.

use crate::fleet_index::{AssessFailure, HostSummary, RiskEntry, RiskSourceKey, SourceState};
use lodeline_core::event::{AiGuardBucket, AiTool, Event, Evidence, Severity};
use std::collections::BTreeMap;
use time::OffsetDateTime;

/// True if this evidence matches `/v1/meta.alerts_definition_default` (issue #21):
/// AiGuardRiskAssessed in {high, critical} + the additional alert kinds.
/// Held in sync with `routes/meta.rs::alerts_definition_default()` by two tests below.
fn is_alert_evidence(ev: &Evidence) -> bool {
    match ev {
        Evidence::AiGuardRiskAssessed { bucket, score, .. } => {
            bucket.rank(*score) >= AiGuardBucket::High.rank(0.0)
        }
        _ => matches!(
            ev,
            Evidence::AiGuardToggleDrift { .. }
                | Evidence::PolicySignatureInvalid { .. }
                | Evidence::TlsFailure { .. }
                | Evidence::HostIdFingerprintDrift { .. }
                | Evidence::AgentDying { .. }
                | Evidence::SenderLagCritical { .. }
        ),
    }
}

/// Store the latest report of one AI Guard source, `next` of its previous
/// state, and fold the sources into `current_risk`.
fn put_source(
    host: &mut HostSummary,
    event: &Event,
    earliest: OffsetDateTime,
    latest: OffsetDateTime,
    key: RiskSourceKey,
    next: impl FnOnce(Option<SourceState>) -> SourceState,
) {
    // The agent re-sends every reading and every failure each 24h, so a
    // source older than two heartbeats is gone (a removed repo, user or pack)
    // and must not hold the host's risk up. Age is capped at the receive time,
    // so an agent clock running ahead neither moves the cutoff forward nor
    // keeps its own source past 48h. The cutoff takes the earliest receive
    // time and the stored age the latest, so boot rebuild never drops a source
    // that live ingest would keep.
    let cutoff = event.ts.min(earliest) - time::Duration::hours(48);
    host.risk_sources.retain(|_, (t, _)| *t >= cutoff);
    let prev = host.risk_sources.remove(&key).map(|(_, s)| s);
    host.risk_sources
        .insert(key, (event.ts.min(latest), next(prev)));
    // A clean reading for one user or project must not hide another's; on a
    // tie the newest reading is shown. Rebuilt for every tool, so a tool whose
    // readings were all pruned drops out. A source with no reading adds none.
    let mut top: BTreeMap<&AiTool, (OffsetDateTime, &RiskEntry)> = BTreeMap::new();
    for ((t, ..), (seen, state)) in &host.risk_sources {
        let Some(r) = state.reading() else { continue };
        let keep = top.get(t).is_some_and(|best| {
            best.1
                .score
                .total_cmp(&r.score)
                .then(best.0.cmp(seen))
                .is_ge()
        });
        if !keep {
            top.insert(t, (*seen, r));
        }
    }
    host.current_risk = top
        .into_iter()
        .map(|(t, r)| {
            let mut entry = r.1.clone();
            entry.config_found = config_found_rollup(&host.risk_sources, t);
            (t.clone(), entry)
        })
        .collect();
}

/// Whether a tool's config is present on the host, over all of its sources:
/// `true` when any source says so, `false` only when every source says so.
/// A source whose parser failed reads a file that exists, so it counts as
/// `true`. One source that does not say leaves the tool unknown.
fn config_found_rollup(
    sources: &std::collections::HashMap<RiskSourceKey, (OffsetDateTime, SourceState)>,
    tool: &AiTool,
) -> Option<bool> {
    let mut all_false = true;
    for ((t, ..), (_, state)) in sources {
        if t != tool {
            continue;
        }
        match state {
            SourceState::Stale(..) | SourceState::Unassessed(_) => return Some(true),
            SourceState::Assessed(r) => match r.config_found {
                Some(true) => return Some(true),
                Some(false) => {}
                None => all_false = false,
            },
        }
    }
    all_false.then_some(false)
}

/// Apply one event to a HostSummary. Caller (FleetIndex in Task 5 / boot_rebuild
/// in Task 6) holds the write lock and the `host_id`-keyed entry. `received` is
/// the server's receive time.
pub fn apply_event(host: &mut HostSummary, event: &Event, received: OffsetDateTime) {
    apply_event_received_between(host, event, received, received);
}

/// `apply_event` for boot replay, which knows only that the server received
/// the event between `earliest` and `latest`.
pub fn apply_event_received_between(
    host: &mut HostSummary,
    event: &Event,
    earliest: OffsetDateTime,
    latest: OffsetDateTime,
) {
    // Identity bookkeeping — every variant updates these.
    host.agent_version = event.agent_version.clone();
    // An agent clock running ahead must not keep the host seen or move the 24h
    // window (#442). One running behind keeps its own time: the server cannot
    // tell it from a batch that arrives late.
    let seen = event.ts.min(latest);
    if host.last_seen_ts.is_none_or(|t| seen > t) {
        host.last_seen_ts = Some(seen);
    }
    let cur_hour = seen.unix_timestamp() / 3600;
    host.counts_24h.advance_to(cur_hour);
    let slot = host.counts_24h.slot_for(cur_hour);

    // Generic severity bucket (info/warn) is incremented for every event;
    // specific-evidence buckets get additional increments below where applicable.
    if let Some(s) = slot {
        match event.severity {
            Severity::Info => host.counts_24h.info[s] = host.counts_24h.info[s].saturating_add(1),
            Severity::Warn => host.counts_24h.warn[s] = host.counts_24h.warn[s].saturating_add(1),
        }
        if is_alert_evidence(&event.evidence) {
            host.counts_24h.alerts[s] = host.counts_24h.alerts[s].saturating_add(1);
        }
    }

    // Variant-specific updates.
    match &event.evidence {
        Evidence::HostMetaSnapshot { snapshot, .. } => {
            host.latest_host_meta = Some(snapshot.clone());
        }
        Evidence::AiGuardRiskAssessed {
            tool,
            controls,
            scope,
            score,
            bucket,
            reasons,
            is_reattestation,
            user,
            rule_pack_id,
            tool_label,
            config_found,
        } => {
            let entry = RiskEntry {
                controls: controls.clone(),
                score: *score,
                bucket: bucket.clone(),
                assessed_ts: event.ts,
                is_reattestation: *is_reattestation,
                scope: scope.clone(),
                reasons: reasons.clone(),
                user: user.clone(),
                rule_pack_id: rule_pack_id.clone(),
                tool_label: tool_label.clone(),
                config_found: *config_found,
            };
            let key = (
                tool.clone(),
                scope.clone(),
                user.clone(),
                rule_pack_id.clone(),
            );
            put_source(host, event, earliest, latest, key, |_| {
                SourceState::Assessed(entry)
            });
        }
        Evidence::AiGuardAssessFailed {
            tool,
            scope,
            user,
            rule_pack_id,
            tool_label: _,
            error_kind,
            path,
            failing_since,
            last_assessed_ts,
            is_reattestation: _,
        } => {
            let key = (
                tool.clone(),
                scope.clone(),
                user.clone(),
                rule_pack_id.clone(),
            );
            put_source(host, event, earliest, latest, key, |prev| {
                let held = prev.as_ref().and_then(SourceState::reading);
                let failure = AssessFailure {
                    failing_since: *failing_since,
                    // An agent that restarted knows no last reading, but the
                    // server still holds the source's one.
                    last_assessed_ts: last_assessed_ts.or(held.map(|r| r.assessed_ts)),
                    error_kind: error_kind.clone(),
                    path: path.clone(),
                };
                match prev {
                    Some(SourceState::Assessed(r) | SourceState::Stale(r, _)) => {
                        SourceState::Stale(r, failure)
                    }
                    Some(SourceState::Unassessed(_)) | None => SourceState::Unassessed(failure),
                }
            });
        }
        Evidence::Heartbeat {
            hash_p99_ms,
            jsonl_above_soft_floor,
            last_applied_policy_version,
            policy_expired_active,
            ..
        } => {
            host.agent_health.last_heartbeat_ts = Some(seen);
            host.agent_health.hash_p99_ms_latest = Some(*hash_p99_ms);
            host.agent_health.jsonl_above_soft_floor_latest = Some(*jsonl_above_soft_floor);
            // Heartbeat carries the agent's current policy view as a sticky
            // backup signal. PolicyReloaded / PolicyExpiredActive are the
            // discrete authoritative sources, but the heartbeat snapshot is
            // useful after agent restart when no fresh discrete event fires.
            if *last_applied_policy_version > host.policy_state.last_applied_policy_version {
                host.policy_state.last_applied_policy_version = *last_applied_policy_version;
            }
            host.policy_state.policy_expired_active = *policy_expired_active;
        }
        Evidence::PolicyReloaded { policy_version } => {
            host.policy_state.last_applied_policy_version = *policy_version;
            host.policy_state.last_policy_reload_ts = Some(seen);
            host.policy_state.policy_expired_active = false;
        }
        Evidence::PolicyExpiredActive { .. } => {
            host.policy_state.policy_expired_active = true;
        }
        Evidence::PolicySignatureInvalid { .. } => {
            if let Some(s) = slot {
                host.counts_24h.sig_failures[s] = host.counts_24h.sig_failures[s].saturating_add(1);
            }
        }
        Evidence::SenderLagCritical { .. } => {
            if let Some(s) = slot {
                host.counts_24h.sender_lag_critical[s] =
                    host.counts_24h.sender_lag_critical[s].saturating_add(1);
            }
        }
        Evidence::WatcherDegraded { .. } => {
            if let Some(s) = slot {
                host.counts_24h.watcher_degraded[s] =
                    host.counts_24h.watcher_degraded[s].saturating_add(1);
            }
        }
        Evidence::ChannelStall { .. } => {
            if let Some(s) = slot {
                host.counts_24h.channel_stalls[s] =
                    host.counts_24h.channel_stalls[s].saturating_add(1);
            }
        }
        // All other variants: identity + severity-bucket increment above is the
        // entire update. Listed explicitly so future variant additions raise
        // a non-exhaustive match warning until decided where to map them.
        Evidence::FileChange { .. }
        | Evidence::AiGuardToggleDrift { .. }
        | Evidence::PermissionMissing { .. }
        | Evidence::AgentDying { .. }
        | Evidence::RateLimitExceeded { .. }
        | Evidence::HostIdFingerprintDrift { .. }
        | Evidence::AgentJsonlForceGc { .. }
        | Evidence::SenderSkippedSegment { .. }
        | Evidence::HostIdConflict { .. }
        | Evidence::AgentTooOld { .. }
        | Evidence::CertExpired { .. }
        | Evidence::TlsFailure { .. }
        | Evidence::EventUnprocessableLocal { .. }
        | Evidence::ServerProtocolViolation { .. }
        | Evidence::RulePackBundleApplied { .. } => { /* identity + severity only */ }
        Evidence::HookInvocation(_)
        | Evidence::HookDecision(_)
        | Evidence::HookConfigDrift(_)
        | Evidence::PossibleHookActivitySilent(_)
        | Evidence::Unknown => {
            // Hook observe/decision/drift events are not indexed into the fleet rollup
            // (slice 1); the severity-bucket increment above already counts them.
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lodeline_core::event::{
        AgentDyingReason, AiGuardBucket, AiGuardScope, AiTool, Event, Evidence, HostMetaSnapshot,
        PolicySignatureInvalidReason, Severity, SourceKind, Subject, SCHEMA_VERSION,
    };
    use time::macros::datetime;
    use uuid::Uuid;

    /// Drift guard (issue #52): every kind in `/v1/meta.alerts_definition_default`
    /// must be recognized by `is_alert_evidence`, and a sampling of non-alert warns
    /// must not be. Reads the live meta definition so changing one side without the
    /// other fails here.
    #[test]
    fn is_alert_evidence_matches_meta_alerts_definition() {
        use crate::routes::meta::alerts_definition_default;

        fn ai_guard(bucket: AiGuardBucket) -> Evidence {
            ai_guard_scored(bucket, 5.0)
        }

        fn ai_guard_scored(bucket: AiGuardBucket, score: f32) -> Evidence {
            Evidence::AiGuardRiskAssessed {
                controls: None,
                tool: AiTool::ClaudeCode,
                scope: AiGuardScope::UserGlobal,
                score,
                bucket,
                reasons: vec![],
                is_reattestation: false,
                rule_pack_id: None,
                tool_label: None,
                user: None,
                config_found: None,
            }
        }

        let def = alerts_definition_default();

        for kind in &def.additional_kinds {
            let kind = kind.as_str();
            let ev = match kind {
                "ai_guard_toggle_drift" => Evidence::AiGuardToggleDrift {
                    tool: AiTool::ClaudeCode,
                    scope: AiGuardScope::UserGlobal,
                    toggle: "auto_approval_enabled".into(),
                    rule_pack_id: None,
                    tool_label: None,
                    user: None,
                },
                "policy_signature_invalid" => Evidence::PolicySignatureInvalid {
                    reason: PolicySignatureInvalidReason::SignatureInvalid,
                    signing_pubkey_id: "k".into(),
                    policy_version_in_envelope: 1,
                    last_applied_policy_version: 0,
                },
                "tls_failure" => Evidence::TlsFailure { reason: "x".into() },
                "host_id_fingerprint_drift" => Evidence::HostIdFingerprintDrift {
                    prev_fingerprint: "a".into(),
                    new_fingerprint: "b".into(),
                },
                "agent_dying" => Evidence::AgentDying {
                    reason: AgentDyingReason::Panic,
                    detail: "d".into(),
                    task: None,
                },
                "sender_lag_critical" => Evidence::SenderLagCritical {
                    lag_events: 1,
                    lag_bytes: 1,
                    oldest_unsent_age_s: 1,
                },
                other => panic!(
                    "meta additional_kinds lists `{other}` but this test has no Evidence \
                     mapping — add it AND ensure is_alert_evidence covers it"
                ),
            };
            assert!(
                is_alert_evidence(&ev),
                "`{kind}` is in alerts_definition_default but is_alert_evidence returned false"
            );
        }

        for b in &def.ai_guard_buckets {
            let bucket = match b.as_str() {
                "high" => AiGuardBucket::High,
                "critical" => AiGuardBucket::Critical,
                other => panic!("unexpected ai_guard_bucket `{other}` in meta"),
            };
            assert!(
                is_alert_evidence(&ai_guard(bucket)),
                "AiGuard {b} should be an alert"
            );
        }
        // Low/Medium AI Guard and a non-listed warn must NOT count as alerts.
        assert!(!is_alert_evidence(&ai_guard(AiGuardBucket::Low)));
        for (score, alert) in [(0.5, false), (3.0, false), (6.0, true), (8.0, true)] {
            let unknown = ai_guard_scored(AiGuardBucket::Unknown("severe".into()), score);
            assert_eq!(is_alert_evidence(&unknown), alert, "unknown at {score}");
        }
        assert!(!is_alert_evidence(&ai_guard(AiGuardBucket::Medium)));
        assert!(!is_alert_evidence(&Evidence::WatcherDegraded {
            from: "fsevents".into(),
            to: "poll".into(),
            reason: "r".into(),
        }));
    }

    /// The other direction of the guard above: every evidence variant that
    /// `is_alert_evidence` accepts must be listed in `alerts_definition_default`.
    /// A variant cannot be enumerated here, so read the match arms of the function
    /// itself and compare their snake_case names with the meta definition.
    #[test]
    fn every_kind_is_alert_evidence_accepts_is_in_meta_alerts_definition() {
        use crate::routes::meta::alerts_definition_default;

        let source = include_str!("fleet_index_update.rs");
        let start = source
            .find("fn is_alert_evidence")
            .expect("function present");
        let body = &source[start..start + source[start..].find("\n}\n").expect("function end")];

        let mut accepted = Vec::new();
        for part in body.split("Evidence::").skip(1) {
            let name: String = part
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .collect();
            let mut snake = String::new();
            for (i, c) in name.chars().enumerate() {
                if c.is_ascii_uppercase() && i > 0 {
                    snake.push('_');
                }
                snake.push(c.to_ascii_lowercase());
            }
            accepted.push(snake);
        }
        accepted.sort();

        let def = alerts_definition_default();
        let mut listed: Vec<String> = def
            .evidence_kinds
            .iter()
            .chain(def.additional_kinds.iter())
            .cloned()
            .collect();
        listed.sort();

        assert_eq!(
            accepted, listed,
            "is_alert_evidence accepts kinds that alerts_definition_default does not list, or the reverse"
        );
    }

    fn ev(evidence: Evidence, sev: Severity, ts: time::OffsetDateTime) -> Event {
        Event {
            schema_version: SCHEMA_VERSION,
            event_id: Uuid::now_v7(),
            ts,
            host_id: "h".into(),
            agent_version: "0.5.0".into(),
            severity: sev,
            source: SourceKind::Agent,
            subject: Subject::Self_,
            evidence,
            target_id: None,
        }
    }

    /// Ingest `e` as if the server received it at its own `ts`.
    fn apply(h: &mut HostSummary, e: &Event) {
        apply_event(h, e, e.ts);
    }

    fn heartbeat(
        hash_p99_ms: u32,
        jsonl_above_soft_floor: bool,
        last_applied_policy_version: i64,
        policy_expired_active: bool,
    ) -> Evidence {
        Evidence::Heartbeat {
            uptime_s: 60,
            is_final: false,
            channel_stall_events_total: 0,
            events_emitted_total: 100,
            events_by_kind: BTreeMap::new(),
            hash_p50_ms: 1,
            hash_p99_ms,
            watcher_backend: "fsevents".into(),
            state_db_size_bytes: 4096,
            last_log_rotation_ts: None,
            last_applied_policy_version,
            policy_expired_active,
            jsonl_above_soft_floor,
        }
    }

    #[test]
    fn host_meta_snapshot_populates_latest_meta() {
        let mut h = HostSummary::new("h".into());
        let snap = HostMetaSnapshot {
            hostname: Some("alice".into()),
            os_name: None,
            os_version: None,
            kernel_version: None,
            architecture: None,
            interfaces: vec![],
            default_gateway_v4: None,
            default_gateway_v6: None,
            dns_servers: vec![],
        };
        let e = ev(
            Evidence::HostMetaSnapshot {
                snapshot: snap.clone(),
                is_reattestation: false,
            },
            Severity::Info,
            datetime!(2026-05-17 12:00 UTC),
        );
        apply(&mut h, &e);
        assert_eq!(
            h.latest_host_meta.as_ref().unwrap().hostname.as_deref(),
            Some("alice")
        );
    }

    #[test]
    fn ai_guard_risk_inserts_per_tool_latest() {
        let mut h = HostSummary::new("h".into());
        let e = ev(
            Evidence::AiGuardRiskAssessed {
                controls: None,
                tool: AiTool::ClaudeCode,
                scope: AiGuardScope::UserGlobal,
                score: 7.2,
                bucket: AiGuardBucket::Critical,
                reasons: vec![],
                is_reattestation: false,
                rule_pack_id: None,
                tool_label: None,
                user: None,
                config_found: None,
            },
            Severity::Warn,
            datetime!(2026-05-17 12:00 UTC),
        );
        apply(&mut h, &e);
        let entry = h.current_risk.get(&AiTool::ClaudeCode).unwrap();
        assert_eq!(entry.score, 7.2);
        assert_eq!(entry.bucket, AiGuardBucket::Critical);
    }

    #[test]
    fn ai_guard_risk_keeps_the_riskiest_user_per_tool() {
        let mut h = HostSummary::new("h".into());
        let reading = |user: &str, pack: Option<&str>, score: f32, minutes: i64| {
            ev(
                Evidence::AiGuardRiskAssessed {
                    controls: None,
                    tool: AiTool::ClaudeCode,
                    scope: AiGuardScope::UserGlobal,
                    score,
                    bucket: if score >= 7.0 {
                        AiGuardBucket::Critical
                    } else {
                        AiGuardBucket::Low
                    },
                    reasons: vec![],
                    is_reattestation: false,
                    rule_pack_id: pack.map(Into::into),
                    tool_label: None,
                    user: Some(user.into()),
                    config_found: None,
                },
                Severity::Warn,
                datetime!(2026-05-17 12:00 UTC) + time::Duration::minutes(minutes),
            )
        };
        let score = |h: &HostSummary| h.current_risk[&AiTool::ClaudeCode].score;
        apply(&mut h, &reading("alice", None, 7.0, 0));
        apply(&mut h, &reading("bob", None, 0.0, 1));
        assert_eq!(score(&h), 7.0, "bob's clean reading hid alice");
        apply(&mut h, &reading("alice", Some("pack"), 0.0, 2));
        assert_eq!(score(&h), 7.0, "a clean pack reading hid the built-in one");
        apply(&mut h, &reading("alice", None, 0.0, 3));
        assert_eq!(score(&h), 0.0, "alice fixed her config");
        apply(&mut h, &reading("bob", None, 7.0, 4));
        let mut codex = reading("bob", None, 7.0, 5);
        if let Evidence::AiGuardRiskAssessed { tool, .. } = &mut codex.evidence {
            *tool = AiTool::Codex;
        }
        apply(&mut h, &codex);
        apply(&mut h, &reading("alice", None, 0.0, 49 * 60));
        assert_eq!(score(&h), 0.0, "bob's reading from 49h ago still counts");
        assert!(
            !h.current_risk.contains_key(&AiTool::Codex),
            "a tool with only pruned readings kept its risk"
        );
    }

    #[test]
    fn ai_guard_risk_future_dated_reading_neither_prunes_others_nor_outlives_48h() {
        let mut h = HostSummary::new("h".into());
        let t0 = datetime!(2026-05-17 12:00 UTC);
        let reading = |tool: AiTool, user: &str, score: f32, ts: time::OffsetDateTime| {
            ev(
                Evidence::AiGuardRiskAssessed {
                    controls: None,
                    tool,
                    scope: AiGuardScope::UserGlobal,
                    score,
                    bucket: AiGuardBucket::Critical,
                    reasons: vec![],
                    is_reattestation: false,
                    rule_pack_id: None,
                    tool_label: None,
                    user: Some(user.into()),
                    config_found: None,
                },
                Severity::Warn,
                ts,
            )
        };
        apply(&mut h, &reading(AiTool::Codex, "alice", 7.0, t0));
        // The agent clock jumped three days ahead; the server got it a minute later.
        apply_event(
            &mut h,
            &reading(AiTool::ClaudeCode, "bob", 9.0, t0 + time::Duration::days(3)),
            t0 + time::Duration::minutes(1),
        );
        assert!(
            h.current_risk.contains_key(&AiTool::Codex),
            "a future-dated reading pruned the host's other readings"
        );
        apply(
            &mut h,
            &reading(
                AiTool::ClaudeCode,
                "alice",
                0.0,
                t0 + time::Duration::hours(49),
            ),
        );
        assert_eq!(
            h.current_risk[&AiTool::ClaudeCode].score,
            0.0,
            "a future-dated reading outlived the 48h window"
        );
    }

    #[test]
    fn future_dated_event_neither_keeps_the_host_seen_nor_moves_the_24h_window() {
        let mut h = HostSummary::new("h".into());
        let t0 = datetime!(2026-05-17 12:00 UTC);
        let received = t0 + time::Duration::minutes(1);
        let info = |ts| ev(heartbeat(1, false, 0, false), Severity::Info, ts);
        apply(&mut h, &info(t0));
        // The agent clock jumped three days ahead; the server got it a minute later.
        apply_event(&mut h, &info(t0 + time::Duration::days(3)), received);
        assert_eq!(h.last_seen_ts, Some(received));
        assert_eq!(h.agent_health.last_heartbeat_ts, Some(received));
        assert_eq!(
            h.counts_24h.sum_info(),
            2,
            "the window moved to the agent clock"
        );

        let next_day = t0 + time::Duration::hours(25);
        apply(&mut h, &info(next_day));
        assert_eq!(h.last_seen_ts, Some(next_day));
        assert_eq!(
            h.counts_24h.sum_info(),
            1,
            "a future-dated event stayed counted past its receive time + 24h"
        );
    }

    #[test]
    fn policy_reloaded_updates_version_and_clears_expired() {
        let mut h = HostSummary::new("h".into());
        h.policy_state.policy_expired_active = true;
        let e = ev(
            Evidence::PolicyReloaded { policy_version: 17 },
            Severity::Info,
            datetime!(2026-05-17 12:00 UTC),
        );
        apply(&mut h, &e);
        assert_eq!(h.policy_state.last_applied_policy_version, 17);
        assert!(!h.policy_state.policy_expired_active);
        assert_eq!(
            h.policy_state.last_policy_reload_ts,
            Some(datetime!(2026-05-17 12:00 UTC))
        );
    }

    #[test]
    fn policy_expired_active_sets_flag() {
        let mut h = HostSummary::new("h".into());
        let e = ev(
            Evidence::PolicyExpiredActive {
                policy_version: 17,
                valid_until: datetime!(2026-05-10 0:00 UTC),
            },
            Severity::Warn,
            datetime!(2026-05-17 12:00 UTC),
        );
        apply(&mut h, &e);
        assert!(h.policy_state.policy_expired_active);
    }

    #[test]
    fn policy_signature_invalid_increments_counter() {
        let mut h = HostSummary::new("h".into());
        let e = ev(
            Evidence::PolicySignatureInvalid {
                reason: PolicySignatureInvalidReason::SignatureInvalid,
                signing_pubkey_id: "k1".into(),
                policy_version_in_envelope: 17,
                last_applied_policy_version: 16,
            },
            Severity::Warn,
            datetime!(2026-05-17 12:00 UTC),
        );
        apply(&mut h, &e);
        assert_eq!(h.counts_24h.sum_sig_failures(), 1);
    }

    #[test]
    fn heartbeat_updates_health_block_and_policy_backup() {
        let mut h = HostSummary::new("h".into());
        let e = ev(
            heartbeat(12, false, 17, false),
            Severity::Info,
            datetime!(2026-05-17 12:00 UTC),
        );
        apply(&mut h, &e);
        assert_eq!(h.agent_health.hash_p99_ms_latest, Some(12));
        assert_eq!(h.agent_health.jsonl_above_soft_floor_latest, Some(false));
        assert_eq!(
            h.agent_health.last_heartbeat_ts,
            Some(datetime!(2026-05-17 12:00 UTC))
        );
        // Heartbeat's policy-version backup signal also populated the index.
        assert_eq!(h.policy_state.last_applied_policy_version, 17);
        assert!(!h.policy_state.policy_expired_active);
    }

    #[test]
    fn identity_fields_track_latest() {
        let mut h = HostSummary::new("h".into());
        let t1 = datetime!(2026-05-17 12:00 UTC);
        let t2 = datetime!(2026-05-17 13:00 UTC);
        apply(
            &mut h,
            &ev(heartbeat(1, false, 0, false), Severity::Info, t1),
        );
        apply(
            &mut h,
            &ev(heartbeat(1, false, 0, false), Severity::Info, t2),
        );
        assert_eq!(h.last_seen_ts, Some(t2));
    }

    #[test]
    fn old_event_skipped_for_counts_but_keeps_identity() {
        let mut h = HostSummary::new("h".into());
        let recent = datetime!(2026-05-17 12:00 UTC);
        let ancient = datetime!(2026-05-15 12:00 UTC); // 2 days old (out of 24h window)
        apply(
            &mut h,
            &ev(heartbeat(1, false, 0, false), Severity::Info, recent),
        );
        apply(
            &mut h,
            &ev(heartbeat(1, false, 0, false), Severity::Info, ancient),
        );
        // Recent counted, ancient skipped.
        assert_eq!(h.counts_24h.sum_info(), 1);
        // last_seen_ts stays at recent (we used max()).
        assert_eq!(h.last_seen_ts, Some(recent));
    }

    #[test]
    fn alerts_bucket_counts_only_alert_definition_events() {
        let mut h = HostSummary::new("h".into());
        let t = datetime!(2026-05-17 12:00 UTC);
        apply(
            &mut h,
            &ev(
                Evidence::AiGuardRiskAssessed {
                    controls: None,
                    tool: AiTool::ClaudeCode,
                    scope: AiGuardScope::UserGlobal,
                    score: 8.0,
                    bucket: AiGuardBucket::High,
                    reasons: vec![],
                    is_reattestation: false,
                    rule_pack_id: None,
                    tool_label: None,
                    user: None,
                    config_found: None,
                },
                Severity::Warn,
                t,
            ),
        );
        apply(
            &mut h,
            &ev(
                Evidence::TlsFailure {
                    reason: "ca".into(),
                },
                Severity::Warn,
                t,
            ),
        );
        apply(
            &mut h,
            &ev(
                Evidence::SenderLagCritical {
                    lag_events: 1,
                    lag_bytes: 1,
                    oldest_unsent_age_s: 1,
                },
                Severity::Warn,
                t,
            ),
        );
        apply(
            &mut h,
            &ev(
                Evidence::PolicySignatureInvalid {
                    reason: PolicySignatureInvalidReason::SignatureInvalid,
                    signing_pubkey_id: "k1".into(),
                    policy_version_in_envelope: 17,
                    last_applied_policy_version: 16,
                },
                Severity::Warn,
                t,
            ),
        );
        apply(
            &mut h,
            &ev(
                Evidence::WatcherDegraded {
                    from: "fsevents".into(),
                    to: "poll".into(),
                    reason: "x".into(),
                },
                Severity::Warn,
                t,
            ),
        );
        assert_eq!(
            h.counts_24h.sum_alerts(),
            4,
            "AiGuard High + TlsFailure + SenderLagCritical + PolicySignatureInvalid"
        );
        assert_eq!(h.counts_24h.sum_warn(), 5, "all five are warn-severity");
    }

    #[test]
    fn ai_guard_low_medium_are_not_alerts() {
        let mut h = HostSummary::new("h".into());
        let t = datetime!(2026-05-17 12:00 UTC);
        apply(
            &mut h,
            &ev(
                Evidence::AiGuardRiskAssessed {
                    controls: None,
                    tool: AiTool::ClaudeCode,
                    scope: AiGuardScope::UserGlobal,
                    score: 2.0,
                    bucket: AiGuardBucket::Medium,
                    reasons: vec![],
                    is_reattestation: false,
                    rule_pack_id: None,
                    tool_label: None,
                    user: None,
                    config_found: None,
                },
                Severity::Warn,
                t,
            ),
        );
        assert_eq!(h.counts_24h.sum_alerts(), 0);
        assert_eq!(h.counts_24h.sum_warn(), 1);
    }

    fn config_reading(tool: AiTool, user: &str, config_found: Option<bool>, minutes: i64) -> Event {
        ev(
            Evidence::AiGuardRiskAssessed {
                controls: None,
                tool,
                scope: AiGuardScope::UserGlobal,
                score: 0.0,
                bucket: AiGuardBucket::Low,
                reasons: vec![],
                is_reattestation: false,
                rule_pack_id: None,
                tool_label: None,
                user: Some(user.into()),
                config_found,
            },
            Severity::Info,
            datetime!(2026-05-17 12:00 UTC) + time::Duration::minutes(minutes),
        )
    }

    fn rolled_up(h: &HostSummary, tool: AiTool) -> Option<bool> {
        h.current_risk[&tool].config_found
    }

    #[test]
    fn config_found_is_false_only_when_every_reading_says_false() {
        let mut h = HostSummary::new("h".into());
        apply(
            &mut h,
            &config_reading(AiTool::Gemini, "alice", Some(false), 0),
        );
        assert_eq!(rolled_up(&h, AiTool::Gemini), Some(false));
        apply(
            &mut h,
            &config_reading(AiTool::Gemini, "bob", Some(false), 1),
        );
        assert_eq!(rolled_up(&h, AiTool::Gemini), Some(false));
    }

    #[test]
    fn config_found_is_true_when_any_reading_says_true() {
        let mut h = HostSummary::new("h".into());
        apply(
            &mut h,
            &config_reading(AiTool::Gemini, "alice", Some(false), 0),
        );
        apply(
            &mut h,
            &config_reading(AiTool::Gemini, "bob", Some(true), 1),
        );
        assert_eq!(rolled_up(&h, AiTool::Gemini), Some(true));
        apply(
            &mut h,
            &config_reading(AiTool::Gemini, "bob", Some(false), 2),
        );
        assert_eq!(rolled_up(&h, AiTool::Gemini), Some(false), "bob removed it");
    }

    #[test]
    fn config_found_true_survives_a_newer_false_reading() {
        let mut h = HostSummary::new("h".into());
        apply(
            &mut h,
            &config_reading(AiTool::Gemini, "bob", Some(true), 0),
        );
        apply(
            &mut h,
            &config_reading(AiTool::Gemini, "alice", Some(false), 1),
        );
        assert_eq!(rolled_up(&h, AiTool::Gemini), Some(true));
    }

    #[test]
    fn config_found_stays_unknown_while_any_reading_is_unknown() {
        let mut h = HostSummary::new("h".into());
        apply(&mut h, &config_reading(AiTool::Gemini, "alice", None, 0));
        assert_eq!(rolled_up(&h, AiTool::Gemini), None);
        apply(
            &mut h,
            &config_reading(AiTool::Gemini, "bob", Some(false), 1),
        );
        assert_eq!(
            rolled_up(&h, AiTool::Gemini),
            None,
            "an older agent's reading hides a false"
        );
        apply(
            &mut h,
            &config_reading(AiTool::Gemini, "carol", Some(true), 2),
        );
        assert_eq!(rolled_up(&h, AiTool::Gemini), Some(true));
    }

    #[test]
    fn config_found_is_rolled_up_per_tool() {
        let mut h = HostSummary::new("h".into());
        apply(
            &mut h,
            &config_reading(AiTool::Gemini, "alice", Some(false), 0),
        );
        apply(
            &mut h,
            &config_reading(AiTool::Codex, "alice", Some(true), 1),
        );
        assert_eq!(rolled_up(&h, AiTool::Gemini), Some(false));
        assert_eq!(rolled_up(&h, AiTool::Codex), Some(true));
    }

    #[test]
    fn a_stale_source_counts_as_config_found() {
        let mut h = HostSummary::new("h".into());
        apply(
            &mut h,
            &config_reading(AiTool::Gemini, "alice", Some(false), 0),
        );
        apply(
            &mut h,
            &ev(
                Evidence::AiGuardAssessFailed {
                    tool: AiTool::Gemini,
                    scope: AiGuardScope::UserGlobal,
                    user: Some("alice".into()),
                    rule_pack_id: None,
                    tool_label: None,
                    error_kind: "parse".into(),
                    path: "/Users/alice/.gemini/settings.json".into(),
                    failing_since: datetime!(2026-05-17 12:01 UTC),
                    last_assessed_ts: Some(datetime!(2026-05-17 12:00 UTC)),
                    is_reattestation: false,
                },
                Severity::Warn,
                datetime!(2026-05-17 12:01 UTC),
            ),
        );
        assert_eq!(rolled_up(&h, AiTool::Gemini), Some(true));
    }

    #[test]
    fn a_failed_only_source_counts_as_config_found() {
        let mut h = HostSummary::new("h".into());
        apply(
            &mut h,
            &config_reading(AiTool::Gemini, "alice", Some(false), 0),
        );
        assert_eq!(rolled_up(&h, AiTool::Gemini), Some(false));
        apply(
            &mut h,
            &ev(
                Evidence::AiGuardAssessFailed {
                    tool: AiTool::Gemini,
                    scope: AiGuardScope::UserGlobal,
                    user: Some("bob".into()),
                    rule_pack_id: None,
                    tool_label: None,
                    error_kind: "parse".into(),
                    path: "/Users/bob/.gemini/settings.json".into(),
                    failing_since: datetime!(2026-05-17 12:01 UTC),
                    last_assessed_ts: None,
                    is_reattestation: false,
                },
                Severity::Warn,
                datetime!(2026-05-17 12:01 UTC),
            ),
        );
        assert_eq!(rolled_up(&h, AiTool::Gemini), Some(true));
    }
}
