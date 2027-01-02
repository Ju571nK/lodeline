//! Live policy reload: rebuilds the watcher subgraph's targets/roots when
//! `apply_policy` commits a new version — no agent restart needed.
//!
//! `apply_policy` already writes `policy.yaml`, bumps `state.db`, sends the new
//! version on `policy_version_tx`, and emits `PolicyReloaded`. This task
//! subscribes to that channel; on a bump it re-reads `policy.yaml`, re-merges
//! with the built-in defaults, re-expands per-user paths, re-runs critical-tier
//! warmup, reconciles the live notify watcher's roots, and publishes the new
//! `Arc<Vec<CompiledTarget>>` on `targets_tx` (which the normalizer and the
//! hasher's lookup read per event).

use crate::normalizer::{self, CompiledTarget};
use crate::platform::ActivePlatform;
use crate::watcher::WatcherHandle;
use lodeline_core::state::HashCache;
use parking_lot::Mutex;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// Phase 3b.6.2 — generic reconcile applied per-tool during hot-reload.
/// Drops parsers whose repo was removed, adds parsers for new repos,
/// and returns (added, removed) for tracing + state-map cleanup.
///
/// `guard`: a write guard already held on `ctx.parsers`.
/// `state`: the ai_guard StateMap Arc — entries for removed repos get evicted.
/// `tool`: the AiTool variant this reconcile operates on (filters which
/// existing parsers we examine).
/// `new_repos`: the freshly-discovered repo set from `discover_per_repo`.
/// `make_parser`: closure that builds the per-tool parser from a repo root.
fn reconcile_per_repo<F>(
    guard: &mut parking_lot::RwLockWriteGuard<Vec<Arc<dyn crate::ai_guard::parser::AiGuardParser>>>,
    state: &Arc<parking_lot::RwLock<crate::ai_guard::task::StateMap>>,
    tool: lodeline_core::event::AiTool,
    new_repos: &std::collections::BTreeSet<PathBuf>,
    make_parser: F,
) -> (Vec<PathBuf>, Vec<PathBuf>)
where
    F: Fn(PathBuf) -> Arc<dyn crate::ai_guard::parser::AiGuardParser>,
{
    let mut old_repos: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    guard.retain(|p| {
        // Task 6 — rule-pack parsers (also Project-scoped) are owned by
        // `reconcile_rule_packs`; never reconcile them here or this built-in
        // reconcile would drop them and miss their `Some(pack_id)` state keys.
        if p.as_any()
            .downcast_ref::<crate::ai_guard::rule_pack::parser::RulePackParser>()
            .is_some()
        {
            return true;
        }
        if p.tool() == tool {
            if let lodeline_core::event::AiGuardScope::Project { path } = p.scope() {
                old_repos.insert(path.clone());
                return new_repos.contains(&path);
            }
        }
        true
    });
    let added: Vec<PathBuf> = new_repos.difference(&old_repos).cloned().collect();
    let removed: Vec<PathBuf> = old_repos.difference(new_repos).cloned().collect();
    for repo_root in &added {
        guard.push(make_parser(repo_root.clone()));
    }
    if !removed.is_empty() {
        let mut s = state.write();
        for repo_root in &removed {
            s.remove(&(
                tool.clone(),
                lodeline_core::event::AiGuardScope::Project {
                    path: repo_root.clone(),
                },
                None::<String>,
                None::<String>,
            ));
        }
    }
    (added, removed)
}

/// Phase 3b.7 + Task 6 — reconcile rule pack parsers during hot-reload via a
/// full rebuild. Every rule-pack parser (UserGlobal and per-repo Project) is
/// dropped and re-expanded from the new loadable pack set through
/// `expand_pack_parsers`, so Project packs correctly add/drop one parser per
/// discovered repo. State-map entries whose `(tool, scope, Some(id))` identity
/// no longer exists are evicted. Returns `(added_ids, removed_ids)` — diffed at
/// PACK-ID granularity for tracing + observability.
fn reconcile_rule_packs(
    guard: &mut parking_lot::RwLockWriteGuard<Vec<Arc<dyn crate::ai_guard::parser::AiGuardParser>>>,
    state: &Arc<parking_lot::RwLock<crate::ai_guard::task::StateMap>>,
    new_packs: &[lodeline_core::policy::RulePack],
    repos_for_tool: &dyn Fn(lodeline_core::event::AiTool) -> Vec<PathBuf>,
) -> (Vec<String>, Vec<String>) {
    use crate::ai_guard::parser::AiGuardParser;
    use std::collections::HashSet;
    type Ident = (
        lodeline_core::event::AiTool,
        lodeline_core::event::AiGuardScope,
        String,
    );

    // 1. Record old identities + old pack-id set; drop all rule-pack parsers
    //    (keep built-ins).
    let mut old_keys: HashSet<Ident> = HashSet::new();
    let mut old_pack_ids: HashSet<String> = HashSet::new();
    guard.retain(|p| {
        if let Some(rpp) = p
            .as_any()
            .downcast_ref::<crate::ai_guard::rule_pack::parser::RulePackParser>()
        {
            old_pack_ids.insert(rpp.pack.id.clone());
            old_keys.insert((p.tool(), p.scope(), rpp.pack.id.clone()));
            false
        } else {
            true
        }
    });

    // 2. Re-expand loadable packs; record new identities + pack-id set.
    let mut new_keys: HashSet<Ident> = HashSet::new();
    let mut new_pack_ids: HashSet<String> = HashSet::new();
    for pack in new_packs {
        if !crate::ai_guard::rule_pack::pack_is_loadable(pack) {
            continue;
        }
        new_pack_ids.insert(pack.id.clone());
        let repos = repos_for_tool(pack.tool.clone());
        for parser in crate::ai_guard::rule_pack::expand::expand_pack_parsers(pack, &repos) {
            new_keys.insert((parser.tool(), parser.scope(), pack.id.clone()));
            guard.push(Arc::new(parser));
        }
    }

    // 3. Prune vanished state identities (old − new).
    let gone: Vec<Ident> = old_keys.difference(&new_keys).cloned().collect();
    if !gone.is_empty() {
        let mut s = state.write();
        for (tool, scope, id) in gone {
            // One entry per assessed home (#329).
            s.retain(|k, _| !(k.0 == tool && k.1 == scope && k.2.as_deref() == Some(id.as_str())));
        }
    }

    // 4. Tracing diffs at pack-id granularity.
    let added: Vec<String> = new_pack_ids.difference(&old_pack_ids).cloned().collect();
    let removed: Vec<String> = old_pack_ids.difference(&new_pack_ids).cloned().collect();
    (added, removed)
}

/// States for the rule-pack bundle file.
/// - `Absent` = file genuinely missing (NotFound) → deliberate `rm`, clear the layer.
/// - `Present` = parsed OK.
/// - `Corrupt` = file exists but read/parse failed, and why → retain the last-good bundle.
/// - `Empty` = file is zero-byte / whitespace-only → retain the last-good bundle.
///   A non-atomic `cp` truncates the destination to zero bytes before writing, so a
///   transient empty read is ambiguous with a half-finished write; retaining (#135)
///   never drops enforcement on that race. To intentionally clear the layer, `rm` the
///   file (→ Absent) or write a valid empty document (→ Present with no packs).
///
/// PolicyDocument is large (~392 B) so we box it to keep the enum small.
pub(crate) enum BundleState {
    Absent,
    Present(Box<lodeline_core::policy::PolicyDocument>),
    Corrupt(String),
    Empty,
}

pub(crate) fn read_bundle_state(path: &std::path::Path) -> BundleState {
    let s = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return BundleState::Absent,
        // 읽기 실패도 보수적으로 corrupt(이전 유지)
        Err(e) => return BundleState::Corrupt(format!("read failed: {e}")),
    };
    // A zero-byte / whitespace-only file is a transient truncate window (non-atomic
    // cp), NOT a deliberate removal. Treat it as `Empty` → retain last-good (#135),
    // distinct from NotFound → Absent → clear. Deliberately clearing packs means
    // `rm` the file or write a valid empty document (which parses to Present).
    if s.trim().is_empty() {
        return BundleState::Empty;
    }
    match lodeline_core::policy::parse(&s) {
        Ok(d) => BundleState::Present(Box::new(d)),
        Err(e) => BundleState::Corrupt(format!("parse failed: {e}")),
    }
}

/// Inputs for the reload task. The `WatcherHandle` lives here for the task's
/// lifetime (so the OS watcher stays alive); `watched_roots` is the desired-root
/// diff base, including missing roots retained for retry.
pub struct ReloadCtx {
    /// The files to load, the same [`crate::runtime::PolicyPaths`] that sets where
    /// an apply writes.
    pub paths: crate::runtime::PolicyPaths,
    /// Whether the last successful load read a policy file. If so, a missing file
    /// is a gap to wait out, not a host that has no policy.
    pub policy_file_loaded: bool,
    pub policy_version_rx: watch::Receiver<i64>,
    /// Task 5 — bumped by `apply_rule_packs` whenever it commits a new
    /// `rule-packs.yaml`. A change here re-runs `reload()` so the bundle's
    /// rule packs are re-merged into the live parser set.
    pub rule_packs_version_rx: watch::Receiver<i64>,
    pub targets_tx: watch::Sender<Arc<Vec<CompiledTarget>>>,
    pub watcher: WatcherHandle,
    pub watched_roots: Vec<(PathBuf, bool)>,
    pub cache: Arc<Mutex<HashCache>>,
    pub shutdown: CancellationToken,
    /// Phase 3b.6.1 — shared with `ai_guard::task` so reload can add/remove
    /// per-repo `ContinueDevProjectParser` instances when `continue_workspaces`
    /// changes.
    pub parsers: Arc<parking_lot::RwLock<Vec<Arc<dyn crate::ai_guard::parser::AiGuardParser>>>>,
    /// Phase 3b.6.1 — shared with `ai_guard::task` so reload can clean up
    /// stale `(continue_dev, Project{path})` state entries for repos that
    /// were dropped from `continue_workspaces`.
    pub ai_guard_state: Arc<parking_lot::RwLock<crate::ai_guard::task::StateMap>>,
    /// Phase 3b.3 — shared registry of external hook-script paths per
    /// parser (tool, scope). Reload rebuilds this on every policy change
    /// and synthesizes ext-script WatchTargets into the freshly-merged
    /// effective.
    pub ext_scripts: crate::ai_guard::ExtScriptRegistry,
    /// Phase 3b.5 — shared rubric handle. reload() rebuilds from
    /// EffectivePolicy.rubric_overrides and atomic-swaps via write lock.
    pub rubric: crate::ai_guard::RubricHandle,
    /// #115 — shared deny evaluator. reload() rebuilds from
    /// EffectivePolicy.hook_deny_rules and swaps; keep-previous on Err.
    pub shared_evaluator: crate::hook_deny::SharedEvaluator,
    /// #134 — 마지막으로 성공 파스된 번들 doc. corrupt 시 이를 재사용해
    /// transient 파스 실패가 번들 룰팩을 drop하지 않게 한다.
    pub last_good_bundle: Option<lodeline_core::policy::PolicyDocument>,
    /// Why the last reload kept something from before, empty once one finished. `run`
    /// retries on each root tick until it empties.
    pub unfinished: Vec<String>,
    /// The policy text the last finished reload applied, `None` for no file. A retry
    /// compares what it read with this to see if it has anything to apply.
    pub applied_policy: Option<String>,
    /// The rule-pack file the last load read, as [`rule_packs_on_disk`] gives it. A
    /// root tick reloads when the disk no longer matches it.
    pub rule_packs_read: (PathBuf, Option<Vec<u8>>),
    /// The agent's own home, the user scope whose `.claude` folders no project
    /// target watches a second time.
    pub home_dir: PathBuf,
    /// `--pin-user-home`: the one home every `~` target expands to.
    pub pinned_home: Option<PathBuf>,
    /// The other users' homes a root agent assesses, as the AI Guard task
    /// holds them. A project parser built here leaves their `.claude` folders
    /// to those users' rows, and a change of this set triggers a reload.
    pub users_rx: watch::Receiver<Vec<crate::ai_guard::task::AssessHome>>,
}

/// The rule-pack file in force and its bytes, `None` when it cannot be read. Take it
/// before the load reads the file, so that a change in between costs one more reload
/// and is never missed.
pub(crate) fn rule_packs_on_disk(
    paths: &crate::runtime::PolicyPaths,
) -> (PathBuf, Option<Vec<u8>>) {
    let path = paths.rule_packs.in_force();
    (path.to_path_buf(), std::fs::read(path).ok())
}

/// Notes why this reload did not finish. Returns whether `last`, the reasons of the
/// reload before it, lacks that reason, so that a retry every root tick logs a cause
/// once.
fn note_unfinished(unfinished: &mut Vec<String>, last: &[String], reason: &str) -> bool {
    unfinished.push(reason.to_string());
    !last.iter().any(|r| r == reason)
}

pub async fn run(mut ctx: ReloadCtx) {
    let plat = ActivePlatform::new();
    let mut root_tick = tokio::time::interval(crate::watcher::ROOT_RECHECK_INTERVAL);
    root_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = ctx.shutdown.cancelled() => break,
            changed = ctx.policy_version_rx.changed() => {
                if changed.is_err() {
                    // Sender (apply_ctx) dropped — agent is shutting down.
                    break;
                }
                ctx.unfinished.clear();
                reload(&mut ctx, &plat);
            }
            changed = ctx.rule_packs_version_rx.changed() => {
                if changed.is_err() {
                    // Sender (apply_ctx) dropped — agent is shutting down.
                    break;
                }
                ctx.unfinished.clear();
                reload(&mut ctx, &plat);
            }
            _ = root_tick.tick() => {
                ctx.watcher.reconcile();
                // A poll watcher compares mtimes in whole seconds, so it misses a
                // change made in the second of its last scan.
                if !ctx.unfinished.is_empty() || rule_packs_on_disk(&ctx.paths) != ctx.rule_packs_read {
                    reload(&mut ctx, &plat);
                }
            }
        }
    }
}

/// Re-derive targets/roots from `policy.yaml` on disk and apply them to the
/// live pipeline + watcher. On any parse/merge failure, or when a policy file that
/// was loaded has gone missing, log and keep the previous state untouched
/// (`apply_policy` refuses what boot could not load, but a hand-edited file shouldn't
/// kill the agent). `ctx.unfinished` then says why, and `run` tries again.
pub(crate) fn reload(ctx: &mut ReloadCtx, plat: &ActivePlatform) {
    let version = *ctx.policy_version_rx.borrow();
    let last = std::mem::take(&mut ctx.unfinished);

    let policy_in_force = ctx.paths.policy.in_force();
    // Like boot, a host with no policy file runs on defaults, and a rule-pack bundle
    // still loads over them.
    let read = match std::fs::read_to_string(policy_in_force) {
        Ok(yaml) => match lodeline_core::policy::parse(&yaml) {
            Ok(d) => Some((d, yaml)),
            Err(e) => {
                if note_unfinished(&mut ctx.unfinished, &last, &e.to_string()) {
                    tracing::error!(error = %e, "policy reload: re-parse failed; keeping previous targets");
                }
                return;
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !ctx.policy_file_loaded => None,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if note_unfinished(&mut ctx.unfinished, &last, "policy file is missing") {
                tracing::warn!(path = %policy_in_force.display(),
                    "policy reload: policy file is missing; keeping previous targets until it returns or the agent restarts");
            }
            return;
        }
        Err(e) => {
            if note_unfinished(&mut ctx.unfinished, &last, &e.to_string()) {
                tracing::error!(path = %policy_in_force.display(), error = %e,
                    "policy reload: re-read failed; keeping previous targets");
            }
            return;
        }
    };
    let (doc, policy_text) = read.unzip();
    let defaults = match lodeline_core::policy::defaults() {
        Ok(d) => d,
        Err(e) => {
            if note_unfinished(&mut ctx.unfinished, &last, &e.to_string()) {
                tracing::error!(error = %e, "policy reload: defaults() failed; keeping previous targets");
            }
            return;
        }
    };
    // Task 5 / #134 — read the distributed rule-pack bundle (3rd merge layer:
    // defaults < policy < bundle).
    // Corrupt(파일 존재+파스 실패) → retain last good (transient git-pull state protected).
    // Empty(0바이트/공백, cp 트렁케이트 창) → retain last good (#135, enforcement race 방지).
    // Absent(파일 NotFound) → clear cache (deliberate rm honored).
    ctx.rule_packs_read = rule_packs_on_disk(&ctx.paths);
    let bundle_path = ctx.rule_packs_read.0.as_path();
    let bundle_state = read_bundle_state(bundle_path);
    let kept_bundle = match &bundle_state {
        BundleState::Corrupt(reason) => Some(reason.clone()),
        BundleState::Empty => Some("file is empty".to_string()),
        BundleState::Present(_) | BundleState::Absent => None,
    };
    if let Some(reason) = kept_bundle {
        // The reload before this one applied this policy with the last good bundle,
        // and applying again re-seeds the warmup hashes every root tick.
        if last == [reason.as_str()] && ctx.applied_policy == policy_text {
            ctx.unfinished = last;
            return;
        }
        if note_unfinished(&mut ctx.unfinished, &last, &reason) {
            tracing::warn!(path = %bundle_path.display(), %reason,
                "rule-packs.yaml unusable; retaining last good bundle");
        }
    }
    let bundle: Option<lodeline_core::policy::PolicyDocument> = match bundle_state {
        BundleState::Present(d) => {
            let doc = *d;
            ctx.last_good_bundle = Some(doc.clone());
            Some(doc)
        }
        BundleState::Corrupt(_) | BundleState::Empty => ctx.last_good_bundle.clone(), // 이전 정상 유지
        BundleState::Absent => {
            ctx.last_good_bundle = None; // 의도적 제거 → 캐시 비움
            None
        }
    };
    let loaded_a_file = doc.is_some();
    let mut effective = match lodeline_core::policy::merge(
        defaults,
        doc,
        bundle,
        lodeline_core::policy::current_platform(),
    ) {
        Ok(e) => e,
        Err(e) => {
            if note_unfinished(&mut ctx.unfinished, &last, &e.to_string()) {
                tracing::error!(error = %e, "policy reload: merge failed; keeping previous targets");
            }
            return;
        }
    };
    ctx.policy_file_loaded = loaded_a_file;
    ctx.applied_policy = policy_text;

    // #115 / #134 — rebuild the shared deny evaluator from the freshly-merged
    // policy. Keep-previous on deny-id validation failure OR regex compile
    // failure (fail-open is the previous state).
    if let Err(e) = lodeline_core::policy::validate_deny_rule_ids(&effective.hook_deny_rules) {
        tracing::warn!(error = %e,
            "merged hook_deny_rules failed id validation on reload; keeping previous evaluator");
    } else {
        match crate::hook_deny::DenyEvaluator::new(&effective.hook_deny_rules) {
            Ok(ev) => {
                *ctx.shared_evaluator.write() = std::sync::Arc::new(ev);
            }
            Err(e) => tracing::warn!(error = ?e,
                "hook deny rules failed to compile on reload; keeping previous evaluator"),
        }
    }

    // Phase 3b.6.2 — re-discover all 5 tools and reconcile each via the
    // generic reconcile_per_repo helper. State map entries for removed
    // repos are evicted to prevent stale memory across reloads.
    let new_continue: std::collections::BTreeSet<PathBuf> =
        crate::ai_guard::workspace_discovery::discover_per_repo(
            &effective.continue_workspaces,
            ".continue/config.json",
        )
        .into_iter()
        .collect();
    let new_claude: std::collections::BTreeSet<PathBuf> =
        crate::ai_guard::workspace_discovery::discover_claude_repos(
            &effective.claude_code_workspaces,
        )
        .into_iter()
        .collect();
    let new_codex: std::collections::BTreeSet<PathBuf> =
        crate::ai_guard::workspace_discovery::discover_codex_repos(&effective.codex_workspaces)
            .into_iter()
            .collect();
    let new_gemini: std::collections::BTreeSet<PathBuf> =
        crate::ai_guard::workspace_discovery::discover_per_repo(
            &effective.gemini_workspaces,
            ".gemini/settings.json",
        )
        .into_iter()
        .collect();
    let new_cursor: std::collections::BTreeSet<PathBuf> =
        crate::ai_guard::workspace_discovery::discover_cursor_repos(&effective.cursor_workspaces)
            .into_iter()
            .collect();
    let new_grok: std::collections::BTreeSet<PathBuf> =
        crate::ai_guard::workspace_discovery::discover_grok_repos(&effective.grok_workspaces)
            .into_iter()
            .collect();
    // #93 — reconciled like the other five tools (built-in
    // AntigravityProjectParser) AND used for Project rule-pack expansion.
    let new_antigravity: std::collections::BTreeSet<PathBuf> =
        crate::ai_guard::workspace_discovery::discover_per_repo(
            &effective.antigravity_workspaces,
            ".antigravity/settings.json",
        )
        .into_iter()
        .collect();

    // Task 6 — exhaustive AiTool -> repos lookup for Project rule-pack
    // expansion (used by reconcile_rule_packs and the synthetic-target loop).
    let repos_for_tool = |tool: lodeline_core::event::AiTool| -> Vec<PathBuf> {
        use lodeline_core::event::AiTool::*;
        match tool {
            ContinueDev => new_continue.iter().cloned().collect(),
            ClaudeCode => new_claude.iter().cloned().collect(),
            Codex => new_codex.iter().cloned().collect(),
            Gemini => new_gemini.iter().cloned().collect(),
            Cursor => new_cursor.iter().cloned().collect(),
            Antigravity => new_antigravity.iter().cloned().collect(),
            ClaudeDesktop => Vec::new(),
            Grok => new_grok.iter().cloned().collect(),
            Other | Unknown(_) => Vec::new(),
        }
    };

    // The nested and subfolder walks run here, before the parsers guard, so a
    // reader of `ctx.parsers` is never held across a directory walk.
    let other_homes: Vec<PathBuf> = ctx
        .users_rx
        .borrow()
        .iter()
        .map(|h| h.dir.clone())
        .collect();
    let claude_built: std::collections::BTreeMap<
        PathBuf,
        Arc<crate::ai_guard::ClaudeCodeProjectParser>,
    > = new_claude
        .iter()
        .map(|p| {
            (
                p.clone(),
                Arc::new(crate::ai_guard::ClaudeCodeProjectParser::new(
                    p.clone(),
                    ctx.home_dir.clone(),
                    other_homes.clone(),
                )),
            )
        })
        .collect();
    let codex_built: std::collections::BTreeMap<PathBuf, Arc<crate::ai_guard::CodexProjectParser>> =
        new_codex
            .iter()
            .map(|p| {
                (
                    p.clone(),
                    Arc::new(crate::ai_guard::CodexProjectParser::new(p.clone())),
                )
            })
            .collect();

    let (
        continue_added,
        continue_removed,
        claude_added,
        claude_removed,
        codex_added,
        codex_removed,
        gemini_added,
        gemini_removed,
        cursor_added,
        cursor_removed,
        grok_added,
        grok_removed,
        antigravity_added,
        antigravity_removed,
        rule_packs_added,
        rule_packs_removed,
    ) = {
        let mut guard = ctx.parsers.write();
        let (a1, r1) = reconcile_per_repo(
            &mut guard,
            &ctx.ai_guard_state,
            lodeline_core::event::AiTool::ContinueDev,
            &new_continue,
            |p| Arc::new(crate::ai_guard::ContinueDevProjectParser { repo_root: p }),
        );
        // A kept Claude Code parser is swapped for the one built above, so its
        // nested component folders are those of this discovery. Codex is the
        // same, for its subfolder `.codex/` layers (#200).
        for p in guard.iter_mut() {
            let is_pack = p
                .as_any()
                .downcast_ref::<crate::ai_guard::rule_pack::parser::RulePackParser>()
                .is_some();
            if is_pack {
                continue;
            }
            let lodeline_core::event::AiGuardScope::Project { path } = p.scope() else {
                continue;
            };
            match p.tool() {
                lodeline_core::event::AiTool::ClaudeCode => {
                    if let Some(built) = claude_built.get(&path) {
                        *p = built.clone();
                    }
                }
                lodeline_core::event::AiTool::Codex => {
                    if let Some(built) = codex_built.get(&path) {
                        *p = built.clone();
                    }
                }
                _ => {}
            }
        }
        let (a2, r2) = reconcile_per_repo(
            &mut guard,
            &ctx.ai_guard_state,
            lodeline_core::event::AiTool::ClaudeCode,
            &new_claude,
            |p| claude_built[&p].clone(),
        );
        let (a3, r3) = reconcile_per_repo(
            &mut guard,
            &ctx.ai_guard_state,
            lodeline_core::event::AiTool::Codex,
            &new_codex,
            |p| codex_built[&p].clone(),
        );
        let (a4, r4) = reconcile_per_repo(
            &mut guard,
            &ctx.ai_guard_state,
            lodeline_core::event::AiTool::Gemini,
            &new_gemini,
            |p| Arc::new(crate::ai_guard::GeminiProjectParser { repo_root: p }),
        );
        let (a5, r5) = reconcile_per_repo(
            &mut guard,
            &ctx.ai_guard_state,
            lodeline_core::event::AiTool::Cursor,
            &new_cursor,
            |p| Arc::new(crate::ai_guard::CursorProjectParser { repo_root: p }),
        );
        let (a6, r6) = reconcile_per_repo(
            &mut guard,
            &ctx.ai_guard_state,
            lodeline_core::event::AiTool::Grok,
            &new_grok,
            |p| Arc::new(crate::ai_guard::GrokProjectParser { repo_root: p }),
        );
        let (a7, r7) = reconcile_per_repo(
            &mut guard,
            &ctx.ai_guard_state,
            lodeline_core::event::AiTool::Antigravity,
            &new_antigravity,
            |p| Arc::new(crate::ai_guard::AntigravityProjectParser { repo_root: p }),
        );
        let (rp_added, rp_removed) = reconcile_rule_packs(
            &mut guard,
            &ctx.ai_guard_state,
            &effective.rule_packs,
            &repos_for_tool,
        );
        (
            a1, r1, a2, r2, a3, r3, a4, r4, a5, r5, a6, r6, a7, r7, rp_added, rp_removed,
        )
    };

    // Synthetic WatchTargets — in-memory only; never persisted.
    for repo_root in &new_continue {
        crate::runtime::push_continue_synthetic_target(&mut effective, repo_root);
    }
    for parser in claude_built.values() {
        crate::runtime::push_claude_code_synthetic_targets(&mut effective, parser);
    }
    for repo_root in &new_codex {
        crate::runtime::push_codex_synthetic_target(&mut effective, repo_root);
    }
    for repo_root in &new_gemini {
        crate::runtime::push_gemini_synthetic_target(&mut effective, repo_root);
    }
    for repo_root in &new_cursor {
        crate::runtime::push_cursor_synthetic_target(&mut effective, repo_root);
    }
    for repo_root in &new_grok {
        crate::runtime::push_grok_synthetic_target(&mut effective, repo_root);
    }
    for repo_root in &new_antigravity {
        crate::runtime::push_antigravity_synthetic_target(&mut effective, repo_root);
    }
    // Task 6 — synthetic WatchTargets for Project-scoped rule packs, one per
    // discovered repo for the pack's tool (mirrors boot-time instantiation).
    // Clone the relevant packs first so the loop doesn't hold an immutable
    // borrow of `effective` while `push_rule_pack_synthetic_targets` mutates it.
    let project_packs: Vec<lodeline_core::policy::RulePack> = effective
        .rule_packs
        .iter()
        .filter(|p| {
            crate::ai_guard::rule_pack::pack_is_loadable(p)
                && matches!(p.scope, lodeline_core::policy::RulePackScope::Project)
        })
        .cloned()
        .collect();
    for pack in &project_packs {
        for repo in repos_for_tool(pack.tool.clone()) {
            crate::runtime::push_rule_pack_synthetic_targets(&mut effective, pack, &repo);
        }
    }

    tracing::info!(
        continue_added = continue_added.len(),
        continue_removed = continue_removed.len(),
        claude_code_added = claude_added.len(),
        claude_code_removed = claude_removed.len(),
        codex_added = codex_added.len(),
        codex_removed = codex_removed.len(),
        gemini_added = gemini_added.len(),
        gemini_removed = gemini_removed.len(),
        cursor_added = cursor_added.len(),
        cursor_removed = cursor_removed.len(),
        grok_added = grok_added.len(),
        grok_removed = grok_removed.len(),
        antigravity_added = antigravity_added.len(),
        antigravity_removed = antigravity_removed.len(),
        rule_packs_added = rule_packs_added.len(),
        rule_packs_removed = rule_packs_removed.len(),
        "policy reload: per-repo parsers + rule packs reconciled"
    );

    // Phase 3b.3 — rebuild ExtScriptRegistry and synthesize ext-script
    // WatchTargets into freshly-merged effective. Stale synth targets are
    // automatically dropped because `effective` is rebuilt each cycle.
    // The reconcile_per_repo / reconcile_rule_packs write guard on
    // `ctx.parsers` was released above (end of the let-block at the
    // `reconcile_rule_packs` call), so taking a read guard here is safe.
    {
        let parsers_snapshot: Vec<Arc<dyn crate::ai_guard::parser::AiGuardParser>> =
            ctx.parsers.read().clone();
        crate::runtime::discover_and_register_ext_scripts(
            &parsers_snapshot,
            &ctx.home_dir,
            ctx.pinned_home.is_some(),
            &ctx.ext_scripts,
            &mut effective,
        );
    }

    // Phase 3b.5 — rebuild + atomic-swap the rubric to reflect any
    // change in EffectivePolicy.rubric_overrides. Unknown keys are
    // warn-logged by with_overrides and accumulated into the new
    // Rubric's unknown_override_keys.
    {
        let new_rubric =
            crate::ai_guard::rubric::Rubric::defaults().with_overrides(&effective.rubric_overrides);
        let overridden_count = new_rubric.overridden.len();
        let unknown_count = new_rubric.unknown_override_keys.len();
        *ctx.rubric.write() = new_rubric;
        if overridden_count > 0 || unknown_count > 0 {
            tracing::info!(
                applied = overridden_count,
                unknown = unknown_count,
                "rubric: reload reconciled"
            );
        }
    }

    let users = crate::runtime::expansion_users(plat, ctx.pinned_home.as_deref());
    ctx.watcher.set_link_scope(crate::runtime::link_scope_for(
        &users,
        crate::control::assesses_other_users(),
    ));
    let (expanded_paths, new_roots) =
        crate::runtime::expand_targets_for(&effective, &users, ctx.pinned_home.as_deref());

    // Re-seed the critical-tier warmup cache (idempotent — overwrites).
    let _ = crate::runtime::perform_warmup(&effective, &expanded_paths, &ctx.cache);

    // Publish matchers before newly registered roots replay files from their gap.
    let _ = ctx.targets_tx.send(Arc::new(normalizer::compile_targets(
        &effective,
        &expanded_paths,
    )));

    ctx.watcher.follow_files(
        crate::runtime::watched_files(&effective, &expanded_paths),
        true,
    );

    // Reconcile watch roots on the live watcher. `watch`/`unwatch` failures are
    // logged and tolerated; failed registrations remain pending for retry.
    let mut added = 0usize;
    let mut removed = 0usize;
    for old in &ctx.watched_roots {
        if !new_roots.contains(old) {
            match ctx.watcher.unwatch(&old.0) {
                Ok(()) => removed += 1,
                Err(e) => tracing::warn!(root = %old.0.display(), error = %e,
                    "policy reload: unwatch failed"),
            }
        }
    }
    for new in &new_roots {
        if !ctx.watched_roots.contains(new) {
            match ctx.watcher.watch(&new.0, new.1) {
                Ok(()) => added += 1,
                Err(e) => tracing::warn!(root = %new.0.display(), recursive = new.1, error = %e,
                    "policy reload: watch failed"),
            }
        }
    }
    ctx.watched_roots = new_roots;

    let target_count = effective.targets.len();
    tracing::info!(
        version,
        roots_added = added,
        roots_removed = removed,
        targets = target_count,
        "policy reload: applied to live watcher"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::expand_targets;
    use crate::watcher::test_logs::logs_of;
    use std::time::Duration;

    fn policy_yaml(target_id: &str, watch_path: &str, tier: &str) -> String {
        format!(
            "version: 1\ntargets:\n  - id: {target_id}\n    description: reload-test\n    tier: {tier}\n    platform: any\n    paths:\n      - '{watch_path}'\n    recursive: false\n    follow_symlinks: false\n"
        )
    }

    fn effective_from(yaml: &str) -> lodeline_core::policy::EffectivePolicy {
        lodeline_core::policy::merge(
            lodeline_core::policy::defaults().unwrap(),
            Some(lodeline_core::policy::parse(yaml).unwrap()),
            None,
            lodeline_core::policy::current_platform(),
        )
        .unwrap()
    }

    #[allow(clippy::type_complexity)]
    fn build_ctx(
        dir: &std::path::Path,
        initial_yaml: &str,
    ) -> (
        ReloadCtx,
        ActivePlatform,
        watch::Receiver<Arc<Vec<CompiledTarget>>>,
    ) {
        let plat = ActivePlatform::new();
        let policy_yaml_path = dir.join("policy.yaml");
        std::fs::write(&policy_yaml_path, initial_yaml).unwrap();

        let eff = effective_from(initial_yaml);
        let home = dir.join("home");
        let (expanded, roots) = expand_targets(&eff, &plat, Some(&home));
        let initial_targets = Arc::new(normalizer::compile_targets(&eff, &expanded));
        let (targets_tx, targets_rx) = watch::channel(initial_targets);

        // A live PollWatcher-backed handle so reload()'s watch/unwatch are real
        // syscalls. Start it watching nothing — reload() will register the new
        // policy's roots. (Passing the full `roots` list would make the poll
        // watcher recursively scan the platform-default targets' big dirs.)
        let rt_handle = tokio::runtime::Handle::current();
        let (_rx, watcher) =
            crate::watcher::spawn_watcher(vec![], rt_handle, 16, Some(Duration::from_millis(200)))
                .unwrap();

        let (_vtx, policy_version_rx) = watch::channel(1i64);
        // Keep _vtx and the watcher's event receiver alive for the test's
        // duration (we drive `reload` directly, never `run`).
        std::mem::forget(_vtx);
        std::mem::forget(_rx);
        let (_rptx, rule_packs_version_rx) = watch::channel(0i64);
        std::mem::forget(_rptx);

        let cache = Arc::new(Mutex::new(HashCache::open(&dir.join("state.db")).unwrap()));
        let paths = crate::runtime::PolicyPaths::at(policy_yaml_path);

        (
            ReloadCtx {
                rule_packs_read: rule_packs_on_disk(&paths),
                paths,
                policy_file_loaded: true,
                policy_version_rx,
                rule_packs_version_rx,
                targets_tx,
                watcher,
                watched_roots: roots,
                cache,
                shutdown: CancellationToken::new(),
                parsers: Arc::new(parking_lot::RwLock::new(Vec::new())),
                ai_guard_state: Arc::new(
                    parking_lot::RwLock::new(std::collections::HashMap::new()),
                ),
                ext_scripts: crate::ai_guard::empty_ext_script_registry(),
                rubric: crate::ai_guard::default_rubric_handle(),
                shared_evaluator: Arc::new(parking_lot::RwLock::new(Arc::new(
                    crate::hook_deny::DenyEvaluator::new(&[]).unwrap(),
                ))),
                last_good_bundle: None,
                unfinished: Vec::new(),
                applied_policy: None,
                home_dir: home.clone(),
                pinned_home: Some(home),
                users_rx: watch::channel(Vec::new()).1,
            },
            plat,
            targets_rx,
        )
    }

    #[allow(clippy::type_complexity)]
    fn build_ctx_with_parsers(
        dir: &std::path::Path,
        initial_yaml: &str,
    ) -> (
        ReloadCtx,
        ActivePlatform,
        watch::Receiver<Arc<Vec<CompiledTarget>>>,
        Arc<parking_lot::RwLock<Vec<Arc<dyn crate::ai_guard::parser::AiGuardParser>>>>,
        Arc<parking_lot::RwLock<crate::ai_guard::task::StateMap>>,
    ) {
        let plat = ActivePlatform::new();
        let policy_yaml_path = dir.join("policy.yaml");
        std::fs::write(&policy_yaml_path, initial_yaml).unwrap();

        let eff = effective_from(initial_yaml);
        let home = dir.join("home");
        let (expanded, roots) = expand_targets(&eff, &plat, Some(&home));
        let initial_targets = Arc::new(normalizer::compile_targets(&eff, &expanded));
        let (targets_tx, targets_rx) = watch::channel(initial_targets);

        let rt_handle = tokio::runtime::Handle::current();
        let (_rx, watcher) =
            crate::watcher::spawn_watcher(vec![], rt_handle, 16, Some(Duration::from_millis(200)))
                .unwrap();

        let (_vtx, policy_version_rx) = watch::channel(1i64);
        std::mem::forget(_vtx);
        std::mem::forget(_rx);
        let (_rptx, rule_packs_version_rx) = watch::channel(0i64);
        std::mem::forget(_rptx);

        let cache = Arc::new(Mutex::new(HashCache::open(&dir.join("state.db")).unwrap()));
        let paths = crate::runtime::PolicyPaths::at(policy_yaml_path);

        let parsers: Arc<
            parking_lot::RwLock<Vec<Arc<dyn crate::ai_guard::parser::AiGuardParser>>>,
        > = Arc::new(parking_lot::RwLock::new(Vec::new()));
        let state: Arc<parking_lot::RwLock<crate::ai_guard::task::StateMap>> =
            Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new()));

        (
            ReloadCtx {
                rule_packs_read: rule_packs_on_disk(&paths),
                paths,
                policy_file_loaded: true,
                policy_version_rx,
                rule_packs_version_rx,
                targets_tx,
                watcher,
                watched_roots: roots,
                cache,
                shutdown: CancellationToken::new(),
                parsers: parsers.clone(),
                ai_guard_state: state.clone(),
                ext_scripts: crate::ai_guard::empty_ext_script_registry(),
                rubric: crate::ai_guard::default_rubric_handle(),
                shared_evaluator: Arc::new(parking_lot::RwLock::new(Arc::new(
                    crate::hook_deny::DenyEvaluator::new(&[]).unwrap(),
                ))),
                last_good_bundle: None,
                unfinished: Vec::new(),
                applied_policy: None,
                home_dir: home.clone(),
                pinned_home: Some(home),
                users_rx: watch::channel(Vec::new()).1,
            },
            plat,
            targets_rx,
            parsers,
            state,
        )
    }

    /// A reload merges the default targets back in, and they hold `~` paths.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_reload_context_of_these_tests_watches_nothing_outside_its_folder() {
        let dir = tempfile::tempdir().unwrap();
        let path = format!("{}/a.json", dir.path().display());
        let (mut ctx, plat, _targets) =
            build_ctx(dir.path(), &policy_yaml("target-a", &path, "standard"));

        reload(&mut ctx, &plat);

        // The paths stay out of the message: unpinned, they name real homes.
        let inside = normalizer::canonicalize_glob_prefix(dir.path());
        let claude: Vec<_> = ctx
            .watched_roots
            .iter()
            .filter(|(root, _)| root.components().any(|c| c.as_os_str() == ".claude"))
            .collect();
        let outside = claude
            .iter()
            .filter(|(root, _)| !root.starts_with(&inside))
            .count();
        assert!(
            !claude.is_empty() && outside == 0,
            "{} Claude roots, {outside} of them outside the test folder",
            claude.len()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_swaps_targets_and_watch_roots_and_warms_new_critical() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("dirA")).unwrap();
        std::fs::create_dir(dir.path().join("dirB")).unwrap();
        let path_a = format!("{}/dirA/a.json", dir.path().display());
        let path_b = format!("{}/dirB/b.json", dir.path().display());

        let (mut ctx, plat, targets_rx) =
            build_ctx(dir.path(), &policy_yaml("target-a", &path_a, "standard"));

        // Switch to policy B (different id, different dir, critical tier) and
        // create B's file so the warmup hashes it.
        std::fs::write(dir.path().join("dirB").join("b.json"), b"hello").unwrap();
        std::fs::write(
            &ctx.paths.policy.applied,
            policy_yaml("target-b", &path_b, "critical"),
        )
        .unwrap();

        reload(&mut ctx, &plat);

        // Targets channel now reflects policy B.
        {
            let t = targets_rx.borrow();
            assert!(
                t.iter().any(|c| c.id == "target-b"),
                "expected target-b in {:?}",
                t.iter().map(|c| &c.id).collect::<Vec<_>>()
            );
            assert!(
                !t.iter().any(|c| c.id == "target-a"),
                "target-a should be gone"
            );
        }

        // Watch-root bookkeeping reflects policy B's roots.
        let eff_b = effective_from(&policy_yaml("target-b", &path_b, "critical"));
        let (_exp_b, roots_b) = expand_targets(&eff_b, &plat, Some(&ctx.home_dir));
        assert_eq!(ctx.watched_roots, roots_b);

        // Warmup re-seeded the cache for B's critical file. The cache key is the
        // canonicalized path (same canonicalization expand_targets applies).
        let b_file = normalizer::canonicalize_glob_prefix(std::path::Path::new(&path_b));
        assert!(
            ctx.cache.lock().get(&b_file).unwrap().is_some(),
            "expected a cache entry for {}",
            b_file.display()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_keeps_previous_state_on_unparseable_policy() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("dirA")).unwrap();
        let path_a = format!("{}/dirA/a.json", dir.path().display());
        let (mut ctx, plat, targets_rx) =
            build_ctx(dir.path(), &policy_yaml("target-a", &path_a, "standard"));
        let roots_before = ctx.watched_roots.clone();

        std::fs::write(
            &ctx.paths.policy.applied,
            b": this is not : valid : yaml :::\n",
        )
        .unwrap();
        reload(&mut ctx, &plat); // must not panic

        assert!(
            targets_rx.borrow().iter().any(|c| c.id == "target-a"),
            "targets unchanged"
        );
        assert_eq!(ctx.watched_roots, roots_before, "watch roots unchanged");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_policy_file_that_was_loaded_and_goes_missing_keeps_the_previous_state() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("dirA")).unwrap();
        let path_a = format!("{}/dirA/a.json", dir.path().display());
        let yaml = policy_yaml("target-a", &path_a, "standard");
        let (mut ctx, plat, targets_rx) = build_ctx(dir.path(), &yaml);
        let has_target_a = || targets_rx.borrow().iter().any(|c| c.id == "target-a");

        std::fs::remove_file(&ctx.paths.policy.applied).unwrap();
        reload(&mut ctx, &plat);
        assert!(has_target_a(), "the gap keeps the loaded policy");

        ctx.policy_file_loaded = false;
        reload(&mut ctx, &plat);
        assert!(
            !has_target_a(),
            "no file before and none now means defaults"
        );
        assert!(!ctx.policy_file_loaded);

        std::fs::write(&ctx.paths.policy.applied, &yaml).unwrap();
        reload(&mut ctx, &plat);
        assert!(has_target_a());
        assert!(ctx.policy_file_loaded, "the next gap is kept out too");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_missing_applied_file_with_a_local_file_loads_the_local_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("dirA")).unwrap();
        let path_a = format!("{}/dirA/a.json", dir.path().display());
        let (mut ctx, plat, targets_rx) = build_ctx(
            dir.path(),
            &policy_yaml("applied-rule", &path_a, "standard"),
        );
        let local = dir.path().join("local-policy.yaml");
        std::fs::write(&local, policy_yaml("local-rule", &path_a, "standard")).unwrap();
        ctx.paths.policy.local = Some(local);

        std::fs::remove_file(&ctx.paths.policy.applied).unwrap();
        reload(&mut ctx, &plat);

        assert!(targets_rx.borrow().iter().any(|c| c.id == "local-rule"));
        assert!(ctx.policy_file_loaded);
    }

    fn has_pack(
        parsers: &parking_lot::RwLock<Vec<Arc<dyn crate::ai_guard::parser::AiGuardParser>>>,
        id: &str,
    ) -> bool {
        parsers.read().iter().any(|p| {
            p.as_any()
                .downcast_ref::<crate::ai_guard::rule_pack::parser::RulePackParser>()
                .is_some_and(|rpp| rpp.pack.id == id)
        })
    }

    fn bundle_yaml(pack_id: &str) -> String {
        format!(
            "version: 1\nrule_packs:\n  - id: {pack_id}\n    pack_version: 1\n    tool: gemini\n    scope:\n      kind: user_global\n    watched_paths: []\n    rules: []\n"
        )
    }

    /// The real task, with a version channel the test holds, on paused time.
    struct Running {
        version: watch::Sender<i64>,
        parsers: Arc<parking_lot::RwLock<Vec<Arc<dyn crate::ai_guard::parser::AiGuardParser>>>>,
        shutdown: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }

    impl Running {
        fn start(mut ctx: ReloadCtx) -> Self {
            let (version, policy_version_rx) = watch::channel(1i64);
            ctx.policy_version_rx = policy_version_rx;
            Self {
                version,
                parsers: ctx.parsers.clone(),
                shutdown: ctx.shutdown.clone(),
                task: tokio::spawn(run(ctx)),
            }
        }

        async fn settle(&self) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        async fn tick(&self) {
            tokio::time::sleep(crate::watcher::ROOT_RECHECK_INTERVAL * 2).await;
        }

        async fn stop(self) {
            self.shutdown.cancel();
            self.task.await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_read_of_the_policy_is_retried_on_the_root_tick() {
        let dir = tempfile::tempdir().unwrap();
        let path = format!("{}/a.json", dir.path().display());
        let (ctx, _plat, targets_rx) =
            build_ctx(dir.path(), &policy_yaml("target-a", &path, "standard"));
        let applied = ctx.paths.policy.applied.clone();
        let running = Running::start(ctx);

        std::fs::write(&applied, b"}{not yaml").unwrap();
        running.version.send(2).unwrap();
        running.settle().await;
        assert!(targets_rx.borrow().iter().any(|c| c.id == "target-a"));

        std::fs::write(&applied, policy_yaml("target-b", &path, "standard")).unwrap();
        running.tick().await;

        assert!(
            targets_rx.borrow().iter().any(|c| c.id == "target-b"),
            "the retry loaded the fixed file with no new version"
        );
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_policy_file_that_returns_is_loaded_on_the_root_tick() {
        let dir = tempfile::tempdir().unwrap();
        let path = format!("{}/a.json", dir.path().display());
        let (ctx, _plat, targets_rx) =
            build_ctx(dir.path(), &policy_yaml("target-a", &path, "standard"));
        let applied = ctx.paths.policy.applied.clone();
        let running = Running::start(ctx);

        std::fs::remove_file(&applied).unwrap();
        running.version.send(2).unwrap();
        running.settle().await;
        assert!(targets_rx.borrow().iter().any(|c| c.id == "target-a"));

        std::fs::write(&applied, policy_yaml("target-b", &path, "standard")).unwrap();
        running.tick().await;

        assert!(targets_rx.borrow().iter().any(|c| c.id == "target-b"));
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_kept_bundle_catches_up_on_the_root_tick() {
        let dir = tempfile::tempdir().unwrap();
        let yaml = "version: 1\nhost_id_strategy: machine_id\ntargets: []\n";
        let (mut ctx, plat, _trx, _parsers, _state) = build_ctx_with_parsers(dir.path(), yaml);
        let bundle = ctx.paths.rule_packs.applied.clone();
        std::fs::write(&bundle, bundle_yaml("old-pack")).unwrap();
        reload(&mut ctx, &plat);
        assert!(has_pack(&ctx.parsers, "old-pack"));
        let running = Running::start(ctx);

        std::fs::write(&bundle, "}{not yaml").unwrap();
        running.version.send(2).unwrap();
        running.settle().await;
        assert!(
            has_pack(&running.parsers, "old-pack"),
            "the last good bundle stays"
        );

        std::fs::write(&bundle, bundle_yaml("new-pack")).unwrap();
        running.tick().await;

        assert!(has_pack(&running.parsers, "new-pack"));
        assert!(!has_pack(&running.parsers, "old-pack"));
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_bundle_change_no_watcher_reported_loads_on_the_root_tick() {
        let dir = tempfile::tempdir().unwrap();
        let yaml = "version: 1\nhost_id_strategy: machine_id\ntargets: []\n";
        let (mut ctx, plat, _trx, _parsers, _state) = build_ctx_with_parsers(dir.path(), yaml);
        let bundle = ctx.paths.rule_packs.applied.clone();
        std::fs::write(&bundle, bundle_yaml("old-pack")).unwrap();
        reload(&mut ctx, &plat);
        let running = Running::start(ctx);

        std::fs::remove_file(&bundle).unwrap();
        running.tick().await;

        assert!(!has_pack(&running.parsers, "old-pack"));
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_version_applies_while_a_kept_bundle_waits_for_its_retry() {
        let dir = tempfile::tempdir().unwrap();
        let path = format!("{}/a.json", dir.path().display());
        let (mut ctx, plat, targets_rx) =
            build_ctx(dir.path(), &policy_yaml("target-a", &path, "standard"));
        let bundle = ctx.paths.rule_packs.applied.clone();
        std::fs::write(&bundle, bundle_yaml("old-pack")).unwrap();
        reload(&mut ctx, &plat);
        let applied = ctx.paths.policy.applied.clone();
        let running = Running::start(ctx);

        std::fs::write(&bundle, "}{not yaml").unwrap();
        running.version.send(2).unwrap();
        running.settle().await;

        std::fs::write(&applied, policy_yaml("target-b", &path, "standard")).unwrap();
        running.version.send(3).unwrap();
        running.settle().await;

        assert!(targets_rx.borrow().iter().any(|c| c.id == "target-b"));
        assert!(has_pack(&running.parsers, "old-pack"));
        running.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_retry_that_fails_the_same_way_logs_nothing_new() {
        let dir = tempfile::tempdir().unwrap();
        let path = format!("{}/a.json", dir.path().display());
        let (mut ctx, plat, _targets_rx) =
            build_ctx(dir.path(), &policy_yaml("target-a", &path, "standard"));

        std::fs::write(&ctx.paths.policy.applied, b"}{not yaml").unwrap();
        let logs = logs_of(|| {
            reload(&mut ctx, &plat);
            reload(&mut ctx, &plat);
            reload(&mut ctx, &plat);
        });
        assert_eq!(logs.matches("re-parse failed").count(), 1, "{logs}");
        assert_eq!(ctx.unfinished.len(), 1);

        std::fs::remove_file(&ctx.paths.policy.applied).unwrap();
        let logs = logs_of(|| {
            reload(&mut ctx, &plat);
            reload(&mut ctx, &plat);
        });
        assert_eq!(logs.matches("policy file is missing").count(), 1, "{logs}");

        std::fs::write(
            &ctx.paths.policy.applied,
            policy_yaml("target-a", &path, "standard"),
        )
        .unwrap();
        reload(&mut ctx, &plat);
        assert!(
            ctx.unfinished.is_empty(),
            "a finished reload ends the retry"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_retry_that_finds_the_same_bad_bundle_applies_nothing_and_logs_nothing_new() {
        let dir = tempfile::tempdir().unwrap();
        let watched = dir.path().join("a.json");
        let yaml = policy_yaml("target-a", &watched.display().to_string(), "critical");
        let (mut ctx, plat, mut targets_rx) = build_ctx(dir.path(), &yaml);
        let bundle = ctx.paths.rule_packs.applied.clone();
        std::fs::write(&bundle, bundle_yaml("old-pack")).unwrap();
        reload(&mut ctx, &plat);

        for bad in ["}{not yaml", ""] {
            std::fs::write(&bundle, bad).unwrap();
            std::fs::write(&watched, format!("seen with {bad:?}")).unwrap();
            let logs = logs_of(|| reload(&mut ctx, &plat));
            assert_eq!(logs.matches("retaining last good").count(), 1, "{logs}");
            assert!(has_pack(&ctx.parsers, "old-pack"));
            let key = normalizer::canonicalize_glob_prefix(&watched);
            let seeded = ctx.cache.lock().get(&key).unwrap();
            assert!(seeded.is_some());

            std::fs::write(&watched, "changed after the warmup").unwrap();
            targets_rx.mark_unchanged();
            let logs = logs_of(|| reload(&mut ctx, &plat));
            assert!(!logs.contains("retaining last good"), "{logs}");
            assert!(!targets_rx.has_changed().unwrap());
            assert_eq!(ctx.cache.lock().get(&key).unwrap(), seeded, "no warmup");
            assert!(!ctx.unfinished.is_empty(), "the retry goes on");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_changed_policy_applies_on_the_root_tick_over_the_same_bad_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let path = format!("{}/a.json", dir.path().display());
        let (mut ctx, plat, mut targets_rx) =
            build_ctx(dir.path(), &policy_yaml("target-a", &path, "standard"));
        let local = dir.path().join("local-policy.yaml");
        std::fs::write(&local, policy_yaml("local-rule", &path, "standard")).unwrap();
        ctx.paths.policy.local = Some(local);
        let applied = ctx.paths.policy.applied.clone();
        let bundle = ctx.paths.rule_packs.applied.clone();
        std::fs::write(&bundle, bundle_yaml("old-pack")).unwrap();
        reload(&mut ctx, &plat);
        let running = Running::start(ctx);

        std::fs::write(&bundle, "}{not yaml").unwrap();
        running.version.send(2).unwrap();
        running.settle().await;
        running.tick().await;

        std::fs::write(&applied, policy_yaml("target-b", &path, "standard")).unwrap();
        running.tick().await;
        assert!(targets_rx.borrow().iter().any(|c| c.id == "target-b"));
        assert!(has_pack(&running.parsers, "old-pack"));

        targets_rx.mark_unchanged();
        running.tick().await;
        assert!(!targets_rx.has_changed().unwrap(), "nothing new to apply");

        std::fs::remove_file(&applied).unwrap();
        running.tick().await;
        assert!(targets_rx.borrow().iter().any(|c| c.id == "local-rule"));
        assert!(has_pack(&running.parsers, "old-pack"));
        running.stop().await;
    }

    // Phase 3b.6.1 — per-repo Continue parser hot-reload reconciliation.

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_adds_continue_per_repo_parser_when_workspace_root_added() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("ws");
        let repo_a = workspace.join("repoA");
        std::fs::create_dir_all(repo_a.join(".continue")).unwrap();
        std::fs::write(repo_a.join(".continue").join("config.json"), "{}").unwrap();
        let canonical_a = dunce::canonicalize(&repo_a).unwrap();

        let initial = "version: 1\nhost_id_strategy: machine_id\ntargets: []\n";
        let (mut ctx, plat, _trx, parsers, _state) = build_ctx_with_parsers(dir.path(), initial);
        reload(&mut ctx, &plat);
        {
            let guard = parsers.read();
            assert!(
                guard.iter().all(|p| !matches!(
                    (p.tool(), p.scope()),
                    (
                        lodeline_core::event::AiTool::ContinueDev,
                        lodeline_core::event::AiGuardScope::Project { .. }
                    )
                )),
                "no per-repo Continue parser should exist before continue_workspaces is set"
            );
        }

        let updated = format!(
            "version: 1\nhost_id_strategy: machine_id\ncontinue_workspaces:\n  - '{}'\ntargets: []\n",
            workspace.display()
        );
        std::fs::write(&ctx.paths.policy.applied, &updated).unwrap();
        reload(&mut ctx, &plat);
        {
            let guard = parsers.read();
            let has_repo_a = guard.iter().any(|p| {
                p.tool() == lodeline_core::event::AiTool::ContinueDev
                    && matches!(p.scope(),
                        lodeline_core::event::AiGuardScope::Project { ref path } if path == &canonical_a)
            });
            assert!(
                has_repo_a,
                "expected ContinueDevProjectParser for repoA after reload"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_removes_continue_per_repo_parser_when_workspace_root_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("ws");
        let repo_a = workspace.join("repoA");
        std::fs::create_dir_all(repo_a.join(".continue")).unwrap();
        std::fs::write(repo_a.join(".continue").join("config.json"), "{}").unwrap();
        let canonical_a = dunce::canonicalize(&repo_a).unwrap();

        let initial = format!(
            "version: 1\nhost_id_strategy: machine_id\ncontinue_workspaces:\n  - '{}'\ntargets: []\n",
            workspace.display()
        );
        let (mut ctx, plat, _trx, parsers, state) = build_ctx_with_parsers(dir.path(), &initial);
        reload(&mut ctx, &plat);

        // Plant a fake state entry to verify cleanup on removal.
        {
            let mut s = state.write();
            s.insert(
                (
                    lodeline_core::event::AiTool::ContinueDev,
                    lodeline_core::event::AiGuardScope::Project {
                        path: canonical_a.clone(),
                    },
                    None::<String>,
                    None::<String>,
                ),
                crate::ai_guard::task::SourceState {
                    reading: Some(crate::ai_guard::task::CachedAssessment {
                        controls: None,
                        controls_blake3: [0; 32],
                        score: 5.0,
                        bucket: lodeline_core::event::AiGuardBucket::High,
                        reasons_blake3: [0u8; 32],
                        reasons_count: 1,
                        last_assessed_ts: time::OffsetDateTime::now_utc(),
                        dangerous_toggles: std::collections::BTreeSet::new(),
                        config_found: None,
                        reason_kinds: Vec::new(),
                    }),
                    failure: None,
                },
            );
        }

        let updated = "version: 1\nhost_id_strategy: machine_id\ntargets: []\n";
        std::fs::write(&ctx.paths.policy.applied, updated).unwrap();
        reload(&mut ctx, &plat);

        {
            let guard = parsers.read();
            let still_present = guard.iter().any(|p| {
                p.tool() == lodeline_core::event::AiTool::ContinueDev
                    && matches!(p.scope(),
                        lodeline_core::event::AiGuardScope::Project { ref path } if path == &canonical_a)
            });
            assert!(
                !still_present,
                "ContinueDevProjectParser for repoA should be removed"
            );
        }
        {
            let s = state.read();
            let key = (
                lodeline_core::event::AiTool::ContinueDev,
                lodeline_core::event::AiGuardScope::Project {
                    path: canonical_a.clone(),
                },
                None::<String>,
                None::<String>,
            );
            assert!(
                !s.contains_key(&key),
                "state map entry for removed repo should be cleaned"
            );
        }
    }

    // Phase 3b.6.2 — per-repo Claude Code + Codex parser hot-reload reconciliation.

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_adds_claude_code_per_repo_parser_when_workspace_root_added() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("ws");
        let repo_a = workspace.join("repoA");
        std::fs::create_dir_all(repo_a.join(".claude")).unwrap();
        std::fs::write(repo_a.join(".claude").join("settings.json"), r#"{}"#).unwrap();
        let canonical_a = dunce::canonicalize(&repo_a).unwrap();

        let initial = "version: 1\nhost_id_strategy: machine_id\ntargets: []\n";
        let (mut ctx, plat, _trx, parsers, _state) = build_ctx_with_parsers(dir.path(), initial);
        reload(&mut ctx, &plat);
        assert!(parsers.read().iter().all(|p| !matches!(
            (p.tool(), p.scope()),
            (
                lodeline_core::event::AiTool::ClaudeCode,
                lodeline_core::event::AiGuardScope::Project { .. }
            )
        )));

        let updated = format!(
            "version: 1\nhost_id_strategy: machine_id\nclaude_code_workspaces:\n  - '{}'\ntargets: []\n",
            workspace.display()
        );
        std::fs::write(&ctx.paths.policy.applied, &updated).unwrap();
        reload(&mut ctx, &plat);
        let has = parsers.read().iter().any(|p| {
            p.tool() == lodeline_core::event::AiTool::ClaudeCode
                && matches!(
                    p.scope(),
                    lodeline_core::event::AiGuardScope::Project { ref path } if path == &canonical_a
                )
        });
        assert!(
            has,
            "expected ClaudeCodeProjectParser for repoA after reload"
        );
    }

    fn nested_target_matches(
        targets: &watch::Receiver<Arc<Vec<CompiledTarget>>>,
        file: &std::path::Path,
    ) -> bool {
        targets.borrow().iter().any(|t| {
            t.id.starts_with("claude_code-nested-components-")
                && t.globs.iter().any(|g| g.is_match(file))
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_watches_nested_skill_folder_of_a_repo_under_an_added_workspace_root() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dunce::canonicalize(dir.path()).unwrap().join("ws");
        let repo = workspace.join("repoA");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join(".claude")).unwrap();
        std::fs::write(repo.join(".claude/settings.json"), "{}").unwrap();
        let nested = repo.join("apps/web/.claude/skills/x/SKILL.md");
        std::fs::create_dir_all(nested.parent().unwrap()).unwrap();
        std::fs::write(&nested, "x").unwrap();

        let initial = "version: 1\nhost_id_strategy: machine_id\ntargets: []\n";
        let (mut ctx, plat, targets, _parsers, _state) =
            build_ctx_with_parsers(dir.path(), initial);
        reload(&mut ctx, &plat);
        assert!(!nested_target_matches(&targets, &nested));

        let updated = format!(
            "version: 1\nhost_id_strategy: machine_id\nclaude_code_workspaces:\n  - '{}'\ntargets: []\n",
            workspace.display()
        );
        std::fs::write(&ctx.paths.policy.applied, &updated).unwrap();
        reload(&mut ctx, &plat);
        assert!(nested_target_matches(&targets, &nested));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_rebuilds_the_kept_claude_parser_so_a_new_nested_folder_is_watched() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dunce::canonicalize(dir.path()).unwrap().join("ws");
        let repo = workspace.join("repoA");
        std::fs::create_dir_all(repo.join(".claude")).unwrap();
        std::fs::write(repo.join(".claude/settings.json"), "{}").unwrap();
        let policy = format!(
            "version: 1\nhost_id_strategy: machine_id\nclaude_code_workspaces:\n  - '{}'\ntargets: []\n",
            workspace.display()
        );
        let (mut ctx, plat, targets, _parsers, _state) =
            build_ctx_with_parsers(dir.path(), &policy);
        reload(&mut ctx, &plat);
        let later = repo.join("apps/web/.claude/skills/x/SKILL.md");
        std::fs::create_dir_all(later.parent().unwrap()).unwrap();
        std::fs::write(&later, "x").unwrap();
        assert!(!nested_target_matches(&targets, &later));
        reload(&mut ctx, &plat);
        assert!(nested_target_matches(&targets, &later));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_walks_the_repositories_without_the_parsers_guard() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dunce::canonicalize(dir.path()).unwrap().join("ws");
        let claude_repo = workspace.join("claudeRepo");
        std::fs::create_dir_all(claude_repo.join(".claude/skills/a")).unwrap();
        std::fs::write(claude_repo.join(".claude/settings.json"), "{}").unwrap();
        std::fs::create_dir_all(claude_repo.join("apps/web/.claude/skills/x")).unwrap();
        let codex_repo = workspace.join("codexRepo");
        std::fs::create_dir_all(codex_repo.join(".codex")).unwrap();
        std::fs::write(codex_repo.join(".codex/config.toml"), "").unwrap();
        std::fs::create_dir_all(codex_repo.join("svc/.codex")).unwrap();
        std::fs::write(codex_repo.join("svc/.codex/hooks.json"), "{}").unwrap();
        let policy = format!(
            "version: 1\nhost_id_strategy: machine_id\nclaude_code_workspaces:\n  - '{ws}'\ncodex_workspaces:\n  - '{ws}'\ntargets: []\n",
            ws = workspace.display()
        );
        let (mut ctx, plat, _targets, parsers, _state) =
            build_ctx_with_parsers(dir.path(), &policy);

        let walks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let free_walks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        {
            let parsers = parsers.clone();
            let walks = walks.clone();
            let free_walks = free_walks.clone();
            crate::ai_guard::workspace_discovery::walk_probe::set(move || {
                walks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if parsers.try_write().is_some() {
                    free_walks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
        reload(&mut ctx, &plat);
        crate::ai_guard::workspace_discovery::walk_probe::clear();

        let walked = walks.load(std::sync::atomic::Ordering::SeqCst);
        assert!(walked >= 2, "reload walked {walked} times");
        assert_eq!(
            free_walks.load(std::sync::atomic::Ordering::SeqCst),
            walked,
            "every walk must run with the parsers guard free"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_leaves_the_home_claude_folders_to_the_user_row() {
        use crate::ai_guard::parser::AiGuardParser;
        let dir = tempfile::tempdir().unwrap();
        let home = dunce::canonicalize(dir.path()).unwrap().join("home");
        let repo = home.join("code/proj");
        std::fs::create_dir_all(home.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join(".claude")).unwrap();
        std::fs::write(repo.join(".claude/settings.json"), "{}").unwrap();
        let user_skill = home.join(".claude/skills/x/SKILL.md");
        std::fs::create_dir_all(user_skill.parent().unwrap()).unwrap();
        std::fs::write(&user_skill, "x").unwrap();
        let own_skill = repo.join("sub/.claude/skills/y/SKILL.md");
        std::fs::create_dir_all(own_skill.parent().unwrap()).unwrap();
        std::fs::write(&own_skill, "x").unwrap();

        let policy = format!(
            "version: 1\nhost_id_strategy: machine_id\nclaude_code_workspaces:\n  - '{}'\ntargets: []\n",
            home.join("code").display()
        );
        let (mut ctx, plat, targets, _parsers, _state) =
            build_ctx_with_parsers(dir.path(), &policy);
        ctx.home_dir = home.clone();
        reload(&mut ctx, &plat);

        assert!(nested_target_matches(&targets, &own_skill));
        assert!(!nested_target_matches(&targets, &user_skill));
        let user_row = crate::ai_guard::ClaudeCodeParser::default().watched_paths(&home);
        assert!(user_row.contains(&home.join(".claude/skills")));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_leaves_another_users_claude_folders_to_that_users_row() {
        let dir = tempfile::tempdir().unwrap();
        let alice = dunce::canonicalize(dir.path()).unwrap().join("alice");
        let repo = alice.join("code/proj");
        std::fs::create_dir_all(alice.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join(".claude")).unwrap();
        std::fs::write(repo.join(".claude/settings.json"), "{}").unwrap();
        let user_skill = alice.join(".claude/skills/x/SKILL.md");
        std::fs::create_dir_all(user_skill.parent().unwrap()).unwrap();
        std::fs::write(&user_skill, "x").unwrap();

        let policy = format!(
            "version: 1\nhost_id_strategy: machine_id\nclaude_code_workspaces:\n  - '{}'\ntargets: []\n",
            alice.join("code").display()
        );
        let (mut ctx, plat, targets, _parsers, _state) =
            build_ctx_with_parsers(dir.path(), &policy);
        ctx.home_dir = dir.path().join("root");
        reload(&mut ctx, &plat);
        assert!(nested_target_matches(&targets, &user_skill), "control");

        let (tx, rx) = watch::channel(vec![crate::ai_guard::task::AssessHome {
            user: Some("alice".into()),
            dir: alice,
        }]);
        ctx.users_rx = rx;
        reload(&mut ctx, &plat);
        assert!(!nested_target_matches(&targets, &user_skill));
        drop(tx);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_adds_codex_per_repo_parser_when_workspace_root_added() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("ws");
        let repo_a = workspace.join("repoA");
        std::fs::create_dir_all(repo_a.join(".codex")).unwrap();
        std::fs::write(repo_a.join(".codex").join("config.toml"), "").unwrap();
        let canonical_a = dunce::canonicalize(&repo_a).unwrap();

        let initial = "version: 1\nhost_id_strategy: machine_id\ntargets: []\n";
        let (mut ctx, plat, _trx, parsers, _state) = build_ctx_with_parsers(dir.path(), initial);
        reload(&mut ctx, &plat);
        assert!(parsers.read().iter().all(|p| !matches!(
            (p.tool(), p.scope()),
            (
                lodeline_core::event::AiTool::Codex,
                lodeline_core::event::AiGuardScope::Project { .. }
            )
        )));

        let updated = format!(
            "version: 1\nhost_id_strategy: machine_id\ncodex_workspaces:\n  - '{}'\ntargets: []\n",
            workspace.display()
        );
        std::fs::write(&ctx.paths.policy.applied, &updated).unwrap();
        reload(&mut ctx, &plat);
        let has = parsers.read().iter().any(|p| {
            p.tool() == lodeline_core::event::AiTool::Codex
                && matches!(
                    p.scope(),
                    lodeline_core::event::AiGuardScope::Project { ref path } if path == &canonical_a
                )
        });
        assert!(has, "expected CodexProjectParser for repoA after reload");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_rebuilds_the_kept_codex_parser_so_a_new_subfolder_layer_is_watched() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("ws");
        let repo_a = workspace.join("repoA");
        std::fs::create_dir_all(repo_a.join(".codex")).unwrap();
        std::fs::write(repo_a.join(".codex").join("config.toml"), "").unwrap();
        let canonical_a = dunce::canonicalize(&repo_a).unwrap();

        let initial = format!(
            "version: 1\nhost_id_strategy: machine_id\ncodex_workspaces:\n  - '{}'\ntargets: []\n",
            workspace.display()
        );
        let (mut ctx, plat, _trx, parsers, _state) = build_ctx_with_parsers(dir.path(), &initial);
        reload(&mut ctx, &plat);

        let layer = canonical_a.join("services").join("api").join(".codex");
        std::fs::create_dir_all(&layer).unwrap();
        std::fs::write(layer.join("config.toml"), "").unwrap();
        reload(&mut ctx, &plat);

        let watched: Vec<_> = parsers
            .read()
            .iter()
            .filter(|p| {
                p.tool() == lodeline_core::event::AiTool::Codex
                    && matches!(
                        p.scope(),
                        lodeline_core::event::AiGuardScope::Project { ref path } if path == &canonical_a
                    )
            })
            .flat_map(|p| p.watched_paths(dir.path()))
            .collect();
        assert!(
            watched.contains(&layer.join("config.toml")),
            "the kept parser should list the layer created after the first reload"
        );
    }

    // Phase 3b.8 — per-repo Gemini + Cursor parser hot-reload reconciliation.

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_adds_gemini_project_parser_when_workspace_added() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("ws");
        let repo_a = workspace.join("repoA");
        std::fs::create_dir_all(repo_a.join(".gemini")).unwrap();
        std::fs::write(repo_a.join(".gemini").join("settings.json"), "{}").unwrap();
        let canonical_a = dunce::canonicalize(&repo_a).unwrap();

        let initial = "version: 1\nhost_id_strategy: machine_id\ntargets: []\n";
        let (mut ctx, plat, _trx, parsers, _state) = build_ctx_with_parsers(dir.path(), initial);
        reload(&mut ctx, &plat);
        assert!(parsers.read().iter().all(|p| !matches!(
            (p.tool(), p.scope()),
            (
                lodeline_core::event::AiTool::Gemini,
                lodeline_core::event::AiGuardScope::Project { .. }
            )
        )));

        let updated = format!(
            "version: 1\nhost_id_strategy: machine_id\ngemini_workspaces:\n  - '{}'\ntargets: []\n",
            workspace.display()
        );
        std::fs::write(&ctx.paths.policy.applied, &updated).unwrap();
        reload(&mut ctx, &plat);
        let has = parsers.read().iter().any(|p| {
            p.tool() == lodeline_core::event::AiTool::Gemini
                && matches!(
                    p.scope(),
                    lodeline_core::event::AiGuardScope::Project { ref path } if path == &canonical_a
                )
        });
        assert!(has, "expected GeminiProjectParser for repoA after reload");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_adds_cursor_project_parser_when_workspace_added() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("ws");
        let repo_a = workspace.join("repoA");
        std::fs::create_dir_all(repo_a.join(".cursor")).unwrap();
        std::fs::write(repo_a.join(".cursor").join("mcp.json"), "{}").unwrap();
        let canonical_a = dunce::canonicalize(&repo_a).unwrap();

        let initial = "version: 1\nhost_id_strategy: machine_id\ntargets: []\n";
        let (mut ctx, plat, _trx, parsers, _state) = build_ctx_with_parsers(dir.path(), initial);
        reload(&mut ctx, &plat);
        assert!(parsers.read().iter().all(|p| !matches!(
            (p.tool(), p.scope()),
            (
                lodeline_core::event::AiTool::Cursor,
                lodeline_core::event::AiGuardScope::Project { .. }
            )
        )));

        let updated = format!(
            "version: 1\nhost_id_strategy: machine_id\ncursor_workspaces:\n  - '{}'\ntargets: []\n",
            workspace.display()
        );
        std::fs::write(&ctx.paths.policy.applied, &updated).unwrap();
        reload(&mut ctx, &plat);
        let has = parsers.read().iter().any(|p| {
            p.tool() == lodeline_core::event::AiTool::Cursor
                && matches!(
                    p.scope(),
                    lodeline_core::event::AiGuardScope::Project { ref path } if path == &canonical_a
                )
        });
        assert!(has, "expected CursorProjectParser for repoA after reload");
    }

    fn has_grok_project_parser(
        parsers: &parking_lot::RwLock<Vec<Arc<dyn crate::ai_guard::parser::AiGuardParser>>>,
        repo: &std::path::Path,
    ) -> bool {
        parsers.read().iter().any(|p| {
            p.tool() == lodeline_core::event::AiTool::Grok
                && matches!(
                    p.scope(),
                    lodeline_core::event::AiGuardScope::Project { ref path } if path == repo
                )
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_adds_and_drops_grok_project_parser_with_the_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("ws");
        let hooks_repo = workspace.join("hooksRepo");
        std::fs::create_dir_all(hooks_repo.join(".grok").join("hooks")).unwrap();
        std::fs::write(hooks_repo.join(".grok").join("hooks").join("x.json"), "{}").unwrap();
        let config_repo = workspace.join("configRepo");
        std::fs::create_dir_all(config_repo.join(".grok")).unwrap();
        std::fs::write(config_repo.join(".grok").join("config.toml"), "").unwrap();
        let plain_repo = workspace.join("plainRepo");
        std::fs::create_dir_all(&plain_repo).unwrap();
        let hooks_repo = dunce::canonicalize(&hooks_repo).unwrap();
        let config_repo = dunce::canonicalize(&config_repo).unwrap();
        let plain_repo = dunce::canonicalize(&plain_repo).unwrap();

        let initial = "version: 1\nhost_id_strategy: machine_id\ntargets: []\n";
        let (mut ctx, plat, _trx, parsers, _state) = build_ctx_with_parsers(dir.path(), initial);
        reload(&mut ctx, &plat);
        assert!(!has_grok_project_parser(&parsers, &hooks_repo));

        let updated = format!(
            "version: 1\nhost_id_strategy: machine_id\ngrok_workspaces:\n  - '{}'\ntargets: []\n",
            workspace.display()
        );
        std::fs::write(&ctx.paths.policy.applied, &updated).unwrap();
        reload(&mut ctx, &plat);
        assert!(has_grok_project_parser(&parsers, &hooks_repo));
        assert!(has_grok_project_parser(&parsers, &config_repo));
        assert!(!has_grok_project_parser(&parsers, &plain_repo));

        std::fs::write(&ctx.paths.policy.applied, initial).unwrap();
        reload(&mut ctx, &plat);
        assert!(!has_grok_project_parser(&parsers, &hooks_repo));
        assert!(!has_grok_project_parser(&parsers, &config_repo));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_adds_antigravity_project_parser_when_workspace_added() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("ws");
        let repo_a = workspace.join("repoA");
        std::fs::create_dir_all(repo_a.join(".antigravity")).unwrap();
        std::fs::write(repo_a.join(".antigravity").join("settings.json"), "{}").unwrap();
        let canonical_a = dunce::canonicalize(&repo_a).unwrap();

        let initial = "version: 1\nhost_id_strategy: machine_id\ntargets: []\n";
        let (mut ctx, plat, _trx, parsers, _state) = build_ctx_with_parsers(dir.path(), initial);
        reload(&mut ctx, &plat);
        assert!(parsers.read().iter().all(|p| !matches!(
            (p.tool(), p.scope()),
            (
                lodeline_core::event::AiTool::Antigravity,
                lodeline_core::event::AiGuardScope::Project { .. }
            )
        )));

        let updated = format!(
            "version: 1\nhost_id_strategy: machine_id\nantigravity_workspaces:\n  - '{}'\ntargets: []\n",
            workspace.display()
        );
        std::fs::write(&ctx.paths.policy.applied, &updated).unwrap();
        reload(&mut ctx, &plat);
        let has = parsers.read().iter().any(|p| {
            p.tool() == lodeline_core::event::AiTool::Antigravity
                && matches!(
                    p.scope(),
                    lodeline_core::event::AiGuardScope::Project { ref path } if path == &canonical_a
                )
        });
        assert!(
            has,
            "expected AntigravityProjectParser for repoA after reload"
        );
    }

    // Phase 3b.7 — rule pack parser hot-reload reconciliation.

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_adds_rule_pack_when_user_adds_one() {
        let dir = tempfile::tempdir().unwrap();
        let initial = "version: 1\nhost_id_strategy: machine_id\ntargets:\n  - id: t1\n    description: x\n    tier: standard\n    platform: any\n    paths: [\"/tmp/x\"]\n";
        let (mut ctx, plat, _trx, parsers, _state) = build_ctx_with_parsers(dir.path(), initial);
        reload(&mut ctx, &plat);

        // Defaults retired in 3b.8 — 0 default packs.
        let default_count = parsers
            .read()
            .iter()
            .filter(|p| {
                p.as_any()
                    .downcast_ref::<crate::ai_guard::rule_pack::parser::RulePackParser>()
                    .is_some()
            })
            .count();
        assert_eq!(default_count, 0);

        // Add a custom user rule pack.
        let updated = "version: 1\nhost_id_strategy: machine_id\ntargets:\n  - id: t1\n    description: x\n    tier: standard\n    platform: any\n    paths: [\"/tmp/x\"]\nrule_packs:\n  - id: my-extra\n    pack_version: 1\n    tool: gemini\n    scope:\n      kind: user_global\n    watched_paths: []\n    rules: []\n";
        std::fs::write(&ctx.paths.policy.applied, updated).unwrap();
        reload(&mut ctx, &plat);

        let has_extra = parsers.read().iter().any(|p| {
            p.as_any()
                .downcast_ref::<crate::ai_guard::rule_pack::parser::RulePackParser>()
                .map(|rpp| rpp.pack.id == "my-extra")
                .unwrap_or(false)
        });
        assert!(has_extra, "expected my-extra rule pack after reload");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_adds_grok_project_rule_pack_for_each_grok_repo() {
        use crate::ai_guard::parser::AiGuardParser;
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("ws");
        let grok_repo = workspace.join("grokRepo");
        std::fs::create_dir_all(grok_repo.join(".grok").join("hooks")).unwrap();
        std::fs::create_dir_all(workspace.join("plainRepo")).unwrap();
        let grok_repo = dunce::canonicalize(&grok_repo).unwrap();

        let base = format!(
            "version: 1\nhost_id_strategy: machine_id\ngrok_workspaces:\n  - '{}'\ntargets: []\n",
            workspace.display()
        );
        let (mut ctx, plat, _trx, parsers, _state) = build_ctx_with_parsers(dir.path(), &base);
        let pack_scopes = |parsers: &parking_lot::RwLock<
            Vec<Arc<dyn crate::ai_guard::parser::AiGuardParser>>,
        >| {
            parsers
                .read()
                .iter()
                .filter_map(|p| {
                    p.as_any()
                        .downcast_ref::<crate::ai_guard::rule_pack::parser::RulePackParser>()
                })
                .filter(|rpp| rpp.pack.id == "grok-proj")
                .map(|rpp| (rpp.tool(), rpp.scope()))
                .collect::<Vec<_>>()
        };
        reload(&mut ctx, &plat);
        assert_eq!(pack_scopes(&parsers), vec![]);

        let updated = format!(
            "{base}rule_packs:\n  - id: grok-proj\n    pack_version: 1\n    tool: grok\n    scope:\n      kind: project\n    watched_paths:\n      - '.grok/hooks/x.json'\n    rules:\n      - id: r1\n        on_file: '.grok/hooks/x.json'\n        format: json\n        selector: '$.hooks'\n        matcher:\n          kind: exists\n        emit:\n          kind: sandbox_disabled\n"
        );
        std::fs::write(&ctx.paths.policy.applied, &updated).unwrap();
        reload(&mut ctx, &plat);
        assert_eq!(
            pack_scopes(&parsers),
            vec![(
                lodeline_core::event::AiTool::Grok,
                lodeline_core::event::AiGuardScope::Project { path: grok_repo }
            )]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_removes_user_rule_pack_when_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let initial = "version: 1\nhost_id_strategy: machine_id\ntargets:\n  - id: t1\n    description: x\n    tier: standard\n    platform: any\n    paths: [\"/tmp/x\"]\nrule_packs:\n  - id: my-extra\n    pack_version: 1\n    tool: gemini\n    scope:\n      kind: user_global\n    watched_paths: []\n    rules: []\n";
        let (mut ctx, plat, _trx, parsers, _state) = build_ctx_with_parsers(dir.path(), initial);
        reload(&mut ctx, &plat);

        // Confirm my-extra loaded.
        assert!(parsers.read().iter().any(|p| {
            p.as_any()
                .downcast_ref::<crate::ai_guard::rule_pack::parser::RulePackParser>()
                .map(|rpp| rpp.pack.id == "my-extra")
                .unwrap_or(false)
        }));

        // Drop the user pack — no defaults remain after 3b.8 retirement.
        let updated = "version: 1\nhost_id_strategy: machine_id\ntargets:\n  - id: t1\n    description: x\n    tier: standard\n    platform: any\n    paths: [\"/tmp/x\"]\n";
        std::fs::write(&ctx.paths.policy.applied, updated).unwrap();
        reload(&mut ctx, &plat);

        let still_present = parsers.read().iter().any(|p| {
            p.as_any()
                .downcast_ref::<crate::ai_guard::rule_pack::parser::RulePackParser>()
                .map(|rpp| rpp.pack.id == "my-extra")
                .unwrap_or(false)
        });
        assert!(!still_present, "my-extra should be removed after reload");

        // No default packs remain.
        let default_count = parsers
            .read()
            .iter()
            .filter(|p| {
                p.as_any()
                    .downcast_ref::<crate::ai_guard::rule_pack::parser::RulePackParser>()
                    .is_some()
            })
            .count();
        assert_eq!(default_count, 0);
    }

    // Task 6 — Project-scoped rule pack hot-reload reconciliation: when a repo
    // is removed from disk, the per-repo RulePackParser AND its state entry are
    // pruned.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_project_pack_prunes_removed_repo() {
        use crate::ai_guard::parser::AiGuardParser;
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("ws");
        let repo_a = workspace.join("repoA");
        let repo_b = workspace.join("repoB");
        std::fs::create_dir_all(repo_a.join(".gemini")).unwrap();
        std::fs::create_dir_all(repo_b.join(".gemini")).unwrap();
        std::fs::write(
            repo_a.join(".gemini").join("settings.json"),
            r#"{"sandbox": false}"#,
        )
        .unwrap();
        std::fs::write(
            repo_b.join(".gemini").join("settings.json"),
            r#"{"sandbox": false}"#,
        )
        .unwrap();
        let canonical_a = dunce::canonicalize(&repo_a).unwrap();
        let canonical_b = dunce::canonicalize(&repo_b).unwrap();

        let pack_id = "proj-pack";
        let policy = format!(
            "version: 1\nhost_id_strategy: machine_id\ngemini_workspaces:\n  - '{}'\ntargets: []\nrule_packs:\n  - id: {pack_id}\n    pack_version: 1\n    tool: gemini\n    scope:\n      kind: project\n    watched_paths:\n      - '.gemini/settings.json'\n    rules:\n      - id: r1\n        on_file: '.gemini/settings.json'\n        format: json\n        selector: '$.sandbox'\n        matcher:\n          kind: exists\n        emit:\n          kind: sandbox_disabled\n",
            workspace.display()
        );
        let (mut ctx, plat, _trx, parsers, state) = build_ctx_with_parsers(dir.path(), &policy);

        // Initial reconcile: drive reload so both repoA and repoB get a
        // Project-scoped RulePackParser.
        reload(&mut ctx, &plat);
        {
            let guard = parsers.read();
            let proj_packs: Vec<_> = guard
                .iter()
                .filter_map(|p| {
                    p.as_any()
                        .downcast_ref::<crate::ai_guard::rule_pack::parser::RulePackParser>()
                })
                .filter(|rpp| rpp.pack.id == pack_id)
                .map(|rpp| rpp.scope())
                .collect();
            assert_eq!(
                proj_packs.len(),
                2,
                "expected 2 per-repo rule pack parsers (repoA, repoB), got {proj_packs:?}"
            );
        }

        // Plant state entries for both repos to verify pruning of repoB.
        {
            let mut s = state.write();
            for path in [&canonical_a, &canonical_b] {
                s.insert(
                    (
                        lodeline_core::event::AiTool::Gemini,
                        lodeline_core::event::AiGuardScope::Project { path: path.clone() },
                        Some(pack_id.to_string()),
                        None::<String>,
                    ),
                    crate::ai_guard::task::SourceState {
                        reading: Some(crate::ai_guard::task::CachedAssessment {
                            controls: None,
                            controls_blake3: [0; 32],
                            score: 5.0,
                            bucket: lodeline_core::event::AiGuardBucket::High,
                            reasons_blake3: [0u8; 32],
                            reasons_count: 1,
                            last_assessed_ts: time::OffsetDateTime::now_utc(),
                            dangerous_toggles: std::collections::BTreeSet::new(),
                            config_found: None,
                            reason_kinds: Vec::new(),
                        }),
                        failure: None,
                    },
                );
            }
        }

        // Remove repoB from disk and reload (policy unchanged).
        std::fs::remove_dir_all(&repo_b).unwrap();
        reload(&mut ctx, &plat);

        {
            let guard = parsers.read();
            let proj_scopes: Vec<_> = guard
                .iter()
                .filter_map(|p| {
                    p.as_any()
                        .downcast_ref::<crate::ai_guard::rule_pack::parser::RulePackParser>()
                })
                .filter(|rpp| rpp.pack.id == pack_id)
                .map(|rpp| rpp.scope())
                .collect();
            assert_eq!(
                proj_scopes.len(),
                1,
                "expected exactly 1 remaining rule pack parser after repoB removed, got {proj_scopes:?}"
            );
            assert_eq!(
                proj_scopes[0],
                lodeline_core::event::AiGuardScope::Project {
                    path: canonical_a.clone()
                },
                "remaining parser should be repoA"
            );
        }
        {
            let s = state.read();
            let key_b = (
                lodeline_core::event::AiTool::Gemini,
                lodeline_core::event::AiGuardScope::Project {
                    path: canonical_b.clone(),
                },
                Some(pack_id.to_string()),
                None::<String>,
            );
            assert!(
                !s.contains_key(&key_b),
                "state entry for removed repoB should be pruned"
            );
            let key_a = (
                lodeline_core::event::AiTool::Gemini,
                lodeline_core::event::AiGuardScope::Project {
                    path: canonical_a.clone(),
                },
                Some(pack_id.to_string()),
                None::<String>,
            );
            assert!(
                s.contains_key(&key_a),
                "state entry for surviving repoA should remain"
            );
        }
    }

    // Task 5 — distributed rule-pack bundle is merged as the 3rd layer at
    // reload: a pack present only in `rule-packs.yaml` (not policy.yaml) shows
    // up as a live RulePackParser after reload().
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_loads_rule_pack_from_distributed_bundle() {
        let dir = tempfile::tempdir().unwrap();
        // policy.yaml has no rule packs.
        let initial = "version: 1\nhost_id_strategy: machine_id\ntargets:\n  - id: t1\n    description: x\n    tier: standard\n    platform: any\n    paths: [\"/tmp/x\"]\n";
        let (mut ctx, plat, _trx, parsers, _state) = build_ctx_with_parsers(dir.path(), initial);

        // Bundle (rule-packs.yaml) carries one UserGlobal pack.
        let bundle = "version: 1\nrule_packs:\n  - id: bundle-pack\n    pack_version: 1\n    tool: gemini\n    scope:\n      kind: user_global\n    watched_paths: []\n    rules: []\n";
        std::fs::write(&ctx.paths.rule_packs.applied, bundle).unwrap();

        reload(&mut ctx, &plat);

        let has_bundle = parsers.read().iter().any(|p| {
            p.as_any()
                .downcast_ref::<crate::ai_guard::rule_pack::parser::RulePackParser>()
                .map(|rpp| rpp.pack.id == "bundle-pack")
                .unwrap_or(false)
        });
        assert!(
            has_bundle,
            "expected bundle-pack from rule-packs.yaml after reload"
        );
    }

    // #134 review — reload()-level retain test: a corrupt rule-packs.yaml write
    // arriving AFTER a good bundle was loaded must keep the bundle's pack live
    // (via ctx.last_good_bundle), not drop it. Exercises the actual Present →
    // Corrupt arms in reload(), not just the read_bundle_state state machine.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_corrupt_bundle_retains_pack_in_live_set() {
        let dir = tempfile::tempdir().unwrap();
        let initial = "version: 1\nhost_id_strategy: machine_id\ntargets:\n  - id: t1\n    description: x\n    tier: standard\n    platform: any\n    paths: [\"/tmp/x\"]\n";
        let (mut ctx, plat, _trx, parsers, _state) = build_ctx_with_parsers(dir.path(), initial);

        // 1. Valid bundle → pack goes live, cache seeded.
        let bundle = "version: 1\nrule_packs:\n  - id: retained-pack\n    pack_version: 1\n    tool: gemini\n    scope:\n      kind: user_global\n    watched_paths: []\n    rules: []\n";
        std::fs::write(&ctx.paths.rule_packs.applied, bundle).unwrap();
        reload(&mut ctx, &plat);

        let is_live = |parsers: &Arc<
            parking_lot::RwLock<Vec<Arc<dyn crate::ai_guard::parser::AiGuardParser>>>,
        >| {
            parsers.read().iter().any(|p| {
                p.as_any()
                    .downcast_ref::<crate::ai_guard::rule_pack::parser::RulePackParser>()
                    .map(|rpp| rpp.pack.id == "retained-pack")
                    .unwrap_or(false)
            })
        };
        assert!(is_live(&parsers), "pack should be live after valid bundle");
        assert!(
            ctx.last_good_bundle.is_some(),
            "cache should be seeded after valid bundle"
        );

        // 2. Corrupt the bundle on disk and reload.
        std::fs::write(&ctx.paths.rule_packs.applied, "}{not yaml").unwrap();
        reload(&mut ctx, &plat);

        // 3. The pack MUST still be live (retained from last-good), and the
        //    cache must still hold it.
        assert!(
            is_live(&parsers),
            "pack must stay live after corrupt reload (retained from last-good)"
        );
        assert!(
            ctx.last_good_bundle.is_some(),
            "cache must persist across a corrupt reload"
        );
    }

    // #134/#135 — BundleState state machine: Absent / Present / Corrupt / Empty.
    #[test]
    fn bundle_state_distinguishes_missing_valid_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("rule-packs.yaml");
        // NotFound → Absent (deliberate rm).
        assert!(matches!(read_bundle_state(&p), BundleState::Absent));
        std::fs::write(
            &p,
            "version: 1\nhost_id_strategy: machine_id\ntargets: []\n",
        )
        .unwrap();
        assert!(matches!(read_bundle_state(&p), BundleState::Present(_)));
        std::fs::write(&p, "}{not yaml").unwrap();
        assert!(matches!(read_bundle_state(&p), BundleState::Corrupt(_)));
        // #135 — zero-byte / whitespace-only → Empty (transient truncate), NOT Absent.
        std::fs::write(&p, "").unwrap();
        assert!(matches!(read_bundle_state(&p), BundleState::Empty));
        std::fs::write(&p, "   \n\t\n").unwrap();
        assert!(matches!(read_bundle_state(&p), BundleState::Empty));
    }

    // #135 — a transient empty read (cp truncate window) retains the last-good
    // bundle rather than clearing it, distinct from a NotFound (rm) which clears.
    #[test]
    fn empty_bundle_retains_last_good() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("rule-packs.yaml");
        std::fs::write(
            &p,
            "version: 1\nhost_id_strategy: machine_id\ntargets: []\n",
        )
        .unwrap();
        let mut cache: Option<lodeline_core::policy::PolicyDocument> = None;
        if let BundleState::Present(d) = read_bundle_state(&p) {
            cache = Some(*d);
        }
        assert!(cache.is_some());
        // Truncate to zero bytes (the non-atomic cp window).
        std::fs::write(&p, "").unwrap();
        let retained = match read_bundle_state(&p) {
            BundleState::Empty => cache.clone(),
            _ => None,
        };
        assert!(
            retained.is_some(),
            "empty read must retain last good (#135)"
        );
        // Contrast: an actual removal clears.
        std::fs::remove_file(&p).unwrap();
        assert!(matches!(read_bundle_state(&p), BundleState::Absent));
    }

    // #134 — corrupt bundle retains the last successfully parsed bundle doc.
    #[test]
    fn corrupt_bundle_retains_last_good() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("rule-packs.yaml");
        std::fs::write(
            &p,
            "version: 1\nhost_id_strategy: machine_id\ntargets: []\n",
        )
        .unwrap();
        let mut cache: Option<lodeline_core::policy::PolicyDocument> = None;
        if let BundleState::Present(d) = read_bundle_state(&p) {
            cache = Some(*d);
        }
        assert!(cache.is_some());
        std::fs::write(&p, "}{bad").unwrap();
        let retained = match read_bundle_state(&p) {
            BundleState::Corrupt(_) => cache.clone(),
            _ => None,
        };
        assert!(retained.is_some(), "corrupt must retain last good");
    }

    // Task 5 — when policy.yaml and the distributed bundle both carry a pack
    // with the SAME id, the bundle layer wins (merge order: defaults < policy
    // < bundle). `pack_version` is a schema-compat field clamped to
    // MAX_PACK_VERSION, so the observable discriminator here is `watched_paths`:
    // the live pack must expose the BUNDLE's paths, not the policy's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_bundle_pack_overrides_policy_pack_same_id() {
        let dir = tempfile::tempdir().unwrap();
        // policy.yaml authors pack `shared` with watched_paths ["from-policy"].
        let initial = "version: 1\nhost_id_strategy: machine_id\ntargets:\n  - id: t1\n    description: x\n    tier: standard\n    platform: any\n    paths: [\"/tmp/x\"]\nrule_packs:\n  - id: shared\n    pack_version: 1\n    tool: gemini\n    scope:\n      kind: user_global\n    watched_paths: [\"from-policy\"]\n    rules: []\n";
        let (mut ctx, plat, _trx, parsers, _state) = build_ctx_with_parsers(dir.path(), initial);

        // Bundle authors the SAME id `shared` with watched_paths ["from-bundle"].
        let bundle = "version: 1\nrule_packs:\n  - id: shared\n    pack_version: 1\n    tool: gemini\n    scope:\n      kind: user_global\n    watched_paths: [\"from-bundle\"]\n    rules: []\n";
        std::fs::write(&ctx.paths.rule_packs.applied, bundle).unwrap();

        reload(&mut ctx, &plat);

        let live_paths = parsers.read().iter().find_map(|p| {
            p.as_any()
                .downcast_ref::<crate::ai_guard::rule_pack::parser::RulePackParser>()
                .filter(|rpp| rpp.pack.id == "shared")
                .map(|rpp| rpp.pack.watched_paths.clone())
        });
        assert_eq!(
            live_paths.as_deref(),
            Some(["from-bundle".to_string()].as_slice()),
            "bundle pack should override the policy pack with the same id"
        );
    }
}
