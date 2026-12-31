//! Phase 3b.1 — per-tool parser trait. Each implementation reads a single
//! tool's user-global config and returns the assessed reasons.

pub mod antigravity;
pub(crate) mod bounded_read;
pub mod claude_code;
pub(crate) mod claude_components;
pub mod claude_desktop;
pub(crate) mod claude_json;
pub(crate) mod claude_project_settings;
pub(crate) mod claude_repo;
pub mod codex;
mod codex_plugin_hooks;
pub mod codex_tool_cache;
pub mod continue_dev;
pub mod cursor;
pub mod gemini;
pub mod grok;
pub(crate) mod instruction_scan;
pub mod mcp_scan;
pub(crate) mod policy_controls;
#[cfg(test)]
pub(crate) mod user_file_read_tests;

use lodeline_core::event::{
    AiGuardControl, AiGuardFinding, AiGuardReason, AiGuardScope, AiTool, ConfigSource,
};
use serde_json::Value;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Default, Debug)]
pub struct AiGuardAssessment {
    pub reasons: Vec<AiGuardReason>,
    /// `sources[i]` names the config file `reasons[i]` came from. Empty, or
    /// shorter than `reasons`, means the rest name none.
    pub sources: Vec<Option<ConfigSource>>,
    pub controls: Option<Vec<AiGuardControl>>,
}

impl AiGuardAssessment {
    pub fn from_findings(
        findings: Vec<AiGuardFinding>,
        controls: Option<Vec<AiGuardControl>>,
    ) -> Self {
        let (reasons, sources) = findings
            .into_iter()
            .map(|f| (f.reason, f.config_source))
            .unzip();
        Self {
            reasons,
            sources,
            controls,
        }
    }

    pub fn findings(&self) -> Vec<AiGuardFinding> {
        self.reasons
            .iter()
            .enumerate()
            .map(|(i, reason)| AiGuardFinding {
                reason: reason.clone(),
                config_source: self.sources.get(i).cloned().flatten(),
            })
            .collect()
    }

    /// Normalize once before display, hashing, or emission; retain source identity.
    pub fn normalize(&mut self) {
        if let Some(controls) = &mut self.controls {
            controls.sort_by_cached_key(|c| serde_json::to_string(c).expect("control serializes"));
            controls.dedup();
        }
    }

    /// Hash normalized observations, including whether inspection was supported.
    pub fn controls_hash(&self) -> [u8; 32] {
        *blake3::hash(&serde_json::to_vec(&self.controls).expect("controls serialize")).as_bytes()
    }
}

/// Per-tool guard-surface reader.
pub trait AiGuardParser: Send + Sync {
    /// Returns the tool identity this parser covers. Used by `ai_guard_task`
    /// to dispatch file_change events to the right parser and to tag the
    /// emitted `AiGuardRiskAssessed` events.
    fn tool(&self) -> AiTool;

    /// Returns the scope to tag emitted events with. CLI parsers (claude_code,
    /// codex) return `UserGlobal`; application-form parsers return
    /// `Application{app:"..."}`. Phase 3b.6.
    fn scope(&self) -> AiGuardScope;

    /// Path globs (canonical/expanded) the parser cares about. Used by
    /// `ai_guard_task` to decide whether an incoming file_change belongs to
    /// this parser.
    fn watched_paths(&self, home_dir: &Path) -> Vec<PathBuf>;

    /// Whether any config this parser watches exists for `home_dir`, so a
    /// reading can say "looked, nothing there" apart from "looked, clean".
    /// `None` when the parser watches nothing.
    fn config_found(&self, home_dir: &Path) -> Option<bool> {
        paths_found(&self.watched_paths(home_dir))
    }

    /// Read current state from disk and return reasons. Empty Vec = clean.
    /// Missing primary config file = empty Vec (operator hasn't enabled the
    /// tool — not a finding). I/O / parse errors bubble up.
    fn assess(&self, home_dir: &Path) -> Result<Vec<AiGuardReason>, AssessError>;

    /// Migrated parsers return findings and observations from the same inputs.
    fn assess_posture(&self, home_dir: &Path) -> Result<AiGuardAssessment, AssessError> {
        Ok(AiGuardAssessment::from_findings(
            self.assess_sourced(home_dir)?,
            None,
        ))
    }

    /// Like `assess`, with the config file each reason came from where the
    /// parser can name one. The default names none.
    fn assess_sourced(&self, home_dir: &Path) -> Result<Vec<AiGuardFinding>, AssessError> {
        Ok(self
            .assess(home_dir)?
            .into_iter()
            .map(AiGuardFinding::from)
            .collect())
    }

    /// Phase 3b.7 — downcast hook for hot-reload reconciliation. Default
    /// returns a static unit reference; RulePackParser overrides to return
    /// `self` so policy_reload_task can identify rule pack parsers and
    /// reconcile them by id. The other hardcoded parsers don't need
    /// downcasting (they're identified structurally by tool+scope).
    fn as_any(&self) -> &dyn std::any::Any {
        &()
    }

    /// Phase 3b.3 — return the external (non-convention-dir) hook script paths
    /// referenced by this parser's config. Default: empty. Implementations
    /// re-read their config and extract path strings (caller will canonicalize).
    ///
    /// Called by runtime boot + policy_reload_task to populate
    /// `ExtScriptRegistry`. Paths are also pushed to `effective.targets` as
    /// synthetic WatchTarget entries so the OS watcher subscribes.
    fn collect_external_script_paths(
        &self,
        _home_dir: &std::path::Path,
    ) -> Vec<std::path::PathBuf> {
        Vec::new()
    }

    /// Phase 3b.7.2 — identity discriminator. None for built-in (structural)
    /// parsers; rule-pack parsers override to Some(pack id) so the assessment
    /// StateMap key and emitted event distinguish overlapping (tool, scope).
    fn rule_pack_id(&self) -> Option<&str> {
        None
    }

    /// Phase 3b.7.5 — human label for an `AiTool::Other` parser; None for built-ins
    /// and for Other parsers without a label. Stamped onto the emitted event.
    fn tool_label(&self) -> Option<&str> {
        None
    }
}

/// Whether any of `paths` exists. See `AiGuardParser::config_found`.
///
/// A path is missing only when its stat says not found or not a directory; any
/// other error (permission, I/O) means something is there. A glob is judged by
/// the folder before its first wildcard, and a glob with no folder part is
/// missing.
pub(crate) fn paths_found(paths: &[PathBuf]) -> Option<bool> {
    if paths.is_empty() {
        return None;
    }
    Some(paths.iter().any(|p| path_present(p)))
}

fn path_present(path: &Path) -> bool {
    let root = glob_root_dir(path);
    if root != path && !has_folder_part(path) {
        return false;
    }
    match root.symlink_metadata() {
        Ok(_) => true,
        Err(e) => !matches!(
            e.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        ),
    }
}

/// A glob with no separator before its first wildcard, such as `*.json`, names
/// no folder. Watched paths are absolute, so it is judged missing instead of
/// by whatever the agent's current directory holds.
fn has_folder_part(path: &Path) -> bool {
    let text = path.to_string_lossy();
    text.find(GLOB_CHARS)
        .is_some_and(|i| text[..i].contains(['/', '\\']))
}

const GLOB_CHARS: [char; 6] = ['*', '?', '[', ']', '{', '}'];

/// The directory prefix of a (possibly glob) path: everything before the path
/// segment that holds the first glob metacharacter. `.cursor/rules/**` becomes
/// `.cursor/rules`; a plain path with no glob is returned unchanged. Used to
/// pick the recursive watch root for a glob target (#156) and to judge whether
/// a glob's folder exists.
pub(crate) fn glob_root_dir(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    match s.find(GLOB_CHARS) {
        Some(idx) => {
            let head = &s[..idx];
            let cut = head.rfind(['/', '\\']).map(|i| &s[..i]).unwrap_or(head);
            PathBuf::from(cut)
        }
        None => p.to_path_buf(),
    }
}

/// Read + parse a JSON config file with the AI Guard's "absent = clean"
/// convention. A missing file AND an empty / whitespace-only file both map to
/// `Ok(None)` — the operator hasn't configured anything, which is not a
/// finding. Non-empty malformed JSON is a real `Parse` error; I/O failures are
/// `Io`. Single source of truth so every JSON parser treats a 0-byte config
/// alike (#131).
pub(crate) fn read_json_optional(path: &Path) -> Result<Option<Value>, AssessError> {
    let text = match bounded_read::read_to_string(path, bounded_read::MAX_CONFIG_BYTES) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(AssessError::from_read(path, source)),
    };
    if text.trim().is_empty() {
        return Ok(None);
    }
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|e| AssessError::Parse {
            path: path.to_path_buf(),
            message: e.to_string(),
        })
}

/// #146 — scan-size cap for instruction files. Regex scanning is linear, so we
/// keep a generous cap purely as a memory/DoS guard; real instruction files are
/// KB-sized. A larger file is itself anomalous and only its head is scanned.
pub(super) const INSTRUCTION_FILE_SCAN_CAP: usize = 4 * 1024 * 1024;

/// Read a UTF-8 text file for content scanning. Symmetric with
/// `read_json_optional`: NotFound or empty/whitespace-only → `Ok(None)`; other
/// IO errors → `Err`. Only the first `INSTRUCTION_FILE_SCAN_CAP` bytes are read
/// (cut at a char boundary, with a warning).
pub(crate) fn read_text_optional(path: &Path) -> Result<Option<String>, AssessError> {
    let cap = INSTRUCTION_FILE_SCAN_CAP;
    let mut bytes = match bounded_read::read_head(path, cap as u64 + 1) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(AssessError::from_read(path, source)),
    };
    let cut = bytes.len() > cap;
    if cut {
        tracing::warn!(path = %path.display(),
            "instruction file exceeds scan cap; scanning head only");
        bytes.truncate(cap);
    }
    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        // The cut can fall inside a character, which ends the text there.
        Err(e) if cut && e.utf8_error().error_len().is_none() => {
            let end = e.utf8_error().valid_up_to();
            let mut bytes = e.into_bytes();
            bytes.truncate(end);
            String::from_utf8_lossy(&bytes).into_owned()
        }
        Err(e) => {
            let source = io::Error::new(io::ErrorKind::InvalidData, e.utf8_error());
            return Err(AssessError::from_read(path, source));
        }
    };
    if text.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(text))
}

#[derive(Debug, thiserror::Error)]
pub enum AssessError {
    #[error("read {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("parse {path}: {message}")]
    Parse { path: PathBuf, message: String },
}

impl AssessError {
    /// A failed [`bounded_read`]. A file over its size cap is reported as
    /// `parse`, as `docs/design/assess-failed-signal.md` says.
    pub(crate) fn from_read(path: &Path, source: io::Error) -> Self {
        let path = path.to_path_buf();
        if source.kind() == io::ErrorKind::FileTooLarge {
            let message = source.to_string();
            Self::Parse { path, message }
        } else {
            Self::Io { path, source }
        }
    }

    /// A reader that skips a file it cannot use still reports one over its
    /// size cap, because padding would otherwise hide what the file holds.
    pub(crate) fn is_over_cap(&self) -> bool {
        matches!(self, Self::Parse { message, .. } if message.ends_with(bounded_read::OVER_CAP))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn read_json_optional_missing_file_returns_none() {
        let d = tempdir().unwrap();
        let result = read_json_optional(&d.path().join("nonexistent.json"));
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn read_json_optional_empty_file_returns_none() {
        let d = tempdir().unwrap();
        let p = d.path().join("empty.json");
        std::fs::write(&p, "").unwrap();
        assert!(read_json_optional(&p).unwrap().is_none());
    }

    #[test]
    fn read_json_optional_whitespace_only_returns_none() {
        let d = tempdir().unwrap();
        let p = d.path().join("ws.json");
        std::fs::write(&p, "  \n\t ").unwrap();
        assert!(read_json_optional(&p).unwrap().is_none());
    }

    #[test]
    fn read_json_optional_valid_json_returns_some() {
        let d = tempdir().unwrap();
        let p = d.path().join("valid.json");
        std::fs::write(&p, r#"{"key": "value"}"#).unwrap();
        let val = read_json_optional(&p).unwrap().unwrap();
        assert_eq!(val.get("key").and_then(Value::as_str), Some("value"));
    }

    #[test]
    fn read_json_optional_nonempty_malformed_returns_parse_error() {
        let d = tempdir().unwrap();
        let p = d.path().join("bad.json");
        std::fs::write(&p, "{bad").unwrap();
        assert!(matches!(
            read_json_optional(&p).unwrap_err(),
            AssessError::Parse { .. }
        ));
    }

    #[test]
    fn read_text_optional_missing_returns_none() {
        let d = tempdir().unwrap();
        assert!(read_text_optional(&d.path().join("nope.md"))
            .unwrap()
            .is_none());
    }
    #[test]
    fn read_text_optional_empty_returns_none() {
        let d = tempdir().unwrap();
        let p = d.path().join("e.md");
        std::fs::write(&p, "   \n\t").unwrap();
        assert!(read_text_optional(&p).unwrap().is_none());
    }
    #[test]
    fn read_text_optional_reads_content() {
        let d = tempdir().unwrap();
        let p = d.path().join("c.md");
        std::fs::write(&p, "hello").unwrap();
        assert_eq!(read_text_optional(&p).unwrap().as_deref(), Some("hello"));
    }

    #[test]
    fn no_paths_means_unknown() {
        assert_eq!(paths_found(&[]), None);
    }

    #[test]
    fn found_when_any_path_exists_and_false_when_all_are_missing() {
        let dir = tempfile::tempdir().unwrap();
        let present = dir.path().join("present.json");
        std::fs::write(&present, "{}").unwrap();
        let missing = dir.path().join("missing.json");
        assert_eq!(paths_found(std::slice::from_ref(&missing)), Some(false));
        assert_eq!(paths_found(&[missing, present]), Some(true));
    }

    #[test]
    fn a_folder_counts_and_a_dangling_link_counts() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("hooks");
        std::fs::create_dir(&folder).unwrap();
        assert_eq!(paths_found(&[folder]), Some(true));
        #[cfg(unix)]
        {
            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(dir.path().join("nowhere"), &link).unwrap();
            assert_eq!(paths_found(&[link]), Some(true));
        }
    }

    #[test]
    fn a_path_below_a_file_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, "x").unwrap();
        assert_eq!(paths_found(&[file.join("settings.json")]), Some(false));
    }

    #[test]
    fn a_glob_with_no_folder_part_is_not_found() {
        assert_eq!(paths_found(&[PathBuf::from("*.nothing")]), Some(false));
        assert_eq!(paths_found(&[PathBuf::from("c*.json")]), Some(false));
    }

    #[test]
    fn a_glob_is_judged_by_the_folder_before_its_first_wildcard() {
        let dir = tempfile::tempdir().unwrap();
        let rules = dir.path().join("rules");
        assert_eq!(paths_found(&[rules.join("*.toml")]), Some(false));
        std::fs::create_dir(&rules).unwrap();
        assert_eq!(paths_found(&[rules.join("*.toml")]), Some(true));
    }

    #[cfg(unix)]
    #[test]
    fn any_other_stat_error_counts_as_found() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("settings.json"), "{}").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let found = paths_found(&[locked.join("settings.json")]);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(found, Some(true));
    }

    #[test]
    fn a_long_instruction_file_is_cut_at_the_cap_on_a_char_boundary() {
        let d = tempdir().unwrap();
        let p = d.path().join("AGENTS.md");
        let head = "a".repeat(INSTRUCTION_FILE_SCAN_CAP - 1);
        std::fs::write(&p, format!("{head}\u{e9}tail")).unwrap();
        assert_eq!(read_text_optional(&p).unwrap(), Some(head));
    }
}
