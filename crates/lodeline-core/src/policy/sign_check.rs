//! Input checks that run when a policy or bundle is signed, not when an agent loads it.

use super::{expand, Platform, PolicyDocument, PolicyError, MAX_PACK_VERSION, MIN_PACK_VERSION};
use std::collections::HashSet;
use std::path::PathBuf;

/// Refuse a document whose target paths, rule pack paths, pack versions or pack ids
/// no agent could use as written. The result does not depend on the signing host.
pub fn check_sign_inputs(doc: &PolicyDocument) -> Result<(), PolicyError> {
    for t in &doc.targets {
        for path in &t.paths {
            let refuse = |detail: String| PolicyError::TargetGlob {
                id: t.id.clone(),
                detail,
            };
            check_path_tokens(path).map_err(&refuse)?;
            if brace_group_spans_folders(path, t.platform) {
                return Err(refuse(format!(
                    "path {path} has a brace group that spans folders"
                )));
            }
        }
    }
    let mut pack_ids = HashSet::new();
    for pack in &doc.rule_packs {
        let refuse = |detail: String| PolicyError::RulePackInput {
            id: pack.id.clone(),
            detail,
        };
        if !pack_ids.insert(pack.id.as_str()) {
            return Err(refuse("id is used by more than one rule pack".into()));
        }
        if !(MIN_PACK_VERSION..=MAX_PACK_VERSION).contains(&pack.pack_version) {
            return Err(refuse(format!(
                "pack_version {} is outside the supported range {MIN_PACK_VERSION} to {MAX_PACK_VERSION}",
                pack.pack_version
            )));
        }
        for path in &pack.watched_paths {
            check_path_tokens(path).map_err(|d| refuse(format!("watched path {path}: {d}")))?;
        }
    }
    Ok(())
}

/// A malformed `~`, `$VAR` or `%VAR%` token makes the agent drop the path. A
/// variable that is only undefined here depends on the host, so it passes.
fn check_path_tokens(path: &str) -> Result<(), String> {
    struct AnyVar;
    impl expand::VarLookup for AnyVar {
        fn lookup(&self, _: &str) -> Option<String> {
            Some("x".into())
        }
        fn home(&self) -> Option<PathBuf> {
            Some(PathBuf::from("/home/x"))
        }
    }
    match expand::expand(path, &AnyVar) {
        Err(e @ expand::ExpandError::Malformed(_)) => Err(format!("path {path}: {e}")),
        _ => Ok(()),
    }
}

/// True when a `{...}` group holds a path separator. The watcher splits a path at
/// separators before it matches each part, so such a group never matches. `\` is a
/// separator for a Windows target or one that runs anywhere.
fn brace_group_spans_folders(path: &str, platform: Platform) -> bool {
    let backslash_splits = matches!(platform, Platform::Windows | Platform::Any);
    let mut depth = 0usize;
    for c in path.chars() {
        match c {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            '/' if depth > 0 => return true,
            '\\' if depth > 0 && backslash_splits => return true,
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{parse, parse_signed, PolicyError};

    fn doc(yaml: &str) -> PolicyDocument {
        parse(yaml).unwrap()
    }

    fn target(platform: &str, path: &str, disabled: bool) -> String {
        format!(
            "version: 1\ntargets:\n  - id: t\n    description: d\n    tier: standard\n    platform: {platform}\n    disabled: {disabled}\n    paths: ['{path}']\n"
        )
    }

    fn pack(id: &str, version: u32, watched: &str) -> String {
        format!(
            "  - id: {id}\n    pack_version: {version}\n    tool: gemini\n    scope: {{kind: user_global}}\n    watched_paths: [{watched}]\n    rules: []\n"
        )
    }

    fn with_packs(packs: &[String]) -> String {
        format!("version: 1\nrule_packs:\n{}", packs.concat())
    }

    #[test]
    fn plain_document_passes() {
        let yaml = format!(
            "{}rule_packs:\n{}",
            target("any", "~/.cfg/{a,b}/x", false),
            pack("p", 2, "'~/.cfg/x'")
        );
        assert!(check_sign_inputs(&doc(&yaml)).is_ok());
    }

    #[test]
    fn brace_group_with_slash_is_refused_for_every_platform() {
        for platform in ["any", "macos", "linux", "windows"] {
            let d = doc(&target(platform, "/a/{b/c,d}/x", false));
            assert!(
                matches!(check_sign_inputs(&d), Err(PolicyError::TargetGlob { .. })),
                "{platform}"
            );
        }
    }

    #[test]
    fn brace_group_with_slash_is_refused_for_a_disabled_target() {
        let d = doc(&target("linux", "/a/{b/c,d}/x", true));
        assert!(check_sign_inputs(&d).is_err());
    }

    #[test]
    fn backslash_in_brace_group_is_refused_for_windows_and_any_on_every_host() {
        for platform in ["windows", "any"] {
            let d = doc(&target(platform, r"C:\a\{b\c,d}\x", false));
            assert!(
                matches!(check_sign_inputs(&d), Err(PolicyError::TargetGlob { .. })),
                "{platform}"
            );
        }
    }

    #[test]
    fn backslash_in_brace_group_is_left_alone_for_unix_targets() {
        for platform in ["macos", "linux"] {
            let d = doc(&target(platform, r"/a/{b\c,d}/x", false));
            assert!(check_sign_inputs(&d).is_ok(), "{platform}");
        }
    }

    #[test]
    fn separator_outside_a_brace_group_passes() {
        let d = doc(&target("any", "/a/{b,c}/x/{d,e}", false));
        assert!(check_sign_inputs(&d).is_ok());
    }

    #[test]
    fn malformed_tokens_in_a_target_path_are_refused() {
        for path in ["$/x", "/a/%UNCLOSED", "/a/${"] {
            let d = doc(&target("any", path, false));
            assert!(
                matches!(check_sign_inputs(&d), Err(PolicyError::TargetGlob { .. })),
                "{path}"
            );
        }
    }

    #[test]
    fn undefined_variable_passes() {
        let d = doc(&target(
            "any",
            "$LODELINE_SURELY_UNSET/x/%ALSO_UNSET%",
            false,
        ));
        assert!(check_sign_inputs(&d).is_ok());
    }

    #[test]
    fn malformed_token_in_a_watched_path_is_refused() {
        let d = doc(&with_packs(&[pack("p", 1, "'$/x'")]));
        assert!(matches!(
            check_sign_inputs(&d),
            Err(PolicyError::RulePackInput { id, .. }) if id == "p"
        ));
    }

    #[test]
    fn pack_version_outside_the_supported_range_is_refused() {
        for version in [0, 3, 99] {
            let d = doc(&with_packs(&[pack("p", version, "")]));
            assert!(
                matches!(
                    check_sign_inputs(&d),
                    Err(PolicyError::RulePackInput { .. })
                ),
                "{version}"
            );
        }
        for version in [1, 2] {
            let d = doc(&with_packs(&[pack("p", version, "")]));
            assert!(check_sign_inputs(&d).is_ok(), "{version}");
        }
    }

    #[test]
    fn two_packs_with_one_id_are_refused() {
        let d = doc(&with_packs(&[
            pack("p", 1, ""),
            pack("q", 1, ""),
            pack("p", 2, ""),
        ]));
        assert!(matches!(
            check_sign_inputs(&d),
            Err(PolicyError::RulePackInput { id, .. }) if id == "p"
        ));
    }

    #[test]
    fn the_agent_load_check_still_accepts_every_refused_input() {
        let inputs = [
            target("windows", "/a/{b/c,d}/x", false),
            target("any", "$/x", false),
            with_packs(&[pack("p", 1, "'$/x'")]),
            with_packs(&[pack("p", 3, "")]),
            with_packs(&[pack("p", 1, ""), pack("p", 2, "")]),
        ];
        for yaml in inputs {
            assert!(check_sign_inputs(&doc(&yaml)).is_err(), "{yaml}");
            assert!(parse_signed(yaml.as_bytes()).is_ok(), "{yaml}");
        }
    }
}
