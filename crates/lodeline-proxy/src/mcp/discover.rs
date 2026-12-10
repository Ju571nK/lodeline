//! Route health from a relayed `server/discover` answer (slice S6; contracts
//! README "Modern-era routes", item 9).
//!
//! The answer is relayed byte for byte whatever it says. This module only
//! reads a copy of the complete JSON-RPC message the response tracker captured
//! and judges it the way the `initialize` gate judges an `initialize` answer:
//!
//! - `result.supportedVersions` must be an array of strings that holds
//!   `2026-07-28`, otherwise [`DiscoverVerdict::VersionUnsupported`].
//! - `result.capabilities.extensions` holding the key
//!   `io.modelcontextprotocol/tasks` (any value, `null` included) is
//!   [`DiscoverVerdict::CapabilityUnsupported`].
//! - Anything the judge cannot read is [`DiscoverVerdict::Unreadable`]:
//!   malformed JSON, a repeated key on a path it reads, a field of the wrong
//!   type, a missing `supportedVersions`, or `result` and `error` together.
//!
//! Every structural check runs before the version and capability verdicts, so
//! a malformed answer is never read as merely unsupported. Nothing of the
//! answer is stored, logged or shown by `Debug`.

use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;

/// The one revision a modern route serves.
const MODERN_VERSION: &str = "2026-07-28";
/// The extension key a modern route cannot carry (owner decision 7).
const TASKS_EXTENSION: &str = "io.modelcontextprotocol/tasks";

/// What the discover answer says about the route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoverVerdict {
    /// `2026-07-28` is advertised and the tasks extension is not.
    Supported,
    /// `upstream_version_unsupported`.
    VersionUnsupported,
    /// `upstream_capability_unsupported`.
    CapabilityUnsupported,
    /// `upstream_initialize_unreadable`.
    Unreadable,
}

/// A field that is present with any JSON value, `null` included. Serde's
/// derived structs refuse a repeated known field, so a repeated key of this
/// type is a parse error.
#[derive(Default)]
struct Field<'a>(Option<&'a RawValue>);

impl<'de: 'a, 'a> Deserialize<'de> for Field<'a> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        <&'a RawValue>::deserialize(d).map(|r| Field(Some(r)))
    }
}

#[derive(Deserialize)]
struct Envelope<'a> {
    #[serde(borrow, default)]
    result: Field<'a>,
    #[serde(borrow, default)]
    error: Field<'a>,
}

#[derive(Deserialize)]
struct DiscoverResult<'a> {
    #[serde(rename = "supportedVersions", borrow, default)]
    supported_versions: Field<'a>,
    #[serde(borrow, default)]
    capabilities: Field<'a>,
}

#[derive(Deserialize)]
struct Capabilities<'a> {
    #[serde(borrow, default)]
    extensions: Field<'a>,
}

/// An extension map: only the presence of the tasks key matters.
struct Extensions {
    tasks: bool,
}

impl<'de> Deserialize<'de> for Extensions {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Extensions;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Extensions, A::Error> {
                let mut seen = std::collections::HashSet::new();
                let mut tasks = false;
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom("repeated key"));
                    }
                    let _: &RawValue = map.next_value()?;
                    tasks |= key == TASKS_EXTENSION;
                }
                Ok(Extensions { tasks })
            }
        }
        d.deserialize_map(V)
    }
}

fn is_object(raw: &RawValue) -> bool {
    raw.get().trim_start().starts_with('{')
}

/// A derived struct also deserializes from a JSON array; only an object is
/// accepted here.
fn object<'a, T: Deserialize<'a>>(raw: &'a RawValue) -> Option<T> {
    if !is_object(raw) {
        return None;
    }
    serde_json::from_str(raw.get()).ok()
}

/// Judge one complete JSON-RPC message that answers a `server/discover`.
pub fn judge(message: &[u8]) -> DiscoverVerdict {
    judge_inner(message).unwrap_or(DiscoverVerdict::Unreadable)
}

fn judge_inner(message: &[u8]) -> Option<DiscoverVerdict> {
    let env: Envelope = serde_json::from_slice(message).ok()?;
    let (Some(result), None) = (env.result.0, env.error.0) else {
        return None;
    };
    let r: DiscoverResult = object(result)?;
    let versions: Vec<String> = serde_json::from_str(r.supported_versions.0?.get()).ok()?;
    let tasks = match r.capabilities.0 {
        None => false,
        Some(raw) => {
            let caps: Capabilities = object(raw)?;
            match caps.extensions.0 {
                None => false,
                Some(raw) => {
                    if !is_object(raw) {
                        return None;
                    }
                    serde_json::from_str::<Extensions>(raw.get()).ok()?.tasks
                }
            }
        }
    };
    Some(if !versions.iter().any(|v| v == MODERN_VERSION) {
        DiscoverVerdict::VersionUnsupported
    } else if tasks {
        DiscoverVerdict::CapabilityUnsupported
    } else {
        DiscoverVerdict::Supported
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(result: &str) -> Vec<u8> {
        format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#).into_bytes()
    }

    #[test]
    fn the_modern_version_and_no_tasks_extension_is_supported() {
        for r in [
            r#"{"supportedVersions":["2026-07-28"]}"#,
            r#"{"supportedVersions":["2025-11-25","2026-07-28"],"capabilities":{}}"#,
            r#"{"supportedVersions":["2026-07-28"],"capabilities":{"extensions":{}}}"#,
            r#"{"supportedVersions":["2026-07-28"],"capabilities":{"extensions":{"x":{}}}}"#,
            r#"{"supportedVersions":["2026-07-28"],"capabilities":{"tasks":{}},"other":[1,2]}"#,
        ] {
            assert_eq!(judge(&msg(r)), DiscoverVerdict::Supported, "{r}");
        }
    }

    #[test]
    fn a_missing_modern_version_is_unsupported() {
        for r in [
            r#"{"supportedVersions":[]}"#,
            r#"{"supportedVersions":["2025-11-25"]}"#,
            r#"{"supportedVersions":["2026-07-28 "]}"#,
            r#"{"supportedVersions":["2026-07-29"],"capabilities":{}}"#,
        ] {
            assert_eq!(judge(&msg(r)), DiscoverVerdict::VersionUnsupported, "{r}");
        }
    }

    #[test]
    fn the_tasks_extension_key_is_unsupported_with_any_value() {
        for v in ["{}", "null", "true", r#"{"a":1}"#, "[]"] {
            let r = format!(
                r#"{{"supportedVersions":["2026-07-28"],"capabilities":{{"extensions":{{"io.modelcontextprotocol/tasks":{v}}}}}}}"#
            );
            assert_eq!(
                judge(&msg(&r)),
                DiscoverVerdict::CapabilityUnsupported,
                "{v}"
            );
        }
    }

    #[test]
    fn the_version_verdict_outranks_the_capability_verdict() {
        let r = r#"{"supportedVersions":["2025-11-25"],"capabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}}"#;
        assert_eq!(judge(&msg(r)), DiscoverVerdict::VersionUnsupported);
    }

    #[test]
    fn anything_unreadable_is_unreadable_before_it_is_unsupported() {
        for r in [
            r#"{}"#,
            r#"[]"#,
            r#"null"#,
            r#"{"supportedVersions":"2026-07-28"}"#,
            r#"{"supportedVersions":[1]}"#,
            r#"{"supportedVersions":null}"#,
            r#"{"supportedVersions":["2025-11-25"],"supportedVersions":["2026-07-28"]}"#,
            r#"{"supportedVersions":["2025-11-25"],"capabilities":3}"#,
            r#"{"supportedVersions":["2025-11-25"],"capabilities":[]}"#,
            r#"{"supportedVersions":["2025-11-25"],"capabilities":{"extensions":[]}}"#,
            r#"{"supportedVersions":["2025-11-25"],"capabilities":{"extensions":null}}"#,
            r#"{"supportedVersions":["2025-11-25"],"capabilities":{"extensions":{"a":1,"a":2}}}"#,
            r#"{"supportedVersions":["2025-11-25"],"capabilities":{},"capabilities":{}}"#,
        ] {
            assert_eq!(judge(&msg(r)), DiscoverVerdict::Unreadable, "{r}");
        }
        for m in [
            &b""[..],
            b"not json",
            br#"{"jsonrpc":"2.0","id":1}"#,
            br#"{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2026-07-28"]},"error":{}}"#,
            br#"{"id":1,"result":{"supportedVersions":["2026-07-28"]},"result":{}}"#,
        ] {
            assert_eq!(judge(m), DiscoverVerdict::Unreadable);
        }
    }
}
