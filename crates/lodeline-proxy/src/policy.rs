//! Would-deny rules of a route, compiled when a config is applied
//! (control-plane.md 6.1a). Slice 1 only names the rule that would have denied
//! a call; nothing here refuses or changes one.

use std::collections::HashSet;

use lodeline_proxy_api::policy::RoutePolicy;
use lodeline_proxy_api::Id;

/// One rule with exact-name sets. No pattern, no regular expression.
struct CompiledRule {
    rule_id: Id,
    tools: Option<HashSet<Box<str>>>,
    tools_except: Option<HashSet<Box<str>>>,
    principals: Option<HashSet<Box<str>>>,
}

impl CompiledRule {
    /// Present keys combine with AND; names compare byte for byte.
    fn matches(&self, tool: &str, principal: &str) -> bool {
        self.tools.as_ref().is_none_or(|t| t.contains(tool))
            && self.tools_except.as_ref().is_none_or(|t| !t.contains(tool))
            && self
                .principals
                .as_ref()
                .is_none_or(|p| p.contains(principal))
    }
}

/// The rules of one route, in config order.
pub struct CompiledPolicy {
    rules: Vec<CompiledRule>,
}

impl std::fmt::Debug for CompiledPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledPolicy")
            .field("rules", &self.rules.len())
            .finish()
    }
}

impl CompiledPolicy {
    /// The rules are already validated (unique ids, closed match); this only
    /// builds the sets.
    pub fn compile(policy: &RoutePolicy) -> CompiledPolicy {
        let set = |v: &Vec<String>| v.iter().map(|s| s.as_str().into()).collect();
        CompiledPolicy {
            rules: policy
                .rules
                .iter()
                .map(|r| CompiledRule {
                    rule_id: r.rule_id.clone(),
                    tools: r.r#match.tools.as_ref().map(set),
                    tools_except: r.r#match.tools_except.as_ref().map(set),
                    principals: r
                        .r#match
                        .principals
                        .as_ref()
                        .map(|p| p.iter().map(|s| s.as_str().into()).collect()),
                })
                .collect(),
        }
    }

    /// The `rule_id` of the first rule, in config order, that matches a
    /// `tools/call` of `tool` by `principal`. Hash lookups only: no I/O, no
    /// allocation.
    pub fn would_deny(&self, tool: &str, principal: &str) -> Option<&Id> {
        self.rules
            .iter()
            .find(|r| r.matches(tool, principal))
            .map(|r| &r.rule_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn policy(rules: Value) -> CompiledPolicy {
        let p: RoutePolicy = serde_json::from_value(json!({ "rules": rules })).unwrap();
        CompiledPolicy::compile(&p)
    }

    fn rule(id: &str, m: Value) -> Value {
        json!({"rule_id": id, "effect": "deny", "enforcement": "would_deny", "match": m})
    }

    fn hit<'a>(p: &'a CompiledPolicy, tool: &str, principal: &str) -> Option<&'a str> {
        p.would_deny(tool, principal).map(Id::as_str)
    }

    #[test]
    fn tools_match_the_listed_names_only() {
        let p = policy(json!([rule("r1", json!({"tools": ["delete", "drop"]}))]));
        assert_eq!(hit(&p, "delete", "pa"), Some("r1"));
        assert_eq!(hit(&p, "drop", "pb"), Some("r1"));
        assert_eq!(hit(&p, "read", "pa"), None);
    }

    #[test]
    fn tools_except_matches_every_name_outside_the_list() {
        let p = policy(json!([rule(
            "only-read",
            json!({"tools_except": ["read"]})
        )]));
        assert_eq!(hit(&p, "read", "pa"), None);
        assert_eq!(hit(&p, "write", "pa"), Some("only-read"));
        assert_eq!(hit(&p, "not-in-any-inventory", "pa"), Some("only-read"));
    }

    #[test]
    fn present_keys_combine_with_and() {
        let p = policy(json!([rule(
            "both",
            json!({"tools": ["a", "b"], "tools_except": ["b"], "principals": ["pa"]})
        )]));
        assert_eq!(hit(&p, "a", "pa"), Some("both"));
        assert_eq!(hit(&p, "b", "pa"), None, "tools_except excludes b");
        assert_eq!(hit(&p, "a", "pb"), None, "another principal");
    }

    #[test]
    fn principals_narrow_a_rule() {
        let p = policy(json!([rule(
            "agent-only",
            json!({"tools_except": ["read"], "principals": ["agent"]})
        )]));
        assert_eq!(hit(&p, "write", "agent"), Some("agent-only"));
        assert_eq!(hit(&p, "write", "human"), None);
    }

    #[test]
    fn any_rule_matches_and_the_first_in_config_order_is_named() {
        let p = policy(json!([
            rule("first", json!({"tools": ["x"]})),
            rule("second", json!({"tools_except": ["y"]})),
            rule("third", json!({"tools": ["z"]})),
        ]));
        assert_eq!(hit(&p, "x", "pa"), Some("first"));
        assert_eq!(hit(&p, "z", "pa"), Some("second"), "second precedes third");
        assert_eq!(hit(&p, "y", "pa"), None);
        let reversed = policy(json!([
            rule("second", json!({"tools_except": ["y"]})),
            rule("first", json!({"tools": ["x"]})),
        ]));
        assert_eq!(hit(&reversed, "x", "pa"), Some("second"));
    }

    #[test]
    fn names_compare_byte_for_byte() {
        let p = policy(json!([rule("r", json!({"tools": ["echo"]}))]));
        for near in [
            "Echo",
            "ECHO",
            "echo ",
            " echo",
            "echo\u{00a0}",
            "ech\u{006f}\u{0301}",
        ] {
            assert_eq!(hit(&p, near, "pa"), None, "{near:?}");
        }
        let spaced = policy(json!([rule("r", json!({"tools": ["echo "]}))]));
        assert_eq!(hit(&spaced, "echo ", "pa"), Some("r"));
        assert_eq!(hit(&spaced, "echo", "pa"), None);
    }

    /// The rule model written out naively, over plain vectors.
    fn reference<'a>(rules: &'a [Value], tool: &str, principal: &str) -> Option<&'a str> {
        let list = |m: &'a Value, k: &str| -> Option<Vec<&'a str>> {
            m.get(k).map(|v| {
                v.as_array()
                    .unwrap()
                    .iter()
                    .map(|s| s.as_str().unwrap())
                    .collect()
            })
        };
        rules.iter().find_map(|r| {
            let m = &r["match"];
            let ok = list(m, "tools").is_none_or(|t| t.contains(&tool))
                && list(m, "tools_except").is_none_or(|t| !t.contains(&tool))
                && list(m, "principals").is_none_or(|p| p.contains(&principal));
            ok.then(|| r["rule_id"].as_str().unwrap())
        })
    }

    #[test]
    fn random_rule_sets_agree_with_the_naive_reference() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let names = ["a", "b", "c", "d", "e", "A", "a "];
        let principals = ["p1", "p2", "p3"];
        for round in 0..300 {
            let mut rules = Vec::new();
            for i in 0..=next(6) {
                let pick = |next: &mut dyn FnMut(u64) -> u64| -> Vec<&str> {
                    let mut picked: Vec<&str> = Vec::new();
                    for _ in 0..=next(3) {
                        let name = names[next(names.len() as u64) as usize];
                        if !picked.contains(&name) {
                            picked.push(name);
                        }
                    }
                    picked
                };
                let mut m = serde_json::Map::new();
                match next(3) {
                    0 => drop(m.insert("tools".into(), json!(pick(&mut next)))),
                    1 => drop(m.insert("tools_except".into(), json!(pick(&mut next)))),
                    _ => {
                        m.insert("tools".into(), json!(pick(&mut next)));
                        m.insert("tools_except".into(), json!(pick(&mut next)));
                    }
                }
                if next(2) == 0 {
                    let mut ps: Vec<&str> = Vec::new();
                    for _ in 0..=next(2) {
                        let p = principals[next(3) as usize];
                        if !ps.contains(&p) {
                            ps.push(p);
                        }
                    }
                    m.insert("principals".into(), json!(ps));
                }
                rules.push(rule(&format!("r{i}"), Value::Object(m)));
            }
            let p = policy(Value::Array(rules.clone()));
            for t in names {
                for pr in principals {
                    assert_eq!(
                        hit(&p, t, pr),
                        reference(&rules, t, pr),
                        "round {round}, tool {t:?}, principal {pr}, rules {rules:?}"
                    );
                }
            }
        }
    }
}
