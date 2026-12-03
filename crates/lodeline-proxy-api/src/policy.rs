//! Route policy DTOs: would-deny rules (control-plane.md section 6.1a).
//!
//! Slice 1 only records that a call would have been denied; nothing here
//! refuses or changes a call. A route without rules has no `policy` key, so the
//! wire format and hash of every existing config stay the same.

use std::collections::HashSet;

use crate::error::ValidationError;
use crate::helpers::check_len;
use crate::scalar::Id;
use crate::Validate;

/// Rule maximum per route. A proposal in control-plane.md 6.1a, not yet confirmed.
pub const MAX_POLICY_RULES_PER_ROUTE: usize = 64;

/// Entries in one `tools` or `tools_except` list.
pub const MAX_POLICY_TOOLS_PER_LIST: usize = 1024;

/// Bytes in one tool name, in a rule and in a call.
pub const MAX_TOOL_NAME_BYTES: usize = 256;

/// The only effect in slice 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleEffect {
    Deny,
}

/// The only enforcement in slice 1: record, never refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleEnforcement {
    WouldDeny,
}

/// The only method a rule can match in slice 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum PolicyMethod {
    #[serde(rename = "tools/call")]
    ToolsCall,
}

wire_struct! {
    /// What a rule matches. Present keys combine with AND.
    pub struct PolicyMatch {
        /// When present exactly `["tools/call"]`; omitted means `tools/call`.
        #[serde(default, deserialize_with = "crate::helpers::present", skip_serializing_if = "Option::is_none")]
        pub methods: Option<Vec<PolicyMethod>>,
        /// Exact tool names; matches a name in the list.
        #[serde(default, deserialize_with = "crate::helpers::present", skip_serializing_if = "Option::is_none")]
        pub tools: Option<Vec<String>>,
        /// Exact tool names; matches any name not in the list.
        #[serde(default, deserialize_with = "crate::helpers::present", skip_serializing_if = "Option::is_none")]
        pub tools_except: Option<Vec<String>>,
        /// `principal_id` values of this config that the route allows.
        #[serde(default, deserialize_with = "crate::helpers::present", skip_serializing_if = "Option::is_none")]
        pub principals: Option<Vec<Id>>,
    }
}

impl Validate for PolicyMatch {
    fn validate(&self) -> Result<(), ValidationError> {
        if let Some(m) = &self.methods {
            if m.len() != 1 {
                return Err(ValidationError::new("match methods must be [tools/call]"));
            }
        }
        if self.tools.is_none() && self.tools_except.is_none() {
            return Err(ValidationError::new("match needs tools or tools_except"));
        }
        let non_empty = |present: bool, len: usize, what: &str| {
            if present && len == 0 {
                return Err(ValidationError::new(format!(
                    "match {what} must not be empty"
                )));
            }
            Ok(())
        };
        non_empty(
            self.tools.is_some(),
            self.tools.as_ref().map_or(0, Vec::len),
            "tools",
        )?;
        non_empty(
            self.tools_except.is_some(),
            self.tools_except.as_ref().map_or(0, Vec::len),
            "tools_except",
        )?;
        non_empty(
            self.principals.is_some(),
            self.principals.as_ref().map_or(0, Vec::len),
            "principals",
        )
    }
}

wire_struct! {
    /// One would-deny rule.
    pub struct PolicyRule {
        /// Operator-chosen, unique within its route. Visible to every viewer
        /// with `proxy.read`, so it must not carry a secret.
        pub rule_id: Id,
        pub effect: RuleEffect,
        pub enforcement: RuleEnforcement,
        pub r#match: PolicyMatch,
    }
}

no_rules!(PolicyRule);

wire_struct! {
    /// The `policy` of a route. An empty `rules` list is invalid: remove the key.
    pub struct RoutePolicy {
        pub rules: Vec<PolicyRule>,
    }
}

impl Validate for RoutePolicy {
    fn validate(&self) -> Result<(), ValidationError> {
        check_len(
            "policy rules",
            self.rules.len(),
            1,
            MAX_POLICY_RULES_PER_ROUTE,
        )?;
        let mut ids = HashSet::new();
        for rule in &self.rules {
            rule.r#match.validate()?;
            if !ids.insert(rule.rule_id.as_str()) {
                return Err(ValidationError::new(
                    "rule_id must be unique within a route",
                ));
            }
        }
        Ok(())
    }
}

impl RoutePolicy {
    /// Every `principals` entry must be a principal the route allows.
    pub(crate) fn check_principals(&self, allowed: &HashSet<&str>) -> Result<(), ValidationError> {
        let named = self
            .rules
            .iter()
            .filter_map(|r| r.r#match.principals.as_ref())
            .flatten();
        for p in named {
            if !allowed.contains(p.as_str()) {
                return Err(ValidationError::new(
                    "policy principals must be principals this route allows",
                ));
            }
        }
        Ok(())
    }
}
