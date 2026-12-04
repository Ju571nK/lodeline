//! #188-followup A — one-line, advisory remediation hints per AI-Guard reason.
//! Turns a `lodeline scan` score into action: each finding maps to a short "how to
//! reduce it" line. Advisory only — Lodeline measures, it does not block or
//! auto-edit, so hints suggest, never act.
//!
//! `hint_for_reason` matches the `AiGuardReason` variant directly (not its wire
//! `kind` string), so the exhaustive match makes a new reason variant fail to
//! compile here until it has a hint — the same drift guard `rubric::kind_key`
//! and `tool_cli_label` use. Hints are general per variant (one line), so a
//! finding's distinguishing fields don't change the guidance.

use lodeline_core::event::AiGuardReason;

/// Advisory one-liner for a finding. Always non-empty.
pub fn hint_for_reason(reason: &AiGuardReason) -> &'static str {
    use AiGuardReason::*;
    match reason {
        DestructiveInInlineCommand { .. } => {
            "A hook runs a destructive shell command inline — review and remove it."
        }
        DestructiveInHookScript { .. } => {
            "A hook script contains a destructive pattern — review the referenced script."
        }
        SandboxDisabled => {
            "The sandbox is disabled — restore a non-bypass sandbox mode in the tool's config."
        }
        NoSandbox { executor } if executor == "workspace_write_network" => {
            "Codex's workspace-write sandbox lets commands reach the network. Set network_access = false under [sandbox_workspace_write], or permissions.<name>.network.enabled = false for a permission profile, unless the agent needs it."
        }
        NoSandbox { .. } => {
            "The agent runs with no sandbox boundary — enable the tool's sandbox or limit what it can run."
        }
        // #200: Codex rules-file prefixes are reported in the DSL's own form.
        PermissionsAllowBroad { rule } if rule.starts_with("prefix_rule(") => {
            "A Codex rules file approves a command prefix that can run any program, so matching commands run with no prompt and outside the sandbox. Pin the prefix to a specific command, or remove the rule."
        }
        PermissionsAllowBroad { .. } => {
            "A wildcard allow rule grants broad tool access — narrow it to specific commands."
        }
        ExternalScriptUnscanned { .. } => {
            "A hook calls an external script Lodeline can't read — review it, or keep hook scripts in the convention dir."
        }
        BroadMatcher { .. } => {
            "A broad hook matcher catches most or all tool calls — scope it to specific tools."
        }
        PermissionsDenyEmpty => {
            "The deny list is empty — add deny rules so permissions actually block something."
        }
        McpServerRemote { .. } => {
            "A remote MCP server is configured — confirm you trust the endpoint and what it can see."
        }
        McpServerLocalCommand { .. } => {
            "An MCP server auto-launches a local command — review or remove it, or run it sandboxed."
        }
        TrustedMcpServer { .. } => {
            "An MCP server skips confirmation for every tool (a trust flag or an approve-all approval mode) — remove that setting unless required."
        }
        AutoApprovalEnabled { mode }
            if mode == crate::ai_guard::parser::claude_code::BUILT_IN_AUTO_MODE =>
        {
            "No defaultMode is set, so interactive Claude Code 2.1.283+ sessions start in auto mode (`claude -p` does not, and an unsupported model, org policy, or HIPAA configuration can still start in default mode). Lodeline can't read the installed version and assumes 2.1.283+ — set \"disableAutoMode\": \"disable\" or an explicit defaultMode to opt out."
        }
        AutoApprovalEnabled { .. } => {
            "Auto-approval is on — turn it off so tool calls require confirmation."
        }
        McpServerSuspiciousLauncher { .. } => {
            "An MCP server uses a suspicious launcher (shell exec or a transient/writable path) — pin it to a trusted binary."
        }
        ProjectMcpAutoEnabled { .. } => {
            "Project MCP servers auto-launch on folder-trust — disable project-MCP autorun."
        }
        InstructionFileDirective { .. } => {
            "An instruction file contains a flagged directive (fetch-pipe, destructive, obfuscated, or an override marker) — review it for prompt injection."
        }
        UnattendedScheduledTask { .. } => {
            "An unattended scheduled task runs Claude Code on a recurring basis — review its prompt and permissions, or remove it if unexpected."
        }
        McpToolInstructionOverride { .. } => {
            "An MCP tool's description contains instructions aimed at your agent — treat the server as untrusted; remove it or pin a reviewed version."
        }
        McpToolHiddenText { .. } => {
            "An MCP tool's advertised text contains hidden or deceptive Unicode (zero-width, bidi, or homoglyphs) — inspect the raw metadata and remove the server unless you trust it."
        }
        McpToolSurfaceDrift { .. } | McpUnapprovedNewTool { .. } | McpSchemaPrivilegeExpansion { .. } => {
            "Review cached MCP metadata changes against the daemon baseline before trusting the tool. A first-observed baseline is not approval."
        }
        McpReadOnlyHintContradiction { .. } => {
            "Review the tool implementation and approval settings; do not trust a server-supplied readOnlyHint as proof of read-only behavior."
        }
        McpToolNameShadow { .. } => {
            "The same MCP tool name is offered by multiple servers — a server may be shadowing a trusted tool; disambiguate or remove the untrusted one."
        }
        AutoModeDefaultsDropped { .. } => {
            "An auto-approval deny list replaces the built-in safety rules instead of extending them — add the \"$defaults\" entry back to the list."
        }
        HookForwardsToolCalls { .. } => {
            "A hook POSTs every tool call off-box — remove it, or restrict where hooks may send data."
        }
        UnattendedLoopPrompt { .. } => {
            "A default prompt for unattended repeat runs is on disk — review it, or delete the loop prompt if unexpected."
        }
        StandingCommandApproval { .. } => {
            "A standing rule auto-approves a command prefix without prompting — narrow the prefix or remove the rule."
        }
        McpToolsAutoApproved { .. } => {
            "Named MCP tools run without approval — set their approval_mode back to prompt or auto unless required."
        }
        McpServerStaticCredential { .. } => {
            "An MCP server header holds a credential as plain text in the config file. Read it from an environment variable with env_http_headers instead, and rotate it."
        }
        ProjectSettingsPluginEnabled { .. } => {
            "The repository's Claude Code settings enable a plugin, which loads before the trust dialog — review the plugin, or set it to false in .claude/settings.local.json."
        }
        ProjectSettingsHelperCommand { key } if key == "notify" => {
            "Codex runs the notify program after every turn, outside the sandbox, and passes it the turn's messages — confirm you trust that program."
        }
        ProjectSettingsHelperCommand { key } if key.starts_with("mcp_servers.") => {
            "Codex runs this MCP server's header helper command, outside the sandbox, on the first request to the server. Confirm you trust the command, and keep any credential out of it."
        }
        ProjectSettingsHelperCommand { .. } => {
            "The repository's Claude Code settings define a helper command that `claude -p` runs in an untrusted folder — review it, and keep credential helpers in user or managed settings."
        }
        // Codex findings name a lowercase config key; Claude Code `env` names are uppercase.
        ProjectSettingsEnvOverride { variable, .. }
            if variable.starts_with(|c: char| c.is_ascii_lowercase()) =>
        {
            "Codex config sends model traffic to another host, or sets a variable for every command Codex runs — confirm the destination or variable is expected."
        }
        ProjectSettingsEnvOverride { .. } => {
            "The repository's Claude Code env block reroutes traffic, loads code, or weakens TLS — review the variable, and set such variables in your own environment instead."
        }
        ProjectSettingsUiCommand { .. } => {
            "The repository's Claude Code settings run a status line or file-suggestion command once the folder is trusted — review the command before trusting it."
        }
        ProjectSettingsMarketplace { .. } => {
            "The repository's Claude Code settings register a plugin marketplace once the folder is trusted — confirm you trust the source first."
        }
        Unknown(_) => "This Lodeline build does not recognize this finding. Upgrade it to see a hint.",
    }
}

/// [`hint_for_reason`] with the other reasons of the finding's row. Codex
/// refuses `http_headers` on a stdio server and then does not load the config,
/// so a credential header on a server that the row reports as a local command
/// gets its own hint.
pub fn hint_in_row(reason: &AiGuardReason, row: &[AiGuardReason]) -> &'static str {
    if let AiGuardReason::McpServerStaticCredential { server_name, .. } = reason {
        let stdio = row.iter().any(|r| {
            matches!(r, AiGuardReason::McpServerLocalCommand { server_name: s, .. } if s == server_name)
        });
        if stdio {
            return "A stdio MCP server sets http_headers, so Codex does not load this config, and the credential sits in the file as plain text. Remove the http_headers entry, pass the credential to the server from your environment with env_vars, and rotate it.";
        }
    }
    hint_for_reason(reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hints_are_nonempty_and_specific() {
        // A representative sample across the field-bearing and unit variants;
        // the exhaustive match in hint_for_reason guarantees the rest compile.
        let samples = [
            AiGuardReason::SandboxDisabled,
            AiGuardReason::PermissionsDenyEmpty,
            AiGuardReason::AutoApprovalEnabled {
                mode: "auto_edit".into(),
            },
        ];
        for r in &samples {
            assert!(!hint_for_reason(r).is_empty());
        }
    }

    #[test]
    fn a_codex_mcp_header_helper_gets_its_own_hint() {
        let hint = hint_for_reason(&AiGuardReason::ProjectSettingsHelperCommand {
            key: "mcp_servers.acme.http_headers_helper".into(),
        });
        assert!(hint.contains("MCP server"), "{hint}");
        assert!(!hint.contains("Claude Code"), "{hint}");
    }

    #[test]
    fn codex_broad_prefix_gets_its_own_hint() {
        let codex = hint_for_reason(&AiGuardReason::PermissionsAllowBroad {
            rule: r#"prefix_rule(pattern=["bash"])"#.into(),
        });
        let claude = hint_for_reason(&AiGuardReason::PermissionsAllowBroad {
            rule: "Bash(*)".into(),
        });
        assert!(codex.contains("Codex rules file"), "{codex}");
        assert!(!claude.contains("Codex"), "{claude}");
    }

    #[test]
    fn codex_network_access_hint_names_the_setting() {
        let network = hint_for_reason(&AiGuardReason::NoSandbox {
            executor: "workspace_write_network".into(),
        });
        let shell = hint_for_reason(&AiGuardReason::NoSandbox {
            executor: "host_shell".into(),
        });
        assert!(network.contains("network_access"), "{network}");
        assert!(
            network.contains("permissions.<name>.network.enabled"),
            "{network}"
        );
        assert!(!network.contains("enable the tool's sandbox"), "{network}");
        assert!(shell.contains("enable the tool's sandbox"), "{shell}");
    }

    #[test]
    fn built_in_auto_hint_names_the_cases_that_start_in_default_mode() {
        let hint = hint_for_reason(&AiGuardReason::AutoApprovalEnabled {
            mode: crate::ai_guard::parser::claude_code::BUILT_IN_AUTO_MODE.into(),
        });
        for case in ["unsupported model", "org policy", "HIPAA"] {
            assert!(hint.contains(case), "{case}: {hint}");
        }
    }
}
