//! `lodeline-mcp --print-config [codex|claude]` — emit a ready-to-paste MCP client
//! config block that pins the **absolute** path of this binary
//! (`std::env::current_exe()`), so registration works even when the client
//! doesn't see the user's interactive-shell PATH (#72).
//!
//! The default registration is `lodeline-check`: this host's own posture, single
//! host, no server required. The fleet-wide `lodeline-fleet` view is for operators
//! (run beside lodeline-server / lodeline-manager) and is shown as a commented add-on,
//! never as the default an AI coding agent gets.

/// Supported clients (and their aliases) for `render_config`.
pub const CLIENTS: &str = "codex, claude, hermes, openclaw";

fn codex_block(exe: &str) -> String {
    format!(
        "# Codex: add to $CODEX_HOME/config.toml (default ~/.codex/config.toml)\n\
         # lodeline-check — THIS host's own Lodeline posture (single host, no server):\n\
         [mcp_servers.lodeline-check]\n\
         command = \"{exe}\"\n\
         \n\
         # Operators only — fleet-wide view via your lodeline-server's read API.\n\
         # Register this as a SECOND server beside lodeline-server / lodeline-manager;\n\
         # don't replace lodeline-check above.\n\
         # [mcp_servers.lodeline-fleet]\n\
         # command = \"{exe}\"\n\
         # env = {{ LODELINE_SERVER_BASE_URL = \"https://your-lodeline-server:PORT\", LODELINE_SERVER_READ_TOKEN = \"your-read-token\" }}\n"
    )
}

fn claude_block(exe: &str) -> String {
    format!(
        "// Claude Code / Claude Desktop — \"mcpServers\" entry\n\
         // lodeline-check — THIS host's own Lodeline posture (single host, no server):\n\
         {{\n  \"mcpServers\": {{\n    \"lodeline-check\": {{\n      \"command\": \"{exe}\"\n    }}\n  }}\n}}\n\
         // Operators only — fleet-wide view via your lodeline-server's read API. Add a\n\
         // SECOND entry \"lodeline-fleet\" with command \"{exe}\" and env\n\
         // LODELINE_SERVER_BASE_URL + LODELINE_SERVER_READ_TOKEN pointing at your\n\
         // lodeline-server; don't replace lodeline-check above.\n"
    )
}

// Hermes Agent (NousResearch) registers MCP servers in `config.yaml` under
// `mcp_servers:`; each becomes an auto-discovered `mcp-<server>` toolset. The
// `assess` tool then lets a Hermes task pre-flight a command/MCP server against
// this host's loaded Lodeline policy.
fn hermes_block(exe: &str) -> String {
    format!(
        "# Hermes Agent — add to your config.yaml\n\
         # lodeline-check — THIS host's own Lodeline posture (single host, no server):\n\
         mcp_servers:\n  \
           lodeline-check:\n    \
             command: \"{exe}\"\n\
         # Hermes auto-discovers this server's tools as the `mcp-lodeline-check`\n\
         # toolset (includes `assess`). Enable it for a platform, e.g.:\n\
         #   platform_toolsets:\n\
         #     cli: [hermes-cli, mcp-lodeline-check]\n\
         #\n\
         # Operators only — fleet-wide view: add a SECOND server `lodeline-fleet`\n\
         # with the same command plus env LODELINE_SERVER_BASE_URL +\n\
         # LODELINE_SERVER_READ_TOKEN; don't replace lodeline-check above.\n"
    )
}

// OpenClaw registers MCP servers in `~/.openclaw/openclaw.json` under
// `mcpServers` (same JSON convention as Claude). A SKILL.md drives WHEN to call
// the `assess` tool; a skill can alternatively shell out to `lodeline assess`.
fn openclaw_block(exe: &str) -> String {
    format!(
        "// OpenClaw — add to ~/.openclaw/openclaw.json\n\
         // lodeline-check — THIS host's own Lodeline posture (single host, no server):\n\
         {{\n  \"mcpServers\": {{\n    \"lodeline-check\": {{\n      \"command\": \"{exe}\"\n    }}\n  }}\n}}\n\
         // The `assess` tool lets a skill pre-flight a command/MCP server before\n\
         // acting. See examples/integrations/openclaw/SKILL.md for a ready-to-use\n\
         // skill (it can also call `lodeline assess` via the CLI — no MCP wiring).\n\
         //\n\
         // Operators only — fleet-wide view: add a SECOND entry \"lodeline-fleet\" with\n\
         // the same command and env LODELINE_SERVER_BASE_URL + LODELINE_SERVER_READ_TOKEN.\n"
    )
}

/// Render a config block for `client` (None = all clients) with `exe` as the
/// command path. Returns Err with a usage hint for an unknown client.
pub fn render_config(exe: &str, client: Option<&str>) -> Result<String, String> {
    match client {
        None => Ok(format!(
            "{}\n{}\n{}\n{}",
            codex_block(exe),
            claude_block(exe),
            hermes_block(exe),
            openclaw_block(exe)
        )),
        Some("codex") => Ok(codex_block(exe)),
        Some("claude") | Some("claude-code") | Some("claude-desktop") => Ok(claude_block(exe)),
        Some("hermes") | Some("hermes-agent") => Ok(hermes_block(exe)),
        Some("openclaw") => Ok(openclaw_block(exe)),
        Some(_) => Err(format!(
            "unknown client (the name is not echoed, it may hold a token); supported: {CLIENTS} (or omit for all)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codex_defaults_to_single_host_check_with_absolute_exe() {
        let out = render_config("/opt/lodeline/lodeline-mcp", Some("codex")).unwrap();
        // lodeline-check is the active (uncommented) default; no server env on it.
        assert!(out.contains("[mcp_servers.lodeline-check]"));
        assert!(out.contains("command = \"/opt/lodeline/lodeline-mcp\""));
        // Fleet is present only as a commented operator add-on.
        assert!(out.contains("# [mcp_servers.lodeline-fleet]"));
        assert!(out.contains("LODELINE_SERVER_BASE_URL"));
    }

    #[test]
    fn codex_header_names_codex_home_and_its_default() {
        let out = render_config("/x/lodeline-mcp", Some("codex")).unwrap();
        let header = out.lines().next().unwrap();
        assert!(header.contains("$CODEX_HOME/config.toml"), "{header}");
        assert!(header.contains("~/.codex/config.toml"), "{header}");
    }

    #[test]
    fn claude_aliases_render_check_json_with_exe() {
        for c in ["claude", "claude-code", "claude-desktop"] {
            let out = render_config("/abs/lodeline-mcp", Some(c)).unwrap();
            assert!(out.contains("\"mcpServers\""), "{c}");
            assert!(out.contains("\"lodeline-check\""), "{c}");
            assert!(out.contains("\"command\": \"/abs/lodeline-mcp\""), "{c}");
        }
    }

    #[test]
    fn no_client_renders_all() {
        let out = render_config("/x/lodeline-mcp", None).unwrap();
        assert!(out.contains("[mcp_servers.lodeline-check]")); // codex (TOML)
        assert!(out.contains("\"mcpServers\"")); // claude / openclaw (JSON)
        assert!(out.contains("mcp_servers:")); // hermes (YAML)
        assert!(out.contains("~/.openclaw/openclaw.json")); // openclaw
    }

    #[test]
    fn hermes_renders_yaml_mcp_servers_with_exe() {
        for c in ["hermes", "hermes-agent"] {
            let out = render_config("/abs/lodeline-mcp", Some(c)).unwrap();
            assert!(out.contains("mcp_servers:"), "{c}");
            assert!(out.contains("lodeline-check:"), "{c}");
            assert!(out.contains("command: \"/abs/lodeline-mcp\""), "{c}");
            // The auto-generated toolset name is documented.
            assert!(out.contains("mcp-lodeline-check"), "{c}");
        }
    }

    #[test]
    fn openclaw_renders_mcpservers_json_with_exe_and_skill_pointer() {
        let out = render_config("/abs/lodeline-mcp", Some("openclaw")).unwrap();
        assert!(out.contains("~/.openclaw/openclaw.json"));
        assert!(out.contains("\"mcpServers\""));
        assert!(out.contains("\"lodeline-check\""));
        assert!(out.contains("\"command\": \"/abs/lodeline-mcp\""));
        // Points at the CLI/SKILL.md path too.
        assert!(out.contains("lodeline assess") || out.contains("SKILL.md"));
    }

    #[test]
    fn unknown_client_is_error_with_hint() {
        let err = render_config("/x/lodeline-mcp", Some("nano")).unwrap_err();
        assert!(err.contains("unknown client"));
        assert!(!err.contains("nano"));
        assert!(err.contains("codex"));
        assert!(err.contains("hermes"));
        assert!(err.contains("openclaw"));
    }
}
