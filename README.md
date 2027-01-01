# Lodeline

**A config scanner for AI coding agents.** Claude Code, Codex, and Cursor can run
whatever their config allows. Lodeline scores what that is, in one command,
before something does.

> Formerly Sigil. Upgrading an existing install? See the
> [migration guide](docs/migrate-from-sigil.md).

![License](https://img.shields.io/badge/license-Apache%202.0-blue)
![macOS](https://img.shields.io/badge/macOS-supported-success)
![Linux](https://img.shields.io/badge/Linux-supported-success)
![Windows](https://img.shields.io/badge/Windows-supported-success)
![Rust](https://img.shields.io/badge/Rust-1.88-orange)
![Status](https://img.shields.io/badge/status-alpha-yellow)

A coding agent doesn't ask before it runs a hook, launches an MCP server, or
skips its sandbox. Those decisions live in config files you never open. Lodeline
reads them and tells you how exposed you are.

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/Ju571nK/lodeline/main/install.sh | sh
lodeline scan
```

```
Lodeline scan — CRITICAL (7.5)
2 tools assessed · 5 findings

TOOL         SCOPE               SCORE  BUCKET    TOP FINDINGS
claude-code  user-global           7.5  critical  no_sandbox, broad_matcher (+1 more)
cursor       application:cursor    2.5  medium    mcp_server_local_command, no_sandbox

6 tools not configured: antigravity, claude-desktop, codex, continue-dev, gemini, grok

How to reduce
  no_sandbox                     The agent runs with no sandbox boundary — enable the tool's sandbox or limit what it can run.
  broad_matcher                  A broad hook matcher catches most or all tool calls — scope it to specific tools.
  destructive_in_inline_command  A hook runs a destructive shell command inline — review and remove it.
  mcp_server_local_command       An MCP server auto-launches a local command — review or remove it, or run it sandboxed.

Run `lodeline scan --json` for full detail.
```

`lodeline scan` exits 0 by default. Add `--fail-on high` (or `low`, `medium`, `critical`) to exit 3
when any assessed tool is at or above that bucket, for a CI step. It exits 4 when a config could
not be read and no tool reached the bucket, because posture is unknown. A clean config reads `low`,
so `--fail-on low` trips on any config.

> Your EDR sees the command that ran. Lodeline sees the permission that let it run.

Runs on your machine · no account · nothing leaves the box · macOS / Linux / Windows · Rust · Apache-2.0

[**Try the 60-second tour →**](https://lodeline.dev/)

---

## What it catches

The misconfigurations that turn a helpful agent into a foothold:

- **No sandbox** — the agent runs with full reach into your host. `no_sandbox`
- **Wildcard hooks**: a `.*` `PreToolUse` matcher that runs a hook on every tool call, or a hook that runs a destructive inline command. `broad_matcher` · `destructive_in_inline_command`
- **Local-command MCP servers** — an MCP server set to auto-launch a shell or binary, whether it comes from an `mcp.json` file or from Claude Code's `~/.claude.json`. `mcp_server_local_command`
- **Project settings that run commands.** A repo's `.claude/settings.json` that enables plugins, sets a helper command, redirects traffic through `env`, or registers a marketplace. `project_settings_plugin_enabled` · `project_settings_helper_command` · `project_settings_env_override` · `project_settings_ui_command` · `project_settings_marketplace`
- **Empty deny lists** — permissions that look configured but block nothing. `permissions_deny_empty`
- **Prompt-injection in instruction files** — directives planted to steer the agent off-task.

Across the agents you actually run: **Claude Code, Codex, Cursor, Gemini CLI, Grok Build, Antigravity, Continue.dev, Claude Desktop.**

[Claude Code coverage](docs/claude-code-coverage.md) lists each security-relevant Claude Code setting as assessed, reported or not read. [Codex coverage](docs/codex-coverage.md) does the same for Codex.

The daemon re-scores a config when a watched file changes, so a clean repo at
`0 / low` moves up as soon as a risky hook lands. Whether it reaches `critical`
(7 or more) depends on what else the config holds. The default policy watches the
Claude Code, Codex, Continue.dev and Claude Desktop files and Cursor's application
storage, plus the project files of repos it knows. Other files, such as the
user-level Gemini, Grok Build and Antigravity configs and Cursor's hook files,
are read when the daemon starts and at its assessment every 24 hours, unless your
policy adds a target for them.

---

## Why your linter and EDR miss this

- A **linter / SAST** reads *your* source. It says nothing about what your agent is *allowed* to do.
- An **EDR** flags the process *after* it launches. By then the permission that allowed it already existed.
- **Lodeline** reads that permission surface (sandbox, hooks, MCP, instruction files, and for Claude Code its skills, subagents and managed settings) and scores it *before* anything runs.

It measures. It doesn't block by default. Blocking exists, but it is opt-in, so your agent keeps working.

---

## Running agents on several machines?

If you've got Claude Code and Codex grinding away unattended on a rack of Mac
minis, each box has its own posture and you can't eyeball them all. The same scan
rolls up across machines, so one view tells you which host is riskiest and why —
optionally shipped to your SIEM and a fleet dashboard.

That's the **fleet** side: a client agent on every machine, hash-anchored events
over mTLS to a central server, signed policy that each host pulls from the server, read-only MCP for
operators. You can enroll a host from one file that the web console makes, and an
enrolled host on Linux or macOS can renew its own client certificate before it
expires. It's there when you need it and invisible when you don't.

→ [Fleet setup](docs/install-server.md) · [lodeline-manager dashboard](apps/manager/README.md) · [architecture](#how-it-works)

---

## Install

The default `personal` profile installs `lodeline`, `lodeline-mcp`, and `lodeline-hook`, with no server:

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/Ju571nK/lodeline/main/install.sh | sh
```

The `fleet` profile adds `lodeline-sender`, `lodeline-server`, and `lodeline-sign`:

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/Ju571nK/lodeline/main/install.sh | LODELINE_PROFILE=fleet sh
```

Linux `.deb`/`.rpm`, Windows `.zip` and the `lodeline-manager` web console archives are on the [releases page](https://github.com/Ju571nK/lodeline/releases/latest).
Every release ships a `SHA256SUMS` (the installer verifies it) and a build-provenance attestation.
Full guide: [docs/install-personal.md](docs/install-personal.md).

---

## Ask your agent about its own risk

`lodeline-mcp` exposes the score over plain MCP, so an AI client can read its own
posture and explain it:

- `lodeline-check`: this host only (the default a coding agent registers): `my_risk`, `my_guard_detail`, `my_findings`, and `assess`, which previews a proposed command or MCP server definition against local policy without running it
- `lodeline-fleet` — read-only fleet view for operators (GET only)

No vendor plugin, no write path by construction.

---

## How it works

A small Rust agent watches the config and posture files on each machine, hashes
them, and emits JSONL posture events. Locally that's all you need. For a fleet,
`lodeline-sender` ships those events over mTLS to `lodeline-server`, which stores them
as per-host JSONL files your SIEM can ingest and serves a read-only API to the
optional `lodeline-manager` dashboard ([`apps/manager`](apps/manager/README.md)).
The sender also polls the server for signed policy and hands it to the agent.

The workspace has 15 crates with clear roles (`lodeline-agent`, `lodeline-sender`,
`lodeline-server`, `lodeline-mcp`, `lodeline-hook`, `lodeline-signer`, `lodeline-core`,
and others). `lodeline-core` is `forbid(unsafe_code)`. Built on rustls, ed25519,
blake3, notify, and axum.

---

## Status

Lodeline is **alpha**, built and maintained by one person. It **measures posture and
does not block** by default. [`SECURITY.md`](SECURITY.md) is honest that there's
no SLA. The Linux runtime is a working foundation with rough edges (watch limits,
coverage signaling) still on the [roadmap](ROADMAP.md). Use it to *see* your
exposure today; don't treat it as a managed enterprise control yet.

Apache-2.0 · issues and discussions welcome · [landing](https://lodeline.dev/)
