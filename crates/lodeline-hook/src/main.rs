mod adapters;
mod decide;
mod emit;
mod install;
mod install_antigravity;
mod install_grok;
mod legacy;
mod redact;
mod verify;

use adapters::HookOutput;
use lodeline_core::hook_proto::*;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};

const INSTALL_AGENT_DEFAULT: &str = "claude-code";

const MAX_STDIN: usize = 1024 * 1024;

fn run_hook(agent: &str, capture: CaptureLevel) -> ! {
    // Spec §7: a panic on the hot path must never print to stderr and must
    // still exit 0 so the agent's tool call is never blocked.
    std::panic::set_hook(Box::new(|_| std::process::exit(0)));
    emit::arm_watchdog(Duration::from_millis(200), || std::process::exit(0));
    let adapter = match adapters::for_agent(agent) {
        Some(a) => a,
        None => std::process::exit(0),
    };

    let mut buf = Vec::new();
    let _ = std::io::stdin()
        .take(MAX_STDIN as u64 + 1)
        .read_to_end(&mut buf);
    let oversized = buf.len() > MAX_STDIN;
    let payload: serde_json::Value =
        serde_json::from_slice(&buf).unwrap_or(serde_json::Value::Null);

    let mut inv = match adapter.normalize(&payload, capture) {
        Ok(i) => i,
        Err(status) => minimal_unparsed(adapter.agent(), capture, status),
    };
    if oversized {
        inv.capture_status = CaptureStatus::Oversized;
    }

    let env = HookEnvelope {
        protocol_version: HOOK_PROTOCOL_VERSION,
        msg_type: HookMsgType::HookInvocation,
        request_id: uuid::Uuid::now_v7(),
        sent_at_unix_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
        payload: inv,
    };
    if let Ok(line) = serde_json::to_string(&env) {
        let _ = emit::send_envelope(&hook_socket_path(), &line, Duration::from_millis(150));
    }
    std::process::exit(0);
}

fn minimal_unparsed(
    agent: lodeline_core::event::AiTool,
    level: CaptureLevel,
    status: CaptureStatus,
) -> HookInvocation {
    HookInvocation {
        agent,
        agent_session_id: None,
        tool_use_id: None,
        action: HookAction::Other {
            label: "unparsed".into(),
            detail_hash: String::new(),
            detail_preview: None,
        },
        capture_level: level,
        capture_status: status,
        cwd: None,
    }
}

/// Resolve the agent's hook socket. In the root-daemon deployment the agent
/// (root) binds the SYSTEM socket `/var/run/lodeline/hook.sock`, but a hook spawned
/// by the agent runs as the *developer's* user — resolving by the hook's own uid
/// would point at a per-user runtime path the daemon never binds (verified on
/// Rocky 9). So: prefer the system socket when it exists (root-daemon), else fall
/// back to the per-user path (non-root/local agent on the same uid).
/// `LODELINE_HOOK_SOCKET` overrides both.
#[cfg(unix)]
fn hook_socket_path() -> PathBuf {
    if let Ok(p) = std::env::var("LODELINE_HOOK_SOCKET") {
        return PathBuf::from(p);
    }
    let system = PathBuf::from("/var/run/lodeline/hook.sock");
    if system.exists() {
        return system;
    }
    let uid = unsafe { libc::geteuid() };
    let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
    let tmp = std::env::var("TMPDIR").ok();
    lodeline_core::control_proto::resolve_control_socket(uid == 0, xdg, tmp, uid)
        .with_file_name("hook.sock")
}

/// Windows: the agent's hook named pipe. The path string is the pipe name;
/// `emit::send_envelope` opens it as a file. `LODELINE_HOOK_SOCKET` overrides it.
#[cfg(not(unix))]
fn hook_socket_path() -> PathBuf {
    std::env::var("LODELINE_HOOK_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(lodeline_core::control_proto::DEFAULT_HOOK_PIPE))
}

/// Resolve the decide socket for the enforce path. Mirrors `hook_socket_path`
/// but targets `hook-decide.sock` (the Stage 2 synchronous channel).
/// `LODELINE_HOOK_DECIDE_SOCKET` overrides everything.
#[cfg(unix)]
fn hook_decide_socket_path() -> PathBuf {
    if let Ok(p) = std::env::var("LODELINE_HOOK_DECIDE_SOCKET") {
        return PathBuf::from(p);
    }
    let system = PathBuf::from("/var/run/lodeline/hook-decide.sock");
    if system.exists() {
        return system;
    }
    let uid = unsafe { libc::geteuid() };
    let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
    let tmp = std::env::var("TMPDIR").ok();
    lodeline_core::control_proto::resolve_control_socket(uid == 0, xdg, tmp, uid)
        .with_file_name("hook-decide.sock")
}

#[cfg(not(unix))]
fn hook_decide_socket_path() -> PathBuf {
    // #162 — Windows: the daemon serves the decide IPC on a named pipe. The path
    // string is the pipe name; `decide::request_verdict` opens it as a file.
    std::env::var("LODELINE_HOOK_DECIDE_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"\\.\pipe\lodeline-hook-decide"))
}

#[derive(Parser)]
#[command(
    name = "lodeline-hook",
    version,
    about = "Runtime observer at the AI agent tool boundary"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Claude Code PreToolUse entrypoint: observe (emit, exit 0), or --enforce (deny-decision path).
    #[command(name = "claude-code")]
    ClaudeCode {
        #[arg(long, value_enum, default_value_t = CaptureArg::Redacted)]
        capture: CaptureArg,
        /// Stage 2: run the synchronous deny-decision path instead of observe.
        #[arg(long)]
        enforce: bool,
        /// Behavior on no verdict, a panic or a watchdog exit. Default open (fail-open).
        #[arg(long, value_enum, default_value_t = OnFailureArg::Open)]
        on_failure: OnFailureArg,
    },

    /// Codex CLI PreToolUse entrypoint: observe (emit, exit 0), or --enforce (deny-decision path).
    Codex {
        #[arg(long, value_enum, default_value_t = CaptureArg::Redacted)]
        capture: CaptureArg,
        /// Stage 2: run the synchronous deny-decision path instead of observe.
        #[arg(long)]
        enforce: bool,
        /// Behavior on no verdict, a panic or a watchdog exit. Default open (fail-open).
        #[arg(long, value_enum, default_value_t = OnFailureArg::Open)]
        on_failure: OnFailureArg,
    },

    /// Cursor before{Shell,MCP}Execution entrypoint: observe (emit, exit 0), or --enforce (deny-decision path).
    Cursor {
        #[arg(long, value_enum, default_value_t = CaptureArg::Redacted)]
        capture: CaptureArg,
        /// Stage 2: run the synchronous deny-decision path instead of observe.
        #[arg(long)]
        enforce: bool,
        /// Behavior on no verdict, a panic or a watchdog exit. Default open (fail-open).
        #[arg(long, value_enum, default_value_t = OnFailureArg::Open)]
        on_failure: OnFailureArg,
    },

    /// Antigravity PreToolUse entrypoint: observe (emit, exit 0), or --enforce
    /// (deny-decision path). #208 — enforce became reachable once #202 measured
    /// agy 1.1.7 firing the hook and honouring an explicit deny.
    Antigravity {
        #[arg(long, value_enum, default_value_t = CaptureArg::Redacted)]
        capture: CaptureArg,
        /// Stage 2: run the synchronous deny-decision path instead of observe.
        #[arg(long)]
        enforce: bool,
        /// Behavior on no verdict, a panic or a watchdog exit. Default open (fail-open).
        #[arg(long, value_enum, default_value_t = OnFailureArg::Open)]
        on_failure: OnFailureArg,
    },

    /// Grok Build PreToolUse entrypoint: observe (emit, exit 0), or --enforce (deny-decision path).
    Grok {
        #[arg(long, value_enum, default_value_t = CaptureArg::Redacted)]
        capture: CaptureArg,
        /// Stage 2: run the synchronous deny-decision path instead of observe.
        #[arg(long)]
        enforce: bool,
        /// Behavior on no verdict, a panic or a watchdog exit. Default open (fail-open).
        #[arg(long, value_enum, default_value_t = OnFailureArg::Open)]
        on_failure: OnFailureArg,
    },

    /// Print (or write) the lodeline-hook registration for an agent.
    ///
    /// claude-code | codex | cursor | antigravity merge into a settings JSON
    /// file (antigravity's is ~/.gemini/config/hooks.json, shared with agy's own
    /// `/hooks` TUI, so the merge is additive); grok writes a dedicated
    /// ~/.grok/hooks/lodeline-hook.json file. `--force` selects antigravity's
    /// legacy `agy plugin install` bundle instead, which is a different and
    /// unverified mechanism.
    Install {
        /// Agent to register with: claude-code | codex | cursor | antigravity | grok.
        #[arg(long, default_value = INSTALL_AGENT_DEFAULT)]
        agent: String,
        /// Apply the change to the settings file (default: print only).
        #[arg(long)]
        write: bool,
        /// Capture level for the registered hook command.
        #[arg(long, value_enum, default_value_t = CaptureArg::Redacted)]
        capture: CaptureArg,
        /// Register the Stage 2 enforce (deny-decision) hook instead of observe.
        #[arg(long)]
        enforce: bool,
        /// Fail mode baked into the enforce command. Default open.
        #[arg(long, value_enum, default_value_t = OnFailureArg::Open)]
        on_failure: OnFailureArg,
        /// Force the Antigravity command-hook install even though it does not
        /// fire on current agy (see #112). No effect for other agents.
        #[arg(long)]
        force: bool,
    },

    /// Remove the lodeline-hook registration from an agent's settings.
    Uninstall {
        /// Agent to deregister from.
        #[arg(long, default_value = INSTALL_AGENT_DEFAULT)]
        agent: String,
        /// Apply the change to the settings file (default: print what would be removed).
        #[arg(long)]
        write: bool,
    },

    /// tamper-evidence: compare the live hook registration against the install baseline.
    Verify {
        /// Agent whose registration to verify (slice 1: claude-code).
        #[arg(long, default_value = INSTALL_AGENT_DEFAULT)]
        agent: String,
    },
}

#[derive(Copy, Clone, ValueEnum)]
enum CaptureArg {
    Redacted,
    Raw,
    HashOnly,
}

impl From<CaptureArg> for CaptureLevel {
    fn from(a: CaptureArg) -> Self {
        match a {
            CaptureArg::Redacted => CaptureLevel::Redacted,
            CaptureArg::Raw => CaptureLevel::Raw,
            CaptureArg::HashOnly => CaptureLevel::HashOnly,
        }
    }
}

/// Behavior when no verdict is obtainable from the decide daemon.
#[derive(Copy, Clone, ValueEnum)]
enum OnFailureArg {
    Open,
    Closed,
}

/// Maximum elapsed time waiting for a verdict before falling back to on_failure.
const DECISION_DEADLINE: Duration = Duration::from_millis(250);

/// What an enforce run does when no verdict decides it. Chosen once, before
/// any risky work, so the panic hook, the watchdog and the no-verdict path
/// cannot drift apart.
enum Failure {
    /// The default. A crash stays silent, and no verdict is a deliberate allow.
    Open,
    /// The operator opted in. Every failure path gives this deny.
    Closed(HookOutput),
}

impl Failure {
    fn choose(adapter: &dyn adapters::HookAdapter, on_failure: OnFailureArg) -> Self {
        match on_failure {
            OnFailureArg::Open => Failure::Open,
            OnFailureArg::Closed => Failure::Closed(
                adapter.deny_output("fail_closed", "decision unavailable; on_failure=closed"),
            ),
        }
    }

    fn on_crash(&self) -> &HookOutput {
        static SILENT: HookOutput = HookOutput {
            stdout: None,
            exit_code: 0,
        };
        match self {
            Failure::Open => &SILENT,
            Failure::Closed(deny) => deny,
        }
    }
}

/// End a run that has no adapter, so no deny format is known. Open mode stays
/// silent. Closed mode exits 2, the block that Claude Code, Codex, Cursor and
/// Grok document, with the reason on stderr because Codex 0.164 reports an
/// exit 2 without one as a hook failure. Antigravity documents no exit code and #202 measured a
/// non-zero exit as allow on 1.1.7. Only one thread exists here, and nothing
/// else in this run writes to stderr, so no one holds its lock.
fn exit_without_adapter(on_failure: OnFailureArg) -> ! {
    if matches!(on_failure, OnFailureArg::Open) {
        std::process::exit(0);
    }
    let _ = std::io::stderr().write_all(b"Blocked by Lodeline: no adapter; on_failure=closed\n");
    std::process::exit(2);
}

/// Per-agent enforce entrypoint. Panic-safe; never hangs past the watchdog.
/// On Deny → emit the agent's deny output; on a deliberate Allow → emit the
/// agent's allow output (empty for agents where silence==allow).
/// No verdict (daemon down / timeout / malformed), a panic or a watchdog exit →
/// apply `Failure`. With `--on-failure closed` all three give the agent's deny
/// output. With the default open mode a panic or watchdog exit leaves empty
/// stdout and exit 0, and no verdict is a deliberate allow.
fn run_enforce(agent: &str, capture: CaptureLevel, on_failure: OnFailureArg) -> ! {
    std::panic::set_hook(Box::new(move |_| exit_without_adapter(on_failure)));
    emit::test_seam("before_adapter");
    let Some(adapter) = adapters::for_agent(agent) else {
        exit_without_adapter(on_failure);
    };

    let exit: &'static emit::Exit = Box::leak(Box::new(emit::Exit::new()));
    let failure: &'static Failure = Box::leak(Box::new(Failure::choose(&*adapter, on_failure)));
    std::panic::set_hook(Box::new(move |_| exit.finish(failure.on_crash())));
    // > decision deadline, < agent UX budget
    emit::arm_watchdog(Duration::from_millis(800), move || {
        exit.finish(failure.on_crash())
    });

    let mut buf = Vec::new();
    let _ = std::io::stdin()
        .take(MAX_STDIN as u64 + 1)
        .read_to_end(&mut buf);
    let oversized = buf.len() > MAX_STDIN;
    let payload: serde_json::Value =
        serde_json::from_slice(&buf).unwrap_or(serde_json::Value::Null);
    let mut inv = match adapter.normalize(&payload, capture) {
        Ok(i) => i,
        Err(status) => minimal_unparsed(adapter.agent(), capture, status),
    };
    if oversized {
        inv.capture_status = CaptureStatus::Oversized;
    }

    emit::test_seam("panic");
    emit::test_seam("hold_stdout");

    let req = HookDecisionRequest {
        protocol_version: HOOK_PROTOCOL_VERSION,
        request_id: uuid::Uuid::now_v7(),
        sent_at_unix_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
        invocation: inv,
        deadline_ms: DECISION_DEADLINE.as_millis() as u32,
    };

    match decide::request_verdict(&hook_decide_socket_path(), &req, DECISION_DEADLINE) {
        Some(v) => match (v.decision, v.enforcement_mode) {
            // Only block when the daemon explicitly says Deny AND is in Enforce mode.
            // A Deny down-shifted to Observe (spec §4) must not block the tool call.
            (Decision::Deny { rule_id, reason }, EnforcementMode::Enforce) => {
                exit.finish(&adapter.deny_output(&rule_id, &reason))
            }
            // Allow, or a Deny down-shifted to Observe → do not block.
            _ => emit_allow(&*adapter, exit),
        },
        None => match failure {
            Failure::Open => emit_allow(&*adapter, exit),
            Failure::Closed(deny) => exit.finish(deny),
        },
    }
}

/// Emit the adapter's explicit allow output (if any) and exit 0. Used on every
/// DELIBERATE-allow branch so that, in open mode, the only empty-stdout exit
/// from an agent that needs an explicit allow is a panic or watchdog failure.
fn emit_allow(adapter: &dyn adapters::HookAdapter, exit: &emit::Exit) -> ! {
    exit.finish(&HookOutput {
        stdout: adapter.allow_output(),
        exit_code: 0,
    })
}

fn main() {
    let cli = lodeline_cli_guard::parse::<Cli>();
    match cli.cmd {
        Cmd::ClaudeCode {
            capture,
            enforce,
            on_failure,
        } => {
            if enforce {
                run_enforce("claude-code", capture.into(), on_failure)
            } else {
                run_hook("claude-code", capture.into())
            }
        }
        Cmd::Codex {
            capture,
            enforce,
            on_failure,
        } => {
            if enforce {
                run_enforce("codex", capture.into(), on_failure)
            } else {
                run_hook("codex", capture.into())
            }
        }
        Cmd::Cursor {
            capture,
            enforce,
            on_failure,
        } => {
            if enforce {
                run_enforce("cursor", capture.into(), on_failure)
            } else {
                run_hook("cursor", capture.into())
            }
        }
        Cmd::Antigravity {
            capture,
            enforce,
            on_failure,
        } => {
            if enforce {
                run_enforce("antigravity", capture.into(), on_failure)
            } else {
                run_hook("antigravity", capture.into())
            }
        }
        Cmd::Grok {
            capture,
            enforce,
            on_failure,
        } => {
            if enforce {
                run_enforce("grok", capture.into(), on_failure)
            } else {
                run_hook("grok", capture.into())
            }
        }
        Cmd::Install {
            agent,
            write,
            capture,
            enforce,
            on_failure,
            force,
        } => cmd_install(&agent, write, capture, enforce, on_failure, force),
        Cmd::Uninstall { agent, write } => cmd_uninstall(&agent, write),
        Cmd::Verify { agent } => std::process::exit(cmd_verify(&agent)),
    }
}

/// This binary's path as written into a hook command. `dunce` stops
/// `canonicalize` from returning a `\\?\` verbatim path on Windows.
fn exe_path() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| dunce::canonicalize(p).ok())
        .map(|p| install::hook_exe(&p.to_string_lossy(), cfg!(windows)))
        .unwrap_or_else(|| "lodeline-hook".to_string())
}

fn cmd_install(
    agent: &str,
    write: bool,
    capture: CaptureArg,
    enforce: bool,
    on_failure: OnFailureArg,
    force: bool,
) {
    let capture_str = match capture {
        CaptureArg::Redacted => "redacted",
        CaptureArg::Raw => "raw",
        CaptureArg::HashOnly => "hash-only",
    };
    let on_failure_str = match on_failure {
        OnFailureArg::Open => "open",
        OnFailureArg::Closed => "closed",
    };
    let exe = exe_path();
    if cfg!(windows) && exe.starts_with('"') {
        eprintln!(
            "warning: the path to lodeline-hook contains a space, so the hook command quotes it. \
             PowerShell cannot run a quoted command, and Codex runs hooks in PowerShell on \
             Windows, as does Claude Code without Git Bash. There the hook does nothing. Move \
             lodeline-hook.exe to a folder whose path has no spaces and run install again."
        );
    }

    // #208 — Antigravity now installs through the ordinary settings-merge path
    // (`~/.gemini/config/hooks.json`), which is the mechanism #202 verified on
    // hardware. `--force` still selects the legacy `agy plugin install` bundle:
    // that is a DIFFERENT mechanism which has not been re-probed, so it stays
    // opt-in rather than becoming the default or being deleted outright.
    if agent == "antigravity" && force {
        // The legacy bundle registers an observe-only command
        // (`install_antigravity::command_string`). Honouring `--enforce` here
        // would hand back a hook that never denies while reporting success.
        if enforce {
            eprintln!(
                "error: --force selects the legacy Antigravity plugin bundle, which registers \
                 an observe-only hook and cannot enforce. Drop --force to install the \
                 verified enforce hook in ~/.gemini/config/hooks.json."
            );
            std::process::exit(2);
        }
        return cmd_install_antigravity(&exe, write, capture_str);
    }

    // Grok is not a settings-merge agent: it writes a dedicated
    // ~/.grok/hooks/lodeline-hook.json file. Route before settings_path.
    if agent == "grok" {
        return cmd_install_grok(&exe, write, capture_str, enforce, on_failure_str);
    }

    if !write {
        if enforce {
            print!(
                "{}",
                install::render_block_enforce(&exe, agent, capture_str, on_failure_str)
            );
        } else {
            print!("{}", install::render_block(&exe, agent, capture_str));
        }
        if agent == "codex" {
            warn_if_codex_hooks_off(|w| eprintln!("warning: {w}"));
        }
        return;
    }

    // Enforce-mode --write is supported for the NestedPreToolUse agents
    // (claude-code, codex, antigravity), for cursor
    // (beforeShellExecution/beforeMCPExecution), and for grok (native
    // ~/.grok/hooks). Guard any other agent so we never write a misleading
    // settings file. #208 added antigravity, whose deny path #202 measured
    // working on agy 1.1.7. (grok routes to cmd_install_grok above.)
    if enforce
        && !matches!(
            agent,
            "claude-code" | "codex" | "grok" | "cursor" | "antigravity"
        )
    {
        eprintln!(
            "error: enforce-mode install is only supported for claude-code/codex/grok/cursor/antigravity (agent '{agent}' not registered)"
        );
        std::process::exit(1);
    }

    // Resolve the settings path for this agent.
    let sp = match install::settings_path(agent) {
        Some(p) => p,
        None => {
            eprintln!("error: unsupported agent '{agent}'");
            std::process::exit(1);
        }
    };

    // Read existing settings or start from an empty object.
    //
    // A file we cannot parse is NOT treated as empty. Registration rewrites the
    // whole document, so starting from `{}` would silently delete whatever the
    // file held — and for antigravity that file is shared with agy's own
    // `/hooks` TUI (#208), so the loss would be the user's other hooks. Refuse
    // and say which file, so a typo is fixed rather than erased.
    let mut root: serde_json::Value = if sp.exists() {
        let raw = match std::fs::read(&sp) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("error reading {}: {e}", sp.display());
                std::process::exit(1);
            }
        };
        if raw.iter().all(|b| b.is_ascii_whitespace()) {
            serde_json::json!({})
        } else {
            match serde_json::from_slice(&raw) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!(
                        "error: {} is not valid JSON ({e}); refusing to overwrite it. \
                         Fix or move the file, then re-run.",
                        sp.display()
                    );
                    std::process::exit(1);
                }
            }
        }
    } else {
        serde_json::json!({})
    };

    // #208 — refuse rather than coerce a conflicting shape. `merge_*` would
    // replace a non-array `PreToolUse` (or a non-object `hooks`) outright, which
    // for antigravity's shared file means deleting the user's own hooks.
    if let Some(conflict) = install::conflicting_shape(&root, agent) {
        eprintln!(
            "error: {} has an unexpected shape — {conflict}. Registering would \
             overwrite it, so nothing was written. Fix or move the file, then re-run.",
            sp.display()
        );
        std::process::exit(1);
    }

    let changed = if enforce {
        install::merge_into_enforce(&mut root, &exe, agent, capture_str, on_failure_str)
    } else {
        install::merge_into(&mut root, &exe, agent, capture_str)
    };

    // Write back atomically: write to a temp file beside the target, then rename.
    let pretty = serde_json::to_string_pretty(&root).unwrap_or_default();
    if let Some(parent) = sp.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            eprintln!("error creating {}: {e}", parent.display());
            std::process::exit(1);
        }
    }

    // Atomic write: temp file + rename.
    let tmp_path = sp.with_extension("json.lodeline-tmp");
    if let Err(e) = std::fs::write(&tmp_path, pretty.as_bytes()) {
        eprintln!("error writing temp file {}: {e}", tmp_path.display());
        std::process::exit(1);
    }
    if let Err(e) = std::fs::rename(&tmp_path, &sp) {
        eprintln!("error renaming to {}: {e}", sp.display());
        let _ = std::fs::remove_file(&tmp_path);
        std::process::exit(1);
    }

    // Write baseline / update discovery index. For agents whose `verify`
    // path is implemented. Cursor gained format-aware verify in #120 (per-agent
    // baseline file hook-registration-cursor.json), so the #119 D6 exclusion
    // is removed. #208 added antigravity, which now uses this same path.
    // (grok never reaches here; it returns to its own install fn above.)
    if matches!(agent, "claude-code" | "codex" | "cursor" | "antigravity") {
        if let Err(e) = install::write_baseline(
            agent,
            &sp,
            &exe,
            agent,
            capture_str,
            "*",
            enforce,
            on_failure_str,
        ) {
            eprintln!("warning: could not write baseline: {e}");
        }
    }

    if changed {
        eprintln!("lodeline-hook: installed for {agent} in {}", sp.display());
    } else {
        eprintln!("lodeline-hook: already installed for {agent} (no change)");
    }
    if agent == "codex" {
        eprintln!("lodeline-hook: {}", install::CODEX_TRUST_NOTE);
        warn_if_codex_hooks_off(|w| eprintln!("warning: {w}"));
    }
}

/// A registered hook still never runs when Codex's `[features] hooks` is off,
/// so say so. Measure, don't block: this never changes the exit code.
fn warn_if_codex_hooks_off(report: impl FnOnce(&str)) {
    let Some(codex_home) =
        install::settings_path("codex").and_then(|p| Some(p.parent()?.to_owned()))
    else {
        return;
    };
    let feature =
        lodeline_core::codex::HooksFeature::read(&lodeline_core::codex::system_dir(), &codex_home);
    if let Some(w) = feature.warning() {
        report(&w);
    }
}

fn cmd_uninstall(agent: &str, write: bool) {
    let exe = exe_path();

    // #208 — remove the plugin bundle too, so an operator who installed the
    // legacy way before this change is still cleaned up. The settings-file
    // entry is then removed by the shared path below.
    if agent == "antigravity" {
        cmd_uninstall_antigravity(write);
    }

    if agent == "grok" {
        return cmd_uninstall_grok(write);
    }

    let sp = match install::settings_path(agent) {
        Some(p) => p,
        None => {
            eprintln!("error: unsupported agent '{agent}'");
            std::process::exit(1);
        }
    };

    if !sp.exists() {
        eprintln!(
            "lodeline-hook: settings file not found at {} — nothing to remove",
            sp.display()
        );
        return;
    }

    let raw = match std::fs::read(&sp) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error reading {}: {e}", sp.display());
            std::process::exit(1);
        }
    };
    // Same reasoning as install: an unparsable file must not be reported as
    // "nothing to remove", which reads as "already clean" when in fact we could
    // not look.
    let mut root: serde_json::Value = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!(
                "error: {} is not valid JSON ({e}); cannot tell what is registered there.",
                sp.display()
            );
            std::process::exit(1);
        }
    };

    let count = install::count_lodeline_entries(&root, &exe, agent);
    if count == 0 {
        eprintln!(
            "lodeline-hook: no entries found for {} in {}",
            exe,
            sp.display()
        );
        return;
    }

    if !write {
        eprintln!(
            "lodeline-hook: would remove {count} entry/entries for {exe} from {} (pass --write to apply)",
            sp.display()
        );
        return;
    }

    install::remove_from(&mut root, &exe, agent);

    let pretty = serde_json::to_string_pretty(&root).unwrap_or_default();
    let tmp_path = sp.with_extension("json.lodeline-tmp");
    if let Err(e) = std::fs::write(&tmp_path, pretty.as_bytes()) {
        eprintln!("error writing temp file {}: {e}", tmp_path.display());
        std::process::exit(1);
    }
    if let Err(e) = std::fs::rename(&tmp_path, &sp) {
        eprintln!("error renaming to {}: {e}", sp.display());
        let _ = std::fs::remove_file(&tmp_path);
        std::process::exit(1);
    }

    eprintln!(
        "lodeline-hook: removed {count} entry/entries for {agent} from {}",
        sp.display()
    );
}

/// Grok install: write ~/.grok/hooks/lodeline-hook.json (Grok's always-trusted
/// native hook dir). Without `--write`, print the JSON + target path.
fn cmd_install_grok(exe: &str, write: bool, capture: &str, enforce: bool, on_failure: &str) {
    let v = install_grok::hook_json(exe, capture, enforce, on_failure);
    let Some(path) = install_grok::hook_file() else {
        eprintln!("cannot resolve home dir");
        std::process::exit(1);
    };
    if !write {
        println!(
            "// Write this to {}:\n{}",
            path.display(),
            serde_json::to_string_pretty(&v).unwrap()
        );
        return;
    }
    match install_grok::write_file_at(&path, &v) {
        Ok(()) => {
            println!("installed grok hook → {}", path.display());
            retire_old_grok_file(&path);
        }
        Err(e) => {
            eprintln!("write failed: {e}");
            std::process::exit(1);
        }
    }
}

/// Grok uninstall: remove ~/.grok/hooks/lodeline-hook.json.
/// Without `--write`, print what would be removed.
fn cmd_uninstall_grok(write: bool) {
    let Some(path) = install_grok::hook_file() else {
        eprintln!("cannot resolve home dir");
        std::process::exit(1);
    };
    if !write {
        println!("// Would remove {}", path.display());
        return;
    }
    match install_grok::remove_file_at(&path) {
        Ok(()) => {
            println!("removed {}", path.display());
            retire_old_grok_file(&path);
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}

fn retire_old_grok_file(new_path: &std::path::Path) {
    let old = new_path.with_file_name("sigil-hook.json");
    match legacy::retire_grok_file(&old) {
        Ok(true) => println!("removed old hook from {}", old.display()),
        Ok(false) => {}
        Err(e) => eprintln!("warning: could not update {}: {e}", old.display()),
    }
}

/// Antigravity install: materialize the plugin bundle, then register it with
/// `agy plugin install`. Without `--write`, print the bundle + command preview.
fn cmd_install_antigravity(exe: &str, write: bool, capture: &str) {
    // Reached only under `--force`. This is the legacy `agy plugin install`
    // bundle, a different mechanism from the verified `~/.gemini/config/hooks.json`
    // registration and one that agy 1.0.7-1.0.8 did not fire (#112). It has not
    // been re-probed since, so say so rather than implying protection.
    eprintln!(
        "lodeline-hook: --force set; installing the legacy Antigravity plugin bundle. \
         This mechanism did not fire on agy 1.0.7-1.0.8 (#112) and has not been \
         re-verified; the supported path is `install --agent antigravity` without --force."
    );
    if !write {
        print!("{}", install_antigravity::render_block(exe, capture));
        return;
    }

    let dir = install_antigravity::staging_dir();
    if let Err(e) = install_antigravity::write_bundle(&dir, exe, capture) {
        eprintln!(
            "error writing Antigravity plugin bundle to {}: {e}",
            dir.display()
        );
        std::process::exit(1);
    }

    match install_antigravity::run_install(&dir) {
        Ok(out) if out.status.success() => {
            eprintln!(
                "lodeline-hook: installed Antigravity plugin via agy (bundle: {})",
                dir.display()
            );
        }
        Ok(out) => {
            // `agy` ran but rejected the install — surface its diagnostics and
            // the manual command so the user can finish registration.
            eprintln!(
                "lodeline-hook: wrote bundle to {} but `agy plugin install` failed:\n{}",
                dir.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
            eprintln!("run manually: agy plugin install {}", dir.display());
            std::process::exit(1);
        }
        Err(e) => {
            // `agy` not found / not runnable: the bundle is written, so the user
            // can register it once `agy` is installed. Not an error exit.
            eprintln!(
                "lodeline-hook: wrote Antigravity plugin bundle to {} (could not run agy: {e})",
                dir.display()
            );
            eprintln!("register it with: agy plugin install {}", dir.display());
        }
    }
}

/// Antigravity uninstall: deregister via `agy plugin uninstall` and remove the
/// staged bundle. Without `--write`, print what would happen.
fn cmd_uninstall_antigravity(write: bool) {
    let dir = install_antigravity::staging_dir();
    if !write {
        eprintln!(
            "lodeline-hook: would run `agy plugin uninstall {}` and remove {} (pass --write to apply)",
            install_antigravity::PLUGIN_NAME,
            dir.display()
        );
        return;
    }

    match install_antigravity::run_uninstall() {
        Ok(out) if out.status.success() => {
            eprintln!("lodeline-hook: removed Antigravity plugin via agy");
        }
        Ok(out) => {
            eprintln!(
                "lodeline-hook: `agy plugin uninstall` returned non-zero:\n{}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Err(e) => {
            eprintln!(
                "lodeline-hook: could not run agy ({e}); remove manually: agy plugin uninstall {}",
                install_antigravity::PLUGIN_NAME
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn drift_exit_code(kind: DriftKind) -> i32 {
    use lodeline_core::hook_proto::DriftKind::*;
    match kind {
        BaselineAbsent => 3,
        EntryMissing | CommandDrift | MatcherDrift | FailModeDrift => 2,
    }
}

/// The agents `verify` reads a baseline for. `install::agent_format` must accept the
/// same names (held by `verify_accepts_exactly_the_agents_install_writes`).
// TODO(#120 follow-on): consolidate with install::agent_format when grok gains verify support.
fn verify_aitool(agent: &str) -> Option<lodeline_core::event::AiTool> {
    use lodeline_core::event::AiTool;
    match agent {
        "claude-code" => Some(AiTool::ClaudeCode),
        "codex" => Some(AiTool::Codex),
        "cursor" => Some(AiTool::Cursor),
        "antigravity" => Some(AiTool::Antigravity),
        _ => None,
    }
}

fn cmd_verify(agent: &str) -> i32 {
    // #208 added antigravity, which now writes a baseline like the others; verify
    // must accept every agent install writes one for, or the baseline is
    // unreadable by the command meant to read it.
    let Some(aitool) = verify_aitool(agent) else {
        eprintln!("lodeline-hook verify: unsupported --agent '{agent}' (expected: claude-code, codex, cursor, antigravity)");
        return 1; // usage error, distinct from drift (2) / baseline_absent (3) / clean (0)
    };

    if agent == "codex" {
        warn_if_codex_hooks_off(|w| println!("[WARN]  {w}"));
    }
    let Some(report) = verify::check(agent) else {
        println!("[OK]    hook registration matches baseline");
        return 0;
    };

    match report.kind {
        DriftKind::BaselineAbsent => println!(
            "[DRIFT] baseline not found at {} (baseline_absent)",
            report.settings_path
        ),
        DriftKind::EntryMissing => println!(
            "[DRIFT] no lodeline hook entry in {} (entry_missing)",
            report.settings_path
        ),
        DriftKind::CommandDrift if report.duplicate_entries => println!(
            "[DRIFT] more than one lodeline hook entry in {}. Run install --write to keep one (command_drift)",
            report.settings_path
        ),
        DriftKind::CommandDrift => println!(
            "[DRIFT] hook command changed in {} — binary repoint / flag flip (command_drift)",
            report.settings_path
        ),
        DriftKind::MatcherDrift => println!(
            "[DRIFT] matcher changed: {:?} -> {:?} (matcher_drift)",
            report.expected_matcher.as_deref().unwrap_or("?"),
            report.observed_matcher.as_deref().unwrap_or("?"),
        ),
        DriftKind::FailModeDrift => println!(
            "[DRIFT] fail-mode changed in {}: failClosed {:?} -> {:?} (fail_mode_drift)",
            report.settings_path, report.expected_fail_closed, report.observed_fail_closed
        ),
    }

    // Best-effort emit over hook.sock (agent-down -> still printed + exits).
    let env = HookDriftEnvelope {
        protocol_version: HOOK_PROTOCOL_VERSION,
        msg_type: HookMsgType::DriftReport,
        request_id: uuid::Uuid::now_v7(),
        sent_at_unix_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
        payload: HookConfigDriftReport {
            agent: aitool,
            drift_kind: report.kind,
            settings_path: report.settings_path.clone(),
            expected_command_hash: report.expected_command_hash.clone(),
            observed_command_hash: report.observed_command_hash.clone(),
            expected_matcher: report.expected_matcher.clone(),
            observed_matcher: report.observed_matcher.clone(),
        },
    };
    if let Ok(line) = serde_json::to_string(&env) {
        let _ = emit::send_envelope(&hook_socket_path(), &line, Duration::from_millis(150));
    }
    drift_exit_code(report.kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drift_exit_codes() {
        use lodeline_core::hook_proto::DriftKind::*;
        assert_eq!(drift_exit_code(BaselineAbsent), 3);
        assert_eq!(drift_exit_code(EntryMissing), 2);
        assert_eq!(drift_exit_code(CommandDrift), 2);
        assert_eq!(drift_exit_code(MatcherDrift), 2);
        assert_eq!(drift_exit_code(FailModeDrift), 2);
    }

    #[test]
    fn verify_accepts_exactly_the_agents_install_writes() {
        for agent in [
            "claude-code",
            "codex",
            "cursor",
            "antigravity",
            "grok",
            "gemini",
            "continue",
            "nonsense",
        ] {
            assert_eq!(
                verify_aitool(agent).is_some(),
                install::agent_format(agent).is_some(),
                "verify and install disagree on `{agent}`"
            );
        }
    }
}
