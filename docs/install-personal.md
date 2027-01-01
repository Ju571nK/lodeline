# Personal Install — Local Self-Assessment with Lodeline

The **personal profile** installs everything you need to monitor your own machine's AI agent posture and enforce local deny rules, with no server required.

---

## What you get

| Component | Role |
|-----------|------|
| `lodeline` (agent daemon) | Watches AI agent config files, scores risk, evaluates rules |
| `lodeline-mcp` (local mode) | Exposes `my_risk`, `my_guard_detail`, `my_findings` and `assess` MCP tools to an AI client |
| `lodeline-hook` | PreToolUse hook — observe tool calls and optionally enforce deny rules |
| `lodeline-rules-basic` (built-in) | Built-in parsers that assess AI-tool config files and produce risk scores / posture, active with no config needed. **No built-in `hook_deny_rules`**: enforcement (lodeline-hook blocking) requires you to supply `hook_deny_rules`, in a `policy.yaml` or a `rule-packs.yaml`. |

Rule evaluation is **daemon-centric**: all rules run inside the `lodeline` daemon. Local-mode `lodeline-mcp` and `lodeline-hook` are clients of the daemon: they ask it for posture and verdicts, so they need it running. They reach it over Unix sockets on macOS and Linux. On Windows, `lodeline-hook` reaches it over named pipes.

---

## Install

### Script (macOS / Linux)

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/Ju571nK/lodeline/main/install.sh | sh
```

`personal` is the default profile, so no environment variable is required. You can be explicit:

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/Ju571nK/lodeline/main/install.sh | LODELINE_PROFILE=personal sh
```

### Linux package (.rpm / .deb)

The `lodeline` package bundles `lodeline-mcp` and `lodeline-hook` — installing it gives you the full personal set:

On RHEL, Rocky, or Fedora, use this command. `lodeline-[0-9]…` selects only the agent package. The fleet packages (`lodeline-sender`, `lodeline-server`, `lodeline-signer`) have a letter after `lodeline-`, so the glob excludes them. The glob also pins the architecture, so a second downloaded architecture isn't pulled in.

```sh
sudo dnf install ./lodeline-[0-9]*.$(uname -m).rpm
```

On Debian or Ubuntu, use this command. The agent `.deb` is `lodeline_<ver>…` (underscore), which already excludes the `lodeline-…` fleet packages. The glob pins the architecture in the same way.

```sh
sudo apt install ./lodeline_*_$(dpkg --print-architecture).deb
```

These globs select only the agent package even if you downloaded the whole
release into one directory. For the packaged install you do **not** need to
create the config directory by hand — see below.

### Create the config directory

The rule-pack watcher monitors the config directory; it must exist before or at install time.

For a user-session install:

```sh
mkdir -p ~/.config/lodeline
```

For a packaged install the directory is `/etc/lodeline` (created by the package).

### Agent permission prompts (optional, opt-in)

If you drive lodeline from inside an AI coding agent (Claude Code), the agent
improvises `lodeline` commands with varying flags, so each distinct command string
is a fresh approval and "don't ask again" never sticks — a first-run prompt
storm. The **personal** `install.sh` / `install.ps1` therefore *offers* (opt-in,
only when a terminal is present) to add a read-only allowlist to
`~/.claude/settings.json`:

```json
{ "permissions": {
    "allow": ["Bash(lodeline:*)"],
    "deny": ["Bash(lodeline run:*)", "Bash(lodeline-hook:*)"]
} }
```

The broad `Bash(lodeline:*)` allow stops the storm; the explicit **deny** keeps the
privileged `lodeline run` (daemon) and `lodeline-hook` (enforce) from being silently
granted to the agent — Claude Code evaluates deny before allow. Decline and the
installer just prints the snippet; it never edits silently, and the fleet profile
never offers it. (A posture tool editing agent config must be opt-in, read-only,
and transparent.)

---

## Run the daemon

**Packaged install (systemd):**

```sh
sudo systemctl enable --now lodeline
```

**User session (no systemd):**

```sh
lodeline run
```

A different `HOME` moves only the home whose AI agent config is assessed. The built-in `~` watch paths still cover every user's home on the host. To watch and assess one home, start the agent with `lodeline run --pin-user-home <dir>`. See [Run as root or as your user](install-macos-agent.md#run-as-root-full-coverage-or-as-your-user-own-posture).

The daemon must be running for local-mode `lodeline-mcp` and `lodeline-hook` to get posture and verdicts. Without it a hook allows the call unless you installed it with `--on-failure closed`, and local-mode `lodeline-mcp` cannot read posture. On macOS and Linux they connect over Unix sockets. On Windows, `lodeline-hook` connects over named pipes.

The daemon normally records a write to a watched file only when the bytes change. A write with the same bytes, and a mode or owner change that leaves the bytes alone, adds no event. A removal, an incomplete reading, a recheck that disagrees with the first hash, or a file with no stored baseline still produces an event. `~/.claude.json` changes often where Claude Code runs, so it still produces events at that pace.

---

## Local rule packs via git

The agent has a dedicated watcher on `rule-packs.yaml` in the config directory. Editing or replacing that file hot-reloads the local rule packs without restarting the daemon or touching a server.

**Initial setup:**

```sh
git clone <your-rules-repo> ~/lodeline-rules
cp ~/lodeline-rules/rule-packs.yaml ~/.config/lodeline/rule-packs.yaml
```

The agent detects the new file and loads the packs immediately.

**Updating:**

```sh
git -C ~/lodeline-rules pull
cp ~/lodeline-rules/rule-packs.yaml ~/.config/lodeline/rule-packs.yaml
```

For larger packs, prefer an atomic rename so the agent never sees a partially-written file:

```sh
cp ~/lodeline-rules/rule-packs.yaml ~/.config/lodeline/.rule-packs.yaml.tmp && \
  mv ~/.config/lodeline/.rule-packs.yaml.tmp ~/.config/lodeline/rule-packs.yaml
```

**Prefer plain `cp` over symlinks.** The watcher monitors the config directory; replacing the file in place is reliably detected. An in-place edit of a symlink target in another directory may not be picked up.

**Fault tolerance:** If you save a corrupt `rule-packs.yaml`, the agent retains the last known-good bundle (your active packs stay loaded). A momentarily empty read — the zero-byte window a non-atomic `cp` opens mid-write — is likewise retained, so a write race never drops your active packs. After such a read the agent checks again every 5 seconds and loads the file once it is valid, with no `lodeline reload`. That can load a valid file that is still being saved. Only an actual removal (`rm`) clears the bundle layer; to deliberately empty it without removing the file, write a valid empty document (it parses to a bundle with no packs). If the config directory itself is deleted and re-created while the agent runs, the watcher re-arms and resumes hot-reloading.

For the packaged install, the config directory is `/etc/lodeline`:

To copy the file in one step:

```sh
cp ~/lodeline-rules/rule-packs.yaml /etc/lodeline/rule-packs.yaml
```

For larger packs, replace the file atomically (recommended):

```sh
cp ~/lodeline-rules/rule-packs.yaml /etc/lodeline/.rule-packs.yaml.tmp && \
  mv /etc/lodeline/.rule-packs.yaml.tmp /etc/lodeline/rule-packs.yaml
```

On a root agent, a signed bundle from a fleet server lands in
`/var/lib/lodeline/applied/rule-packs.yaml` and replaces this file's content while it
exists. `lodeline show paths` prints the file in force. Delete the applied file to go
back to this one. The signed version stays on record, so only a higher version lands.

---

## Using it

### Check posture

```sh
lodeline show risk
```

Queries the running daemon and prints the current AI Guard risk assessment for each tool the agent assesses. The agent assesses a fixed set of tools whether or not they are installed, and a tool with no config reads as low, so a low score does not mean the tool is present. A tool whose assessment has `config_found` set to `false` prints as `low (no config found)`, and the JSON output carries the field. `false` means no watched config file was found, and `lodeline show events` prints it for each assessment (see [AI Guard assessments at start](runbook/siem-rules.md#ai-guard-assessments-at-start)). The `--pretty` table ends with a `TOP_REASONS` column that names the first two reason kinds, and the JSON output lists every kind in `reason_kinds`. Add `--tool claude-code` (or `codex`, etc.) to filter to one tool.

### MCP client integration

`lodeline-mcp` in local mode (auto-detected when no server URL is configured) registers as **`lodeline-check`** and exposes four tools to an AI client such as Claude Desktop or Claude Code:

- `my_risk`: per-tool risk band and score, `config_found` when the agent knows it, and `reason_kinds`, the distinct reason kinds behind `reasons_count`
- `my_guard_detail` — rubric breakdown and reasons
- `my_findings` — full finding list
- `assess`: previews a proposed shell command or MCP server definition against this host's loaded policy and returns a verdict. It does not run the command. Local mode needs Linux or macOS.

Point your MCP client at `lodeline-mcp` with no server URL to use local mode. See [`crates/lodeline-mcp/README.md`](../crates/lodeline-mcp/README.md) for registration details.

### Hook enforcement (PreToolUse)

`lodeline-hook --enforce` asks the daemon to allow or deny a tool call against the `hook_deny_rules` in the loaded rule packs. Register it as a `PreToolUse` hook in your agent's settings.

Example for Claude Code (`.claude/settings.json`):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Monitor",
        "hooks": [
          {
            "type": "command",
            "command": "lodeline-hook claude-code --enforce --on-failure open"
          }
        ]
      }
    ]
  }
}
```

**`--on-failure` defaults to `open` (fail-open):** if the daemon socket is absent or the verdict times out, the hook allows the command and does not block. To opt into fail-closed behavior (block when the daemon is unreachable):

```sh
lodeline-hook claude-code --enforce --on-failure closed
```

The hook has an 800 ms budget. In closed mode, a hook that cannot finish in that time, for example because stdin is slow, denies the tool call. In closed mode, a panic in the hook and a watchdog exit also give the agent's deny output. In the default open mode, both leave empty stdout and exit 0. A signal or an abort ends the process before the hook can write anything, so the agent's own handling of a failed hook decides that case. For Cursor, `lodeline-hook install --enforce --on-failure closed` sets `failClosed`, which turns that case into a block.

Choose fail-closed only when you are confident the daemon will always be running; an unexpected daemon outage will block all matched tool calls.

On a fail-closed install, upgrade the agent before the hook. A newer `lodeline-hook` sends a `powershell` action that an older agent cannot decode, and `--on-failure closed` then blocks every PowerShell call until the agent is upgraded. An older hook with a newer agent works as before.

The matcher lists the tools whose calls reach the hook. `lodeline-hook` sends `Bash` and `Monitor` calls that have a `command` to `bash` rules, and `PowerShell` calls to the same rules as a separate `powershell` action. A `Monitor` WebSocket watch (`ws`) has no command and stays `other`. If your matcher names only `Bash`, Claude Code never sends the other two tools to the hook.

#### Codex

`lodeline-hook install --agent codex` registers the hook in Codex's user-level `hooks.json`. Codex runs a user-level hook only after you trust it, and it skips an untrusted hook with no warning, so the hook sees no calls until you open `/hooks` in Codex and trust it. Rerunning the install changes the hook command, so trust it again. `hooks` is on by default in Codex, so `config.toml` needs no change. If `[features] hooks = false` (or the older `codex_hooks = false`) is set in your `config.toml`, in the system `config.toml`, or as a pin in the system `requirements.toml`, Codex runs no hooks at all. `lodeline-hook install --agent codex`, `lodeline-hook verify --agent codex`, and `lodeline doctor` then print a warning that names the file and the key. The install still succeeds and the exit codes do not change, except that `lodeline doctor` exits `1` as it does for any warning. To turn hooks on, set `hooks = true` under `[features]` in that file. A pin in the system `requirements.toml` is managed by an administrator, so the warning says that a change to your own config does not take effect. A `hooks` or `codex_hooks` value that is not `true` or `false` stops Codex from loading its config, and the warning says so. A project `.codex/config.toml`, a profile, and `--disable hooks` are not checked.

The hook treats an `apply_patch` call as a file edit. It reads the target paths from the patch headers (`*** Add File:`, `*** Update File:`, `*** Delete File:`, and `*** Move to:`), resolves a relative path against the call's working directory, and denies the call if a file-edit rule matches any path. It never reads the patch body. Upgrade the agent before the hook: an older agent checks only a 256-byte preview of the joined paths, so it checks only the first path of a multi-file patch.

#### How bash deny rules are matched

A `bash` deny rule is tested against the raw command *and* against the command as the shell would actually run it. Writing the obvious rule is enough:

```yaml
hook_deny_rules:
  - id: no-rm-rf-root
    match:
      kind: bash
      command: { kind: regex, pattern: "^rm\\s+-rf\\s+/$" }
```

That one rule denies all of these:

| Spelling | Why the raw text differs |
| --- | --- |
| `r''m -rf /`, `\rm -rf /`, `"rm" -rf /` | quote and escape removal |
| `rm${IFS}-rf${IFS}/` | `$IFS` word splitting |
| `X=rm; $X -rf /` | variable assigned earlier in the line |
| `$'\x72\x6d' -rf /` | ANSI-C quoting (`$'…'`) |
| `sudo rm -rf /`, `env rm -rf /`, `timeout 5 rm -rf /`, `xargs -0 rm -rf /` | wrapper commands |
| `sh -c 'rm -rf /'`, `bash -lc 'rm -rf /'`, `su -c 'rm -rf /'` | command passed as a `-c` string |
| `bash <<< 'rm -rf /'`, `sh <<EOF … EOF` | commands fed to a shell on stdin |
| `rm >/dev/null -rf /` | redirection placed mid-command |
| `cd /tmp && rm -rf /`, `for i in 1; do rm -rf /; done` | list, pipeline, and compound-statement context |
| `rm -rf / # cleanup` | trailing comment |

A wrapped or nested command contributes both its literal form and its unwrapped form, so `sudo rm -rf /` matches a rule written either way. When a rule fires only after rewriting, the deny reason says so: `matched deny rule no-rm-rf-root (normalized command)`.

Normalization also refuses to invent commands, so these are **not** denied by the rule above: `r$(printf x)m -rf /` (the shell runs `rxm`), `echo ok # ; rm -rf /` (commented out), `cat <<EOF … EOF` whose body contains the text (data for `cat`, unlike the `bash <<EOF` row above), `su rm` (switches to a user named `rm`), and `timeout rm -rf /` (an error — `timeout` needs a duration, so nothing ran).

Some constructs cannot be resolved without running them — `$(...)`, backticks, process substitution `<(...)`, `eval`, parameter expansions like `${X:-rm}`, and pipelines that feed a shell (`curl … | sh`, `base64 -d | sh`). Lodeline does not guess what those expand to. Match them by shape instead:

```yaml
  - id: no-opaque-commands
    match:
      kind: bash_indirection
      indirection: { kind: exists }
```

`indirection` matches one of `command_substitution`, `eval`, `pipe_to_shell`, `unresolved_command_variable`, or `unparsable`. Use `{ kind: equals, value: pipe_to_shell }` to target a single class. These rules are strict: they block a legitimate `$(git rev-parse HEAD)` too, so they suit a locked-down profile rather than a developer laptop.

`unparsable` deserves its own rule if you care about coverage. It fires when quoting never closes, or when the command is past the parser's size or segment bound — cases where a text rule's silence means "not checked", not "safe".

**Limits worth knowing.** Normalization models POSIX sh/bash quoting and expansion, not the whole language: arithmetic expansion, brace expansion, globbing, aliases, and shell functions are not interpreted. Those leave a rule exactly where a plain text match already stood — gaps to close, not regressions. As always, a command whose text the hook never sees (no preview) fails open.

#### PowerShell and Monitor commands

A `bash` rule also tests Claude Code `PowerShell` calls and `Monitor` calls that have a `command`. For these, the rule's regex runs on the raw command text only. Neither the normalization above nor the `bash_indirection` rules run on PowerShell text, because the normalizer reads PowerShell's backtick escape as command substitution and would deny ordinary commands.

A regex is case-sensitive unless it starts with `(?i)`, and a rule written for POSIX does not match PowerShell spellings. `rm\s+-rf` misses `Remove-Item -Recurse`, the alias `ri`, and an upper-case `RM -RF`. To cover PowerShell, write its forms and add `(?i)`:

```yaml
hook_deny_rules:
  - id: no-recursive-delete
    match:
      kind: bash
      command: { kind: regex, pattern: "(?i)(\\brm\\s+-rf\\b|\\bRemove-Item\\b.*-Recurse|\\bri\\s+.*-r)" }
```

A rule written as `other` with label `PowerShell` or `Monitor` no longer matches command calls. Move it to a `bash` rule.

The four ways rules manifest at runtime:

1. The daemon assesses AI agent config files at start, every 24 hours, and when a file in a watched target changes. The default policy does not watch every config file the parsers read, so a change to an unwatched one waits for the next scheduled assessment. Each assessment can add posture events to the event log.
2. `lodeline show risk` queries the daemon and prints the current score.
3. `lodeline-mcp` local mode exposes `my_risk` / `my_guard_detail` to an AI client.
4. `lodeline-hook --enforce` (PreToolUse) asks the daemon to allow or deny a command against `hook_deny_rules`.

---

## Trust model

**Local `rule-packs.yaml` is unsigned.** Its trust boundary is the git repository you clone it from.

This matters for security: `hook_deny_rules` inside a rule pack carry **enforcement authority** — in enforce mode, a matching rule blocks tool execution in your AI coding agent. This is not passive self-assessment data. A malicious or compromised rule pack could deny legitimate tool calls or be crafted to allow harmful ones.

**Only use rule packs from a git repository you trust.** Signed commits are recommended so you can verify that the YAML you are applying is what the author intended. Inspect the `hook_deny_rules` section before deploying any pack.

For comparison, the fleet path (signed bundles) uses `verify_envelope` to cryptographically verify every rule pack before the agent applies it, with the signing key as the trust anchor. The local git path has no equivalent cryptographic gate — the git repo's own access controls and commit signing are the trust boundary.

A future optional community-pubkey gate for local packs is out of scope for this release.

---

## Platform

The personal profile is **Unix-first**. `lodeline-mcp` local mode is Unix-only and returns an error on other platforms. `lodeline-hook` supports capture and enforce on Windows too. It uses Unix sockets on macOS and Linux and named pipes on Windows. Windows gets partial support via tarball install and fsnotify-based watching; full parity with the Unix personal profile is out of scope for this release.

On Windows, Smart App Control or a WDAC policy can block an unsigned `lodeline-hook.exe` while `lodeline.exe` from the same release still runs. The AI agent then runs its tools without the hook. Claude Code logs hook status 126, Codex shows nothing, no event reaches the agent, and an `--enforce` deny rule has no effect. Run `lodeline doctor` as the user who runs the AI agent. It starts each hook exe that `lodeline-hook install` registered and warns about each one that cannot start. A blocked hook reads `cannot start <path>: blocked by Windows Application Control (Smart App Control or WDAC); hooks will not run`, and `lodeline doctor` exits `1`. Doctor starts only an absolute path to `lodeline-hook` or `lodeline-hook.exe`, and warns about any other registered command without running it. Doctor does not run this check as root.

For the fleet profile (central server, signed rule packs pulled from the server, `lodeline-sender`, `lodeline-server`, `lodeline-sign`), install with `LODELINE_PROFILE=fleet`.
