# lodeline agent — Install Guide (macOS)

The `lodeline` agent watches AI-tool config and posture files (MCP allowlists,
credential files, agent settings, …), hashes them, and emits **JSONL posture
events**. It measures; it does not block. Events can be read locally by a SIEM
agent, or shipped to a [`lodeline-server`](install-server.md) by the companion
`lodeline-sender`.

> **Just want your own machine's score? (30 seconds)**
> Install the personal profile and run a one-shot scan — no daemon, no Full Disk
> Access, no launchd:
>
> ```sh
> curl --proto '=https' --tlsv1.2 -fsSL \
>   https://raw.githubusercontent.com/Ju571nK/lodeline/main/install.sh | sh
> lodeline scan
> ```
>
> That installs three binaries (`lodeline`, `lodeline-mcp`, `lodeline-hook`) and prints a
> posture score. For the full personal guide (local rule packs, MCP, hook
> enforcement) see [install-personal.md](install-personal.md).

This guide covers a **production / operator** macOS deployment — running the
agent persistently (root launchd), granting Full Disk Access for fleet-wide
coverage, and shipping events to a [`lodeline-server`](install-server.md). For the
server side, see [install-server.md](install-server.md).

---

## 1. Install

### Option A — `install.sh` (recommended)

```sh
curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/Ju571nK/lodeline/main/install.sh | sh
```

Installs the **personal** profile by default — `lodeline`, `lodeline-mcp`, and
`lodeline-hook` — to `~/.local/bin` (verifies SHA-256). Make sure `~/.local/bin` is
on your `PATH`.

This operator deployment also ships events with `lodeline-sender` (§7). It is part
of the **fleet** profile, so install that instead to add the server-side
binaries on top of the personal three:

```sh
curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/Ju571nK/lodeline/main/install.sh | LODELINE_PROFILE=fleet sh
```

`fleet` adds `lodeline-sender`, `lodeline-server`, and `lodeline-sign`.

### Option B — build from source

The build writes `target/release/lodeline`:

```sh
cargo build --release --locked -p lodeline-agent
```

> Build with `--locked`. Without the lockfile, cargo resolves a newer `notify-types` that needs Rust 1.91, and the build fails on Rust 1.88.

> **Intel Macs** are not shipped as prebuilt binaries — build from source.
> Apple Silicon prebuilt binaries are provided by `install.sh`.

---

## 2. Grant Full Disk Access (FDA)

The agent reads files across the system (including other users' home dirs and
`~/Library`). Without **Full Disk Access** its coverage is silently limited and
it emits a `PermissionMissing` event per affected target.

1. **System Settings → Privacy & Security → Full Disk Access.**
2. Add the program that runs the agent:
   - running by hand → add your **terminal app** (Terminal / iTerm);
   - running via launchd → add the **`lodeline` binary** itself.
3. `lodeline doctor` reports the FDA state — run it after granting (section 5).

---

## 3. Configure

A policy file is **optional** — built-in defaults apply if absent. To customize,
start from [`config/policy.example.yaml`](../config/policy.example.yaml):

```yaml
version: 1
host_id_strategy: machine_id
targets:
  - id: team-mcp-allowlist
    description: Example MCP allowlist file
    tier: critical
    platform: any
    paths: ["~/.config/example/mcp-allowlist.json"]
```

### Paths: root vs. your user

Default paths depend on whether the agent runs as **root** or as **your user** —
this matters on macOS because the system locations aren't user-writable:

| Item | Default as root | Default as non-root user |
|---|---|---|
| policy | `/etc/lodeline/policy.yaml` (see below) | `$XDG_CONFIG_HOME/lodeline/policy.yaml` → else `~/.config/lodeline/policy.yaml` (auto) |
| state.db | `/var/lib/lodeline/state.db` | pass `--state-db ~/.local/state/lodeline/state.db` |
| events dir | `/var/log/lodeline` | pass `--events-dir ~/.local/state/lodeline/events` |
| control socket | `/var/run/lodeline/control.sock` | `$XDG_RUNTIME_DIR/lodeline/control.sock` → else `$TMPDIR/lodeline-<uid>/control.sock` (`/tmp` if `$TMPDIR` is unset) (auto) |
| socket folder | `/var/run/lodeline/` | the folder of the control socket above |
| MCP baselines | `/var/lib/lodeline/state.mcp-baselines/` | `state.mcp-baselines/` next to the `--state-db` you pass (auto) |
| keystore | `/etc/lodeline/policy-signing-pubkeys.pem` | `$XDG_CONFIG_HOME/lodeline/...` → else `~/.config/lodeline/...` (auto) |

The socket folder holds `control.sock` and the two hook sockets (`hook.sock`, `hook-decide.sock`).
The agent creates the folder with the permissions your umask gives, and sets each socket to
owner and group only. The MCP baselines folder is named after the state database with the
extension `mcp-baselines`, so `--state-db /x/foo.db` gives `/x/foo.mcp-baselines/`. It appears
when the agent first records the tools of an MCP server (read from the Codex tool cache) and
holds one file per server and home, with server and tool names, hashes and property names, and no
descriptions, schema values or prompts. Each file is readable by its owner only; keep the
folder as protected as the state database.

As root, a signed policy or rule-pack bundle lands in `/var/lib/lodeline/applied/`,
not `/etc/lodeline`. Each file there replaces the content of its namesake in
`/etc/lodeline`, so a hand edit of that file has no effect while the applied one
exists. `lodeline show paths` prints the file in force. To go back to the local file,
delete the applied one and run `sudo lodeline reload`.
After that, `lodeline status` still reports the signed version and its expiry while the
local file runs, and only a higher version lands. If `/etc/lodeline` has no
`policy.yaml`, deleting the applied one keeps the previous policy with one warning in the
log. A `policy.yaml` that returns loads within about 5 seconds, even if it is still being
saved, and a restart loads the defaults. A root agent with `--state-db` elsewhere
and no `--policy` still applies into `/var/lib/lodeline/applied/`, away from that state
database.
As a non-root user, or with `--policy`, an apply writes the policy file itself.

The **control socket** and **keystore** now fall back to user-writable
locations automatically when you're not root, so the control plane and policy
verification work without `sudo`. Override any path explicitly:

```sh
lodeline --control-socket /tmp/lodeline.sock --keystore ~/.config/lodeline/pubkeys.pem run
```

`--state-db` and `--events-dir` have **no** auto-fallback — point them at
writable paths when running as your user.

### Run as root (full coverage) or as your user (own posture)

- **Full fleet coverage** (reads every user's AI configs): run as **root** via a
  launchd `LaunchDaemon`. Uses the system default paths above.
- **Your own posture only** (no sudo): run as **your user**, passing
  `--state-db`/`--events-dir` to writable paths.

Policy paths that start with `~` (most built-in targets, see the table below) expand to every user's
home on the host, not to `$HOME`, whether you run as root or as your user.
Setting `HOME` changes only the home whose AI agent config is assessed.

To watch and assess one home, start the agent with `lodeline run --pin-user-home <dir>`. The
folder must be an absolute path that exists. The `~`, `%USERPROFILE%` and `$HOME` targets then expand to
that folder (on Windows `%APPDATA%` and `%LOCALAPPDATA%` too, to its `AppData\Roaming` and `AppData\Local`), the AI agent configs read are that folder's, and the other users' homes are left out,
also when you run as root. Without the option nothing changes. The agent measures the folder you
name and does not block anything. `lodeline show paths --pin-user-home <dir>` and
`lodeline doctor --pin-user-home <dir>` take the same option and check that one folder, and the
AI Guard section of `lodeline doctor` counts the watched paths under the home the running agent
assesses.

To watch a different set of paths, for example in a test or demo, write your own policy
with `$HOME/...` target paths, add an `overrides` entry with `disabled: true`
for each built-in target id (an empty `targets` list does not turn them off),
then pass the file with `--policy`.

### Built-in targets

All of these are on by default. The `overrides` entry above names one by its id.

| Id | Tier | Watches |
|---|---|---|
| `claude-desktop-config-macos` | critical | `~/Library/Application Support/Claude/claude_desktop_config.json`, `~/.claude.json` |
| `cursor-mcp-macos` | critical | `~/Library/Application Support/Cursor/User/globalStorage/*.json` |
| `shadow-ai-binaries-macos` | standard | `/Applications/*.app/Contents/Info.plist` (a new app install) |
| `ai-guard-claude-code-user-global` | critical | `~/.claude/` settings, hooks, skills, agents, commands, `CLAUDE.md`, `loop.md`, scheduled tasks, and the managed settings under `/Library/Application Support/ClaudeCode/` |
| `ai-guard-codex-user-global` | critical | `~/.codex/config.toml`, `/etc/codex/requirements.toml` |
| `ai-guard-continue-config-macos` | critical | `~/.continue/config.json` |

---

## 4. Run

### Foreground (testing)

Run `lodeline doctor` first. It checks the config and Full Disk Access:

```sh
lodeline doctor
lodeline --state-db ~/.local/state/lodeline/state.db \
      --events-dir ~/.local/state/lodeline/events run
```

### Persistent (launchd LaunchDaemon, runs as root)

`/Library/LaunchDaemons/com.lodeline.agent.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.lodeline.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/lodeline</string>
    <string>run</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/var/log/lodeline/agent.err.log</string>
</dict></plist>
```

```sh
sudo cp target/release/lodeline /usr/local/bin/lodeline
sudo launchctl load -w /Library/LaunchDaemons/com.lodeline.agent.plist
```

Set the diagnostic log level with `LODELINE_LOG` (e.g. `LODELINE_LOG=debug`).

---

## 5. Verify

These commands show the state of this host:

- `lodeline status` shows the components, the agent, and the fleet link. Add `--json` for the data.
- `lodeline doctor` checks the config and permissions (FDA). It does not start the daemon.
- `lodeline show config` prints the merged effective policy.
- `lodeline show paths` prints the policy files in force, then each target's paths. Patterns stay patterns.
- `lodeline show risk` prints the AI Guard risk score per tool. It queries the running daemon.
- `lodeline show stats` prints the live heartbeat from the running daemon.

```sh
lodeline status
lodeline doctor
lodeline show config
lodeline show paths
lodeline show risk
lodeline show stats
```

`lodeline show paths` writes a path that starts with `~` once per user, with `~` expanded to that
user's home, and any other path once. A path with a wildcard prints as the pattern (`~/.claude/skills/*/SKILL.md` stays a
pattern); it does not list the files the pattern matches.

`lodeline show risk` is the core AI-SPM read: it scores each AI tool the agent assesses
(for example `claude-code`, `codex`, `gemini`, `cursor`) from its real on-disk config.
A tool with no config on the host reads as low with no reasons, so a low score from this command does
not mean the tool is present. The event behind it carries `config_found`. `lodeline show risk` marks a
tool with `false` as "no config found" next to its bucket, and its JSON output carries the field.
`false` means no watched config file was found, and `lodeline show events` prints it too.
With `--pretty`, the `TOP_REASONS` column names the first two distinct reason kinds behind the count, then `(+N more)`,
and the JSON output lists every kind in `reason_kinds`.
When the agent cannot read or parse a tool's config, `lodeline show risk` adds one line for that source after
the table, starting with `!`. It says whether the config could not be read or parsed, and whether the score
above is from an earlier reading and may be out of date. The JSON output lists these sources in `failed_sources`.
Without a running daemon, `lodeline scan` produces the same per-tool scores in one
shot (and exits 0) — handy for a quick check before the daemon is set up.

`lodeline scan` exits 0 by default. It measures and does not block. To stop a shell or CI step
when posture reaches a bucket, add `--fail-on <low|medium|high|critical>`. The scan then exits 3
when any assessed tool is at or above that bucket. The report prints unchanged, with `--json` too.
If a config could not be read (for example a corrupt `mcp.json`) and no assessed tool reached the
bucket, it exits 4, because posture is unknown. Exit 3 wins when both apply, since that result is
certain. A tool with no config is not assessed and never trips the flag. A clean config reads
`low`, so `--fail-on low` trips on any config. An unknown bucket name is a usage error and exits 2.
Without the flag, a read error is printed and the exit code stays 0.

As a CI step, this command fails the job when any tool on the runner scores high or critical:

```sh
lodeline scan --fail-on high
```

On a fleet host, `lodeline status` also shows whether this host reaches
`lodeline-server`. A running `lodeline-sender` writes `sender-status.json` next to
its `offset_path`: at start, when the link state changes, and every 30 seconds. The
command reads only that file, so it makes no network call and needs no running
process. The `sender link` line shows one of these states:

| State | Meaning |
|---|---|
| `no status file` | The sender has not run with this config. |
| `running, no server answer yet` | The sender started and no request has finished. |
| `connected` | The latest events and policy requests succeeded. |
| `failing` | A request failed. The line names a network failure, a TLS failure, a server status code, or an unusable answer. |
| `stale` | The last report is older than 90 seconds. The sender stopped or hung. |
| `cannot read the status file` | The file is denied, corrupt, oversize, or not a regular file, or `offset_path` is relative. |

The states show the last result, not a live test. An idle sender contacts the
server only at each `policy_poll_interval` (default 5 minutes), so `connected` can
last that long after a server stops. A stopped sender stays `connected` for up to
90 seconds. `failing` lasts until the next successful request of the same kind.

The `client certificate` line shows the expiry of the certificate that the running
sender loaded. It warns from 7 days before expiry, and it shows an error after
expiry. Restart the sender after you replace the certificate.

The file has mode `0640` on Unix. In the packaged Linux layout its directory is
`lodeline:lodeline 0750`, so run the command as root or as a member of the
`lodeline` group. Another user sees `cannot read the status file`. On Windows the
file takes the ACL of its directory.

The status file is not authenticated. It is a local diagnostic, and anyone able to
write its directory can make it say anything. In the packaged layout that is the
`lodeline` user and root.

`lodeline-sender doctor` checks the config, the certificate and key files, the
certificate expiry, the events directory, the agent control endpoint, and the status
file. It exits 1 on a failure, and it makes no network call. It reads the permission
bits of the key file but never the key. On Windows it checks only that the
certificate and key files exist, not their ACLs.

---

## 6. Find this host's `host_id`

You need it to configure the sender (section 7). The agent generates a UUID on
first run and persists it in `state.db`. It's printed at startup:

Under launchd, look in the diagnostic log or in Console for a line like this:

```text
INFO lodeline_agent::runtime: agent host_id resolved host_id=<uuid>
```

This command finds the line in the log:

```sh
grep "agent host_id resolved" /var/log/lodeline/agent.err.log
```

It also appears as the `host_id` field on every emitted event.

To choose the host_id instead, run `lodeline init-host-id <uuid>` before the
agent's first run, as the account the agent runs as (root for the LaunchDaemon),
and with the same `--state-db` as `lodeline run` if you pass one. It never
replaces a host_id the host already has. Its rules and exit codes are in
[install-server.md § 9](install-server.md).

---

## 7. Ship events to a server (optional)

To forward events to a [`lodeline-server`](install-server.md), run `lodeline-sender`.
First get this host's client cert + `ca.crt` from the server operator
([install-server.md § 3](install-server.md)). With enrollment
([install-server.md § 3.1](install-server.md)), make the key and CSR on this host
with `lodeline-sender csr` instead, so the key never leaves it. With an
enrollment file, `lodeline-sender enroll` does the whole step, including
`sender.yaml`; see [install-server.md § 3.3](install-server.md). On macOS the
sender runs as root, because the key it writes is root's. Otherwise write
`sender.yaml`:

```yaml
# ~/.config/lodeline/sender.yaml  (or /etc/lodeline/sender.yaml as root)
server_base_url: "https://lodeline.example.com:8443"
client_cert_path: "/path/to/client-hostA.crt"
client_key_path:  "/path/to/client-hostA.key"
server_ca_path:   "/path/to/ca.crt"

events_dir: "/Users/<you>/.local/state/lodeline/events"     # MUST equal the agent's --events-dir
offset_path: "/Users/<you>/.local/state/lodeline/sender-offset.json"
dead_letter_dir: "/Users/<you>/.local/state/lodeline/dead-letter"

# REQUIRED — must equal the agent's host_id (section 6). A mismatch makes the
# server reject the entire batch with host_id_payload_mismatch.
host_id: "<agent host_id from section 6>"

# Control IPC: must equal the agent's control socket. As your user on macOS that is
# under $TMPDIR (see the path table above; run `echo $TMPDIR` for the folder, and replace
# <uid> with `id -u`), unless you passed `lodeline --control-socket`, which overrides it.
agent_control: "/var/folders/xx/yyyy/T/lodeline-<uid>/control.sock"
```

Replace `<you>` with your user name. The sender does not expand `~` or `$HOME` in
`sender.yaml`, so every path there must be absolute.

```sh
lodeline-sender --config ~/.config/lodeline/sender.yaml start
```

Three alignment rules (each is a real failure mode found in testing):

1. **`events_dir`** = the agent's `--events-dir`, or the sender tails an empty dir.
2. **`host_id`** = the agent's `host_id`, or every batch is rejected.
3. **`agent_control`** = the agent's control socket path (matters only for
   the sender polls the server for signed policy and hands it to the agent over this socket).

---

## 8. Verify the keystore (only for fleet signed policy)

If you use the control plane (signed policy that the sender polls from the server and hands to the agent), the agent verifies
signatures against a keystore. Put the **public** key from the operator's
signing key (`lodeline-sign keygen` produced `ed25519_pubkey_b64`) at the keystore
path (section 3):

```json
{ "pubkeys": [ {
  "id": "prod-key-1",
  "ed25519_pubkey_b64": "<PUB from signing-key.json>",
  "valid_from": "2025-01-01T00:00:00Z",
  "valid_until": "<end time, RFC 3339 UTC>"
} ] }
```

Replace `<end time, RFC 3339 UTC>` with a time after today, written like
`YYYY-MM-DDTHH:MM:SSZ`. The agent refuses a policy signed with the key from that
time on, so set it to when you plan to replace the key. The
[server guide](install-server.md) has a command that writes this file with an end
a year from now.

Without it the agent runs fine in Phase-1 mode (local `policy.yaml`); it just
logs `keystore unavailable` and rejects any signed policy it is handed. Plain local operation
does **not** need a keystore.

---

## 9. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `lodeline doctor` reports FDA denied / few targets | No Full Disk Access | Grant FDA to the runner (§2) |
| Permission denied writing state/events as your user | System default paths need root | Pass `--state-db`/`--events-dir` to writable paths (§3) |
| Sender: server rejects all events | `host_id` ≠ agent's | Align `host_id` (§6, §7) |
| Sender tails nothing | `events_dir` ≠ agent's `--events-dir` | Match them (§7) |
| `keystore unavailable` warning | No keystore file | Expected if not using fleet signed policy (§8) |
| Control plane / `lodeline show stats` can't connect | socket path mismatch | Align `agent_control` with `--control-socket` (§7) |

---

*Paths and behaviors here reflect `config/sender.example.yaml`,
`docs/runbook/operations.md`, and the non-root path defaults added in the agent
(`--control-socket` / `--keystore`).*
