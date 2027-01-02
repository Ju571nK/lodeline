# OS packages

Lodeline ships five `.deb` / `.rpm` packages — one per binary crate. They install
the binary, optional systemd unit, and example config to standard FHS paths.

## What's in each package

| Package | Binary | Systemd unit | Example config |
| --- | --- | --- | --- |
| `lodeline` | `/usr/bin/lodeline` | `lodeline.service` | `/etc/lodeline/policy.yaml.example` |
| `lodeline-sender` | `/usr/bin/lodeline-sender` | `lodeline-sender.service` | `/etc/lodeline/sender.yaml.example` |
| `lodeline-server` | `/usr/bin/lodeline-server` | `lodeline-server.service` | `/etc/lodeline/server.yaml.example` |
| `lodeline-signer` | `/usr/bin/lodeline-sign` | — | — |
| `lodeline-proxy` | `/usr/bin/lodeline-proxy` | `lodeline-proxy.service` | `/etc/lodeline/proxy.yaml.example` |

All systemd units are installed **disabled**. Nothing starts on install — the
operator decides.

`lodeline`, `lodeline-sender` and `lodeline-server` share the `lodeline` user and group, so
each ships the same sysusers (and, for `lodeline` and `lodeline-sender`, tmpfiles)
entries under its own file name: `lodeline.conf`, `lodeline-sender.conf`,
`lodeline-server.conf` in `/usr/lib/sysusers.d/` and `/usr/lib/tmpfiles.d/`. dpkg
refuses two packages owning one path, so a shared name would block installing
them on the same host (#252). The sources under `packaging/sysusers.d/` and
`packaging/tmpfiles.d/` carry the same names because cargo-deb names its
generated postinst calls after the source file; keep the copies identical (CI
compares them). The one difference is `lodeline-sender.conf`'s extra
`/var/lib/lodeline-sender` line, which CI leaves out of the comparison.

`lodeline-proxy` runs as its own `lodeline-proxy` user and group (its own sysusers file),
ships no live `/etc/lodeline/proxy.yaml` (only the `.example`), its
post-install does `daemon-reload` only (no enable, no start, no SELinux module),
and it uses its own `StateDirectory=lodeline-proxy` (`/var/lib/lodeline-proxy`), never
shared with another daemon. Copy the example, create the referenced certificate,
key and secret files (private files owned by `lodeline-proxy`, mode 0600), run
`lodeline-proxy check-config --config /etc/lodeline/proxy.yaml`, then
`systemctl enable --now lodeline-proxy`. With the `lodeline` SELinux module loaded
(`packaging/selinux/README.md`) the proxy runs as `lodeline_proxy_t`, verified on Rocky
Linux 9.9 x86_64 on 2026-12-08; the package never loads the module, so without it the
proxy runs unconfined.
The operator and user guide, from certificates to client setup, is [docs/install-proxy.md](../docs/install-proxy.md).
The proxy `.deb` and `.rpm` are experimental release assets, checked by `packaging/check_proxy_package.sh` before upload. The check refuses any enable or start of the unit, with one exception: the `deb-systemd-helper enable` that the generated deb script runs only inside `if deb-systemd-helper --quiet was-enabled <same unit>; then`, which keeps an enable the admin already made and does nothing on a fresh install.

Across a reboot the proxy ages spool rows by wall clock, so it orders itself after
`time-sync.target`. That target only waits when a wait service is enabled.
With chrony, enable `chrony-wait.service`: it gives up after 3 minutes, so a
host that cannot reach a time source still starts the proxy. With
systemd-timesyncd, `systemd-time-wait-sync.service` waits with no timeout, so
the proxy never starts until the clock syncs; do not enable it on hosts that
may run without a time source. Without a wait service, the proxy can start
before the first sync, and that clock step can expire events of an earlier boot into
quarantine.

## Building

Pure-Rust packagers, so this runs on macOS or Linux:

The first command is a one-time setup. The others build these packages:

- `packaging/build.sh` builds all 5 packages in both formats.
- `packaging/build.sh sender` builds only `lodeline-sender`, in both formats.
- `packaging/build.sh signer rpm` builds only the `lodeline-signer` `.rpm`.
- `packaging/build.sh proxy` builds only `lodeline-proxy`, in both formats.
- `packaging/build.sh deb` builds all 5 packages as `.deb` only.

```sh
cargo install cargo-deb cargo-generate-rpm
packaging/build.sh
packaging/build.sh sender
packaging/build.sh signer rpm
packaging/build.sh proxy
packaging/build.sh deb
```

Args (any order, both optional):

| Arg | Values | Default |
| --- | --- | --- |
| `<what>` | `agent`, `sender`, `server`, `signer`, `proxy`, `all` | `all` |
| `<format>` | `deb`, `rpm` | both formats |

**Build a release package on Linux** (or cross-compile) — the packagers just
bundle whatever is at `target/release/<bin>`, so a package built on macOS
contains a macOS binary. CI builds and install-tests all 5 `.rpm`s on the
`rocky9` job (`rpm -qpl`, `rpm -i`, `<bin> --help`, `rpm -e`); the `debian12`
job builds and install-tests the `.deb`s the same way.

The metadata lives in `[package.metadata.deb]` / `[package.metadata.generate-rpm]`
in each crate's `Cargo.toml`; the deb maintainer-script skeletons are in
[`packaging/debian/`](debian/) (agent), [`packaging/debian-sender/`](debian-sender/),
and [`packaging/debian-server/`](debian-server/), and [`packaging/debian-proxy/`](debian-proxy/). `lodeline-signer` has no skeleton
dir — operator CLI, no systemd integration.

## Installing

The filenames embed the version and host arch — adjust to match what
`packaging/build.sh` printed (e.g. `lodeline-sender-0.1.0-1.x86_64.rpm`,
`lodeline-sender_0.1.0-1_amd64.deb`):

On RHEL, Rocky, or Fedora:

```sh
sudo dnf install ./target/generate-rpm/lodeline-sender-*.rpm
```

On Debian or Ubuntu:

```sh
sudo apt install ./target/debian/lodeline-sender_*.deb
```

Then for any of the three daemons, drop a config in place and start it. Agent first (defaults work without a config), then sender / server which need TLS materials:

For the agent, the example policy is optional, and the defaults apply when the file is absent:

```sh
sudo cp /etc/lodeline/policy.yaml.example /etc/lodeline/policy.yaml
sudo systemctl enable --now lodeline
journalctl -u lodeline -f
```

A signed policy or rule-pack bundle does not write `/etc/lodeline`, which the agent's
unit keeps read-only. It lands in `/var/lib/lodeline/applied/`, and each file there
replaces the content of its namesake in `/etc/lodeline`, so a hand edit of that file has
no effect while the applied one exists. `lodeline show paths` prints the file in force.
To go back to the local file, delete the applied one and run `sudo lodeline reload`.
After that, `lodeline status` still reports the signed version and its expiry while the
local file runs, and only a higher version lands. If `/etc/lodeline` has no
`policy.yaml`, deleting the applied one keeps the previous policy with one warning in the
log. A `policy.yaml` that returns loads within about 5 seconds, even if it is still being
saved, and a restart loads the defaults. A root agent with `--state-db` elsewhere
and no `--policy` still applies into `/var/lib/lodeline/applied/`, away from that state
database. A host that an older agent applied into keeps loading that file from
`/etc/lodeline` until the next apply.

For the sender:

```sh
sudo cp /etc/lodeline/sender.yaml.example /etc/lodeline/sender.yaml
sudo $EDITOR /etc/lodeline/sender.yaml
sudo systemctl enable --now lodeline-sender
journalctl -u lodeline-sender -f
```

For the server:

```sh
sudo cp /etc/lodeline/server.yaml.example /etc/lodeline/server.yaml
sudo $EDITOR /etc/lodeline/server.yaml
sudo systemctl enable --now lodeline-server
journalctl -u lodeline-server -f
```

In the block below, the keypair goes wherever you want. The signer package doesn't create `/etc/lodeline/`.

`lodeline-signer` is a one-shot operator CLI, with no service to
start. The `--valid-until` value below is a year from now and needs `jq` 1.6 or
later:

```sh
lodeline-sign keygen --id ops-2026 --out ./signing-key.json
lodeline-sign sign \
    --in policy.yaml --key ./signing-key.json \
    --policy-version 1 --valid-until "$(jq -rn 'now + 365 * 86400 | floor | todate')" \
    --out signed-policy.json
lodeline-sign verify \
    --keystore /etc/lodeline/policy-signing-pubkeys.pem \
    --in signed-policy.json
```

On Linux and macOS, `keygen` creates `signing-key.json` with mode 0600, and
missing parent folders with mode 0700. It does not replace an existing file.

## Uninstalling

On Debian and Ubuntu, use `sudo apt remove` with the same package names.

```sh
sudo dnf remove lodeline-sender
sudo dnf remove lodeline-server
sudo dnf remove lodeline-signer
sudo dnf remove lodeline
```

Daemon package scripts stop & disable the unit on removal. State under
`/var/lib/lodeline` (agent, sender) and `/var/lib/lodeline-server` (server, events
also land here) plus logs under `/var/log/lodeline` (agent events) are left in
place — remove them by hand if you want a clean slate.
