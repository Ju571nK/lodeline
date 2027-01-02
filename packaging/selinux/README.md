# Lodeline SELinux policy (#69)

Confines the four de-rooted lodeline daemons (#10) into dedicated SELinux domains
on RHEL-family systems (Rocky/RHEL/Fedora) instead of leaving them in
`unconfined_service_t`:

| daemon             | domain              | binary type              |
|--------------------|---------------------|--------------------------|
| `lodeline` (agent) | `lodeline_agent_t`  | `lodeline_agent_exec_t`  |
| `lodeline-sender`  | `lodeline_sender_t` | `lodeline_sender_exec_t` |
| `lodeline-server`  | `lodeline_server_t` | `lodeline_server_exec_t` |
| `lodeline-proxy`   | `lodeline_proxy_t`  | `lodeline_proxy_exec_t`  |

State/log/runtime get dedicated file types (`lodeline_var_lib_t`, `lodeline_var_log_t`,
`lodeline_conf_t`, `lodeline_*_var_lib_t`, …). The agent can read any file (it does
file-integrity monitoring by design) but is otherwise tightly confined; the
sender/server only touch their own state, the agent's event log/socket, and the
network they need.

## The proxy domain

`lodeline_proxy_t` is written from what `lodeline-proxy` does at run time. It ran
in Enforcing mode on Rocky Linux 9.9 x86_64 (selinux-policy 38.1.86-1.el9) on
2026-12-08 with no AVC records for it or for `lodeline_server_t`: every proxy
scenario passed, a refused route answered 401, the spool drained after a server
outage, and the proxy was `lodeline_proxy_t` before and after a restart. That run
did not cover aarch64, other policy versions, a public HTTPS upstream or an upgrade
over a host that already loads an older module. The run found one missing rule, for
the server: `lodeline_server_t` needs `map` on its state files for the SQLite
shared-memory file of the proxy ledger.

| what | label | access |
|------|-------|--------|
| `/etc/lodeline/proxy.yaml`, `/etc/lodeline/proxy/` (client, listener and CA files, upstream secrets) | `lodeline_proxy_conf_t` | read, list |
| `/etc/lodeline` itself | `lodeline_conf_t` | search only |
| `/var/lib/lodeline-proxy` (lock, JSON markers, `spool.db`, `registry.db` and their WAL files) | `lodeline_proxy_var_lib_t` | manage, lock, map |
| listener (default `127.0.0.1:8480`) | unreserved ports and `http_port_t` | bind, accept |
| control plane and upstreams | every port type | connect |

The proxy has its own config type, not `lodeline_conf_t`, so it cannot read the
server's or the sender's files under `/etc/lodeline`. A `secret_file` or key placed
outside `/etc/lodeline/proxy/` keeps another label and is denied; move it there or
label it `lodeline_proxy_conf_t`.

Upstream connections use `corenet_tcp_connect_all_ports`, the same rule as the
sender. A route may name an `https` origin on any port, and a named port label such
as `postgresql_port_t` or `http_cache_port_t` would otherwise deny it. This module
defines no SELinux booleans, so there is no switch to narrow it. What the proxy may
reach is bounded by its own destination checks and the per-route origins, not by
the port label. If the upstream ports are known, narrow the rule to
`corenet_tcp_connect_http_port` plus `corenet_tcp_connect_all_unreserved_ports`
and rebuild.

The proxy starts no process and writes no log file: logs go to stderr, which
systemd sends to the journal. Upstream TLS uses built-in roots, so it reads no
system trust store. Names resolve through `nsswitch`. The listener port rule
is the same as for the server: a port with any label other than `http_port_t` or
the unreserved one is denied, and `semanage port -l` shows the label of the port you chose.

The module is shared, so a host that already loaded it picks up this domain on the
next rebuild. After `restorecon -Rv /usr/bin/lodeline-proxy /var/lib/lodeline-proxy
/etc/lodeline` and a restart, `ps -eZ | grep lodeline-proxy` shows
`lodeline_proxy_t`. The proxy package never loads the module itself.

## Why `init_nnp_daemon_domain`

The units keep systemd's `NoNewPrivileges=yes` plus sandboxing
(`ProtectSystem=strict`, `ProtectKernelModules=yes`, …). Under `NoNewPrivileges`
the kernel blocks the exec-time SELinux domain transition unless the policy
grants `process2:nnp_transition` — otherwise it falls back to a *bounded*
transition and is denied. `init_nnp_daemon_domain(...)` grants exactly that, so
the daemons get **both** the systemd hardening **and** SELinux confinement with
no unit drop-in.

## Build + install (Rocky/RHEL 9)

The `selinux-policy-devel` package provides the devel Makefile. In the last command, keep only the services that are installed.

```sh
sudo dnf install -y selinux-policy-devel
make -f /usr/share/selinux/devel/Makefile lodeline.pp
sudo semodule -i lodeline.pp
sudo restorecon -Rv /usr/bin/lodeline* /var/lib/lodeline* /var/log/lodeline* /etc/lodeline
sudo systemctl restart lodeline lodeline-server lodeline-sender
```

Of the two commands below, the first shows the `lodeline_agent_t`, `lodeline_sender_t`, and `lodeline_server_t` domains. The second prints nothing when there are no denials.

Verify confinement + zero denials:

```sh
ps -eZ | grep lodeline
sudo ausearch -m avc -ts recent | grep lodeline
```

Remove: `sudo semodule -r lodeline`.

Verified on Amazon Linux 2023 (aarch64) in Enforcing mode: all three daemons run
confined, `lodeline-server` listens on its default port 8443, and `ausearch -m avc`
shows no lodeline denials.

`lodeline_server_t` can bind unreserved ports and `http_port_t` ports such as 8443.
A port that carries any other label, as `semanage port -l` shows, is denied. Relabel
it with `sudo semanage port -m -t http_port_t -p tcp <port>`.

> The `.deb` path is unaffected — Debian/Ubuntu use AppArmor, not SELinux. An
> AppArmor profile would be a sibling follow-up.
