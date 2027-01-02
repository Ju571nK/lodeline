# lodeline-server — Install & Operations Guide (Linux)

`lodeline-server` is the OSS reference collector. It receives posture events from
agents over **mTLS HTTPS**, persists them as per-host JSONL, serves a **signed
policy bundle** at `GET /v1/policy`, and exposes a bearer-gated read API for
fleet queries. It measures and aggregates; it does not block.

This guide is an end-to-end **production** deployment on Linux. It is distinct
from the lab walkthrough in
[`deployment-2machine-test.html`](deployment-2machine-test.html), which sets up
a throwaway VM for testing. The macOS agent side is covered in
[install-macos-agent.md](install-macos-agent.md).

Validated on **Rocky Linux 9 / RHEL 9** (the maintainer's environment).
Debian/Ubuntu works via the `.deb` package; deltas are called out inline.

---

## 1. Topology & ports

```mermaid
flowchart LR
    subgraph agent_host["agent host(s)"]
        lodeline["lodeline<br/>host daemon"]
        eventlog[("event log<br/>events-*.jsonl")]
        sender["lodeline-sender"]
        lodeline --> eventlog
        eventlog --> sender
    end

    subgraph server_host["server host"]
        server["lodeline-server<br/>POST /v1/events<br/>GET /v1/policy<br/>GET /v1/fleet/* (bearer)"]
    end

    sender -- "mTLS HTTPS :8443<br/>POST /v1/events" --> server
    server -- "GET /v1/policy" --> sender
```

- **Server inbound:** exactly **one** port, `8443/tcp` (the `bind` value), which
  all `/v1/*` routes share. When the enrollment listener is set (§3.2), add its
  port (`enroll_listener.bind`, for example `8444/tcp`), which serves only
  `POST /v1/enroll`.
- **Agent hosts inbound:** none. They only make **outbound** connections to
  `8443`, and to the enrollment port while they enroll. (Egress only, which
  suits locked-down endpoints.)

To front an MCP server with `lodeline-proxy`, which registers with this server
and adds a `proxy:` section, see [install-proxy.md](install-proxy.md).

---

## 2. Install

Pick one. The `.rpm`/`.deb` path is recommended for servers — it ships a
hardened, disabled-by-default systemd unit and a config example.

### Option A — `.rpm` / `.deb` from Releases (RHEL / Rocky / Debian), recommended

Download the package for your distro from the
[latest release](https://github.com/Ju571nK/lodeline/releases/latest). These are
**static** builds, so they run on any glibc — including RHEL/Rocky 9:

On RHEL, Rocky, or Fedora:

```sh
sudo dnf install ./lodeline-server-*.x86_64.rpm
```

On Debian or Ubuntu:

```sh
sudo apt install ./lodeline-server_*_amd64.deb
```

This installs `/usr/bin/lodeline-server`, the unit at
`/usr/lib/systemd/system/lodeline-server.service`, and
`/etc/lodeline/server.yaml.example`. The package depends on `openssl`, the
program enrollment signs with (§3.1), so the package manager installs it.

> Prefer to build the package yourself? `cargo install cargo-deb
> cargo-generate-rpm && packaging/build.sh server` produces them under
> `target/debian/` and `target/generate-rpm/`. A native (glibc) `.rpm` build
> also needs rpm's `find-requires` — install `rpm-build` on RHEL/Rocky first;
> `build.sh` stops with an error if it is missing.

You also need `lodeline-sign` (operator CLI) on a trusted workstation to produce
the signed policy bundle — install the `lodeline-signer` package or use `install.sh`.

### Option B — `install.sh` (binaries only)

```sh
curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/Ju571nK/lodeline/main/install.sh | LODELINE_PROFILE=fleet sh
```

Installs the six release binaries (`lodeline`, `lodeline-sender`, `lodeline-server`,
`lodeline-sign`, `lodeline-mcp`, `lodeline-hook`) to `~/.local/bin`. You then wire up the
systemd unit and config by hand (sections 4–6).

### Option C — build from source

The build writes `target/release/lodeline-server`:

```sh
cargo build --release --locked -p lodeline-server
```

> Build with `--locked`. Without the lockfile, cargo resolves a newer `notify-types` that needs Rust 1.91, and the build fails on Rust 1.88.

> **aarch64 (ARM) servers:** releases ship `aarch64` RPMs and `arm64` debs
> alongside the x86_64 ones, so an ARM server can use the packages above.

---

## 3. PKI / mTLS

mTLS is **on** only when all three TLS fields are set in `server.yaml`. With none
of them set the server runs **plain HTTP** (a startup WARN says so); never do
that off localhost. With only one or two set, the server refuses to start and
the error names the set and the missing fields.

You need: a CA, a **server cert** whose SAN matches the address agents will
connect to, and a **client CA** that signs each host's client cert. A single
self-managed CA can play both roles. The one change that matters in production
is the **`subjectAltName`**.

Run the `openssl` commands in this section and in §3.1 as root (`sudo -i`),
because `/etc/lodeline` belongs to root. `sudo` inside a root shell does no harm.

Run the block in `/etc/lodeline` or wherever you keep PKI material. It makes three things in this order:

1. The CA.
2. The server cert. The SAN MUST contain the exact host or IP that agents dial.
3. A client cert per host. Repeat this part for each agent host. The CN must be the host's host id (see below). With mutual TLS on, the server refuses events whose `host_id` is neither the CN nor a SAN DNS name of the certificate.

```sh
cd /etc/lodeline

openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout ca.key -out ca.crt -subj "/CN=lodeline-ca" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

cat > server.ext <<'EOF'
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
# Use the DNS name agents resolve, OR the literal IP if they dial by address:
subjectAltName = DNS:lodeline.example.com
# subjectAltName = IP:192.0.2.50
EOF
openssl req -new -newkey rsa:2048 -nodes -keyout server.key -out server.csr \
  -subj "/CN=lodeline.example.com"
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 825 -extfile server.ext -out server.crt

HOST_ID=<host_id>
cat > client.ext <<'EOF'
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
EOF
openssl req -new -newkey rsa:2048 -nodes -keyout client-hostA.key -out client-hostA.csr \
  -subj "/CN=$HOST_ID"
openssl x509 -req -in client-hostA.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 825 -extfile client.ext -out client-hostA.crt

rm -f *.csr *.ext ca.srl
```

Set `HOST_ID` to the host's host id. `client-hostA` is a file name label and carries no identity.
The server compares the CN, or a SAN DNS name, with the `host_id` of each events
request, without regard to ASCII case (§3.7). On a host that has the
agent installed, `sudo lodeline show host-id` prints it once the agent has run. Before
the first run it prints `no host_id yet` and exits 1. Then `sudo lodeline init-host-id
<uuid>` (a lowercase version 4 UUID, §9 step 1) creates it. Both need `sudo`, because the
state directory of a packaged host is `root:lodeline` 0750. Where the server has
`host_allowlist_path`, add the host id to that file and restart `lodeline-server`
before the host's events are accepted (§3.4, "Adding a host by hand"). A host that is
not on the list gets 404 `host_unknown`.
A `host_id` in an events request must be one plain folder name, 1 to 255 characters
of ASCII letters, digits, `.`, `_` and `-`, not starting with `.`. The server answers
400 `invalid_host_id` to anything else, before the allowlist check, and writes nothing.
The sender treats that 400 as an unexpected status: it advances its spool only when the
server accepts a batch, so the events stay in the spool, the sender retries with a backoff
and writes a `ServerProtocolViolation` record to its dead letter directory on each attempt,
until the host's `host_id` is changed to a value in that set. Once the agent's event files pass
25 GiB, or the oldest was last written more than 7 days ago, the agent deletes old files, unsent
ones too, until at most 10 GiB is left and none was last written more than 72 hours ago. It keeps
the file it is writing. The server logs one
`WARN` line, "events: host_id is not one plain path component; rejecting", with the
`host_id` length (`host_id_len`) and the sender's certificate fingerprint and common name
(`peer_fingerprint`, `peer_cn`). It does not log the value, so search the server log for
that message.

Ship `ca.crt` + the host's `client-hostA.{crt,key}` to that agent host (the
sender's `server_ca_path` / `client_cert_path` / `client_key_path`). Keep
`ca.key` offline/secured. On a packaged Linux host the sender runs as `lodeline`,
so give it the key: `sudo install -o lodeline -g lodeline -m 0600 client-hostA.key
/var/lib/lodeline-sender/client.key`.

Once the files are on the host, remove the host's key and certificate from the
server, so that no copy of the host's private key stays on it:
`sudo rm -f /etc/lodeline/client-hostA.key /etc/lodeline/client-hostA.crt`.

The sender does not renew a certificate made this way: you make a new one before it
expires. A host joins the sender's own renewal by enrolling once (§3.3, §3.5).

**Let the server read its key.** The packaged unit runs the server as `lodeline`,
and `openssl` made `server.key` for root. Give the group `lodeline` read access, or
the server cannot start with mTLS. The service can then read the key and cannot
change it:

```sh
sudo chown root:lodeline /etc/lodeline/server.key
sudo chmod 0640 /etc/lodeline/server.key
```

The enrollment CA key (§3.1) is the exception: the server refuses it when group
or others have any permission bit, so `lodeline` must own it, with mode 0600. The
server never reads `ca.key`, so keep it offline as above.

> **SAN is the #1 mTLS gotcha.** If agents dial `https://192.0.2.50:8443` but
> the cert SAN only has a DNS name, the TLS handshake fails. Put the literal
> `IP:` in the SAN, or give agents a resolvable DNS name.

### 3.1 Automated enrollment (B-mint) — optional

Instead of hand-running `openssl` per host (§3 step 3), the server can mint a
host's client cert from a CSR, gated by a single-use, TTL, per-host token. A PMS
(Ansible/Intune) — already enrolled — calls the endpoint on a new host's behalf
and stages the bundle. Enrollment is **off** unless configured, and the server
**refuses to enable it without mTLS** (no cleartext cert minting).

**1. Issue an intermediate CA from your offline root** (the server only ever
holds the intermediate; the root key stays offline):

```sh
openssl req -new -newkey rsa:2048 -nodes -keyout int.key -out int.csr -subj "/CN=lodeline-enroll-intermediate"
openssl x509 -req -in int.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 1825 \
  -extfile <(printf "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign") -out int.crt
sudo install -o lodeline -g lodeline -m600 int.key /etc/lodeline/enroll-int.key
sudo install -m644 int.crt /etc/lodeline/enroll-int.crt
```

The commands above ran in `/etc/lodeline`, so `ca.key` and the files this step
made are still there. Move `ca.key` off the server, for example onto removable
storage you keep offline (do it after you have made every certificate that needs
it). Then delete what `enroll-int.key` and `enroll-int.crt` replace: `int.key`,
the request `int.csr`, the copy `int.crt` and the serial file `ca.srl` (the
cleanup at the end of §3 ran before this step made them). In the `mv` command below, `/media/offline-usb/ca.key` stands for your offline mount.

```sh
sudo mv /etc/lodeline/ca.key /media/offline-usb/ca.key
sudo rm /etc/lodeline/int.key /etc/lodeline/int.csr /etc/lodeline/int.crt /etc/lodeline/ca.srl
```

**2. Configure `server.yaml`** (requires a configured `host_allowlist_path` and
the mTLS triple; both are enforced at boot, else enrollment stays off). These
keys are parts of one file: §5 shows the whole `server.yaml` with mutual TLS and
enrollment, ready to copy.

```yaml
enroll_ca_cert_path: "/etc/lodeline/enroll-int.crt"
enroll_ca_key_path:  "/etc/lodeline/enroll-int.key"   # owned by lodeline, 0600, or enrollment disables
enroll_tokens_path:  "/var/lib/lodeline-server/enroll-tokens.json"
enroll_cert_days: 30                                # lifetime of each issued certificate; the server allows renewal from half of it (§3.4), and `lodeline-sender` asks at 60% to 75% (§3.5)
host_allowlist_path: "/var/lib/lodeline-server/host-allowlist.json"   # REQUIRED (restrictive set)
```

The server rewrites the allowlist each time a host enrolls. It writes a new file
and renames it over the old one, so the file ends up mode 0600 and owned by the
service account `lodeline`, whatever it was before. The path must sit
in a directory the service can write. The unit makes only
`/var/lib/lodeline-server` and `/var/log/lodeline-server` writable, so keep the
file in the first. A configured path whose file does not exist adds no restriction,
and the server logs a warning at start that says so; enrollment stays off until the
file exists. Create it before you start the server. The `restorecon` line below is for SELinux hosts (Rocky and RHEL) only.

```sh
sudo install -d -o lodeline -g lodeline -m 0750 /var/lib/lodeline-server
echo '{"hosts":[]}' | sudo -u lodeline tee /var/lib/lodeline-server/host-allowlist.json
sudo restorecon -R /var/lib/lodeline-server
```

Without the `restorecon`, SELinux keeps the generic `var_lib_t` label on the new
directory and the server cannot read the file.

The server validates the intermediate at boot (CA:TRUE, key⇄cert match, 0600),
that it can run `openssl`, and that it can write next to the allowlist. A failed
check logs an `enroll:` line naming the cause, and enrollment stays off. A key or
certificate the server cannot read is named with its path and the OS error; a
`does not match` line means the key belongs to another certificate. Signing
puts its temporary files in `/var/lib/lodeline-server`, in short-lived
`lodeline-enroll-*` directories that are removed when signing ends.

An allowlist that sat at `/etc/lodeline/host-allowlist.json` cannot be rewritten
by the unit, so every enrollment failed after it spent the token. Copy the file
to `/var/lib/lodeline-server/` and give it to `lodeline` (on an SELinux host run
`restorecon -R /var/lib/lodeline-server`), set `host_allowlist_path` to the new
path, restart the server, check that enrollment is on (the server's journal shows a line that starts with `enroll: enabled`), and then delete the old
file. Keep the old file until the restart: a server that finds no file at its
configured path accepts events from every host that holds a valid certificate.

**3. Issue a token** (server host; prints the plaintext once — only its hash is
stored). Run it as the service account:

```sh
sudo -u lodeline lodeline-server enroll-token --config /etc/lodeline/server.yaml --host-id <agent-host_id> --ttl 1h
```

The command prints `enrollment token: <opaque>`. Give the token to the PMS for that host. To issue the token before the agent has run, set the host's id with `lodeline init-host-id` (§9).

The subcommand is one way to make a token. The other is the HTTP mint of §3.6,
for a caller that cannot get a shell on this host; both make a token that redeems
the same way.

The command replaces the token file and creates `<enroll_tokens_path>.lock`, both
owned by the user that runs it and mode 0600. The server runs as `lodeline`, so
the command must run as the owner of the token file's directory. Run as root in a
directory that another account owns, it refuses before it writes anything, and it
prints that directory and its numeric owner. It also accepts only a lowercase,
hyphenated version 4 UUID as `--host-id`, the form the agent stores. A token for
another spelling could never be redeemed by the agent.

**4. Enroll.** On the new host, make its private key and a CSR with
`CN=<host_id>`. `lodeline-sender csr` needs no `openssl` binary, so it also works on
Windows. It writes an ECDSA P-256 key (mode 0600 on unix) and refuses to replace a
file that exists:

```sh
sudo lodeline-sender csr --host-id <host_id> --key-out /var/lib/lodeline-sender/client.key --csr-out host.csr
```

Use the next block only if you make the key and the CSR with `openssl` and not with `lodeline-sender csr`. Run it instead of the block above, not after it:

```sh
openssl req -new -newkey rsa:2048 -nodes -keyout host.key -out host.csr -subj "/CN=<host_id>"
```

The key stays on the host. The sender runs as `lodeline` and can write only
`/var/lib/lodeline-sender`, so the key goes there. Run as root, `csr` gives the
key to the owner of its directory only when the path of that directory has no
link in it and every parent of it is a root-owned directory that group and others
cannot write. The packaged directory meets that, so the key becomes
`lodeline:lodeline` with mode 0600. Otherwise the key stays root-owned, `csr`
says so on stderr, and you run `chown` on it yourself. For one host, `sudo
lodeline-sender enroll` (§3.3) does this whole step from a file. The PMS then
sends the CSR to the endpoint over mTLS:

```sh
curl --cert pms.crt --key pms.key --cacert ca.crt \
  -X POST https://lodeline.example.com:8443/v1/enroll \
  -H 'content-type: application/json' \
  -d "{\"token\":\"<opaque>\",\"host_id\":\"<host_id>\",\"csr_pem\":\"$(awk '{printf "%s\\n",$0}' host.csr)\"}"
```

The answer has this shape:

```text
{"client_cert_pem":"...", "ca_chain_pem":"...", "host_id":"...", "not_after":"...", "serial":"..."}
```

The server signs with a **fixed client-cert profile** (`CA:FALSE`, `clientAuth`,
`subjectAltName=DNS:<host_id>`), re-inspects the issued cert, adds the host to
the allowlist, and writes a signed line to `enrollment-audit.jsonl` (an `issued`
line; the HTTP mint of §3.6 adds a `token_minted` line when it makes a token, with
two fields that no other line has). With the
paths of §5 the file is `/var/lib/lodeline-server/events/enrollment-audit.jsonl`
(it sits in the directory of `high_water_path`, which is `events_out_dir` when
unset). On the host,
write `client_cert_pem` followed by `ca_chain_pem` to the sender's
`client_cert_path`, and use the key from the first command as `client_key_path`
(§7). When `client_ca_path` holds only the root, a file with the leaf alone fails
the TLS handshake. Tokens are single-use; a failed mint spends the token (issue
a fresh one). Every token failure returns a generic `403 enrollment_denied`.

> Enrollment **mints** certs (Part B). Read-only **artifact** serving (Part A,
> §5.1) is separate. With mutual TLS on, `POST /v1/events` binds each host's
> certificate to its host_id unless you set
> `events_require_cert_host_match: false` (§3.7); certificates from
> `/v1/enroll` already match. The server has no CRL or OCSP revocation, and
> it does not attest that a key was made on the host. §3.4 says what removes a
> host and what keeps working until its certificate expires.

### 3.2 Enrollment listener (self-enrollment), optional

A host that has no client certificate cannot reach `/v1/enroll` on the main
port, because that port asks every client for one. The enrollment listener is a
second TLS port for this case. It presents the main server certificate
(`tls_cert_path`, `tls_key_path`), asks for no client certificate, and serves
only `POST /v1/enroll`. The token in the request is the credential. Both ports
share one token file, one audit chain and one allowlist, so a token works once,
on either port. It is off unless `enroll_listener` is set.

**1. Configure `server.yaml`** on top of §3.1 and the mTLS triple (§5 shows the
whole file):

```yaml
enroll_listener:
  bind: "0.0.0.0:8444"
```

The server refuses to start when:

- `enroll_listener` is set without `tls_cert_path`, `tls_key_path` and
  `client_ca_path`.
- `enroll_issuer_fingerprints` is set too, even as an empty list. The listener
  takes no client certificate, so the issuer gate would deny every caller. Where
  you need the issuer gate (#211), keep the listener off and enroll through the
  main port (§3.1).
- `enroll_listener.bind` equals `bind`.
- `events_require_cert_host_match` is `false`. With the key absent it is on
  whenever mutual TLS is on (§3.7). With `false`, any fleet
  certificate can post events as any host, so one leaked token would give a
  certificate that speaks for the whole fleet. Certificates from `/v1/enroll`
  already match. Reissue hand-made certificates whose CN is not the host_id
  (§3 step 3) before you remove the `false`.
- Enrollment is off, because a §3.1 check failed. The `enroll:` warning above
  the error names the check.

The server binds both ports before it serves either and logs one
`starting lodeline-server (mTLS)` line with `bind` and `enroll_bind`. If either
listener stops, the process exits non-zero and systemd restarts it.

**2. Probe it** from a host, with the server running (§7), with the CA and no
client certificate. A made-up
token answers 403, which shows that the port, the server certificate and the
token check work:

```sh
curl --cacert ca.crt -X POST https://lodeline.example.com:8444/v1/enroll \
  -H 'content-type: application/json' \
  -d '{"token":"x","host_id":"00000000-0000-4000-8000-000000000000","csr_pem":"x"}'
```

The answer is HTTP 403 with this body:

```text
{"error":{"code":"enrollment_denied","message":"enrollment denied"}}
```

**3. Enroll** with the request from §3.1 step 4, sent to the enrollment port
with no `--cert` or `--key`. Then install the certificate as in §3.1.

| Answer | Meaning |
|---|---|
| 200 | The certificate was issued and the host is on the allowlist. |
| 400 or 422 | The request is malformed. |
| 403 `enrollment_denied` | The token is unknown, spent, expired or for another host_id, or the CSR CN is not the host_id. Retrying does not help; issue a new token. |
| 413 | The body is over 17 KiB (the CSR limit is 16 KiB). |
| 415 | The request has no `content-type: application/json`. |
| 421 | A second request on one connection. Send each request on a new connection. |
| 500 | A server fault. The token may be spent: read the server log, then issue a new token. |
| 503 `busy`, `Retry-After: 1` | Another enrollment is running. Retry after a second. |
| Connection closed before the TLS handshake | The source's rate limit, or the listener is full. curl exits 35 with `Connection reset by peer` or `SSL_ERROR_SYSCALL`. Wait about a minute, then retry. |

**Limits.** They are fixed, not configured:

- Per source address: 10 connections, then 1 every 6 s. IPv6 sources in one
  /64 share a count.
- One request per connection, on HTTP/1.1 and HTTP/2.
- At most 64 connections at once on the port.
- A connection closes 15 s after it is accepted, unless its request is being
  processed. Then it closes once the answer is written.
- A body of at most 17 KiB.

**What is logged.** Only the request that redeems a token writes to
`enrollment-audit.jsonl` (the path is in §3.1): an `issued` line, or `denied` with reason
`sign_failed` when signing fails after the token is reserved. The port cannot
add more than one line per token to the chain. (The HTTP mint of §3.6 adds one
`token_minted` line per token it makes, on the main listener.) Every other denial on this
port, the rate limit included, logs a warning `enroll request refused` with
`reason` and `source`. Each reason logs at once the first time. Later ones in
the next minute are only counted, and the count (`suppressed`) appears on the
next line for that reason after the minute. The `enroll: issued client cert`
line carries the host's `peer` address. These lines show by default.
`RUST_LOG` changes the level (§7).

**Exposure.** Open the port only to the networks hosts enroll from (§6). Put
no load balancer or TLS proxy in front of it. The limits count TCP source
addresses, so a balancer would put every host in one count, and a TLS proxy
would show hosts its own certificate instead of the server's. The limits stop
one source, not many. A flood from many addresses can stop enrollment, but not
the main port, so filter it at the firewall.

### 3.3 Enroll a host with an enrollment file

`lodeline-sender enroll <file>` enrolls one host from a single JSON file. It stores
the host_id through the agent, makes the host's key, sends one CSR to the
enrollment listener (§3.2) while it trusts only the CA in the file, checks the
certificate it gets back, and writes `sender.yaml` (with `renew_client_cert: true`, which turns on
certificate renewal, §3.5), the server CA and the policy keystore. It enables and
starts nothing. Run it as root on the packaged Linux
layout. It is not supported on Windows yet and exits 1 there.

**The file.** The `lodeline_enrollment` value is the format version. This build
reads version 1 and refuses any other. It warns about each field it does not
know, by name. The file is at most 64 KiB, and a file that group or others can
write is refused. It holds a single-use token, so keep it mode 0600.

| Field | Meaning |
|---|---|
| `lodeline_enrollment` | `1` |
| `host_id` | Lowercase, hyphenated version 4 UUID. The token is bound to it. |
| `token` | The token `lodeline-server enroll-token` printed, or the one the HTTP mint of §3.6 returned. |
| `enroll_url` | Origin of the enrollment listener, for example `https://lodeline.example.com:8444`. HTTPS, with no path, query, fragment or user name. |
| `server_url` | Origin of the main listener. It becomes the sender's `server_base_url`. |
| `server_ca_pem` | PEM `CERTIFICATE` blocks only: the CA of the server certificates and of the issued client certificate. A private key block is refused. |
| `policy_keystore` | The keystore document, with at least one key, as shown below. Written as the agent's policy-signing keystore. |
| `expires_at` | Optional RFC 3339 time. A hint for messages; the server decides. |

The keystore holds the public half of your signing key (§4). Each entry in
`pubkeys` has `id`, `ed25519_pubkey_b64` (the base64 of the 32-byte public key that
`lodeline-sign keygen` wrote to `signing-key.json`) and `valid_from` and
`valid_until` as RFC 3339 times. A complete file, with the PEM and the key
shortened:

```json
{
  "lodeline_enrollment": 1,
  "host_id": "3f2c6a1e-8b4d-4c2a-9e7f-1a2b3c4d5e6f",
  "token": "<token>",
  "enroll_url": "https://lodeline.example.com:8444",
  "server_url": "https://lodeline.example.com:8443",
  "server_ca_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "policy_keystore": {
    "pubkeys": [
      {
        "id": "prod-key-1",
        "ed25519_pubkey_b64": "<PUB from signing-key.json>",
        "valid_from": "2025-01-01T00:00:00Z",
        "valid_until": "<end time, RFC 3339 UTC>"
      }
    ]
  }
}
```

In this example, `<end time, RFC 3339 UTC>` stands for a time after today, written like
`YYYY-MM-DDTHH:MM:SSZ`. The keystore command below computes one.

With separate server and client roots, put both roots in `server_ca_pem`. The
client root then also vouches for server certificates. The issued certificates
are client-authentication only, so that does not let a client certificate act as
a server certificate.

**Make the keystore** on the workstation that holds `signing-key.json` (§4), so the
secret never reaches the server. The key file has the secret and the public half;
this copies only the public half. The `id` is the one you gave `lodeline-sign
keygen --id`, because a signed policy names its key by that id and the agent looks
it up. The agent accepts a key from `valid_from` up to, not including,
`valid_until`, and refuses a policy signed with it outside that span. So start
the span a day back, to cover a host clock that runs behind, and end it when you
plan to replace the key. This one lasts a year from now. `jq` 1.6 or later is
needed:

```sh
jq '{pubkeys: [{id: .id, ed25519_pubkey_b64: .ed25519_pubkey_b64,
  valid_from: (now - 86400 | floor | todate),
  valid_until: (now + 365 * 86400 | floor | todate)}]}' signing-key.json > policy-signing-pubkeys.pem
```

Copy `policy-signing-pubkeys.pem` to the server host. It is a JSON file despite the
name.

**Make the enrollment file** on the server host, in a directory you can write, from
the CA that signed the server certificate and that keystore. On macOS, write the `H=` line below as `H=$(uuidgen | tr 'A-Z' 'a-z')`.

```sh
H=$(cat /proc/sys/kernel/random/uuid)
T=$(sudo -u lodeline lodeline-server enroll-token --config /etc/lodeline/server.yaml --host-id "$H" --ttl 1h)
(umask 077; jq -n --arg host_id "$H" --arg token "$T" \
   --arg enroll_url https://lodeline.example.com:8444 \
   --arg server_url https://lodeline.example.com:8443 \
   --rawfile server_ca_pem /etc/lodeline/ca.crt --slurpfile ks policy-signing-pubkeys.pem \
   '{lodeline_enrollment: 1, host_id: $host_id, token: $token, enroll_url: $enroll_url,
     server_url: $server_url, server_ca_pem: $server_ca_pem, policy_keystore: $ks[0]}' > "$H.json")
```

Copy `$H.json` to the new host over a channel you trust.

**Enroll.** On the new host, with the agent and the sender installed:

```sh
sudo lodeline-sender enroll host.json
```

Before it writes anything, it prints to stderr what the file makes the host
trust: the two URLs, each CA certificate's subject and SHA-256 fingerprint, and
each policy key's id, validity and fingerprint. It warns when the two URLs name
different hosts. Compare the fingerprints with `openssl x509 -fingerprint
-sha256 -noout -in ca.crt` and the `lodeline-sign keygen` output. There is no
prompt. A key in the file is the key the agent accepts signed policy from.

Every refusal that needs no server runs first, then it runs `lodeline
init-host-id`, makes the key (mode 0600) and only then sends the token. The
certificate is the first file written after the answer. A rerun reads what is on
disk, so it either finishes without the network or says when a new token is
needed. When a run changes nothing, it makes no request.

On the packaged layout the files are:

| File | Path | Owner, mode |
|---|---|---|
| client key | `/var/lib/lodeline-sender/client.key` | `lodeline:lodeline` 0600 |
| client certificate (leaf, then chain) | `/var/lib/lodeline-sender/client.crt` | `lodeline:lodeline` 0644 |
| server CA | `/etc/lodeline/server-ca.pem` | `root:root` 0644 |
| policy keystore (JSON, despite the name) | `/etc/lodeline/policy-signing-pubkeys.pem` | `root:root` 0644 |
| sender config | `/etc/lodeline/sender.yaml` | `root:root` 0644 |

A file takes the owner of its directory only when enroll created it in this run,
through the descriptor, and only when that directory is not root-owned. It never
changes the owner of a file, a path or a directory that already exists, and it
refuses a link, a FIFO or a hard link where it writes. As root it also uses
each output directory through its resolved parent, so the path that is checked is
the path that is opened, and it requires every parent of that directory to be a
root-owned directory that group and others cannot write. As root it creates only
the last component of a directory; without root it creates the whole path. When it
has to create `/var/lib/lodeline-sender` itself, the key stays root-owned until
systemd, or `systemd-tmpfiles --create`, gives that directory to `lodeline`; the
packages create it for you. Pass `--config`, `--state-db`, `--events-dir`,
`--control-socket`, `--keystore` and `--sender-dir` together to enroll a user-mode
agent without root. Enroll never creates the sender's log directory.

When it finishes it makes one request to the main port over mTLS and warns if
that fails, for example when the main listener's certificate is not under the CA
in the file, or when `client_ca_path` lacks the enrollment root. The exit code
stays 0 and the files stay. Then enable the units:

```sh
sudo systemctl enable --now lodeline lodeline-sender
```

A running agent loads the keystore only at start, so restart it if it was
running. The file is kept; its token is spent, and it still holds only public
material (the CA and the public policy key), so delete it when you no longer
need it.

| Exit | Meaning |
|---|---|
| 0 | Enrolled, or already enrolled |
| 1 | Failed. Read the message |
| 2 | The enrollment file is bad, or the usage is wrong |
| 3 | This host has another host_id. `sudo lodeline show host-id` prints it on a host installed from the packages. An existing `sender.yaml` that names another host_id also exits 3, and is checked before the CA and the keystore |
| 4 | A path enroll would write is not free: the file exists with other content, the path is a link or not a regular file, the file has another hard link, or it cannot be read (larger than 64 KiB, or a read failure). An existing key that is not P-256 also exits 4, and so does an existing certificate that has no key beside it or that this host cannot use (it is for another key or host, has expired, is not valid yet, does not chain to the file's CA, or is not valid for client authentication). Enroll never replaces one |
| 5 | The token was refused or may be spent. Issue a new token |
| 6 | The listener could not be reached or trusted, or stayed busy. The token was not used |

| State left behind | A rerun with the same file |
|---|---|
| Nothing written | Full run |
| host_id stored, no key | Full run |
| Key, no certificate | Reuses the key. If an earlier run spent the token and lost the answer, the server answers 403, enroll exits 5, and a new token for the same host_id works |
| Key and certificate, other files missing | No request; writes the rest |
| Fully enrolled | No request; exit 0 |
| A file for another host_id | Exit 3 |
| A foreign certificate, or one that has expired | Exit 4. For an expired one the message names the steps in §3.5 |

When the server's certificate fails enroll's checks (another key or host, not
under the CA in the file, expired, or more than five minutes ahead of this
host's clock), enroll saves what the server sent as `client.crt.rejected`, prints
the path and the reason, and exits 5. The token is spent. If the cause is this
host's clock or the file's `server_ca_pem`, fix it, move that file to
`client.crt` and run enroll again. Otherwise fix the server's enrollment CA and
issue a new token. A certificate up to five minutes ahead of the clock is
accepted with a warning.

---

### 3.4 Certificate renewal (server side)

A host that holds a certificate from `/v1/enroll` can get a new one without a
token. `POST /v1/renew` is served on the main port, where the client certificate
the host presents is its credential. It is on whenever enrollment is on, and it
has no setting of its own. `lodeline-sender` calls it by itself on a host that
`enroll` set up (§3.5); the `curl` below shows the request for a host that does not run the sender.

The host makes a CSR for a **new key** (`lodeline-sender csr` writes both) and
posts it. The host id is the CN of the certificate it presents, so the body has
no `host_id`. In the commands below, `client.crt` is the file that `enroll` wrote, which holds the leaf and then the intermediate.

```sh
lodeline-sender csr --host-id <host_id> --key-out client.key.new --csr-out renew.csr
curl --cert client.crt --key client.key --cacert ca.crt \
  -X POST https://lodeline.example.com:8443/v1/renew \
  -H 'content-type: application/json' \
  -d "{\"csr_pem\":\"$(awk '{printf "%s\\n",$0}' renew.csr)\"}"
```

The answer has this shape:

```text
{"ca_chain_pem":"...", "client_cert_pem":"...", "host_id":"...", "not_after":"...", "serial":"..."}
```

A certificate from an intermediate enrollment CA is presented as the leaf followed
by the intermediate, because `client_ca_path` holds only the root. `lodeline-sender
enroll` writes `client.crt` that way, and renewal returns the same two parts, to be
written the same way (§3.1 step 4).

The answer has the fields `/v1/enroll` returns, and the certificate has the same
fixed profile and `enroll_cert_days` lifetime. The checks run in this order:

| Check | Answer |
|---|---|
| Enrollment is off, or the audit file could not be read at start | 404 `enroll_not_configured` |
| No client certificate, or its CN is not a UUID | 403 `renewal_denied` |
| The certificate does not verify against the CA in `enroll_ca_cert_path` alone, is expired, or is not for client authentication | 403 |
| The host is not on the allowlist | 403 |
| Less than half of the certificate's own validity has passed | 409 `too_early`, with `Retry-After` in seconds to the half point, at most 3600 |
| The certificate is not the host's newest (below) | 403 |
| The CSR is invalid, names another host, or carries the key of the presented certificate | 400 |
| The body is over 17 KiB | 413 |
| Signing or the audit write failed | 500 `sign_failed`, and no certificate is issued |

Every 403 has the same body. The reason goes to the log, at most one line a
minute for each reason. The first certificate in `enroll_ca_cert_path`, the one that
signs, is the trust anchor, and it may be an intermediate; any further certificate in
the file is not trusted for renewal. A certificate from your own PKI (§3 step 3)
cannot renew here, because it does not verify against the enrollment CA. Such a host
enrolls once, and renews from then on.

**Which certificate may renew.** For each host id the server keeps the newest
certificate it issued, from `/v1/enroll` or `/v1/renew`, and rebuilds that at
start from `enrollment-audit.jsonl` (the path is in §3.1). A host renews from that certificate. When an
answer was lost, the one before it may ask again with the same CSR bytes. The
server issues at most three certificates for one presented certificate and then
answers 403. The first refusal for each presented certificate is written to the
audit file as a signed `denied` line with the reason `renewal_superseded`. Later
ones reach only the log. Each renewal is one signed `issued` line with the reason
`renewed`, and its `caller_fingerprint` is the blake3 of the certificate the host
presented. A `token_minted` line (§3.6) is not a certificate, and the rebuild
ignores it.

What follows from that:

- **Re-enrolling supersedes.** A new enrollment makes a new newest certificate,
  so every certificate of the older chain stops renewing at once. This is the
  way to cut off a copy of a host's key and certificate. It does not end the
  validity of a certificate already issued.
- **A copy that renews first wins the race.** The real host then gets 403, and the
  audit file shows one `renewed` line and then one `denied` line with the reason
  `renewal_superseded`, both with the older certificate's `caller_fingerprint`.
  Re-enroll the real host.
- **A host with no entry** (an empty or missing audit file, or an enrollment from a
  release before renewal whose line has no serial) renews, and the server records
  the result from the renewal line, so a restart keeps it: the same CSR from the
  same older certificate can still ask again, within the cap of three.

**At start.** A missing audit file means no entries. Lines that do not parse are
skipped, with one warning that counts them. A file that exists but cannot be read
turns renewal off, with one `renew:` error line, until you fix it. Enrollment
keeps working. Rotating or deleting the file breaks nothing, because the entries
are rebuilt from what is left. The server then forgets which certificate is the
newest for each host, so an older certificate that is still valid can renew once
more.

**What renewal needs.** The enrollment CA key stays on the server, with the same
boot checks as enrollment. An allowlist that cannot be rewritten turns enrollment
off, and renewal with it, even though renewal never writes the allowlist.

**Adding a host by hand.** The server reads the allowlist at start only, so a
host id you add to the file yourself also needs a restart of `lodeline-server`.
Until then the host's events, policy and rule packs answer 404 `host_unknown`
and a renewal answers 403, with the reason `not_allowlisted` in the server log.
A host that enrolls through `/v1/enroll` needs no restart.

**Removing a host.** There is no CRL or OCSP. Remove the host id from
`host_allowlist_path` and restart `lodeline-server`, because the file is read at
start. From the restart, events, policy and rule packs answer 404 `host_unknown`
and renewal answers 403. The certificate already issued keeps working for the
host's TLS handshake until its `notAfter`, 30 days by default, and a connection
opened before then can stay open past it until the next reconnect.

### 3.5 Certificate renewal (on the host)

A host that `enroll` set up keeps its certificate and key current by itself. The
running `lodeline-sender` reads the validity of the certificate it holds and renews
between 60% and 75% of it, at a point that depends on the host_id so that hosts
enrolled together do not renew together. For the default 30 day certificate that is
between day 18 and day 22.

Renewal is on because `enroll` writes `renew_client_cert: true` into `sender.yaml`.
Without that line the sender does not renew, does not touch the certificate
directory and sends no request to `/v1/renew`. That is the case for a host whose
`sender.yaml` was written by an older `enroll` (before v0.14.5) or by hand. If an
earlier `enroll` issued the certificate, add `renew_client_cert: true` to `sender.yaml`
and restart the sender. A host whose certificate you made yourself (§3) is renewed only
after it enrolls once (§3.3), because the server refuses to renew a certificate its
enrollment CA did not issue, so the line alone does not help. When `enroll` runs on a
host whose `sender.yaml` lacks the line, it leaves the file as it is and prints the line
to set. `lodeline-sender doctor` shows which case a host is in on its `certificate
renewal` line: `off` (an `[INFO]` line, since off is the intended state where you make the
certificates yourself) where the line is not set, a warning where it is set and a path is
missing, and `on` where the sender will try.

Renewal needs `server_ca_path`, a client
certificate and a client key in `sender.yaml`, as `enroll` writes them. It also needs
the account the sender runs as to own the live `client.key` and to be able to create
files in the directory of the key and in the directory of the certificate (they may be
two directories). The packaged service runs as `lodeline`, and `enroll` run as root
gives its files to the owner of the packaged directory. A sender that does not own its key does not renew. That is the case for a
sender run as root over a key that `lodeline` owns, and for a key that `enroll` left
root-owned (§3.3). The sender logs one error line that names the owner of the key.
Give the key to the account the sender runs as, or run the sender as the owner of the
key, and restart it. Until then the host has to be enrolled again before its
certificate expires.

**What a renewal does.** The sender makes a new P-256 key and a CSR, posts it to
`/v1/renew` over its current certificate, and checks the answer on the host: the
certificate must be for the new key, name this host, chain to the CA in
`server_ca_path`, and be valid for client authentication. Only then does it replace
the files. The new key goes to `client.key` first and the new certificate to
`client.crt` second, each followed by a sync of that file's own directory, and the HTTP client the sender uses
for events and policy is replaced once, after both. A request in flight finishes on
the old client. No event is lost or sent twice because of the swap. The old key is
not wiped from disk when it is replaced.

The files in the certificate directory while a renewal runs are
`client.key.next` and `client.csr.next` beside `client.key`, and `client.crt.next`
beside `client.crt`. If the sender stops or
the host loses power at any point, the next start, or the next wake, repairs the
directory before anything else. The sender, not `enroll`, does this, so start it
before you run `enroll` on a host that stopped in the middle of a renewal.

| State on disk | What the sender does |
|---|---|
| A leftover `<name>.next.tmp`, or a `.next` file with two links | Removes the `.tmp` and reads the file as one |
| `client.key.next` only | Makes `client.csr.next` for it and asks |
| `client.key.next` and `client.csr.next`, no answer yet (the server was down, or the answer was lost) | Sends the same CSR bytes again. The server allows a capped repeat |
| `client.crt.next` is a good answer for `client.key.next` and is newer than `client.crt` | Replaces the key, then the certificate, and removes `client.csr.next` |
| The new key is live and the old certificate is still live | Replaces the certificate with `client.crt.next` |
| The new certificate is live and the old key is still live | Replaces the key with `client.key.next` |
| `client.crt.next` alone, with no readable `client.key.next` | Removes it |
| A `.next` file that is there and does not parse (a certificate, a key, or a CSR; an empty file included) | Removes it. A bad `client.key.next` takes `client.csr.next` with it. A bad `client.csr.next` (a CSR made for another key counts as bad) is removed alone and `client.key.next` stays: it may be the only copy of the key for a certificate that is live or stored, and the next request makes a new CSR for it. The live pair is not touched and the next wake asks again |
| `client.crt.next` does not expire later than the live certificate, or names another host (for example after `enroll` or a hand copy) | Removes the `.next` files and keeps the live pair |
| `client.crt.next` does not fit `client.key.next`, or fails the chain or client-authentication check | Removes only `client.crt.next`, keeps `client.key.next` and `client.csr.next`, and sends the same CSR again |
| A file the check needs cannot be read (a `.next` file that is a link, has another hard link or is over 64 KiB, or `server_ca_path`) | Removes nothing, logs `cannot settle the renewal files`, and tries again at the next wake |
| `client.key` or `client.crt` is missing | Logs an error that names the missing file and says to run `enroll`, and deletes nothing |
| `client.key` does not read as a PKCS#8 key and `client.crt` reads | Logs an error that says this sender does not renew while the key is in that form (an EC key in SEC1 form is one; the sender may still connect with it), deletes nothing, and the host must be fixed before its certificate expires: convert the key with `openssl pkcs8 -topk8 -nocrypt`, or enroll the host again |
| The live key and certificate do not match, and no `.next` file fits them | Logs an error that says to run `enroll`, deletes nothing, and the running sender keeps the client it has |

In the rows from the unreadable file down, the wake ends there: the sender sends no renewal request and
renames nothing until the files are readable and consistent again. The sender still
loads a live pair that was replaced on disk (an `enroll` run by hand), when the key and
the certificate match, in a wake that ended on an error for a file it could not read. A new certificate
from the server is held to the same rule as a stored one: it must be for the new key,
name this host, chain to the CA, and expire later than the certificate in use.

A renewal that fails (no answer, 5xx, a bad answer) is retried with the same CSR.
The first retry comes after about a fiftieth of the certificate's validity (at most
a minute), and each later one after twice as long, up to a tenth of the validity and
at most an hour. A 409 waits for the server's `Retry-After`, at most an hour. The
sender never retries a refusal quickly.

When the server refuses a renewal (403 or 404), the sender keeps `client.key.next` and
`client.csr.next`, does not delete the live pair, and sends the same request again later.

**What you see in the log.** Each failure line is printed at most once an hour.

| Line | What to do |
|---|---|
| `renewed the client certificate and key` | Nothing. |
| `this sender does not renew its client certificate: renew_client_cert is not set in sender.yaml` | Nothing, if the certificate is one you make yourself. To let the sender renew, enroll the host (§3.3). If an earlier `enroll` issued the certificate, add `renew_client_cert: true` to `sender.yaml` and restart the sender. |
| `renew_client_cert is set but ... is missing from sender.yaml` | Add the paths the line names, or remove `renew_client_cert`. The sender runs and does not renew. |
| `the server refused to renew this host's certificate` with status 403 | Either this certificate is no longer the newest one issued for the host (the host was enrolled again, or a copy of its key renewed first), or the server already issued three certificates for it, or the host is not on the allowlist. Check the server's audit file for this host (§3.4): a `renewal_superseded` line means the certificate was replaced, so enroll the host again with a new token before the certificate expires. Without one, check the allowlist. |
| The same line with status 404 | The server does not offer renewal: enrollment is off there, its audit file cannot be read, or it is older than v0.14.4. Fix the server, or enroll the host again. |
| `certificate renewal failed` | The server could not be reached or answered with an error. The sender retries. It is an error line, not a warning, when less than a tenth of the validity is left (3 days of 30). |
| `certificate renewal is off: this account cannot create files in the directory of client.key or of client.crt` | The sender runs as its own account and must be able to create files beside `client.key` and beside `client.crt`. A directory that `enroll` made as root belongs to root. Give it to the sender account (`systemd-tmpfiles --create` does it for the packaged layout) and restart the sender. Events keep flowing meanwhile. |
| `certificate renewal is off: client.key is owned by uid ...` | The sender does not run as the owner of `client.key`, so a renewal would make a key it could not read at its next start. Run the sender as the account that owns the key, or give the key to that account, and restart. Events keep flowing meanwhile. |
| `client.key ... missing`, or `client.key and client.crt do not match` | See the last rows of the table above. Enroll the host again with a new token (move both files aside first). |
| `client.key does not read as a PKCS#8 key` | The key is damaged, or it is in another form such as SEC1 (EC) or PKCS#1 (RSA). The sender may connect with it, but it does not renew the certificate. Convert the key with `openssl pkcs8 -topk8 -nocrypt -in client.key -out client.key.new`, put `client.key.new` in place of `client.key` (keep its owner and mode 0600) and restart the sender, or enroll the host again with a new token. |
| `cannot settle the renewal files` | A file could not be read, or is a link or has two links. Fix the file named in the line. |
| `client certificate expired at ...` | See below. |

**After expiry.** The sender does not stop and asks nothing. It reads the files again
every 5 minutes and uses a new pair as soon as one is there, with no restart. To
give an expired host a new pair, issue a new token (`lodeline-server enroll-token
--host-id <host_id>`), move `client.crt` aside (and `client.key` for a new key;
otherwise the old key is kept), and run `enroll` again. If `enroll` exits 4 and names
another file, move that file aside too: it compares the CA file, the keystore and
`sender.yaml` byte for byte with what the new enrollment file would write (a
`sender.yaml` that differs only by lacking `renew_client_cert` is kept, with a warning). Enrolling
again also supersedes the older chain on the server (§3.4).

**One connection can outlive the certificate.** The server checks a client
certificate when a connection starts. A connection opened before the certificate
expired can stay open and carry requests past `notAfter`. The sender opens a new
connection after a renewal, so it presents the new certificate; for a host that
cannot renew, the first failure comes at the next reconnect.

**What `doctor` checks.** `lodeline-sender doctor` prints the `certificate renewal` line
from the same decision the sender takes at start. It does not repeat the checks the
sender makes then (who owns the key, its form, whether the pair matches), because they
need the key, which `doctor` never reads. `on` therefore means that the config asks for
renewal; a sender that cannot renew says why in its log at start. On Windows renewal is
off, with one log line at start, and `enroll` is not supported there either.

### 3.6 Mint tokens over HTTP, optional

`lodeline-server enroll-token` (§3.1) needs a shell on the server host. A web
console cannot run it, so the server can also make a token over HTTP for a
console that holds the credential below: `POST /v1/enroll-tokens` on the main (mutual TLS) listener.
The console's enrollment route uses it, and its Enroll a host page calls that route. The console's side is in the
[console README, "Enroll a host"](../apps/manager/README.md#enroll-a-host). The token
redeems on the enrollment listener (§3.2) exactly like one from the subcommand.
The route does not exist unless `enroll_mint:` is in `server.yaml`. A server
older than v0.14.5 ignores the key without a word, so the route answers 404.

```yaml
enroll_mint:
  verifiers: "/etc/lodeline/enroll-mint-verifiers.json"   # required
  ttl_seconds: 3600     # lifetime of a token, 60..=86400, default 3600
  max_tokens: 100       # see "The cap" below, 1..=10000, default 100
```

Other keys are refused. The server refuses to start with `enroll_mint` when any
of these holds, and the message names the cause:

- mutual TLS is not configured, or `enroll_listener` is absent (a host with no
  certificate redeems the token through that listener), or
  `enroll_issuer_fingerprints` is set;
- enrollment is off (§3.1), or the renewal record could not be loaded (the mint
  uses it to refuse a host id that this server issued a certificate for: the enrollment CA is
  not usable as a trust anchor, or `enrollment-audit.jsonl` cannot be read);
- the audit signing key is unavailable (a mint with no audit line is refused);
- the verifier file does not load (not mode 0600, a symlink, owned by another
  account, not JSON, no entries, more than 2 unexpired entries), or holds an entry
  whose scope is not `enroll`;
- a caller certificate in the verifier file is a registered proxy, or is a caller
  of `proxy.management_verifiers`.

**The credential has three parts.** A client certificate from the host client CA
(the CA in `client_ca_path`), listed by fingerprint in the verifier file; a bearer
of 256 random bits, of which the file holds only the SHA-256; and the scope
`enroll`. Use a new key and certificate for it, never the console's read
certificate and never a host's. Make them on a machine that holds the CA key. The `verifier-new` command below writes the bearer to stdout and the verifier entry to stderr. Keep the bearer, because it is shown once.

```sh
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout console-mint.key -out console-mint.csr -subj "/CN=lodeline-console-mint"
printf 'basicConstraints = CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = clientAuth\n' > mint.ext
openssl x509 -req -in console-mint.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 365 -extfile mint.ext -out console-mint.crt

lodeline-server proxy verifier-new --scope enroll --caller-cert console-mint.crt \
  --not-after "$(jq -rn 'now + 365 * 86400 | floor | todate')" \
  > console-mint.bearer 2> console-mint.entry
```

`--not-after` is when the bearer stops working. This command sets it 365 days
from now, like the certificate above, and needs `jq` 1.6 or later.

`--scope` takes `config` or `identity` (the proxy management API) or `enroll`.
`--caller-cert` takes the PEM file and computes the fingerprint of its first
certificate, so the caller's own certificate must come first in the file; `--caller-fingerprint`
takes the 64 hex characters instead, and the two cannot be combined.
`console-mint.entry` is not JSON as it stands: it holds two lines of advice, then
the entry as a JSON object over several lines. The verifier file is
`{"entries":[<the entry>]}`. This command keeps the lines from the first one that
starts with `{` and wraps them:

```sh
{ printf '{"entries":['; sed -n '/^{/,$p' console-mint.entry; printf ']}\n'; } > enroll-mint-verifiers.json
```

If the file does not load when the server starts, the server does not start: it
exits with an error that names `enroll_mint.verifiers` and gives the reason
below it, such as the parse error, and systemd restarts it every 5 seconds, so look for that error in
`journalctl -u lodeline-server`. On a packaged server the file
belongs to the service account and is mode 0600, because the server refuses a file
that is readable by others or owned by another account:

```sh
sudo install -o lodeline -g lodeline -m 0600 enroll-mint-verifiers.json /etc/lodeline/enroll-mint-verifiers.json
```

The file is read again at the next request after it changes. Write a new file and
rename it over the old one. A file that no longer loads makes every mint answer
404 until a valid one is there. At most 2 unexpired entries are allowed, so a new
bearer can overlap the old one while the console is switched over (add its entry, the
object that starts at the line `{`, to the array by hand, after a comma).

**The request** carries the bearer, the client certificate and the host id, which
the caller chooses (a lowercase hyphenated version 4 UUID):

```sh
curl --cert console-mint.crt --key console-mint.key --cacert ca.crt \
  -H "Authorization: Bearer $(cat console-mint.bearer)" \
  -H 'content-type: application/json' -H 'x-lodeline-requested-by: alice' \
  -d '{"host_id":"<uuid>"}' https://lodeline.example.com:8443/v1/enroll-tokens
```

A success answers like this, with the header `Cache-Control: no-store`:

```text
201 {"expires_at":"...","host_id":"<uuid>","token":"<opaque>"}
```

The token is shown once and the token file keeps only its hash. The header
`x-lodeline-requested-by` names the person on whose behalf the console asks; it is
optional, at most 128 visible ASCII characters, and the server records it as the
caller reported it.

The checks run in this order, and each stops at its answer:

| Step | Answer |
|---|---|
| The mint is off, or the client certificate is not one listed in the verifier file (any method, any body, any size) | 404 with an empty body, the same as a route that does not exist |
| The bearer is missing, wrong, bound to another certificate, or expired | 401 `unauthorized` |
| The entry's scope is not `enroll` | 403 `forbidden` |
| The method is not POST | 405 |
| The content type is not `application/json` | 415 |
| The body is over 1 KiB | 413 |
| The body is not exactly `{"host_id": "<uuid>"}`, or the host id is not a canonical version 4 UUID | 422 `invalid_request` or `invalid_host_id` |
| The host id is on the allowlist (as the server read it at start, plus every host enrolled since), or the enrollment audit file shows a certificate this server issued for it | 409 `host_exists` (re-enrolling such a host stays a job for `enroll-token`) |
| The host id already has an unspent token that has not expired, whoever made it | 409 `token_outstanding` |
| The token file already holds `max_tokens` entries | 429 `too_many_tokens` |
| The token file or the audit file cannot be written | 500 `token_store_error`, or 503 `audit_unavailable` with no token made |
| Otherwise | 201 |

A certificate made by hand for a host id that is on neither the allowlist nor the
audit file is not known to the server: such a host cannot send events, and its id
can get a token.

A host id whose earlier token was spent without a certificate (for example the
host's `enroll` stopped after it stored its host id) gets a new token. A refusal
before the body is read is counted and logged as `enroll request refused` with a
`reason` (at most one line a minute per reason, as in §3.2) and is never written to
`enrollment-audit.jsonl`, so a caller without both secrets cannot grow it.

**The cap.** `max_tokens` bounds the entries the token file holds: unspent tokens,
plus tokens spent or expired within the last hour. Each mint first drops the
entries that were spent or expired more than an hour ago, so the cap means at most
`max_tokens` mints an hour, and fewer when tokens stay unused. The cap counts
tokens made with `enroll-token` too, because the file has no column for who made a
token. The subcommand itself is not capped and does not prune. The cap limits tokens,
not requests: a caller with the credential that sends requests in a loop can make
hosts that enroll at that moment see `busy` and retry. Pruning uses the server's clock: if it steps forward by
more than an hour at the moment of a mint, a token that is still live in real time
can be dropped, and its host's `enroll` is then refused (the host id gets a new
token; nothing is granted). When a host presents a token that was dropped, the
listener answers the same 403 and logs the reason `token_not_found`.

**When the cap is full** wait: the entries leave an hour after they are spent or
expire. A long `--ttl` on tokens made with the subcommand keeps their entries
longer. `enroll-token` still works, because it is not capped. **When a credential
must be stopped**, remove its entry from the verifier file; the next request sees
it. If the console's session cookie is the thing that was copied, end the
console's own sessions as well: set a new `JWT_SECRET` on the console and restart it. A
session is a signed cookie and the console keeps no other session state, so every session
signed with the old secret stops working.

**The audit line.** Each mint writes one signed line to `enrollment-audit.jsonl`
(§3.1) before the answer is sent, with `decision` `token_minted`, `reason` `ok`,
the `host_id`, `not_after` set to the token's expiry (in a `token_minted` line it is
RFC 3339; in an `issued` line it is the certificate's expiry in the form `openssl`
prints), `caller_fingerprint` set to
the blake3 of the client certificate's DER, empty `csr_fingerprint`,
`cert_fingerprint` and `serial`, and two more fields that exist only on this kind
of line: `management_key_id`, the `key_id` of the verifier entry that
authenticated the call, which the server verified, and `requested_by_asserted`,
the name from the header as the caller reported it, which nothing here checked.
If the line cannot be written, the new token entry is removed again and the
answer is 503, so no token leaves without its line. If an answer is lost on the way
(or the server stops right after it made the token), nobody holds that token: the
same host id answers 409 `token_outstanding` until the token expires. To go on
sooner, make a token with `lodeline-server enroll-token` (it has no such rule) or
use a new host id. The token and its hash are in
no log line and not in the audit file.

**What the holder of the credential can do.** Make up to `max_tokens` tokens an
hour, each valid for `ttl_seconds` and for a host id it chooses that is not on the
allowlist, has no certificate this server issued and has no live token. A token that is redeemed on the enrollment
listener gives a client certificate for that host id, puts the id on the
allowlist, and lets that host send events as itself. The holder cannot read the
fleet (that is the read bearer), cannot make a token for a host id that is on the
allowlist or has a certificate this server issued, cannot change policy or sign anything, and cannot reach any other
route with this credential.

### 3.7 Bind each certificate to its host_id on `POST /v1/events`

With mutual TLS on, `POST /v1/events` accepts a batch when the client
certificate names the `host_id` in the batch: the subject CN, or a SAN DNS name,
equals it, compared without regard to ASCII case. If it does not, the server answers
404 `host_unknown`, the same answer as for a host that is not on the allowlist,
and writes nothing. Without mutual TLS (plain HTTP) there is no certificate to
match, and the check is off.

`events_require_cert_host_match` in `server.yaml` sets it:

| Value | With mutual TLS | Plain HTTP |
|---|---|---|
| absent (default) | on | off |
| `true` | on | the server refuses to start |
| `false` | off, and the server logs a warning at start | off |

**Upgrade note.** Before this default, the key was off when absent. A hand-made
certificate whose CN and SAN DNS names are not the host's host_id (for example
`CN=mac-sender`) is refused after the upgrade. Certificates from `/v1/enroll` already
carry the host_id and are not affected. Before you upgrade a server that has such
certificates, do one of these:

- Reissue each certificate with `CN=<host_id>` (§3 step 3 sets `HOST_ID` for that).
- Set `events_require_cert_host_match: false` in `server.yaml`. Any fleet
  certificate can then post events for any host_id, so keep it until the
  certificates are reissued, then remove it.

To find refused hosts after the upgrade, search the server log for
`events: client cert does not match envelope host_id; rejecting`. The line names
the batch's `host_id`, the certificate's `peer_cn` and its `peer_fingerprint`.

## 4. Signed policy bundle

The server serves a **signed** policy at `/v1/policy`; agents verify the
signature against their keystore before applying. Produce it with `lodeline-sign`
on a trusted workstation (never on the server with the live key). The first command below, `lodeline-sign keygen`, makes an ed25519 keypair.

```sh
lodeline-sign keygen --id prod-key-1 --out signing-key.json
lodeline-sign sign \
  --in policy.yaml \
  --key signing-key.json \
  --policy-version 2 \
  --valid-until "$(jq -rn 'now + 365 * 86400 | floor | todate')" \
  --out signed-policy.json
```

`--valid-until` is when the signed policy expires. This command sets it a year
from now and needs `jq` 1.6 or later.

On Linux and macOS, `keygen` creates `signing-key.json` with mode 0600, which
gives no access to the group or to other users. On those systems `keygen` also creates
missing parent folders with mode 0700. On Windows the file takes the access list
of its folder, so create it in a folder that other users cannot read, for example
one under your user profile. `keygen` does not replace an existing file: give a
new key a new `--out` path.

Copy `signed-policy.json` to the server's `policy_bundle_path` (section 5). The
**public** half goes into each agent's keystore — see
[install-macos-agent.md § keystore](install-macos-agent.md). Keep `signing-key.json` offline.

> `--policy-version` must be **greater than** the version the agents last applied,
> or they refuse it with `version_regression`. An agent that has only a local
> `policy.yaml` accepts version `1`. An agent from v0.12.0 or earlier does not: it
> records its local file as version 1, so start at `2` if any of those remain.

On a packaged or root agent, the applied policy lands in
`/var/lib/lodeline/applied/policy.yaml`, and a bundle in `rule-packs.yaml` beside it.
Each replaces the content of its namesake in `/etc/lodeline`, which an apply does not
write, so a hand edit there has no effect while the applied file exists. `lodeline show
paths` prints the file in force. To go back to the local file, delete the applied one
and run `sudo lodeline reload`. The next signed version replaces it again.
After that, `lodeline status` still reports the signed version and its expiry while the
local file runs, and only a higher version lands. If `/etc/lodeline` has no
`policy.yaml`, deleting the applied one keeps the previous policy with one warning in the
log. A `policy.yaml` that returns loads within about 5 seconds, even if it is still being
saved, and a restart loads the defaults.

---

## 5. Configure `server.yaml`

Copy the example and edit. For a packaged server with mutual TLS and enrollment
(§3 to §3.3), this whole file works with the paths those sections use. Keep the
three mutual TLS paths, the enrollment keys and `host_allowlist_path` together,
because the server turns enrollment off without any of them:

```yaml
# /etc/lodeline/server.yaml
bind: "0.0.0.0:8443"
events_out_dir: "/var/lib/lodeline-server/events"
policy_bundle_path: "/var/lib/lodeline-server/signed-policy.json"   # may be absent until §4; /v1/policy answers 404 until then

# mutual TLS (§3)
tls_cert_path: "/etc/lodeline/server.crt"
tls_key_path:  "/etc/lodeline/server.key"
client_ca_path: "/etc/lodeline/ca.crt"

# enrollment (§3.1)
enroll_ca_cert_path: "/etc/lodeline/enroll-int.crt"
enroll_ca_key_path:  "/etc/lodeline/enroll-int.key"
enroll_tokens_path:  "/var/lib/lodeline-server/enroll-tokens.json"
enroll_cert_days: 30
host_allowlist_path: "/var/lib/lodeline-server/host-allowlist.json"

# enrollment listener (§3.2)
enroll_listener:
  bind: "0.0.0.0:8444"
# events_require_cert_host_match is on by default with mutual TLS (§3.7)

# HTTP mint of tokens for a web console (§3.6), optional. Needs everything above.
# enroll_mint:
#   verifiers: "/etc/lodeline/enroll-mint-verifiers.json"   # lodeline:lodeline, mode 0600
#   ttl_seconds: 3600
#   max_tokens: 100
```

Create the state directory and the allowlist first (§3.1 step 2), then start the
server (§7). The log shows `starting lodeline-server (mTLS)` with `bind` and
`enroll_bind`, and no `enroll:` warning.

The full field reference follows. It shows the keys above in their simplest form
and the optional ones:

```yaml
# /etc/lodeline/server.yaml
bind: "0.0.0.0:8443"                                   # all interfaces; 127.0.0.1 if behind a proxy
events_out_dir: "/var/lib/lodeline-server/events"         # per-host date-rotated JSONL
policy_bundle_path: "/var/lib/lodeline-server/signed-policy.json"

# mTLS — all three or none:
tls_cert_path: "/etc/lodeline/server.crt"
tls_key_path:  "/etc/lodeline/server.key"
client_ca_path: "/etc/lodeline/ca.crt"

# Optional hardening:
# host_allowlist_path: "/var/lib/lodeline-server/host-allowlist.json"  # {"hosts":["uuid",...]}
# high_water_path: "/var/lib/lodeline-server/high_water.json" # at-least-once dedup

# Optional — serve signed agent artifacts for air-gapped / PMS install (§5.1):
# artifacts_dir: "/var/lib/lodeline-server/artifacts"
```

### Read API token

The fleet/read endpoints (`/v1/meta`, `/v1/fleet/*`, `/v1/events`, …) are gated
by a bearer token from the **`LODELINE_SERVER_READ_TOKEN`** environment variable.
If it is unset, those routes return **404** (the data plane and `/v1/healthz`
still work). Keep it out of the world-readable config and out of the unit: put it
in a file only root can read, and name that file in a systemd drop-in. Make the
file with its owner and mode first, then write the token into it, so the token
never sits in a readable file. The `restorecon` line below applies only to a host with SELinux.

```sh
sudo install -o root -g root -m 0600 /dev/null /etc/lodeline/server.env
sudo restorecon -v /etc/lodeline/server.env
printf 'LODELINE_SERVER_READ_TOKEN=%s\n' "$(openssl rand -hex 32)" | sudo tee /etc/lodeline/server.env > /dev/null
sudo systemctl edit lodeline-server
```

`systemctl edit` opens an editor. Add these lines:

```ini
[Service]
EnvironmentFile=/etc/lodeline/server.env
```

`sudo cat /etc/lodeline/server.env` shows the token when you give it to the
console. systemd reads the file as root before it starts the service, so the
`lodeline` account needs no access to it. Section 7 starts the server. On a server
that already runs, restart it: `sudo systemctl restart lodeline-server`. Do not use `Environment=` here: every
account on the host can read a unit's `Environment=` values with `systemctl show`.

The `lodeline-manager` web console reads the fleet through these routes with the
same token. Each release has a `lodeline-manager-<version>-<target>` archive of it. To
install and run it, see [`apps/manager/README.md`](../apps/manager/README.md).

### 5.1 Serve agent artifacts (air-gapped / PMS install)

Set `artifacts_dir` and the server serves the signed release files read-only, so
an air-gapped fleet or a PMS (Ansible/Intune) can pull binaries from the server
it already runs instead of GitHub. Absent ⇒ the routes 404 (feature off).

Populate the directory from a release (the operator does this once per version):

```sh
sudo mkdir -p /var/lib/lodeline-server/artifacts
```

Copy the GitHub release assets you intend to serve into that directory. Examples are `lodeline-<ver>-<target>.tar.gz` or `.zip`, `lodeline*_<ver>*.deb` or `.rpm`, `SHA256SUMS`, and `build-manifest.json`. Copy only the agent and server files. The proxy files (`lodeline-proxy-*`, `lodeline-proxy_*`) are not agent artifacts, and the console Downloads page lists every file in this directory.

Two routes, both gated by the **read token** (`LODELINE_SERVER_READ_TOKEN`) like the
rest of the read API:

```sh
curl -H "Authorization: Bearer $TOKEN" https://lodeline.example:8443/v1/artifacts
curl -H "Authorization: Bearer $TOKEN" \
  https://lodeline.example:8443/v1/artifacts/lodeline-0.6.2-aarch64-unknown-linux-musl.tar.gz -O
```

The first command answers with the file list, like this:

```text
{"artifacts":["SHA256SUMS","build-manifest.json","lodeline-…-musl.tar.gz", …]}
```

The one-line installer can target the server directly — it verifies the same
`SHA256SUMS`, so the trust story is unchanged:

```sh
LODELINE_VERSION=v0.6.2 \
LODELINE_BASE_URL=https://lodeline.example:8443/v1/artifacts \
LODELINE_BASE_TOKEN=$TOKEN \
  sh -c "$(curl -fsSL https://raw.githubusercontent.com/Ju571nK/lodeline/main/install.sh)"
```

> The artifact files stay **operator-populated and signed**; the server only
> serves them read-only. Filenames are whitelisted (no path traversal). Per-host
> certificate enrollment is a separate concern (not this endpoint).

---

## 6. Firewall & SELinux (Rocky / RHEL)

```sh
sudo firewall-cmd --add-port=8443/tcp --permanent && sudo firewall-cmd --reload
```

Ubuntu: `sudo ufw allow 8443/tcp`. On a host with neither firewalld nor ufw, open
the same ports with the tool the platform uses (nftables, iptables or the network's
own filter), and filter the enrollment port the same way.

With the enrollment listener (§3.2), open its port only to the networks hosts
enroll from, for example `192.0.2.0/24`:

```sh
sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="192.0.2.0/24" port port="8444" protocol="tcp" accept'
sudo firewall-cmd --reload
```

On Ubuntu only, run this block instead of the `firewall-cmd` block above:

```sh
sudo ufw allow from 192.0.2.0/24 to any port 8444 proto tcp
```

`lodeline_server_t` can bind an unreserved port. If `semanage port -l` lists a
label for the enrollment port, relabel it as `packaging/selinux/README.md`
describes.

Enrollment runs `openssl` as the server's own process. The package's SELinux
module lets `lodeline_server_t` run it. If a host loaded an older module, or
none, update it as `packaging/selinux/README.md` describes, or enrollment stays off.

SELinux is **Enforcing** on Rocky/RHEL by default. The package's
`StateDirectory`/`LogsDirectory` (`/var/lib/lodeline-server`, `/var/log/lodeline-server`)
get correct contexts automatically. If you point `events_out_dir` somewhere
custom, label it: `sudo semanage fcontext -a -t var_lib_t "/your/path(/.*)?" &&
sudo restorecon -Rv /your/path`.

---

## 7. Run

For a package install, use these commands. Section 5 has a complete `server.yaml` for mTLS and enrollment. The last command follows the startup log. Confirm that it says "mTLS" and not "plain HTTP".

```sh
sudo cp /etc/lodeline/server.yaml.example /etc/lodeline/server.yaml
sudo $EDITOR /etc/lodeline/server.yaml
sudo systemctl enable --now lodeline-server
journalctl -u lodeline-server -f
```

For a manual install (from source or `install.sh`):

```sh
LODELINE_SERVER_READ_TOKEN=<token> lodeline-server serve --config /etc/lodeline/server.yaml
```

The unit runs as `lodeline` with `ProtectSystem=strict` and writes only to its
state/log dirs. Make `tls_key_path` readable by that account (§3). See
[`packaging/README.md`](../packaging/README.md) for the unit details.

`lodeline-server` and `lodeline-sender` log at `info` by default and write their logs
to stderr, which the journal keeps. `RUST_LOG` sets
the level of each one, for example `RUST_LOG=warn` for less output or
`RUST_LOG=debug` for more. For a package install, set it in a drop-in with
`sudo systemctl edit lodeline-server` (or `lodeline-sender`):

```ini
[Service]
Environment=RUST_LOG=warn
```

---

## 8. Verify

Run these on a machine that holds the host's key and certificate (the host they were shipped to), in the directory that holds them.

Check that mTLS reaches the server. `healthz` needs no token, and the answer is `{"status":"ok"}`:

```sh
curl --cacert ca.crt --cert client-hostA.crt --key client-hostA.key \
  https://lodeline.example.com:8443/v1/healthz
```

Call the read API, which needs the token:

```sh
curl -H "Authorization: Bearer <token>" \
  --cacert ca.crt --cert client-hostA.crt --key client-hostA.key \
  https://lodeline.example.com:8443/v1/fleet/hosts
```

Call it again without the bearer token. The answer is 401, which proves that the gate works:

```sh
curl --cacert ca.crt --cert client-hostA.crt --key client-hostA.key \
  https://lodeline.example.com:8443/v1/fleet/hosts
```

Once an agent+sender are pointed here, events land under
`<events_out_dir>/<host_id>/…jsonl` and the host appears in `/v1/fleet/hosts`.
Beside each `received-YYYY-MM-DD.jsonl`, the server writes a hidden
`.received-YYYY-MM-DD.jsonl.recv` file with the time it received each batch.
A glob such as `received-*.jsonl` does not match the hidden file. The server
uses it to rebuild host status after a restart (#442). When you archive or
delete old event files, treat the two files of a day together.

---

## 9. Connect agents

For each agent host: issue a client cert (section 3), then configure that host's
**sender** ([install-macos-agent.md § ship to a server](install-macos-agent.md)).
Two alignment rules from the field:

1. **`host_id` must match.** The sender's `host_id` (or `LODELINE_HOST_ID`) must
   equal that host's agent `host_id` (the UUID in the agent's `state.db`). A
   mismatch makes the server reject the **whole batch** with
   `host_id_payload_mismatch`. Find the agent's id in its startup log:
   `journalctl -u lodeline | grep "agent host_id resolved"`.

   To choose the id yourself, for example to issue the host's token (§3.1)
   before the agent runs, run `lodeline init-host-id <uuid>` on the host before
   its first `lodeline run`. Run it as the account the agent runs as (root for the
   Linux packages), and pass the same `--state-db` as `lodeline run` if the agent
   uses one. The UUID must be a lowercase, hyphenated version 4 UUID. The command
   stores it exactly as given and writes only when the host has no host_id yet.
   It exits 0 when the host has that id, 3 when the host already has another one
   (it names that id and writes nothing), 2 for a malformed UUID, and 1 for any
   other error.
2. **One client cert per host**, all signed by `client_ca_path`.

---

## 10. Operations & troubleshooting

Operational notes (paths, signals, log levels): [runbook/operations.md](runbook/operations.md).
`RUST_LOG` sets the log level of the server and the sender. Both default to `info` and write to stderr, which the journal keeps (§7).
SIEM rules: [runbook/siem-rules.md](runbook/siem-rules.md).

| Symptom | Cause | Fix |
|---|---|---|
| Startup logs "plain HTTP" / no mTLS | None of the 3 `tls_*` fields set | Set all three |
| Start fails with "must be set together" | Only one or two of the 3 `tls_*` fields set | Set all three for mTLS, or none for plain HTTP |
| TLS handshake fails from agent | Server cert SAN ≠ dialed host/IP | Put `DNS:`/`IP:` in SAN (§3) |
| A host's events answer 404 `host_unknown` and the log shows `events: client cert does not match envelope host_id` | The certificate's CN and SAN DNS names are not the batch's host_id | Reissue the certificate with `CN=<host_id>` (§3 step 3), or set `events_require_cert_host_match: false` for now (§3.7) |
| Server rejects all events, `host_id_payload_mismatch` | sender `host_id` ≠ agent `host_id` | Align them (§9) |
| Read endpoints return 404 | `LODELINE_SERVER_READ_TOKEN` unset | Set it (§5) |
| Read endpoints return 401 | Missing/wrong bearer token | Send `Authorization: Bearer <token>` |
| `No route to host` from agent | Firewall / port not open | Open `8443/tcp` (§6) |
| Server exits with `enroll_listener is set but enrollment is off` | A §3.1 enrollment check failed | Fix what the `enroll:` warning above it names (§3.2) |
| Server exits with `invalid config` naming `enroll_listener` | A §3.2 boot refusal | Do what the message says (§3.2) |
| Server exits with an error naming `enroll_mint` | A §3.6 start refusal | Do what the message says (§3.6) |
| `POST /v1/enroll-tokens` answers 404 | The mint is off or the server is older than v0.14.5, the client certificate is not listed in the verifier file, or the verifier file no longer loads (the log shows a reload error) | Check `enroll_mint:`, the entry's fingerprint (`verifier-new --caller-cert`) and the file's owner and mode (§3.6) |
| Server logs `enroll: cannot write next to host_allowlist_path` and enrollment is off | The service cannot rewrite the allowlist, for example because it sits under `/etc/lodeline` | Copy it to `/var/lib/lodeline-server/` and give it to `lodeline`, set `host_allowlist_path` to the new path, restart, check that enrollment is on (the server's journal shows a line that starts with `enroll: enabled`), then delete the old file (§3.1) |
| Server logs `enroll: cannot run openssl at <path>` and enrollment is off | `openssl` is missing, or the service may not run it (SELinux denial: `ausearch -m avc -ts recent`) | Install the `openssl` package. On SELinux hosts use the package's policy module, which allows it (§6) |
| Every enrollment answers 500 `token store error` | The token file or its `.lock` file is owned by root, left by a root `enroll-token` run of an older version | `sudo chown lodeline:lodeline <enroll_tokens_path> <enroll_tokens_path>.lock`, then run `enroll-token` with `sudo -u lodeline` (§3.1) |
| `enroll-token` says the token directory is owned by another uid | It was run as root, and the directory belongs to `lodeline` | Run it with `sudo -u lodeline` (§3.1) |
| `lodeline-sender enroll` exits 2 | The enrollment file is bad: not format 1, a field missing or malformed, or group or others can write it | Read the message, which names the field and never its value (§3.3) |
| `lodeline-sender enroll` exits 3 | The host has another host_id | `sudo lodeline show host-id`, then make a file for that id (§3.3) |
| `lodeline-sender enroll` exits 4 | A path it would write exists with other content, is a link or not a regular file, has another hard link, cannot be read, is a key that is not P-256, or is a certificate without its key or one this host cannot use (for another key or host, expired, not valid yet, not chained to the file's CA, or not valid for client authentication) | Compare it with the enrollment file, move it aside, run again (§3.3) |
| `lodeline-sender enroll` exits 5 | The server refused the token, or its certificate failed the checks | Issue a new token. For a rejected certificate, read `client.crt.rejected` and the reason (§3.3) |
| `lodeline-sender enroll` exits 6 | The listener could not be reached or trusted | Check `enroll_url`, the firewall and the CA in the file; the token was not used (§3.3) |
| `lodeline-sender enroll` says a `.tmp` file exists | An earlier run stopped half way, or another enroll is running | Make sure none is running, remove that file, run again |
| Enrollment port closes the connection before TLS | Rate limit or full listener | Wait about a minute. The server logs `enroll request refused` with `reason=rate_limited` or `listener_full` and the `source` (§3.2) |

---

*Server defaults, ports, and the mTLS field semantics in this guide are taken
from `config/server.example.yaml` and `packaging/systemd/lodeline-server.service`.*
