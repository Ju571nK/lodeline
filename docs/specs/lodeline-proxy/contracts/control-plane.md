# Control-plane contract draft (D-02) v0.3

2026-10-10 · W3 + W3-fix (review findings H1–H3, M-1–M-10, L1–L5; mapping in the last section) · v0.3. **D-02 is decided at the contract level** (user decision 2026-10-10, all recommendations adopted; [decisions.md](../decisions.md) "D-02 결정"). **Implementation and hardware verification are P1; none exists yet.** Items still open are listed in section 10.
Traces: PX-008, PX-009, PX-012, PX-014, PX-016; AC-04, AC-08, AC-13.
Inputs: [W1 auth-surface research](../../../research/sigil-proxy-auth-surfaces-2026-10-10.md) (cited as W1 §), [contracts v0.4](README.md),
[decisions.md](../decisions.md) "D-01 후속 결정", [T-01 probe](../../../research/sigil-proxy-t01-probe-2026-10-10.md).
Scope: mechanism only. No new SSO, multi-tenancy or per-user RBAC beyond what the options below state.

## Status labels

| Label | Meaning |
|---|---|
| **decided** | Already fixed in decisions.md or contracts/README.md. Cited, not re-decided here. |
| **recommended** | A draft detail not individually listed in decisions.md "D-02 결정". It follows from a decided item and stays a proposal until contract review. Where a section header says "recommended" for an item in section 9, that item is **decided**. |
| **open-for-user** | Still needs a user decision. After 2026-10-10 only items in section 10 qualify. |
| **unmeasured** | A number or behaviour with no measurement. Do not publish as a support promise. |

## 0. Credential classes and the separation rule (PX-009)

Four secrets exist. None is valid for another's purpose. Every row of "accepted by" is a deny-by-default list.

| Credential | Held by | Authenticates | Accepted by | Never accepted by |
|---|---|---|---|---|
| Server read bearer (`LODELINE_SERVER_READ_TOKEN`) | manager process (existing) | read-only fleet and proxy reads | existing read routes; proxy read routes (section 3) | management, ingest, proxy config GET (decided, README "P1 API 후보와 권한") |
| Proxy mTLS identity (leaf cert) | proxy | one registered proxy | `GET /v1/proxies/{id}/config`, `POST /v1/proxy-events`, `POST /v1/proxy-metadata` (candidate), `POST /v1/proxy-status` | read routes, management routes, host routes (`/v1/events`, `/v1/policy`, `/v1/rule-packs`) |
| Management credential | manager backend or operator CLI | a management action | `PUT /v1/proxies/{id}/config`, registration, disable | read, ingest, proxy config GET |
| Downstream client bearer | agent client (Claude Code, Codex) | a client principal at the proxy | proxy listener only | server (all routes), upstream |
| Upstream credential | proxy host (local) | proxy to upstream | upstream only | downstream, server, manager |

### 0.1 Transport precondition (H1, recommended)

| Rule | Detail |
|---|---|
| mTLS required | Proxy routes (config GET, `POST /v1/proxy-events`, `POST /v1/proxy-metadata`, `POST /v1/proxy-status`) and management routes are **not served** unless server mTLS is enabled (`tls_cert_path`, `tls_key_path`, `client_ca_path`). Over plain HTTP they answer 404, indistinguishable from an unconfigured route. |
| Same-connection identity | Every proxy route requires a `PeerIdentity` extracted from the **same** connection as the request (`tls_accept.rs:148-172`). No identity extension means 404. A body or header `proxy_id` never substitutes for it. |
| Management bearer | Accepted only on an mTLS-enabled listener. It is never accepted over plain HTTP, including loopback. (A loopback-bind exception was considered and rejected: the bearer is a write secret, and loopback exposure to local processes is exactly what PX-014 distrusts.) Consequence: the manager reaches management routes through the same operator-owned mTLS-fronting path as reads (W1 §3.3), and an operator CLI on the server host must present a client cert too. |
| Management-caller cert class (N-2) | Management routes require a **management-caller cert**, in addition to the bearer. It is a third cert class. Issuer options: **(a)** the host CA plus an entry in a caller fingerprint list (the pattern of `enroll_issuer_fingerprints`, `routes/enroll.rs:108-129`), or **(b)** a separate management CA. The **proxy CA must not** issue management-caller certs. A management cert is rejected on host and proxy routes, and the reverse (section 1.2 separation extends to this class). Sub-choice: §9 item 1. A host cert, a proxy cert, or an unregistered cert with a valid bearer is rejected (404). Recommended: fingerprint list in the same verifier file, entry = (`key_id`, scope, caller cert fingerprint), so the bearer is bound to one cert. Cost: manager's fronting layer must present that cert (section 8). |
| Terminator topology (N-2) | A deployment where lodeline-server binds loopback behind a TLS terminator (`docs/install-server.md:255`) **cannot serve proxy or management routes**: the server sees no client cert, or the terminator's, not the proxy's or manager's. Such routes work only if the fronting layer re-originates mTLS toward the server with a registered cert and the real client identity is preserved end-to-end. Otherwise the routes stay 404. Identity is never read from a forwarded header. |
| Boot | Server refuses to enable proxy or management routes when the mTLS triple is absent, and logs why. It does not silently fall back. |

## 1. Proxy ↔ server identity (D-02 part 1)

### 1.1 Options

| Option | Mechanism | Assessment |
|---|---|---|
| A1a | Separate **proxy client CA**, appended to the server's single client-CA bundle. Role comes from a server-side proxy registry, not from the CA alone. | The listener takes one `client_ca_path` (W1 §1.1, `main.rs:256-262`), so TLS cannot tell host certs from proxy certs. The separate CA still earns its place: the host enrollment path cannot mint a proxy cert, and the proxy issuance path never touches the host allowlist. Role is then read from the cert's **issuer** (section 1.2). The CA subject DNs of the host and proxy CAs must differ. **The bundle is read only at boot (`main.rs:256-262`), so adding the proxy CA requires a server restart**; there is no live reload (M-7). |
| A1b | Second listener or port with its own client-CA bundle | Real TLS-layer separation. Needs server code (`main.rs` has one bind). More operator surface. Candidate later hardening. |
| A2 | Reuse the host CA and `/v1/enroll`, separate by registry only | Enrollment writes the id into the host allowlist and requires a UUID (W1 §1.3). A proxy would become an allowlisted *host*. **Not recommended.** |
| A3 | Static bearer per proxy | Adds a secret path on a leg that already has mTLS. **Not recommended.** |

**Decided (2026-10-10): A1a**, with A1b recorded as an optional hardening step. (section 9 item 1)

### 1.2 Identity binding (recommended)

| Rule | Detail |
|---|---|
| Binding | `proxy_id` is bound to **both** (i) a DNS SAN on the leaf and (ii) the leaf fingerprint held in the registry. Request is accepted only if both match the path/envelope `proxy_id`. |
| SAN form | Proxy SAN is distinguishable from a host SAN: a reserved suffix such as `<proxy_id>.proxy.sigil.invalid` (exact form open). A bare host_id-shaped SAN is never a proxy identity. `proxy_id` must be a DNS-label-safe string (check against the schema's `$defs/id` pattern). |
| Fingerprint | blake3 hex of the leaf DER, the same value `PeerIdentity.fingerprint` already carries (`tls_accept.rs:58-60`). A registry entry holds up to **two** (current, next) so renewal has no gap. |
| Issuer field | `PeerIdentity` gains an issuer identity: the issuer subject DN and/or the fingerprint of the issuing CA cert (the leaf's issuer is compared to configured CA fingerprints). Today it is `{fingerprint, cn, san_dns}` (`tls_accept.rs:45-52`). **lodeline-server change.** Role is derived from it: issuer == proxy CA ⇒ proxy-class cert; anything else under the bundle ⇒ host-class. |
| Signing profile | The proxy signer pins the subject and extensions and copies nothing from the CSR: `CA:FALSE`, `clientAuth` only, CN absent or equal to `proxy_id`, exactly one DNS SAN (the proxy SAN above), no `copy_extensions`. It mirrors the host profile (`enroll/sign.rs:126-129`). A CSR carrying other names or extensions is rejected, not trimmed silently. |
| Check order | Identity is checked before any registry-state or existence lookup (same oracle rule as `events_route.rs:76-86`). An identity mismatch and an unknown `proxy_id` return the **byte-identical** answer. **Decided (2026-10-10): 404** with the fixed body `{error:{code:"proxy_unknown",message}}` on config GET, events, status and metadata (M-3). It replaces the D-03 ingest identity-mismatch 403, because a distinct 403 would let a caller enumerate registered `proxy_id`s. The code string `proxy_unknown` is **decided**; only the message text is open (section 10). Precedence against README 422>403>409>424: the identity 404 is evaluated **first**, before body validation, so it outranks all four, and a caller without a matching identity never sees 422/409/424 detail. A proxy cert used on a management route (e.g. `PUT /v1/proxies/{id}/config`) gets the same **404**. A non-matching management credential gets 401 (section 3). |
| No reuse | Proxy routes never fall back to "any authenticated cert" and never consult `hosts.json`. The host allowlist's default-open behaviour (`allowlist.rs:54-60`) is not copied: an unregistered proxy is rejected. |
| Host/proxy separation (H2) | Both directions are **unconditional** and independent of `events_require_cert_host_match` (default false, W1 §1.1). Host routes (`/v1/events`, `/v1/policy`, `/v1/rule-packs`) reject any cert whose issuer is the proxy CA or whose fingerprint is in the proxy registry. Proxy routes reject host-class certs. Same answer as an unknown principal. Implementation needs the issuer field above, the new middleware, and distinct CA subject DNs. All of it is a **lodeline-server change**. |
| Persisted | Registry entry: `proxy_id`, `display_name`, `client_origin?` (operator-set, informational), `state`, fingerprints, `created_at`, `disabled_at?`, `desired_revision`, `applied_revision`, `last_seen`. `proxy_id` is never reused after retirement (same rule as `key_id`). |

### 1.3 Lifecycle

| Step | Mechanism (recommended) |
|---|---|
| Registration | Operator, using the management credential, creates a registry entry (`pending`) and receives a `proxy_id`. The proxy generates its key and CSR locally. The operator submits the CSR; the signer (proxy CA) returns the cert. The private key never leaves the proxy host. State becomes `active` when the first cert is issued. CA key locality follows the host enrollment precedent (CA key on the server host) unless the user chooses an offline CA. |
| Not used | Enrollment tokens and `/v1/enroll`. |
| Revocation | `disabled` state in the registry. The registry is consulted **per request** and written by the server itself, so disabling is immediate for server-side routes without a restart. Short cert lifetime is the backstop if the registry were bypassed or lost, not the primary mechanism. |
| Cert lifetime | Proposed default 30 days, matching host enrollment (`enroll/mod.rs:28`). **unmeasured.** |
| Rotation (renewal / re-key) | Operator submits a new CSR for the same `proxy_id`. Server records the new fingerprint as `next` atomically with signing. The old fingerprint is dropped at the **first request authenticated with `next`**, or at a hard deadline (proposed 7 days, unmeasured), whichever comes first. The server raises an **operator alert** before the deadline (proposed at 50% and 90% of it) while the old fingerprint is still the only one in use, since silently dropping it would lock the proxy out. `disable` removes both (M-8). `proxy_id`, `epoch_id`, spool and key K are unchanged. |
| Offline CA option | If the user chooses an offline proxy CA, signing happens off the server. A separate **register fingerprint** step then records the issued cert's fingerprint (and its `proxy_id`) through the `identity` scope (section 2.2). A cert never reaches `active` use without that step, so possession of a CA-signed cert alone is not access. |
| Disable then re-enable | Same `proxy_id`, spool retained. The proxy's events are rejected while disabled and retried from the spool. After re-enable they are accepted. The ledger stores the presenting fingerprint per batch so the period is traceable. Events produced during a suspected-compromise window are **accepted and tagged** (decided 2026-10-10, section 9 item 6); the tag is the forensic handle, not a trust signal. Spool growth while disabled is bounded by the existing disk-limit rule (new calls blocked at the limit, PX-013); a long disablement therefore turns into an outage of that proxy, which is stated, not hidden (L5). |
| Re-registration with a new `proxy_id` | The proxy refuses to start if its `state_dir` is bound to a different `proxy_id`. Spool events carry the old id and would fail ownership. The operator must drain the spool or explicitly abandon it: abandoned spool is quarantined, never deleted, and a gap is reported. A new `proxy_id` gets a new `epoch_id`. |
| `state_dir` loss, same `proxy_id` | Existing README rule: new `epoch_id`, new K and `key_id`, server records `producer_epoch_change`. The registry entry persists and no re-registration is required. |
| Retirement | State `retired`. Ledger and registry stub are kept per retention. The id is not reissued. |
| State answers (to an authenticated proxy identity) | `active`: normal. `disabled`: config GET answers the fixed `disabled` code (config.state `disabled`); events/status are rejected with the same code; the server serves this answer **before** it closes the connection. `retired`: the same `disabled`-class answer with code `retired`, and no re-enable path (a new `proxy_id` is required). `pending` (no cert issued yet) cannot present an identity, so the question does not arise; a pending entry with a registered fingerprint answers 404 until activated. Unknown/mismatch: the 404 above. The HTTP statuses of the `disabled` and `retired` answers are open (section 10). |

## 2. Management credential for server write APIs (D-02 part 2)

### 2.1 Options

| Option | Mechanism | Assessment |
|---|---|---|
| B1 | Separate **manage bearer**, distinct from the read token | Smallest change on both sides. Weakness: one shared secret with write power, no human identity at the server, restart to rotate if implemented like `LODELINE_SERVER_READ_TOKEN`. |
| B1′ | B1 stored as a **verifier file** (key_id, name, SHA-256 of a 256-bit token, optional `not_after`), re-read on file change or SIGHUP, at most two active entries per scope | Same wire shape as B1. Allows rotation with overlap and no restart. Server never stores the token itself. |
| B2 | mTLS client cert for the manager backend, registered as a "manager" principal | Strong machine identity. Needs a TLS client in manager (`fleet/http.go:34` has none). Can be added later; compatible with B1′. |
| B3 | Per-user delegation verified by the server | Largest scope; moves manager into the area its AGENTS.md lists as out of scope. Not recommended for P1. |
| B4 | B1′ or B2 plus `requested_by` carried as an **asserted** field | Gives an audit trail without claiming verification. |

**Decided (2026-10-10): B1′ + B4.** B2 is an optional later hardening. (section 9 item 2)

### 2.2 Rules

| Topic | Rule |
|---|---|
| Transport | `Authorization: Bearer <token>` on the management routes, **only on an mTLS-enabled listener** (section 0.1). The manager reaches it through the operator's fronting path (W1 §3.3). |
| Scopes (H3) | Each verifier entry carries exactly one scope: `config` (`PUT /v1/proxies/{id}/config`, `disable`) or `identity` (registration, CSR signing, fingerprint registration, `enable` (re-enable), retirement, metadata content deletion). A `config` credential cannot issue or register certs, and cannot **re-enable** a disabled proxy: disable is safe-direction and stays in `config`, re-enable restores trust and needs `identity`. What a `config` credential **can** do is add a principal with its own verifier to a route, so it can create a new, attributed (audited) client principal. It cannot forge an existing principal's token, and it cannot make the proxy hold an upstream credential the proxy host does not already hold (section 5.5). Reason: a holder of `identity` can mint a proxy identity and then post events that the ledger accepts as that proxy, so a config-only holder must not be able to forge the audit trail (ledger-integrity risk). `identity` is expected to be held by the operator CLI on the server host, not by manager. Default: manager receives `config` only (in M1) or nothing (M0). |
| Scope | Management credential is valid only on management routes. Valid on no read, ingest or proxy-config GET route. |
| Absent/unset | No management entries configured means management routes answer 404, same pattern as the read token. Fail closed. |
| Reload failure (M-5) | If the verifier file is unreadable, malformed, or fails the owner-only/ownership check on reload, the server **denies all management requests** (404/401 as for no entries), raises an alert, and keeps denying until a valid file loads. It never keeps serving from the previous in-memory set. A failure at boot is the same. |
| Storage (server) | Verifier file, owner-only mode (0600) owned by the server user. Mode, owner and non-symlink are checked at load and on every reload. Never logged. Token appears once at creation, on the operator terminal. |
| Storage (caller) | Environment or owner-only file on the manager host, never in the DB, API responses, or the web bundle. |
| Compare | Constant-time compare of the verifier, as `auth.rs:39-48`. |
| Rotation | Add entry 2, switch caller, remove entry 1. No restart. Recommended maximum validity per entry via `not_after` (value unmeasured/operational). |
| Subject | Valid management auth yields a server-verified principal `{key_id, name, scope}`. The server has no human identity. With at most two entries per scope (overlap for rotation) the verified identity is a **machine** (manager or operator tool), so the human is always only *asserted*. Per-operator keys are allowed: one entry per operator, raising the cap. They give a verified key per operator at the cost of more secrets. Per-operator keys are not adopted by the 2026-10-10 decision (B1′ + B4); they stay an allowed extension. |
| Audit ordering (M-2) | The audit record is appended **before** the effect. If the append fails, the action has no effect and the caller gets 503. This is the enrollment precedent (`routes/enroll.rs:224-232`). Denied attempts (bad credential, wrong scope, 409, 422) are recorded too, with the result code, and with no secret material. |
| Audit read (AC-13) | A `GET /v1/proxy-management-audit` route (candidate; cursor and limit as other lists) under `proxy.read` returns the records, so AC-13 evidence is inside the API rather than out-of-band. It never returns config bodies, verifiers or tokens. If this route is not built, the evidence is out-of-band (the log file on the server host) and the AC-13 verification must say so. |
| Audit record | Append-only log, same signed append-only mechanism as the enrollment audit in a separate stream. Fields: sequence, `occurred_at`, action (`proxy.register`, `proxy.identity_issue`, `proxy.config_put`, `proxy.disable`, `proxy.enable`, `proxy.retire`, `proxy.client_origin_set`, `proxy.client_origin_clear`, `proxy.metadata_content_delete`), `proxy_id`, from/to revision, config hash, the `metadata_ref` of a content deletion (never the definition), result code, `management_key_id` and `scope` (**verified**), `requested_by` (**asserted**, see below), request id. Never the verifier, token, or config secrets. |
| Client origin audit | A request that asks to clear the client origin (`client_origin` null) is recorded as `proxy.client_origin_clear` whether it is accepted or refused; every other request to that route is `proxy.client_origin_set`. A registration that carries a `client_origin` writes `proxy.register` and then `proxy.client_origin_set`, both with the request id and before the effect; if the second append fails the answer is 503 with no registration. The origin value is never in a record. |
| `requested_by` | Optional header from manager carrying the console subject. Stored with `requested_by_assurance: "asserted_by_caller"`. UI and API must label it "asserted", never "authenticated user". A compromised manager can claim any subject. This follows PX-007: self-asserted values are not promoted to verified facts. |
| AC-13 evidence | "Who performed it" is answered as: *verified* management key identity, *asserted* operator subject. The record states which is which. |

## 3. Manager permission mapping (D-02 part 3)

Manager today: one admin, OIDC subjects get identical rights, no roles, JWT carries only `sub` (W1 §3.2, §3.5).
Manager's own rules: read-only against lodeline-server, no RBAC, stop and confirm before expanding auth (W1 §3.1).
PX-012 asks manager only for **observation** screens. Management writes are not required of manager by the spec.

### 3.1 Options

| Option | Description | AC-13 | Manager change |
|---|---|---|---|
| M0 | Manager stays read-only for proxy features (`proxy.read` only). Management is done against the server API with the management credential by an operator CLI/script. | Viewer and agent cannot change config: manager has no write route, and the server rejects read bearer, proxy cert and downstream bearer. | Read screens and client methods only. No auth change, no scope exception for writes. |
| M1 | Manager gets write routes with a static manage list (C2): `PROXY_MANAGE_SUBJECTS` (env), default empty. Checked per request, not stored in the JWT. | Console users not in the list get 403 at manager. Server still authoritative. | Adds write path, permission middleware, CSRF work (section 4), scope amendment. |
| M2 | One role (C1): every console login manages | A "viewer" cannot exist at the console. | Smallest, but conflicts with PX-023 and the stated viewer requirement. **Not recommended.** |

**Decided (2026-10-10): M0 for P1 as the minimum that satisfies AC-13**; M1 is specified below as the conditional design, used only if M1 is later adopted. (section 9 item 3)

**M0 is a deliberate deviation** from README ("Bootstrap/T-00 반영", lines 137–139: manager gets viewer/operator mapping and CSRF/Origin work, and README lines 70–72 defer "관리 인증 mapping") because PX-012 asks manager only for observation. README v0.4 반영 완료. M0's cost: **no owner for an operator CLI** is defined yet. Someone must build and ship the tool that calls the management routes (and holds the `identity` scope). That is a lodeline-server/proxy-side deliverable, not manager.

### 3.2 Permission table

| Permission | Granted to | Enforced where | Notes |
|---|---|---|---|
| `proxy.read` | Every authenticated console session (matches today's single class) | Manager `RequireAuth`; server read bearer | Covers list, detail, invocation reads. Secrets are never in these responses (section 5.5). Tool-name/metadata display needs a separate permission (README R1/R2). Endpoint and permission are D-05; this draft does not widen `proxy.read` to it. |
| `proxy.manage` | M0: nobody at manager. M1: subjects in `PROXY_MANAGE_SUBJECTS` | Manager middleware (defence in depth) **and** server management credential (authority) | Local admin gets it only if listed. Empty list = nobody. |
| `proxy.metadata` | Not defined here | D-05 | Open. |

Honest limit: in M1 the server sees one shared management credential for every operator. The per-user gate is manager's check alone, and attribution to a human is asserted (section 2.2). Per-user verification at the server would be B3.

Management route check order, pinned once: **(1)** mTLS peer whose cert is in the management-caller class, else **404**; **(2)** management bearer valid, else **401**; **(3)** scope sufficient for the action, else **403**. Each later step runs only after the earlier one passed, so the answers below follow from it.

Rejection tests (AC-13), independent of option:
| Caller | Route | Expected |
|---|---|---|
| Read bearer (caller cert in management class) | `PUT /v1/proxies/{id}/config` | 401, no state change |
| Proxy mTLS identity (any proxy) | `PUT /v1/proxies/{id}/config` | 404 (same as unconfigured), no state change |
| Proxy mTLS identity **plus** a valid management bearer | `PUT /v1/proxies/{id}/config` | 404, no state change |
| Host cert **plus** a valid management bearer | any management route | 404, no state change (N-2) |
| Valid bearer, cert not in the management-caller class | any management route | 404, no state change |
| `config`-scope credential (caller cert in management class) | `enable` (re-enable) | 403, no state change |
| Management credential over plain HTTP | any management route | 404, no state change |
| `config`-scope credential (caller cert in management class) | registration / CSR signing / fingerprint registration | 403, no state change |
| Downstream client bearer (caller cert in management class) | server management routes | 401 |
| Management credential | `GET /v1/proxies/{id}/config`, `POST /v1/proxy-events` | rejected |
| (M1) console user not in list | manager write route | 403, no upstream call |

## 4. CSRF / Origin rules for manager write routes (D-02 part 4)

Applies only if M1 is chosen. In M0 manager has no new write route and this section is inactive.

### 4.1 Rules (recommended, M1)

| # | Rule | Exists today? (W1 §3.4) |
|---|---|---|
| R1 | `Origin` required on every non-GET `/api/v1/proxy*` route and must equal the configured public origin. Missing or `null` is rejected. `Referer` is not a fallback. | **No.** No Origin/Referer check in non-test code. |
| R2 | `Sec-Fetch-Site`, when present, must be `same-origin`. Additional to R1. | **No.** |
| R3 | `Content-Type: application/json` exactly; other types 415. | **No.** Handlers decode directly. |
| R4 | Per-session CSRF token (double submit) in a custom header (e.g. `X-Lodeline-CSRF`), derived statelessly from the session so the JWT remains stateless. Header forces a CORS preflight; no CORS is configured. | **No.** No CSRF token anywhere. |
| R5 | Request body limit on proxy write routes. Proposed 64 KiB for config PUT. **unmeasured.** | **No.** No `MaxBytesReader`. |
| R6 | No state change on GET. | Holds for the two existing writes (both POST). |
| R7 | Management failures are never retried silently and never gated on the fleet cache (stale-while-revalidate, `cache.go:149-162`). Proxy writes use a path that bypasses or invalidates the cache. | n/a |
| R8 | `SameSite=Lax` cookie kept. Not a sufficient control alone (W1 §3.4). | **Yes.** Only protection today. |
| R9 | Step-up re-authentication for manage actions. | **No.** Deferred to D-07/P3. |
| R10 | The public origin for R1 comes from an explicit config value (`PUBLIC_ORIGIN`), never from the request `Host` or `X-Forwarded-*` (manager sits behind `RealIP`/a terminator). Unset means proxy write routes are disabled. | **No.** |
| R11 | The CSRF token key is **separate from `JWT_SECRET`** (derived with its own context string or its own secret), so a token cannot be replayed as a session and rotation is independent. | **No.** |
| R12 | Proxy API responses carry `Cache-Control: no-store`. The CSRF-token endpoint too. | **No.** |
| R13 | Session lifetime: cookies last up to 12 h and logout only clears the cookie (W1 §3.2). A management action therefore may run on a stolen 12 h session. R9 is the real mitigation; until then this is a stated residual risk. | stated |

### 4.2 Existing writes

`POST /api/v1/triage/upsert` and `/note` lack R1–R5 today. Hardening them is a **separate lodeline-manager issue** and is not a precondition for or part of this contract. New proxy routes must not inherit the old posture. (recommended)

## 5. Proxy downstream client auth (PX-008) and header policy (M3)

### 5.1 Client authentication (measured facts, mechanism recommended)

| Fact | Evidence |
|---|---|
| Claude Code 2.1.296 sends a static `Authorization: Bearer` from MCP config `headers` on every request incl. GET/DELETE and `server/discover` | measured (T-01) |
| Codex 0.162.0 sends a bearer from `bearer_token_env_var`; the value stays in the environment | measured (T-01) |
| OAuth discovery and client mTLS for HTTP MCP | not measured. Out of P1 for these clients. |

Decided mechanism: **one static bearer per client principal**, 256-bit random, verified by constant-time compare against the applied config. No client OAuth in P1. (section 9 item 4, decided)

### 5.2 Principal provisioning through the config DTO

| Field | Rule |
|---|---|
| `principal_id` | Becomes `actor_id`. Server-assigned or operator-chosen, unique per proxy. Never taken from client input. |
| `actor_kind` | Declared at provisioning. `human` is not representable (README N3). Omitted means `unknown`. |
| `credential_owner_id` | Optional. Permission owner, not evidence of the executor. |
| `evidence_source` | Fixed `proxy_credential_mapping`. |
| `verifiers[]` | `{key_id, verifier, not_after?}`. `verifier` = SHA-256 of the 256-bit token. At most two entries per principal for overlap. |
| `routes[]` | Route ids this principal may use. Others are rejected (PX-008, AC-04). |

Decided (2026-10-10, item 4): the **proxy host CLI generates the token and prints it once**; only the verifier is submitted in the config. Then server and manager never see the token. Server/manager responses show `verifier_fingerprint` (first 8 hex) only; the full verifier is returned only to the proxy's own config GET.
Alternative (server generates and shows once): simpler for operators, but the server and, in M1, manager process the secret. Item 4 in section 9.

Cross-principal isolation: a session, stream, and `Last-Event-ID` resume are bound to the principal and route that created them (5.3). Another principal presenting a valid bearer and a foreign session id is rejected (AC-04).

### 5.3 Header and session policy (decided: M3 row in decisions.md; unlisted details recommended)

| Direction | Item | Handling | Status |
|---|---|---|---|
| Request | Downstream `Authorization` | Verified, then removed | decided |
| Request | `Cookie` | Removed | decided |
| Request | `Last-Event-ID` on POST | Removed; P1 has no stream resumption and GET is fixed 405 | decided (T-12b2, existing header strip policy) |
| Request | Proxy auth headers (any proxy-defined auth header) | Removed | decided |
| Request | Upstream credential | Injected per route from the route's `credential_ref` | decided |
| Request | `Origin` | Checked per PX-014 (present and not in `allowed_origins` → 403); not forwarded. Absent is allowed, since non-browser bearer clients send none (browser-less clients: unverified). | decided (check, no forward); absent-allowed recommended |
| Request | `Host` | Must match the configured listen names (DNS rebinding) | recommended |
| Request | `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `Via` | Inbound removed; proxy does not synthesise them | recommended |
| Request | `User-Agent` | Replaced by a fixed proxy value upstream | recommended |
| Request | `MCP-Protocol-Version` missing after initialize | 400 | decided (m5) |
| Request | Hop-by-hop headers | Removed | recommended |
| Response | Header policy (M-4) | **Allowlist**, not a blocklist. Only these upstream response headers are forwarded: `Content-Type`, `Content-Encoding`, `Vary`, `Content-Length` (or chunked framing set by the proxy), `Cache-Control`, `Date`. `Content-Encoding` and `Vary` are allowed because forcing `Accept-Encoding: identity` upstream would alter the request the client intended and some upstreams ignore it; relay-first (D-01) keeps the bytes unchanged and the client decodes. Limits still apply to decoded size (validation.md D-04 note) and `response_bytes` counts bytes before decompression (README). Everything else is dropped, including `Access-Control-*`, `Proxy-Authenticate`, `WWW-Authenticate`, `Set-Cookie`, `Set-Cookie2`, `Content-Location`, `Location`, `Refresh`, `Alt-Svc`, `Link`, `Mcp-Session-Id` and `Strict-Transport-Security`. The proxy sets its own security headers. Adding a header requires a contract change. | allowlist recommended; removal of `WWW-Authenticate`/`Set-Cookie` decided |
| Session | Foreign session | A foreign principal, route or session id gets the **same 404** as an unknown session id (no oracle). | recommended |
| Response | Upstream `Mcp-Session-Id` | Not exposed. Proxy issues its own id. | decided (1:1 binding) |
| Response | 3xx / `Location` | Not followed, not relayed. Fixed error. | recommended (PX-014 redirect) |
| Response | Upstream 401/403 | Fixed proxy error (5.4); route health records `upstream_auth_rejected` | mapping decided; shape recommended |
| Session | Binding | Proxy-issued downstream session id bound 1:1 to (principal, route, upstream session). `Last-Event-ID` resume only inside the bound session. | decided |

Each row requires a rejection or stripping test (decisions.md M3).

#### 5.3a Modern-path rows (routes with `era` `modern` or `dual`; implemented in slice S4 except the `X-Accel-Buffering` row, slice S7; decided 2026-12-08)

Nothing here changes a `legacy` route. A route with `era: legacy` keeps every row above, including the `Mcp-Session-Id` and `Last-Event-ID` rows. On a `dual` route a request takes this table only when it carries a modern marker (6.1b). Spec statements below were read on 2026-12-08 at the 2026-07-28 Streamable HTTP, versioning and cancellation pages; a sentence the pages do not state is marked `[inferred]`.

| Direction | Item | Handling on the modern path | Status |
|---|---|---|---|
| Request | `Mcp-Session-Id` | Ignored: no lookup, no session table, no binding, never forwarded (the request strip list already drops it). The proxy never mints or echoes one, and an upstream `Mcp-Session-Id` is dropped by the response allowlist above. The spec says a modern-only server ignores it and does not mint or echo ids. | implemented (S4) |
| Request | `Last-Event-ID` | Ignored and not forwarded (the strip list above). The spec says streams are not resumable. | implemented (S4) |
| Request | `GET` | After authentication and Origin: 405 with `Allow: POST`, upstream not contacted, no invocation event. The spec says a modern-only server answers GET with 405. | implemented (S4) |
| Request | `DELETE` | Same as GET on a `modern` route. On a `dual` route a DELETE is a legacy session end and follows 5.3 unchanged: the request has no body, so the era cannot be read from its shape. | implemented (S4) |
| Request | `Origin`, `Host`, `Authorization`, `Cookie`, `Forwarded`, `User-Agent` | Unchanged from the rows above, checked in the same places and order. | implemented (S4) |
| Request | `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` | Checked against the body before any policy and before dispatch, then forwarded untouched. Rules, order and error bodies: contracts/README.md "Modern-era routes (N4b)". | implemented (S4) |
| Request | `Mcp-Param-*` | Forwarded untouched, never read, never validated, never recorded. The proxy keeps no tool schema for `x-mcp-header` and reads no arguments. The upstream validates them as the spec requires of a server that processes the body. `[inferred]` | implemented (S4) |
| Response | `X-Accel-Buffering` | Added to the response allowlist as a forwarded upstream header, and set by the proxy to `no` on every `text/event-stream` response of a modern-path call when the upstream did not send it. The spec says a server SHOULD send it; a proxy that buffers or drops it would defeat it. The proxy's own response is the one a client sees, so the proxy sets it. `[inferred]` | decided |
| Response | `Cache-Control`, `Vary` | Forwarded as today. A `cacheScope` or `ttlMs` in a body is never read or changed (relay-first). | implemented (S4) |

### 5.4 Upstream 401/403 mapping (recommended)

Return HTTP 200 `application/json` with a JSON-RPC error `-32603`, a fixed message, no `data`, echoing nothing except the request `id`.
This is the same shape as the runtime route refusal (section 7), so clients see one failure class. Never HTTP 401 to the downstream client: a 401 without `WWW-Authenticate` is indistinguishable from "your proxy bearer is wrong".
Audit label (L3): the earlier `protocol_error` label is withdrawn. An upstream rejecting the proxy's credential is not a protocol violation, and `protocol_error` is used elsewhere for unsupported capability/version. Recommended: completion `unknown`/`sent` with no reason, since the proxy cannot establish that no execution occurred. The alternative, `denied`, is rejected because `denied` means a pre-dispatch refusal (`not_sent`). A new reason such as `upstream_auth_rejected` would be a schema change (open, item 7).
The fixed message text is not yet defined anywhere in the repo (open question 3).

### 5.5 Upstream credential distribution and secrecy (PX-009)

| Option | Mechanism | Assessment |
|---|---|---|
| U1 | Upstream secrets live **only on the proxy host** (owner-only file or environment). Config carries a `credential_ref` name; the proxy resolves it locally. | Secret never crosses the control plane, server, or manager. Rotation is local. **Recommended for P1.** P1 baseline: owner-only file; env reference is [candidate]. |
| U2 | Server stores and distributes upstream secrets in config | Server becomes a secret store and distribution point; needs encryption at rest and in transit, and manager must never read it. Larger surface. Not P1. |

| Rule | Detail |
|---|---|
| Never returned | Upstream secrets, downstream tokens, verifiers (except to the owning proxy), management tokens and K never appear in any API response, log, event, error or manager screen. |
| Never in events | Events carry fixed codes only (README). `credential_scope_id` is a server-assigned opaque id, not derived from the secret. |
| Missing ref | A route whose `credential_ref` cannot be resolved at apply time fails the whole config apply (section 6.2) and reports `last_update_error = apply_failed`. Config is not partially applied. |
| Origin binding (N-1) | Every local `credential_ref` is bound, in the proxy's **local bootstrap** (not in remote config), to the upstream origin(s) it may be sent to: `credentials: { <ref>: { upstream_origins: [scheme://host:port] } }` (or an equivalent local upstream allowlist). The remote-config `allowed_origins` (downstream `Origin` check) keeps its name and is a different list. The remote config may pair a ref only with a route whose `upstream_url` origin is in that list. Any mismatch fails the **whole** apply (`apply_failed`), and the previous config stays. Without this, a `config`-scope holder could point a route at an attacker origin and make the proxy send the upstream secret there. Binding is checked at apply and again per request after DNS resolution (PX-014). Unbound refs are a boot error. |
| `credential_scope_id` derivation | The server derives `credential_scope_id` from the `credential_ref` NAME, the upstream origin and the path (with the proxy and upstream ids), never from the secret, which the server does not hold. Rotating the secret under the same `credential_ref` therefore keeps the id; to re-mint it (D-05 scope key), change `credential_ref`. |
| Origin binding tests | (a) route origin not in the ref's local list ⇒ whole apply fails, old config kept; (b) config adds a new route using an existing ref with a different origin ⇒ fails; (c) redirect to another origin ⇒ credential not sent (no redirects followed); (d) unbound ref in bootstrap ⇒ proxy refuses to start. |
| Rotation | Replace the local secret and signal reload, or restart. `credential_scope_id` changes when the upstream credential binding changes (D-05 scope key), so refs re-mint. Mechanism for reload is open (question 4). |

## 6. Config DTO and lifecycle

### 6.1 DTO (candidate, not a JSON Schema yet)

```text
ProxyConfig {
  proxy_id, revision (int, server-assigned, monotonic, <= 2^63-1),
  issued_at, ttl_seconds, expires_at,
  mode: "observe",                      # P1 only
  allowed_origins: [string],
  routes: [ { route_id, upstream_id, upstream_url,
              upstream_protocol: "2025-11-25",
              era?,                                 # "legacy" (default) | "modern" | "dual", section 6.1b
              credential_ref, credential_scope_id,   # scope id server-assigned
              allow_private_destination?, limits?,
              policy? } ],                          # P2 slice 1, section 6.1a
  principals: [ { principal_id, actor_kind?, credential_owner_id?,
                  verifiers: [ {key_id, verifier, not_after?} ],
                  routes: [route_id] } ]
}
PUT /v1/proxies/{id}/config  { expected_revision, config }   (management credential)
  200 { revision }      409 revision_conflict (re-GET and retry)   422 invalid
GET /v1/proxies/{id}/config                                   (proxy identity == {id})
```

Error bodies use the README structure `{error:{code,message,...}}` with fixed messages. 409 is never auto-retried by manager.
The server validates `upstream_url` on PUT. Anyone authorized to PUT the config may set the route's optional boolean `allow_private_destination`. An omitted value defaults to `false`. The proxy applies the setting to that route's address literals and resolved addresses before connecting (PX-014). Setting `true` allows RFC 1918 private IPv4, RFC 6598 shared IPv4, and the IPv6 range `fc00::/8`.

The server accepts HTTPS loopback in a config PUT, and the proxy refuses it when applying the destination policy before connecting. Plain HTTP to loopback is allowed for both field values. For HTTPS, the proxy refuses link-local, unspecified, and cloud metadata addresses for both values, including `100.100.100.200` and its IPv4-mapped and embedded IPv6 forms. The proxy refuses the entire `fd00::/8` range, which contains IPv6 metadata addresses.

The signed `proxy.config_put` audit record for an accepted config records each route ID and its effective boolean value under `allow_private_destination`.

Config responses omit `allow_private_destination` when it is `false`. This preserves the wire format and hash of configs that use the default. An older proxy rejects a config containing `true` and keeps its last config until the TTL expires. Upgrade the proxy before setting `true`.
M-6: `upstream_url` **must not carry userinfo or a secret-bearing query or fragment**. PUT rejects (422) a URL with `user:pass@`, a query string, or a fragment. Credentials only travel via `credential_ref`. Read DTOs for manager (`GET /v1/proxies/{id}`) expose only scheme, host and path of an upstream, never a query (PX-009, AC-05).
**Known limit:** rejecting the query is a rule on the URL string, not a secret detector. A secret embedded in a **path** segment, or in the host (a per-tenant subdomain), still passes and would be visible in read DTOs and config GET. Operators must keep secrets in `credential_ref`. This is stated rather than hidden.

### 6.1a Route policy: would-deny rules (P2 slice 1, owner decisions 2026-12-02)

Decided in [decisions.md](../decisions.md) "P2 slice 1 결정 (2026-12-02)" (D1 to D7, D9; wire items W1, W2, W6). **Slice 1 never refuses, delays or changes a call.** A rule only makes the proxy record that the call would have been denied. `mode` stays `"observe"`, and a rule whose `enforcement` is anything but `"would_deny"` is invalid. The `lodeline-proxy-api` DTOs and validation exist (S2). The proxy compiles each route's rules when it applies a config and records the decision on the start event (S3). The server accepts and validates `policy` on PUT, stores and serves it with the config, and audits it (S4).

```text
policy: { rules: [ { rule_id, effect: "deny", enforcement: "would_deny", match } ] }
match:  { methods?: ["tools/call"], tools?: [string], tools_except?: [string], principals?: [principal_id] }
```

| Rule | Detail |
|---|---|
| Placement (D1 A) | `policy` is an optional field of a route in the config document, so it travels with the same PUT, hash, revision, TTL and atomic apply as the rest of the config (6.2). There is no separate rules document and no new trust path. |
| Omitted when absent (W1) | A route without rules has no `policy` key in the PUT, in GET responses and in the hash input, so the wire format and hash of every existing config stay the same. `policy` with an empty `rules` list is invalid; remove the key instead. |
| `rule_id` | Chosen by the operator. It uses the existing `id` shape (`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`) and is unique within its route. The same `rule_id` may appear on two routes. It is visible to every viewer with `proxy.read` and to the audit record, so it must not carry a secret. |
| `effect`, `enforcement` | Exactly `"deny"` and exactly `"would_deny"`. No other value exists in slice 1. |
| `match` (W2, D4 A) | A closed object with these keys only: `methods` (optional; when present exactly `["tools/call"]`; omitted means `tools/call`), `tools` (non-empty list of exact tool names), `tools_except` (non-empty list of exact tool names), `principals` (optional, non-empty list of `principal_id` values of this config that the route allows). At least one of `tools` and `tools_except` is required. The present keys combine with AND. `tools` matches a name in the list; `tools_except` matches any name not in the list. An unknown key, a glob, a regular expression and any argument or result matcher are invalid. |
| Matching input | The tool name the proxy parsed from the call (hidden tools included) and the server-issued `principal_id` of the authenticated credential. Names compare byte for byte. No arguments are read for matching in slice 1. On the modern path of a `modern` or `dual` route the name is the validated body name of a `tools/call` whose `Mcp-Name` equals it (a Base64 sentinel decoded first), and a request that a header check refuses is never judged (slice S5, contracts/README.md N4b item 2). |
| Order | Any matching rule is a match. The first matching rule in config order supplies the `rule_id` that the start event records (event contract, `decision`). Order never changes whether a call is matched. |
| Maximum rules per route | 256 rules per route, the same number as the route count cap. More is invalid. The owner decided it on 2026-12-03 and raised it from 64; it is not lowered again. The time that rule matching adds to a call is not measured, so no speed is claimed for it. A bound may be raised in a later version and is never lowered, because a server refuses to start with a stored config over a new lower bound and an older proxy rejects a config over its own bound. |
| List bounds | A tool name in `tools` or `tools_except` is 1 to 256 bytes with no control character (the same rule as the name of a call, so a name outside it can never match). `tools` and `tools_except` hold at most 1024 entries each. `principals` holds at most 1024 entries (`MAX_PRINCIPALS`). No list repeats an entry; one name may appear once in `tools` and once in `tools_except`. The same never-lowered rule applies: a bound may be raised in a later version, because a server refuses to start with a stored config over a new lower bound and an older proxy rejects a config over its own bound. |
| PUT body cap | The config PUT body is at most 1 MiB (the server answers 413 above it). The proxy accepts a fetched config of up to 4 MiB. One rule with every list at its bound (256 byte names, 128 byte principal IDs) is about 0.9 MiB; a second such rule exceeds the cap. |
| Validation | The server checks every rule on PUT (422 `semantic_invalid`, fixed message, nothing echoed) and the proxy checks again at apply (6.2). The server also checks every stored config when it starts and does not start with one it rejects. One invalid rule, a duplicate `rule_id` within a route, a name or list outside the bounds above, a repeated list entry, an unknown key or a principal that is not in the config rejects the **whole** config. The proxy then keeps its previous config and reports `validation_failed`. Compiled rules are built at apply, so a call does no parsing and no I/O for policy. |
| Audit (W6, D9 A) | The signed `proxy.config_put` record for an accepted config adds a `policy` object that maps each route ID that has a policy to the list of `{rule_id, enforcement}` in config order. It does not record `match` contents. A route without a policy adds nothing. |
| Upgrade order (D7 A) | Upgrade the **server first** (it must accept `policy` on PUT and the `decision` field on ingest), then every proxy, and only then add rules. This is documentation only in slice 1. An older proxy rejects a config with `policy` as an unknown field and keeps its last config until the TTL expires, which stops forwarding. An older server rejects a start event with `decision` as invalid. Slice 1 shipped without a check. The status `capabilities` check below now refuses a PUT with rules for a proxy that has not reported `policy_v1`. |
| Capabilities (D7 B) | The proxy status body has an optional `capabilities` array (`proxy-status.schema.json`). The closed token set has two values: `policy_v1` (the proxy reads per-route `policy` rules from the config document) and `era_v1` (the proxy reads a route `era` other than `legacy`). The array holds at most 16 unique tokens and may be empty. Absent reads as empty, which is what a proxy that predates the field sends. An unknown token is refused with the whole report (422 `semantic_invalid`), like every other closed value of the status body, so a new token is another server-first upgrade. The current proxy always sends `["policy_v1", "era_v1"]`: it reads a route `era` and serves `modern` and `dual` routes (slice S4). |
| Policy PUT guard (D7 B) | After the body checks and the retired check and before the revision check, a `PUT /v1/proxies/{id}/config` whose config has a route with policy rules is refused with 409 `invalid_state` unless the latest applied status of that proxy lists `policy_v1`. A proxy that never reported, and one whose latest applied status omits the field, are refused. A config with no rules is never refused by this check. The refusal goes through the same audit path as the other refusals (result `invalid_state`, no `policy` object). A status that was not applied (a sequence that is not higher, or an epoch the server has already seen) never changes the stored capabilities, and the latest applied status wins, so a proxy that is rolled back to a build without the field loses the capability on its next report. The server stores the latest applied capabilities as a field of the proxy entry in the proxy state file and strips them from the stored status snapshot, because a server that predates the field refuses a snapshot that carries it and would not start after a rollback; such a server ignores the entry field. They survive a server restart and no new file exists. After a rollback and a new upgrade the field is empty until the proxy's next applied report, so a PUT with rules is refused until then. A report refused with 422 or 409 stores nothing, so its capabilities are ignored. |
| Era PUT guard (D7 B, decided 2026-12-09) | Placed right after the policy guard and before the revision check: a `PUT /v1/proxies/{id}/config` whose config has a route with `era` other than `legacy` is refused with 409 `invalid_state` unless the latest applied status of that proxy lists `era_v1`. A proxy that never reported, and one whose latest applied status omits the token, are refused. A config whose routes are all `legacy`, or omit `era`, is never refused by this check, and `policy_v1` does not grant `era_v1` or the other way round. The refusal goes through the same audit path as the other refusals (result `invalid_state`, no `era` object). Storage, restart and rollback behave as for the policy guard. |

### 6.1b Route era: MCP revision 2026-07-28 (field implemented in slices S2, S3 and S4a, request path in S4, route health in S6, S7 planned; owner decisions 2026-12-08 and 2026-12-09)

Decided in [decisions.md](../decisions.md) "MCP 2026-07-28 소유자 결정 (2026-12-08)" (items 1 to 4). Slices S2 and S3 implement the field, its enum and `legacy` omission, slice S4a the server guard and the audit object, slice S4 the proxy behavior of `modern` and `dual` below, and slice S6 the route health of those routes (contracts/README.md N4b item 9). Nothing modern ships to users before the real-client proof (slice S8), and a route behaves as `legacy` until its operator sets `era`. The wire items are the optional route field `era` and the status capability token `era_v1`.

```text
era?: "legacy" | "modern" | "dual"       # a field of routes[], beside upstream_protocol
```

| Rule | Detail |
|---|---|
| Placement | An optional field of a route in the config document. It travels with the same PUT, hash, revision, TTL and atomic apply as the rest of the config (6.2). There is no proxy-wide switch and no local bootstrap switch. |
| Values | A closed enum: `legacy`, `modern`, `dual`. Any other value rejects the whole config on PUT (422 `semantic_invalid`) and at apply (`validation_failed`). `modern` and `dual` are valid values of the document. The server answers a PUT that carries either with 409 `invalid_state` and stores nothing unless the proxy's latest applied status lists `era_v1` (Era PUT guard in 6.1a), and the proxy applies both values (slice S4) and reports `era_v1`, so a server holds a config with either value only for a proxy that acts on it. |
| Default and omission | Omitted means `legacy`. `legacy` is never serialized: the key is absent in the PUT body the server stores, in GET responses and in the hash input, as `allow_private_destination: false` is, so the wire format and hash of every existing config stay the same. A PUT that says `"era": "legacy"` is valid and reads back without the key. |
| `upstream_protocol` | Unchanged: required, and its only value stays `2025-11-25`. It names the legacy revision of the route. A `modern` route does not read it. No new value is added to it; `era` carries the choice. |
| `legacy` | Today's behavior, unchanged: `initialize`, the proxy session table, the m5 header rule and the B1 empty 400 for every modern marker. B1 stays on a `legacy` route forever, so a dual-era client that probes a legacy route falls back to `initialize` as the spec describes. |
| `modern` | Only 2026-07-28 requests are served, statelessly, by the rules in 5.3a and contracts/README.md "Modern-era routes (N4b)". An `initialize` or a request with no modern marker is refused there with a modern error that names the supported version. |
| `dual` | The proxy picks the era per request from the request's shape, and keeps no per-client or per-origin memory of it. A request is modern when it has any modern marker: `MCP-Protocol-Version` with a value that is not a known legacy revision (so `2026-07-28` and every unrecognised, duplicated or non-ASCII value), a body `_meta` key `io.modelcontextprotocol/protocolVersion`, or the method `server/discover`. Everything else is legacy and takes the legacy path entirely: `initialize` starts a proxy session, a request with a session id continues it, and the m5 and B1 rules apply as on a `legacy` route except that B1's modern markers are now served. A legacy-shaped request never receives a modern error, and a modern-shaped request never creates or uses a session. A header that names a legacy revision together with a modern `_meta` is modern-shaped and fails the header check (README N4b). This follows the spec's dual-era server rule: modern per-request `_meta` is served statelessly, and `initialize` selects legacy semantics scoped to the session. |
| Rollback | Set `era: legacy` with a config PUT. The proxy applies it atomically at the next apply, and a call already in flight finishes under the table it started in, as 6.1a states for decisions. After the apply a modern-shaped request on that route gets the B1 empty 400 again. Proxy sessions of a `dual` route stay valid across a change to `legacy` (the route binding does not include `era`). Roll routes back to `legacy` before a server or proxy is rolled back to a build that predates the field (see Upgrade order). |
| Registry and inventory | `era` is not part of any scope key, but the protocol version a call is observed under is (registry.md R4). A route moved from `legacy` to `modern` starts a new metadata scope for its tool list, so the baseline restarts and the old scope stops receiving observations. A `dual` route observed in both eras holds two scopes, one per `protocol_version`. `[inferred from the scope key in registry.md R4; slice S3 and S4 confirm it with a test]` |
| Audit | The signed `proxy.config_put` record of an accepted config adds an `era` object that maps each route ID whose `era` is not `legacy` to its value (`"modern"` or `"dual"`; decided 2026-12-09). A config whose routes are all `legacy` adds nothing, so its record keeps its shape. A refused PUT records no `era`. A server that predates the `era` object cannot open an audit file that holds such a record, even after every route is back to `legacy`: it re-serializes each record and compares the hash, so a line with a field it does not know fails the boot check. The same limit already holds for `policy` and `allow_private_destination`. |

**Upgrade order.** Server and console first (they accept the value `2026-07-28` and the field `era`), then every proxy, then routes opt in with `era`, one route at a time. Rollback is `era: legacy` first, then a server or proxy downgrade. Why this order is safe or not, by component:

- An older server rejects a config PUT that carries `era`, because the config document is closed (`wire_struct!` sets `deny_unknown_fields`, `crates/lodeline-proxy-api/src/macros.rs:12`; the PUT parse is `parse_config_put`, `crates/lodeline-server/src/proxy/config_api.rs:93`). An operator cannot opt a route in on a server that predates the field.
- A server that predates the field and holds a stored config with `era` does not start: it validates every stored config at startup (`crates/lodeline-server/src/proxy/store.rs:262`, error `invalid stored config`). Hence "roll routes back to `legacy` first".
- An older proxy rejects a fetched config that carries `era` for the same reason, keeps its last config and stops forwarding when the TTL ends (6.3). It reports `validation_failed`.
- A proxy built before slice S4 (S2, S3 or S4a) knows the field but does not act on it: it treats any value other than `legacy` as an invalid config (`validation_failed`, previous config kept) rather than applying it as if it were `legacy`, so a route can never look modern while it still answers B1, and it does not report `era_v1`, so the server never hands it one. A proxy of slice S4 acts on the values, and it reports `era_v1` in every status report, so the server accepts a `modern` or `dual` PUT for it only after the first report.
- Events and the older-server answer for the value `2026-07-28`: contracts/README.md "Modern-era routes (N4b)", item "Vocabulary".

### 6.2 Revisions and apply

| Rule | Detail |
|---|---|
| desired / applied | `desired_revision` is the latest accepted PUT. `applied_revision` is what the proxy last reported as applied. PX-016 shows both and the difference. |
| Lost update | PUT requires `expected_revision == current desired`; otherwise 409. |
| Atomic apply | Proxy validates the full DTO, resolves every `credential_ref`, then swaps the whole config at once. Any failure keeps the previous config and reports a fixed code. No partial application. |
| Monotonic | Revision lower than the applied one is not a new apply (README). |
| Same-revision refresh (M-1) | The same revision with the **same config hash** is a refresh: it extends the TTL deadline and applies nothing. The same revision with a **different hash** is a fault: the proxy keeps its current config, does not extend, and reports `last_update_error = config_hash_mismatch`. |
| Server counter restored lower | If the server answers with a revision **lower** than the proxy's applied one (state restore, rollback), the proxy keeps its applied config but does **not** extend the deadline, and reports `last_update_error = stale_revision`. Config then expires at TTL and forwarding stops until an operator resolves it. This is an outage, deliberately, rather than silently trusting an old config. |
| Applied mark across restart (T-12c1, #263) | The proxy persists only `{revision, config_hash}` of the last applied config as `applied.json` in its state directory (owner-only, not a symlink, written before the new table is installed; a failed write is `apply_failed` and keeps the old config). The config itself is not persisted (section 6.3 Restart). After a restart, a lower revision is refused as `stale_revision`, so the rule above also holds across restarts. A corrupt, foreign, loosely permissioned or symlinked file refuses the start, like a corrupt binding. **Recovery:** after a deliberate server restore to a lower revision, or a bogus high revision, the operator stops the proxy, removes `applied.json`, and starts it again; the next fetch is then accepted. |
| Status sequence across restart (T-12c2, #265) | The server applies a status snapshot only when `status_sequence` is higher than the stored one in the same epoch. The proxy keeps an upper bound of issued sequences as `sequence.json` in its state directory (same file rules as `applied.json`) and starts above it after a restart, so a clock that is behind does not make the server ignore snapshots. A bound from another epoch is ignored (a new epoch is applied by the server regardless of sequence). A corrupt, foreign, loosely permissioned or symlinked file refuses the start. A `200` with `state_applied=false` is logged as `accepted_snapshot_ignored`; repeated ones mean the sequence is behind (for example after `sequence.json` was removed while the clock is behind). |
| Disabled answer (M-10) | `GET config` for a disabled proxy returns an explicit `disabled` answer (a fixed code, distinct from transport failure). On it the proxy stops forwarding new calls **immediately**, so the delay for disable is bounded by the poll interval when the server is reachable. An unreachable server falls back to TTL. This answer is given only to an authenticated proxy identity whose registry state is `disabled`; an unknown or mismatched identity gets the section 1.2 answer (404). A disabled proxy's `POST /v1/proxy-status` is rejected, so `config.state = disabled` is visible only locally (and in the `GET config` answer). The server derives "disabled" for PX-016 from its **registry**, not from a status report. |
| Status names (W2 alignment) | Only these names are used here, matching `proxy-status.schema.json`: status carries `config_hash`; `last_update_error` ∈ {`stale_revision`, `validation_failed`, `fetch_failed`, `apply_failed`, `config_hash_mismatch`}; `config.state` ∈ {`none`, `valid`, `expired`, `disabled`}. A revision regression is reported as `stale_revision`. |
| Status report | Proxy reports `applied_revision`, apply result, and config hash through `POST /v1/proxy-status`. The proxy identity comes from the mTLS peer, as for `POST /v1/proxy-events`; there is no `proxy_id` in the path, and a body `proxy_id` must equal the peer's. A GET must not carry the side effect. This is also the heartbeat/`last_seen` source. The DTO is owned by W2 (`proxy-status.schema.json`) and is cross-referenced, not defined here. A server that predates the optional `capabilities` field refuses a report that carries it (the body is closed), so upgrade the server before the proxies (section 6.1a). |
| No merge | Remote config is never merged with local bootstrap (README). The local `upstream_origins` binding is a **constraint** checked against the remote config, not a merge: it adds no route, principal or limit, and a remote config cannot widen it. |

### 6.3 TTL and expiry

| Rule | Detail |
|---|---|
| Source | Server stamps `ttl_seconds` and `expires_at` at issue. |
| Clock | Proxy computes its deadline on a **monotonic clock from receipt** (`receipt + ttl_seconds`), so wall-clock skew cannot extend it; the TTL is also counted on a per-boot clock that keeps running while the host is suspended, where the host has one, and the first to pass ends the table. `expires_at` is for display. |
| Expiry | After the deadline the proxy forwards **no new calls**. In-flight calls finish and are audited. New sessions and new requests on existing sessions are refused with the fixed error. |
| Refresh | Proxy polls at an interval well under TTL, with jitter. The 503 boot gate of the server (`app.rs:140-154`) is treated as a retryable miss, not an apply failure. |
| Restart | The monotonic deadline does not survive restart. **Decided (2026-10-10):** a restarted proxy **requires a fresh fetch** before forwarding (fail closed). The alternative, honouring a persisted copy until its wall-clock `expires_at`, was not adopted. (section 9 item 5) |
| Proposed values | poll 30 s ± jitter, default TTL 300 s, bounds 60–900 s. **unmeasured**, proposals only. |

### 6.4 Maximum revocation delay (stated honestly)

| Action | Server-side effect | Proxy-side effect | Maximum delay until the proxy stops using the old state |
|---|---|---|---|
| Disable proxy | Immediate for all server routes (registry per request); `GET config` answers `disabled` | Proxy stops new calls on the `disabled` answer | At most the **poll interval** if the proxy can reach the server and its connection is accepted; otherwise at most **TTL** after its last successful fetch, plus response transit. Already-forwarded calls are not recalled. |
| Remove a principal / rotate its bearer | Next config revision | Applied at next successful poll | At most **poll interval** if reachable, otherwise at most **TTL** since last successful fetch. |
| Change a route | Same | Same | Same |
| Rotate an upstream credential | None (U1) | Local operation | Local; no central bound |
| Revoke a cert | Registry disable (above) | — | Same as disable. Cert expiry (unmeasured, 30 d proposed) is only a backstop and does not cut open connections. |
| **Compromised proxy host (N-3)** | Disable cuts only the **control and ingest planes**: config GET answers `disabled`, events/status are refused, no new config | A compromised host can ignore `disabled` and TTL, keep forwarding, and keep using the upstream credentials it holds locally (U1). Nothing the server does reaches that process. | **No bound from the server.** Recovery requires rotating the upstream credentials **locally** at the upstream (and the downstream client tokens), then re-registering or retiring the proxy. Disable is necessary, not sufficient. |

Not immediate. **TLS connections outlive cert expiry** (M-7): an established connection is not re-validated, so an expired or disabled cert's open connection can continue until the server or proxy closes it. The server therefore checks the registry per request and closes connections of a disabled proxy where it can; it does not rely on cert expiry. Adding the proxy CA to the trust bundle needs a restart (section 1.1), so the initial rollout has an outage window. Long-lived SSE streams and sessions established before the change continue until their calls end or the proxy's own session rules end them; new calls stop at expiry. Real client behaviour at expiry is unverified.

## 7. Cross-references (not restated)

| Topic | Where it is defined | Status |
|---|---|---|
| Runtime route refusal answer (`-32603`, fixed message, no `data`, no echo; HTTP 200 `application/json` on the initialize id; reasons in audit/health only) | [decisions.md](../decisions.md) "런타임 route 거절 응답"; reasons in README "Protocol revision, tasks and cancellation" | decided. The message text is fixed as `Internal error` in [the T-13d/T-12b2 implementation contract](../t13d-t12b2.md) (2026-10-24). |
| B1 modern request answer (HTTP 400, empty body, authentication first) | decisions.md "B1 modern 요청"; README N4 correction 4 | decided |
| Pre-dispatch refusals (`-32602`, `-32601`) | README m4 table | decided |
| Cancel before dispatch HTTP shape | README M3 / N13 | decided, P1 to verify |

## 8. lodeline-manager change requests (filed as lodeline-manager issue #37 for the M0 read-only scope)

All items are conditional on the option noted. Manager's AGENTS.md requires user confirmation before expanding auth.

| # | Request | Needed for |
|---|---|---|
| 1 | Scope amendment in AGENTS.md/CLAUDE.md and UI/UX §9/D5: a proxy-only, narrow exception to "read-only against lodeline-server" and "no RBAC". M0 needs only the read side. | M0 (read part), M1 (write part) |
| 2 | Server client: read methods and DTOs for `/v1/proxies*`, `/v1/proxy-invocations*`; typed errors for 403/409/422/424; do not map 404 to `ErrReadAPIDisabled` for these routes | M0, M1 |
| 3 | Cache: separate keys for proxy reads; write bypass or invalidation | M0, M1 |
| 4 | Rendering safety for upstream-controlled strings; CSP stays `script-src 'self'` | M0, M1 |
| 5 | UI: proxy list/detail, desired vs applied revision, `expires_at`, ingest gap and connection state (PX-016); mutation controls hidden for non-managers (server stays authority) | M0 (read), M1 (write) |
| 6 | Management credential config and validation; document rotation | M1 |
| 7 | `PROXY_MANAGE_SUBJECTS` and a per-request permission middleware beside `RequireAuth`; defined behaviour for the local admin | M1 |
| 8 | CSRF/Origin rules R1–R5 and R10–R12 on new write routes (section 4) and SPA `api()` helper change | M1 |
| 9 | Send the verified subject as `requested_by`; never accept a subject from the browser | M1 |
| 10 | Tests: read-token/viewer/agent rejection, cross-origin write rejection, session expiry mid-write | M1 |
| 11 | Deployment docs: how manager reaches an mTLS-enabled server | M0, M1 |
| — | **Separate issue:** harden the existing triage writes (R1–R5) | independent |

## 9. Decisions (user decision 2026-10-10: all recommendations adopted)

The options column is kept as history. The decided column is binding at the contract level and is mirrored in decisions.md "D-02 결정".

| # | Decision | Options considered | Decided (2026-10-10) | Consequences |
|---|---|---|---|---|
| 1 | Proxy identity model | A1a separate proxy CA merged into the bundle with registry authority · A1b second listener · A2 host CA reuse | **A1a** (A1b later hardening) | **Also decides the management-caller cert class (N-2): host CA plus a fingerprint list in the verifier file (minimum option); a separate management CA was not adopted.** The proxy CA is never used for management certs. It also fixes that the loopback-behind-terminator topology cannot serve proxy/management routes without re-originated mTLS. A1a needs a **server restart** to load the new CA bundle (`main.rs:256-262`), plus the issuer field, unconditional host/proxy rejection and a proxy signer: all lodeline-server changes. A1b adds listener code and operator surface. A2 makes proxies hosts and is not recommended. |
| 2 | Management credential | B1′ verifier file with rotation · B1 env token (restart to rotate) · B2 manager mTLS | **B1′ + B4** | Adds the H3 `config`/`identity` scopes and a reload path with fail-closed behaviour. At most two entries per scope means the human stays only asserted unless per-operator keys are chosen. B1 needs restarts to rotate. B2 needs a TLS client in manager. |
| 3 | Manager write scope in P1 | M0 read-only manager · M1 static manage list · M2 single role | **M0** (M1 specified) | M0 leaves **no owner for the operator CLI** that calls management routes and holds `identity`; that deliverable must be assigned. The README deviation is recorded: README v0.4 반영 완료. M1 needs the manager scope amendment, CSRF R1–R13 and the manage list. M2 removes any viewer. |
| 4 | Where downstream tokens are generated | Proxy host CLI, verifier only submitted · server generates and shows once | **Proxy host CLI** | Server and manager never hold the token, but operators must run a tool on the proxy host. Server generation is simpler and exposes the secret to the server (and to manager under M1). |
| 5 | Restart with server unreachable | Fail closed until a fresh fetch · honour persisted config to wall-clock expiry | **Fail closed** | Fail closed makes a server outage plus a proxy restart an outage of forwarding. Honouring the persisted copy keeps service up but trusts the wall clock and the file, and a rolled-back clock extends the config. |
| 6 | Events from a disabled-then-re-enabled proxy | Accept, tagged with presenting fingerprint · quarantine until operator releases | **Accept, tagged** | Accepting includes events from a possibly compromised window, which the ledger then holds as ordinary events (traceable by fingerprint, not distinguished in views). Quarantine needs an operator release step and a quarantine store. |
| 7 | Upstream 401/403 audit | `unknown`/`sent`, no reason · new reason constant (schema change) | **`unknown`/`sent`, no reason** | A new constant needs a schema/contract version bump and checker cases. The no-reason form cannot separate this cause from other `unknown` results in queries. |
| 8 | `credential_ref` origin binding (N-1) | Local bootstrap binds each ref to its allowed upstream origin(s); mismatch fails the whole apply · unbound (any config-paired ref is sent to whatever origin config names) | **Local binding** | Local binding costs a bootstrap entry per credential and a restart or reload when an upstream origin changes. Unbound lets a `config`-scope holder (or a manager compromise under M1) redirect upstream secrets to an attacker origin. |

## 10. Open questions

1. Exact proxy SAN form and whether the extractor change (URI or suffixed DNS) is acceptable; compatibility with `$defs/id`.
2. Proxy CA key locality (server host vs offline) and the operator tooling that signs CSRs. (The management-caller class is decided: host CA plus fingerprint list.)
3. Fixed message texts: the `-32603` message (proposed `Internal error`) and the `proxy_unknown` body message. The code string `proxy_unknown` is decided.
4. How a proxy reloads a rotated upstream secret or verifier file: signal, file watch, or restart. Includes how a change of an upstream origin in the local `upstream_origins` binding is applied (reload vs restart).
4a. Lifecycle path names (registration, CSR signing, fingerprint registration, disable/enable, retire) and the HTTP status of the `disabled` and `retired` answers.
5. `last_seen` semantics beyond what `proxy-status.schema.json` (W2) defines, shared with PX-016 and the gap/heartbeat channel.
6. Metadata lookup permission (`proxy.metadata`), tied to D-05.
7. Real-client behaviour at config expiry for open SSE streams (unverified).
8. Whether server management routes need rate limiting and what the 503 boot gate means for a management write in flight. Also the exact route and DTO of the management-audit read (section 2.2).
9. TTL, poll, cert lifetime and body-limit numbers are proposals and need measurement (validation.md D-04 has none for the control plane).
10. Manager's session lifetime (12 h, no server-side revocation) bounds how long a demoted subject keeps console access if the list is changed without a restart. M1 mitigates by checking per request; list reload mechanism is open.

D-02 is **decided at the contract level** (items 1–8 of section 9 and the 404 `proxy_unknown`). Implementation and hardware verification are P1. The items in this section remain open and do not change those decisions.

## 11. Review mapping (W3-fix): finding → change

| Finding | Change | Where |
|---|---|---|
| H1 | Proxy and management routes 404 without server mTLS; same-connection `PeerIdentity` required; management bearer never over plain HTTP, loopback included (stated and justified) | 0.1, 2.2 |
| H2 | Unconditional two-way host/proxy rejection; `PeerIdentity` issuer field; distinct CA subject DNs; signing profile with CN/SAN pinned and no `copy_extensions`; all listed as lodeline-server change | 1.1, 1.2 |
| H3 | `config` vs `identity` scopes with the ledger-integrity reason; offline-CA "register fingerprint" step | 2.2, 1.3 |
| M-1 | Same revision and hash extends TTL; same revision, different hash is a fault; lower server revision does not extend | 6.2 |
| M-2 | Audit appended before the effect, failed append means no effect, denied attempts recorded; audit-read route or explicit out-of-band statement | 2.2 |
| M-3 | Identical answer for mismatch and unknown; proxy cert on PUT answers 404 (adopted 2026-10-10) | 1.2, 3 |
| M-4 | Response header allowlist; foreign principal/route/session same 404 as unknown session | 5.3 |
| M-5 | Reload failure denies all and alerts; owner-only/ownership checks; two-entry cap means human only asserted, or per-operator keys | 2.2 |
| M-6 | `upstream_url` rejects userinfo/query/fragment; read DTOs show scheme/host/path only | 6.1 |
| M-7 | CA bundle read only at boot, restart required; established TLS connections outlive cert expiry | 1.1, 6.4 |
| M-8 | Old fingerprint dropped at first `next` request or hard deadline; disable removes both | 1.3 |
| M-9 | Consequences column | 9 |
| M-10 | Explicit `disabled` config answer; proxy stops immediately, bound = poll interval | 6.2, 6.4 |
| L1 | Public-origin config source, CSRF key separate from `JWT_SECRET`, `Cache-Control: no-store`, 12 h cookie residual risk | 4.1 R10–R13 |
| L2 | M0 stated as a deliberate deviation from README lines 137–139 | 3 |
| L3 | `protocol_error` label withdrawn; `unknown`/`sent` recommended with justification | 5.4, 9 item 7 |
| L4 | Registry fingerprint = blake3 of leaf DER | 1.2 |
| L5 | Spool growth while disabled cross-referenced to the PX-013 disk limit | 1.3 |

### W3-fix-2 mapping (finding → change)

| Finding | Change | Where |
|---|---|---|
| N-1 | Local-bootstrap `credential_ref` → allowed-origin binding; mismatch fails the whole apply (`apply_failed`); four rejection tests; `config` scope may add a principal with its own verifier (attributed, not forged); §9 item 8 | 2.2, 5.5, 9 |
| N-2 | Management-caller cert class (separate issuer or fingerprint list); terminator topology cannot serve proxy/management routes without re-originated mTLS; folded into §9 item 1 | 0.1, 9 |
| N-3 | Disable cuts only control and ingest planes; recovery needs local rotation of upstream credentials | 6.4 |
| `enable` scope | Re-enable moved to `identity`; disable stays in `config`; test row | 2.2, 3 |
| Mismatch/unknown status | 404 `proxy_unknown` adopted (replaces the D-03 ingest 403); evaluated before 422>403>409>424 | 1.2 |
| State answers | `disabled` served before closing the connection; `retired` and `pending` defined | 1.3 |
| Old-fingerprint deadline | Operator alert before the deadline | 1.3 |
| Proxy cert + valid bearer on PUT | Test row ⇒ 404 (plus host cert + bearer) | 3 |
| Response allowlist | `Content-Encoding` and `Vary` allowed (relay-first), justified | 5.3 |
| `upstream_url` limit | Query rejection documented as a known limit (path/host secrets pass) | 6.1 |
| §8 item 8 | "R1–R5 and R10–R12" | 8 |
| Status names | `config_hash`, `last_update_error` set, `config.state` set; regression → `stale_revision` | 6.2 |

### W3-fix-3 mapping

| # | Change | Where |
|---|---|---|
| 1 | Check order pinned once (cert class 404 → bearer 401 → scope 403); 401/403 rows annotated | 3 |
| 2 | Management-caller issuer options, proxy CA excluded, cross-class rejection; sub-choice in §9 item 1 and open question 2 | 0.1, 9, 10 |
| 3 | Bootstrap key `upstream_origins`; binding is a constraint, not a merge | 5.5, 6.2 |
| 4 | Disabled proxy's status POST is rejected; PX-016 disabled derived from registry | 6.2 |
| — | `proxy_unknown` was marked [candidate]; superseded by W3-fix-5 (adopted) | 1.2 |

### W3-fix-5 mapping

| Item | Change | Where |
|---|---|---|
| §9 items 1–8 | Marked decided 2026-10-10, options kept as history; item 1 sub-choice is the fingerprint list in the verifier file | 9 |
| 404 `proxy_unknown` | Adopted; candidate/baseline wording removed; replaces the D-03 ingest 403 | 1.2, 1.3, 3, 6.2 |
| Items 5–8 | Fail closed restart; fingerprint-tagged events; `unknown`/`sent` no reason; local `upstream_origins` binding | 6.3, 1.3, 5.4, 5.5 |
| Status line | Decided at contract level; implementation and hardware verification are P1 | header, 10 |
| Open | Message texts, lifecycle path names, disabled/retired HTTP status, origin-change reload | 10 |
