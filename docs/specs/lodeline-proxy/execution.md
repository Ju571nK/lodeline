# Lodeline Proxy 작업 상태

갱신: 2026-12-11 · 소유자가 modern 경로 구현 선택 18가지를 그대로 확인(`docs/proxy-modern-choices-confirmed`), 2026-12-10 · 실제 client의 modern 연결 측정 결과 반영(`docs/proxy-modern-client-results`, S9a), 2026-12-10 · modern 경로의 스트림(`feat/proxy-modern-streams`, S7), 2026-12-10 · proxy의 modern 요청 경로(`feat/proxy-modern-request-path`, S4), 2026-12-08 · MCP 2026-07-28 값과 route `era` 필드, S2·S3(`feat/proxy-mcp-2026-07-28-vocabulary`), 2026-12-08 · MCP 2026-07-28 계약과 슬라이스 계획(`docs/proxy-mcp-2026-07-28-contract`, S1), 2026-12-02 · P2 슬라이스 1 안내 문서와 e2e(`feat/proxy-p2-guide-e2e`), 2026-12-02 · P2 슬라이스 1 proxy 규칙 평가·기록(`feat/proxy-p2-would-deny`), 2026-12-02 · P2 슬라이스 1 proxy-api DTO(`feat/proxy-api-p2-policy`), 2026-12-02 · P2 슬라이스 1(would-deny) 계약과 문서(`docs/proxy-p2-would-deny-contract`), 2026-12-02 · 소유자 결정 Q4·Q5·Q6·Q7 기록(`docs/proxy-q4-q7`), 2026-11-28 · 소유자 결정 Q1·Q3·Q10과 proxy 방향 기록(`docs/proxy-owner-decisions`), 2026-11-26 · 현재 상태 절을 코드에 맞춤, 2026-11-09 · proxy 상세의 열린 gap 먼저(`fix/proxy-open-gaps-first`), 읽기 API의 `stale_after`를 서버 설정으로(`feat/proxy-stale-after-538`, #538), 2026-11-08 · spool `event_id`를 UUIDv7로(`perf/proxy-event-id-v7`), spool checkpoint를 writer thread 밖으로(`perf/proxy-bg-checkpoint`), key·canon 변경 뒤 inventory chain 끝내기(`feat/proxy-chain-end`), 서버 metadata store 보존 기간(`feat/proxy-metadata-sweep`), spool 묶음 transaction 하나(`perf/proxy-group-tx`)와 AWS 전후 측정, 로컬 status의 spool 상태(`feat/proxy-status-spool`), e2e state_dir lock 재시도(`test/proxy-e2e-lock-retry`), event 424 뒤 entry 재업로드(`fix/proxy-event-424-reupload`), invocation sink 장애 분기 시험(`test/proxy-sink-fault-paths`), spool fsync 실패 뒤 fail-stop(`fix/spool-fsync-failure`), 종료 뒤 join 상한 확인(`fix/proxy-shutdown-joins`), 종료 grace 하나로 묶기(`fix/proxy-shutdown-deadline`), spool group commit(`perf/proxy-group-commit`)과 AWS gp3 전후 측정, closed loop 꼬리 로컬 계측(`perf/proxy-gc-tail`)과 AWS 계측, upstream 연결 재사용(`fix/proxy-upstream-pool`), 성능 측정 도구(`feat/proxy-loadgen`), 지속 부하 503 수정(`fix/proxy-writer-queue`), spool 기록별 내구성(`perf/proxy-spool-sync`), registry lookup 슬롯 503 수정(`fix/proxy-lookup-503`), AWS 실기 run I (기준 커밋 `3500adb`)

## 현재 상태

- **이름 변경.** Sigil Proxy는 Lodeline Proxy가 됐다. 이 문서의 2026-10-31 이전 기록도 새 이름으로 읽는다(`sigil-proxy` → `lodeline-proxy`). hash·서명 domain, `canon` 값 `sigil-tooldef-fp-v1`, SAN `*.proxy.sigil.invalid`는 기존 데이터 호환을 위해 그대로다. 근거 커밋의 hash는 rename 전 기록이다. 절차는 [migrate-from-sigil.md](../../migrate-from-sigil.md).
- **P0 종료(2026-10-11, 계약 수준, 사용자 결정).** 잔여 항목과 담당 P1 작업은 [decisions.md "P0 종료"](decisions.md).
- **릴리스 배선(2026-11-30).** Linux rpm·deb·tar.gz 릴리스 자산을 만드는 배선이 `release.yml`에 있다(소유자 결정 Q8 A, [decisions.md](decisions.md)). vendor client 측정(Q2)은 2026-11-30에 끝났고([support-matrix.md](support-matrix.md) 3절), 실제 태그는 소유자가 정한다. T-16은 목표 환경 측정이 남아 열려 있다.
- **P1 상태(2026-11-26, origin/main 60b194dc 기준).** 관찰 경로는 구현되어 있고 시험이 있다. P1 인수는 완료되지 않았다([spec.md](spec.md) "단계별 완료 정의"). PX-012와 PX-014는 부분 구현이다. P2·P3는 구현되어 있지 않다(`crates/lodeline-proxy-api/src/config.rs`의 `Mode`는 `Observe`만 있고 [plan.md](plan.md)의 P2·P3 작업은 모두 미체크).
- **P2 슬라이스 1 상태(2026-12-02).** 규칙을 기록만 하는 would-deny 경로는 proxy(S3, #834)와 서버(S4, #835)에 구현되어 있고, `lodeline-proxy-e2e`의 `server_proxy_would_deny_e2e.rs`가 실제 서버와 실제 proxy로 PUT에서 조회까지 확인한다. 안내 문서는 [install-proxy.md](../../install-proxy.md) 7.1이다. 콘솔 표시(S5, #837)도 머지됐다. `Mode`는 여전히 `Observe`뿐이고 어떤 호출도 거절하거나 바꾸지 않는다. 규칙별 enforce(슬라이스 2)와 P3는 구현되어 있지 않다.
- **MCP 2026-07-28 상태(2026-12-11).** proxy는 route의 `era`가 `modern`·`dual`일 때 modern 경로를 처리하고 status에 `era_v1`을 보고한다(S4, 아래 2026-12-10 절). 정책의 확인된 이름(S5), route health(S6), 연결 끊김·SSE 헤더·MRTR(S7)도 구현되어 있다. S2부터 S7까지와 S9a는 머지됐고 v0.26.0에 실렸다. 실제 client 3종의 connect와 list는 2026-12-10에 측정했다(S8a, 아래 2026-12-10 절). 모델이 도는 `tools/call`은 2026-12-21에 세 client로 측정했다(S8b, 아래 2026-12-21 절, fixture upstream, 셀마다 1회). 안내 문서는 여전히 운영에서 `era`를 설정하지 말라고 하며, 이 안내를 바꿀지는 소유자 결정이다.
- **콘솔.** 읽기 전용 proxy 화면이 있다: 상세 `apps/manager/web/src/components/Proxy/ProxyDetailView.tsx`(경로 `apps/manager/web/src/routes/_authed/proxies/$proxyId.tsx`)와 호출 목록 `apps/manager/web/src/routes/_authed/proxy-invocations/index.tsx`. 콘솔은 proxy를 바꿀 수 없다. 설정 화면(plan.md T-15)과 실제 데이터 end-to-end는 남아 있다. 브라우저 시험은 mock fleet을 쓴다.
- **실기 측정 범위.** AWS(t4g.small 2대, AL2023 aarch64) 측정은 있고 측정 범위는 아래 2026-11 run 절에 남아 있다. Rocky 9 컨테이너의 rpm 설치 확인은 `.github/workflows/packages.yml`에 정의되어 있으나 이 문서는 실행 결과를 인용하지 않는다. vendor client 3종은 2026-11-30에 macOS에서 proxy 경유로 한 번씩 측정했다([support-matrix.md](support-matrix.md) 3절). 2026-12-02 소유자 결정(Q5 A, Q6 B): 기존 시험 구성(aarch64, AL2023)에서 다시 실행했고, 목표 호스트와 성능 목표는 4 vCPU Rocky 9 호스트를 확보할 때까지 보류하며, 공개 HTTPS run은 지금 하지 않는다. 아직 측정하지 않은 것: D2 공개 HTTPS, 목표 환경(Rocky 9, 4 vCPU, 8 GiB)과 x86_64 하드웨어에서의 [validation.md](validation.md) 성능 목표, proxy SELinux 도메인. 성능 측정 도구와 t4g.small 실측은 아래 `feat/proxy-loadgen` 절. 단일 호스트 패키지 시험은 호스트 사이 경로를 지나지 않았다.
- **proxy SELinux 도메인(2026-12-08 시험).** `packaging/selinux/`의 `lodeline.te`와 `lodeline.fc`에 `lodeline_proxy_t`가 있고, Rocky Linux 9.9 x86_64에서 Enforcing으로 한 번 시험해 proxy·server AVC 0건을 확인했다(마지막 절 "Enforcing run on Rocky Linux 9.9 x86_64"). 패키지는 모듈을 불러오지 않으므로 모듈 없는 호스트에서는 `unconfined_service_t`로 실행된다. AWS 실기 run I(2026-11-06, AL2023, SELinux Enforcing)는 도메인이 없는 상태에서 AVC 0건을 확인한 것이다. 2026-12-02 소유자 결정(Q7 A)은 첫 릴리스를 unconfined로 내는 것이었고, 이 도메인을 릴리스에 넣을지는 소유자가 정한다.
- **계획 대비 gap.**
  - 설정은 `lodeline-server proxy config-put`으로 한다.
  - 인증서 서명: [decisions.md](decisions.md)가 운영자 CLI의 인증서 서명과 `POST /v1/proxies/{id}/csr`를 적지만 `crates/lodeline-server/src/proxy/mgmt.rs`에 CSR 경로가 없다. 2026-12-02 소유자 결정(Q4 A): 운영자는 `openssl`로 서명하고 CSR 경로와 서명 명령은 만들지 않는다([install-proxy.md](../../install-proxy.md)). 이 항목은 계획 대비 gap이 아니다.
  - 콘솔 설정 화면: 위 "콘솔" 항목.
- **확정된 동작(소유자 결정 Q10, 2026-11-28).** initialize 이후 `MCP-Protocol-Version` 누락·알려진 구버전 요청은 인증 뒤 HTTP 400과 빈 body이고 upstream을 호출하지 않는다. 감사는 `protocol_error`/`not_sent`이고 저장되는 reason은 없다. JSON-RPC batch는 HTTP 400과 JSON-RPC `-32600` "Invalid Request"(id null, `data` 없음)로 거절하고 upstream을 호출하지 않는다. 새 reason kind는 없다. 시험: `crates/lodeline-proxy/tests/mcp_relay.rs`의 `batch_refusal_is_a_fixed_invalid_request`, `missing_or_legacy_version_header_after_initialize_is_an_empty_400`, `crates/lodeline-proxy/src/invocation_sink.rs`의 `a_version_header_refusal_is_stored_as_protocol_error_not_sent_without_a_reason`(같은 헤더 응답은 `crates/lodeline-proxy/tests/sessions_http.rs`의 `proxy_session_is_private_bound_and_protocol_is_checked_after_auth`도 본다). 알려지지 않은 헤더 값은 modern 경로다([support-matrix.md](support-matrix.md) 참고). 지원 표의 [OPEN]은 없다.

## 2026-12-08 MCP 2026-07-28 슬라이스 계획 (`docs/proxy-mcp-2026-07-28-contract`, S1)

문서만 바꿨다. Rust 코드, schema, golden, 시험, 제품 동작은 바꾸지 않았다. **지금도 모든 route는 `legacy`이고, modern 요청은 인증 뒤 빈 HTTP 400(B1)이다.** 소유자 결정 여덟 항목과 Q11(지원 revision)은 [decisions.md "MCP 2026-07-28 소유자 결정 (2026-12-08)"](decisions.md)에 있다. 계약은 [contracts/README.md "Modern-era routes (N4b)"](contracts/README.md), [contracts/control-plane.md](contracts/control-plane.md) 5.3a·6.1b, [ledger-and-query.md](contracts/ledger-and-query.md) L2, [registry.md](contracts/registry.md) R1·R4에 있고, 지원 표는 [support-matrix.md](support-matrix.md) 1a절(모두 planned, `decided`)이다. CHANGELOG 항목은 없다(아직 나오지 않은 기능의 문서다). 아래 슬라이스는 이 계약대로 새 결정 없이 만들 수 있게 나눈 것이고, 열린 결정은 decisions.md의 "소유자에게 열림" 목록에만 있다.

| 슬라이스 | 범위 | 계약 위치 | 의존하는 결정 |
|---|---|---|---|
| S1 | 이 문서 묶음: 결정 기록, 계약, 지원 표 | 모두 | 1~8 |
| S2 | `lodeline-proxy-api`: `ProtocolVersion::V2026_07_28`과 `RegistryProtocolVersion::V2026_07_28`, route 필드 `era`(DTO, 검증, 직렬화에서 `legacy` 생략), `proxy-event.schema.json`·`registry-entry.schema.json` enum, golden, `check_schema.py` 사례. 동작은 바꾸지 않는다. S4 전의 proxy는 `legacy` 아닌 `era`를 잘못된 config로 거절한다 | control-plane.md 6.1b, README N4b 10 | 4, 승인한 새 enum 값 |
| S3 | 서버·콘솔이 값을 먼저 받는다: ingest의 SV-4에 `2026-07-28` arm, 등록 업로드 검사, 조회로 돌려주기, 콘솔 표시(문자열이라 변경이 없을 수 있음), config PUT에서 `era` 검증·저장. 옛 서버의 거절(422)과 proxy 쪽 격리 동작의 시험. 열린 항목 1(capabilities 토큰)은 소유자가 2026-12-09 승인했고 S4a에 둔다 | ledger-and-query.md L2, registry.md, README N4b 10 | 승인한 새 enum 값, 4 |
| S4a | 서버 쪽 `era` 보호: status 토큰 `era_v1`, `legacy` 아닌 `era`가 있는 PUT은 최신 적용 status에 `era_v1`이 없으면 409 `invalid_state`, 받아들인 `proxy.config_put` 기록의 `era` 객체. proxy는 `legacy` 아닌 `era`를 계속 거절하고 `era_v1`을 보내지 않는다 | control-plane.md 6.1a·6.1b | 1, 2(2026-12-09 승인) |
| S4 | proxy 분류기와 요청 경로: `era`에 따른 modern 경로, 세션 표 없음, `Mcp-Session-Id`·`Last-Event-ID` 무시, GET·DELETE 405, 헤더·본문 검사와 순서, `-32020`·`-32022`·`-32601`(tasks, listen), `server/discover` 중계, `dual` 선택. 이 슬라이스가 proxy에서 `legacy` 아닌 `era` 값을 받아들이고 `era_v1`을 보내기 시작한다. S4 전에 Cursor 조사(결정 8) | control-plane.md 5.3a·6.1b, README N4b 1~5·7 | 1, 2, 3, 4, 5, 6, 7, 8 |
| S5 | 정책과 감사의 확인된 이름: `would_deny`는 검사를 통과한 이름만 보고, `Mcp-Name` Base64 sentinel 풀기, 새 필드 없음 | README N4b 2·3, control-plane.md 6.1a | 5 |
| S6 | route health: `modern` route는 `server/discover`로 확인, 기존 reason 재사용 | README N4b 9 | 4, 7 |
| S7 | 스트림: SSE 응답 헤더, 연결 끊김을 취소로 기록(upstream 요청 닫기), MRTR 기록(`input_required`는 `unknown`/`sent`), task handle 모양 조사 | control-plane.md 5.3a, README N4b 6·8 | 6, 7 |
| S8 | 실제 client 증명: Claude Code(modern route와 legacy route), Codex(legacy), dual-era 시험 fixture, Cursor는 조사 결과에 따라. 이 증명 전에는 modern 기능을 사용자에게 내지 않는다 | support-matrix.md 1a절 | 1 |
| S9 | 문서, 지원 표 갱신, 릴리스 노트. `planned` 행을 `measured`로 올리는 것은 S8이 끝난 행만 | support-matrix.md | 1 |

순서: S2, S3(서버가 먼저), S4a, S4와 S5, S6, S7, S8, S9. S2는 S3 전에 병합할 수 있지만 어떤 proxy도 `2026-07-28`을 내기 전에 S3이 배포되어야 한다. 되돌리기는 route마다 `era: legacy`다. 이 PR에서 확인하지 않은 것: 실제 client와 proxy의 modern 동작, S2 이후의 모든 코드 경로, 옛 서버가 `2026-07-28` start를 422로 거절한다는 것의 실행(코드 읽기로만 확인했다. 근거는 README N4b 10).

## 2026-12-08 MCP 2026-07-28 값과 route `era` 필드 (`feat/proxy-mcp-2026-07-28-vocabulary`, S2·S3)

어휘만 바꿨다. **어떤 proxy도 `2026-07-28`을 내지 않고, 모든 route는 여전히 `legacy`이며, modern 요청은 인증 뒤 빈 HTTP 400(B1)이다.**

- `lodeline-proxy-api`: `ProtocolVersion::V2026_07_28`, `RegistryProtocolVersion::V2026_07_28`, `Era`(`legacy`, `modern`, `dual`)와 route 필드 `era`(`RouteSpec`, `ConfigRoute`). `legacy`는 직렬화하지 않아서 기존 config의 wire와 hash가 그대로이고(고정 hash `0489...`로 `"era": "legacy"` 유무를 모두 시험), `"era": "legacy"`를 넣은 PUT은 키 없이 읽힌다. `proxy-event.schema.json`, `registry-entry.schema.json`, `check_schema.py` 사례(받는 것과 거절하는 것)를 갱신했다.
- 보호 장치: `legacy` 아닌 `era`는 잘못된 config다. 검사 한 곳(`validate_route_fields`)이 서버 PUT(422 `semantic_invalid`, 저장 없음)과 proxy 적용(`validation_failed`, 이전 config 유지)을 모두 막는다. S4가 이 한 곳을 지워 서버와 proxy를 한 PR에서 함께 넓힌다.
- 서버(S3): `ingest.rs`의 SV-4에 `2026-07-28` arm. 원장과 projection은 값을 텍스트로 복사하므로 마이그레이션과 `user_version` 변경이 없다(시험이 `user_version`이 그대로임을 확인). 조회(상세, 목록)가 값을 돌려준다. 조회 필터 중 `protocol_version`을 거르는 것은 없어서 필터 변경은 없다. 콘솔은 문자열로 출력해서 바꾸지 않았다(라벨 표가 없다).
- 시험: `era` 없음·`legacy`·`modern`·`dual`·알 수 없는 값, 고정 hash 유지, 서버 PUT의 `modern`·`dual` 거절과 `legacy`·생략 허용, proxy의 `validation_failed`, SV-4의 같은 값 수락과 불일치 거절(양방향), 원장 저장과 조회, route에 `era`가 없을 때 modern 요청이 여전히 빈 400. 변형 시험: SV-4 arm이 옛 값과 비교, `legacy`를 직렬화, 보호 장치 제거. 셋 모두 시험이 실패한다.
- 배포 순서: 서버 먼저, 그 다음 proxy, 마지막에 route의 `era`(S4 이후). 이 PR은 `era`를 `legacy`만 받으므로 순서와 상관없이 안전하다.
- 하지 않은 것: 옛 서버가 `2026-07-28` start를 422로 거절하는 것과 proxy 쪽 격리 동작의 시험(S3 항목, 코드 읽기로만 확인한 상태 그대로), capabilities 토큰 `era_v1`(소유자 결정 대기), 실제 client와 proxy의 modern 동작.

## 2026-12-09 서버 쪽 route `era` 보호 (`feat/proxy-era-server-guard`, S4a)

서버만 바꿨다. **어떤 proxy도 `era_v1`을 보내지 않고, 모든 route는 여전히 `legacy`이며, modern 요청은 인증 뒤 빈 HTTP 400(B1)이다.** 소유자가 2026-12-09 열린 항목 1과 2를 승인했다([decisions.md](decisions.md)).

- 토큰: `Capability::EraV1`(`era_v1`). status schema, `check_schema.py`, 계약 시험이 두 토큰 집합을 다룬다. proxy는 `["policy_v1"]`만 보낸다.
- 보호 장치 분리: S2·S3의 검사 한 곳(`validate_route_fields`)에서 `era` 검사를 지웠다. 문서 파서는 세 값을 모두 받는다(서버가 저장한 config를 다시 읽으려면 필요하다). proxy 적용 경로(`config_sync.rs`의 `on_config`)가 파싱 뒤에 `legacy` 아닌 `era`를 `validation_failed`로 거절하고 이전 config를 둔다. 서버 PUT은 본문, retired, 보존 검사 뒤 revision 검사 앞에서 `era_v1`을 확인하고 `refuse`를 거쳐 409 `invalid_state`로 답한다(저장 없음, 기록에 `era` 없음).
- 감사: 받아들인 `proxy.config_put` 기록에 `era` 객체(`legacy` 아닌 route만, route ID에서 `modern` 또는 `dual`로). 모든 route가 `legacy`이면 키가 없다. 이 필드가 든 줄은 필드를 모르는 옛 서버의 감사 기록 열기를 깨뜨린다(`policy`, `allow_private_destination`과 같다). `audit.rs`의 시험이 필드를 뺀 기록의 해시가 서명된 해시와 다름을 확인하고, 옛 `MgmtAudit::open`의 실행은 코드 읽기(`verify_chain_from`)로만 확인했다.
- 시험: 서버 PUT의 `modern`·`dual` 409(상태 없음, 필드 없음, `policy_v1`만, 오래된 status, 내려간 status), `era_v1`이 있을 때 수락과 `era` 객체와 재시작 뒤 읽기, `era_v1`과 `policy_v1`이 서로를 주지 않음, 모두 `legacy`이면 기록 모양이 그대로, 닫힌 enum은 `era_v1`과 상관없이 422, proxy 적용의 `validation_failed`, 실제 proxy와 실제 서버의 e2e(proxy가 `policy_v1`만 보고하고 `modern` PUT은 409, 저장된 config 그대로). 변형 시험: 보호 장치 제거, `legacy` route도 기록, proxy가 `modern`을 수락, proxy가 `era_v1`을 보고, 보호 장치가 `policy_v1`을 확인. 다섯 모두 시험이 실패한다.
- 배포 순서: 서버 먼저. 이 PR의 서버는 `era_v1`을 보고하는 proxy가 없어서 `legacy` 아닌 `era`를 저장하지 못한다.
- 하지 않은 것: proxy의 modern 동작과 `era_v1` 보고(S4, Cursor 조사 뒤), 옛 서버의 감사 열기 실행, 실제 client 증명.

## 2026-12-10 실제 client의 modern 연결 측정 결과를 문서에 반영 (`docs/proxy-modern-client-results`, S9a)

문서만 바꿨다(Rust, schema, 시험 변경 없음). 근거는 S8a의 로그인 없는 연결 측정이다: Claude Code 2.1.335, Cursor CLI 2026.11.22, Codex 0.173.0을 `legacy`, `modern`, `dual` route에 연결하고 목록을 받았다(connect and list only, no `tools/call`).

- [support-matrix.md](support-matrix.md) 1a절의 client 3행을 `documented`/`unverified`에서 `measured`로 올렸다. 모델이 도는 `tools/call`, 실제 호출의 SSE, modern 경로의 `would_deny`, Cursor 데스크톱 앱은 측정하지 않았다.
- B1 행과 contracts/README.md N4b의 "빈 400 뒤 `initialize`로 대체" 문장에 측정 결과를 더했다: Claude Code는 대체하고, `mcp_2026_07_28` 기능을 켠 Codex는 대체하지 않아 `legacy` route에 닿지 못한다. 동작 변경은 없다.
- [install-proxy.md](../../install-proxy.md) 10절에 client별 `era` 표를 더했다. 어떤 client도 `tools/call`로 증명되지 않았으므로 운영에서는 `era`를 정하지 않는 안내를 유지한다.
- 하지 않은 것: `tools/call` 측정, 로그인이 필요한 시험.

## 2026-12-21 모델이 도는 tools/call 측정 결과를 문서에 반영 (`docs/proxy-modern-tools-call-results`, S9b)

문서만 바꿨다(Rust, schema, 시험 변경 없음). 근거는 S8b의 측정이다: Claude Code 2.1.346, Codex 0.179.0(기본과 `features.mcp_2026_07_28=true`), Cursor CLI 2026.11.22가 로그인한 상태로 모델 한 턴에서 `echo`와 `blocked_echo`를 `legacy`, `modern`, `dual` route에 호출했다(macOS arm64, fixture upstream, 셀마다 1회). 기록 28건이 모두 `success`였고, modern 경로와 `dual` route의 두 era에서 `blocked_echo`는 `would_deny`로 남았다.

- [support-matrix.md](support-matrix.md) 머리말과 1a절의 client 3행에 2026-12-21 결과를 2026-12-10 결과 옆에 더했다. 측정하지 않은 것: `Mcp-Name`의 Base64 형태, 실제로 스트리밍하는 upstream, Cursor 데스크톱 앱, Windows·Linux client, 셀마다 2회 이상.
- B1 행과 contracts/README.md N4b에 버전별 결과를 나란히 적었다: Codex 0.173.0은 기능을 켜면 빈 400 뒤 `initialize`로 대체하지 않았고, 0.179.0은 대체한다. 이전 측정은 지우지 않았다.
- [install-proxy.md](../../install-proxy.md) 10절의 client 표에 tool call 결과를 더했다. Cursor CLI와 기본 Codex는 legacy 요청만 보내므로 `era: modern` route가 거절하고 `dual`은 받는다. 서버 연결이 실패하면 모델이 다른 서버의 같은 이름 도구를 말없이 부를 수 있으므로 호출 기록에서 route를 확인하라는 안내를 더했다(Cursor `modern` 실행이 그랬다).
- 운영에서 `era`를 설정하지 말라는 안내는 그대로 두었다. 바꿀지는 이 PR 밖의 소유자 결정이다.
- 하지 않은 것: 측정을 다시 하거나 늘리는 일, Codex `exec`의 도구 승인 설정(`default_tools_approval_mode`)을 안내 문서에 적는 일(10절은 client 설정을 다루지 않는다).

## 2026-12-10 modern 경로의 스트림 (`feat/proxy-modern-streams`, S7)

proxy만 바꿨다(서버, 계약 필드, reason, 이벤트 필드, 상태 필드는 그대로). **`legacy` route의 동작은 바뀌지 않았다.** 실제 client로 시험하지 않았다(S8).

- 항목 6(연결 끊김): 코드를 바꾸지 않았다. client가 응답 stream을 놓으면 응답 body가 버려지고, hyper가 upstream 연결을 닫는다(풀로 돌아가지 않는다). 기록은 기존 `End::Dropped`의 `unknown`/`sent`, cause client gone, reason 없음이고 `cancel_requested`와 취소 이벤트는 없다. 시험이 이것을 modern 경로에서 고정한다: 끊기면 upstream 요청이 닫히고 한 건이 기록된다, 다음 호출은 새 upstream 연결을 쓴다, 완료 뒤 끊어도 기록이 늘지 않는다, legacy 호출의 끊김 기록은 그대로다(기존 `relay_limits.rs`의 L7 시험도 그대로 통과). upstream이 응답 헤더를 보내기 전에 끊기는 경우는 바꾸지 않았다: 기존대로 `unknown`/`unknown`(cause client gone)이다.
- 항목 8(MRTR): `result.resultType`이 `input_required`이면 modern 경로 호출의 completion을 `unknown`/`sent`, reason 없음으로 기록한다(`mcp/scan.rs`가 `result.resultType` 문자열을 읽고, `mcp/response.rs`가 `modern` 호출에만 적용한다). 응답 바이트는 그대로 중계한다. 재시도는 새 POST이고 새 start와 completion을 가진다. 둘을 잇는 필드는 없다(열린 항목 5의 기본값). `inputRequests`, `requestState`, `inputResponses`는 읽지도 저장하지도 않는다(시험이 canary로 확인). `resultType`이 없거나 `complete`이거나 `result` 밖에 있거나 더 깊은 곳에 있으면 이전과 같이 분류한다. 이스케이프로 쓴 `input\u005frequired`도 같은 값으로 읽는다. legacy route의 호출은 `resultType`을 읽지 않는다.
- 5.3a `X-Accel-Buffering`(`headers.rs`의 `modern_response_headers`, `server.rs`): modern 경로 응답은 upstream이 보낸 값을 그대로 전달하고, upstream이 보내지 않은 `text/event-stream` 응답에는 `no`를 붙인다. JSON 응답에는 따로 붙이지 않는다. legacy 응답은 허용 목록 그대로라서 이 헤더를 전달하지도 붙이지도 않는다. `dual` route는 요청마다 era로 정한다.
- 시험: `crates/lodeline-proxy/tests/modern_streams.rs`(HTTP 13건), `mcp/scan.rs`와 `headers.rs`의 단위 시험, `invocation_sink.rs`의 completion 표에 `unknown`/`sent`/없음과 `unknown`/`sent`/client gone 두 행. 변형 시험은 직접 돌려서 모두 실패하는 것을 확인했다(`no` 미설정, upstream 값 미전달, legacy에도 modern 규칙 적용, `input_required` 미인식, legacy 호출에도 적용, success로 기록, 끊김을 정상 종료로 기록, 끊김의 cause 변경).
- 열린 항목 6(upstream이 요청 없이 돌려주는 task handle) 조사만 했고 아무것도 바꾸지 않았다. 2026-07-28 tasks 확장 개요(`modelcontextprotocol.io/extensions/tasks/overview.md`)에 따르면 handle은 `CreateTaskResult`이고 `resultType: "task"`로 구분하며 `taskId`, 초기 status, `ttlMs`, `pollIntervalMs`를 가진 `Task` 객체를 담는다(정확한 중첩은 ext-tasks 저장소 명세에서 확인하지 못했다). proxy는 이 PR의 `result.resultType` 판독과 같은 방법으로 `"task"` 값을 알아볼 수 있다. 지금의 `result.task` 객체 판독은 2025-11-25 모양이다.
- 계약이 말하지 않아 이 PR이 고른 것(소유자가 2026-12-11 그대로 확인): (1) 항목 8을 `tools/call`만이 아니라 modern 경로의 모든 method에 적용한다(`tools/list`의 `input_required`는 목록을 쌓지 않는 `NoSuccess`가 된다). (2) `resultType` 값은 JSON 문자열로 해독한 뒤 `input_required`와 정확히 비교한다. (3) 같은 키가 두 번 오면 마지막 값을 쓴다. (4) `server/discover` 판정은 `input_required`와 무관하게 기존대로 한다.
- 하지 않은 것: 실제 client 증명(S8), task handle 인식(열린 항목 6), upstream 응답 전 끊김의 기록 변경.

## 2026-12-10 modern route의 정책 확인과 route health (`feat/proxy-modern-health-policy`, S5, S6)

proxy만 바꿨다(서버, 계약 필드, reason, 이벤트 필드, 상태 필드는 그대로). **`legacy` route의 동작은 바뀌지 않았다.** 실제 client로 시험하지 않았다(S8).

- S5(정책): S4가 이미 맞게 하고 있었다. `would_deny`는 `Mcp-Name` 검사(`modern::check`)를 통과한 `tools/call`에서만 돌고, 본문에서 검증한 tool 이름만 쓴다. 코드는 바꾸지 않았고 시험을 더했다(`crates/lodeline-proxy/tests/modern_path.rs`, `modern`과 `dual` 둘 다): 어긋나거나 풀리지 않는 `Mcp-Name`(열 가지 모양)은 start도 `would_deny`도 없고 upstream 호출도 없다, 맞는 Base64 이름은 평문 이름과 같은 `rule_id`를 받는다, 본문 이름이 문자열이 아니거나 중복이면 판단하지 않는다, `tools/call`이 아닌 요청은 판단하지 않는다, 헤더 값은 이벤트와 로그 어디에도 없다(canary, 로그는 전역 subscriber로 잡는다).
- S6(route health, `mcp/discover.rs`, `mcp/response.rs`, `server.rs`): proxy는 upstream을 직접 찌르지 않는다. legacy route도 client가 보낸 `initialize`의 응답을 판정해서 표시한다(`status_report.rs`의 "no proactive upstream probe"). modern 경로의 `server/discover` 응답도 같은 방식이다. 응답은 항상 바이트 그대로 중계하고, 판정은 표시만 한다. `supportedVersions`에 `2026-07-28`이 없으면 `upstream_version_unsupported`, `capabilities.extensions`에 `io.modelcontextprotocol/tasks` 키가 있으면 `upstream_capability_unsupported`, 범위 안에서 읽을 수 없으면 `upstream_initialize_unreadable`로 `unsupported` 표시를 한다. `dual`은 `initialize` 판정을 그대로 두고 discover 판정을 더한다. `legacy` route는 discover 응답을 읽지 않는다(client의 discover는 B1 빈 400). 응답에서 만든 기존 표시(`degraded` 포함)는 그대로다.
- 계약이 말하지 않아 이 PR이 고른 것(소유자가 2026-12-11 그대로 확인): (1) 항목 9의 "active health check"를 relay한 응답의 판정으로 읽었다(직접 probe는 만들지 않았다). (2) tasks 확장의 위치는 `capabilities.extensions`의 키다. (3) JSON-RPC 오류 응답, 2xx가 아닌 상태, client가 떠난 경우는 표시하지 않는다. `initialize`가 오류 응답을 표시하지 않는 것과 같다. (4) 버전 판정이 tasks 판정보다 앞선다. (5) route 표시는 route 단위라서 `dual` route에서 discover로 표시되면 다음 legacy `initialize`도 지역에서 거절된다(기존 `unsupported` 표시의 동작). (6) 선언한 길이가 응답 한도를 넘는 discover 응답은 502로 끝나기 전에 `unreadable`로 표시한다. (7) 관찰 sink가 꺼진 proxy는 discover를 판정하지 않는다(`tools/call`의 task handle 표시와 같은 조건, 실제 proxy는 항상 sink가 있다).
- 시험: `crates/lodeline-proxy/tests/modern_health.rs`(HTTP 15건: 정상, 버전 없음, tasks 확장, 읽을 수 없는 열두 모양, 한도 초과, 조용한 스트림, SSE, 오류·비 2xx·거절은 표시 없음, client 이탈, `dual` 두 판정, `modern`은 `initialize`를 판정하지 않음, `legacy`는 discover 없음, 다른 modern 호출은 판정하지 않음, modern 경로의 task handle은 여전히 `degraded`), `mcp/discover.rs`의 단위 시험. 변형 시험은 직접 돌려서 모두 실패하는 것을 확인했다(버전 검사 삭제, tasks 검사 삭제, 읽을 수 없음 미표시, `dual`에서 discover 미등록, 오류 응답 표시, client 이탈 표시, 2xx 아닌 상태 판정, 한도 초과 미표시, S5의 이름 불일치 허용, sentinel 미해독, 헤더 값 로그, 이름 헤더 중복 허용, 헤더 값으로 판단). 기존 route health 시험(`sessions_health.rs`, `route_health.rs`)은 바꾸지 않았다.
- registry와 modern `tools/list`(S4 선택 7): 계약은 modern route에 inventory를 요구하지 않는다. inventory는 "한 인증 세션, 한 scope"의 `tools/list` 사슬로 만들어지고(README N9 "Inventory source (m5)", `contracts/README.md:705`), modern 경로에는 세션이 없다. scope key에 `protocol_version`이 있어 modern은 별도 scope이지만(`registry.md:195`), 세션 없이 사슬을 이어 붙이는 규칙은 어디에도 없다. 그래서 modern `tools/call`의 `metadata_unavailable`/`no_complete_inventory`(`contracts/README.md:706`)는 계약대로다. 나중에 modern inventory를 만들려면 세션 없는 완전한 사슬의 정의(예: 같은 principal과 route의 cursor 연속)와 그 사슬의 scope를 정하는 계약 항목이 먼저 필요하다. 이 PR은 동작을 바꾸지 않았다.
- 하지 않은 것: 연결 끊김, SSE `X-Accel-Buffering`, MRTR 기록(S7), 실제 client 증명(S8). route health가 `modern` route를 표시하는 것이 상태 표면에서 client에 보이는지는 시험하지 않았다(`status_report` 변경 없음).

## 2026-12-10 proxy의 modern 요청 경로 (`feat/proxy-modern-request-path`, S4)

proxy만 바꿨다(서버, 계약 필드, reason, 이벤트 필드는 그대로). **`legacy` route의 동작은 바뀌지 않았고, `modern`·`dual` route는 운영자가 `era`를 정할 때만 생긴다.** 실제 client로 시험하지 않았다(S8). 소유자 결정은 [decisions.md](decisions.md)에 있고 이 PR이 새로 정한 것은 없다.

- 켜기: `config_sync.rs`의 `era` 거절(S4a)을 지우고 `era`를 route 표(`RouteSpec`, `Route::era()`)로 옮겼다. status는 `["policy_v1", "era_v1"]`을 보낸다. 서버는 이미 `era_v1`이 없으면 `modern`·`dual` PUT을 409로 막는다(S4a).
- 요청 경로(`server.rs`, `mcp/modern.rs`, `mcp/classify.rs`): `legacy` route는 `classify`를 그대로 쓴다(B1 빈 400, 세션, m5). `modern` route는 모든 요청을 modern 경로로, `dual` route는 `legacy` 분류가 B1(헤더, `_meta`, `server/discover`)로 거절했을 요청만 modern 경로로 다시 분류한다. 세션 표, 취소 매칭, `Mcp-Session-Id`·`Last-Event-ID`는 modern 경로에서 쓰지 않는다. GET·그 밖의 method는 405, `modern`의 DELETE도 405(`Allow: POST`), `dual`의 DELETE는 legacy 세션 종료다.
- 검사 순서: 인증, Origin, method(405), 허용(429), 본문 읽기와 모양 오류(413, 408, 400), `MCP-Protocol-Version`(`-32020`, `-32022`), `Mcp-Method`, `Mcp-Name`, `tasks/*`·`subscriptions/listen`(404 `-32601`)·tool 이름(`-32602`), `would_deny`와 시작 기록. 오류 본문은 `modern::error_body`에 고정된 문구이고 `id`만 되돌린다. 거절 기록은 `protocol_error`/`not_sent`, method와 `protocol_version`은 `unknown`, reason은 없다(`tasks/*`와 `subscriptions/listen`은 기존 reason). 통과한 요청은 본문 그대로 중계하고 start의 `protocol_version`은 `2026-07-28`이다. tool 조회 scope도 `2026-07-28`이라서 legacy scope의 참조를 이름으로 가져오지 않는다.
- 시험: `crates/lodeline-proxy/tests/modern_path.rs`(HTTP 26건), `mcp/modern.rs`·`mcp/classify.rs`·`invocation_sink.rs`·`config_sync.rs`·`status_report.rs`의 단위 시험, `crates/lodeline-proxy-e2e/tests/server_proxy_modern_e2e.rs`(실제 proxy가 `era_v1`을 보고, 실제 서버가 `modern` PUT을 받고, modern 요청이 upstream에 본문 그대로 가고, 서버 원장에 `2026-07-28`, `legacy`로 되돌리면 B1, `dual`). 기존 B1·m5·세션 시험은 그대로 통과한다.
- 계약이 말하지 않아 이 PR이 고른 것(소유자가 2026-12-11 그대로 확인): (1) modern 표지가 모두 있는 `initialize`는 `-32020`으로 거절한다(세션이 필요해서, 이 start에 `2026-07-28`을 저장할 수 없다). (2) 알림과 client 응답은 `_meta` 없이 `MCP-Protocol-Version: 2026-07-28` 헤더만으로 modern이고, `_meta`가 있으면 헤더와 같아야 한다. (3) `Mcp-Name`이 필요한 요청의 본문 값이 문자열이 아니면 `-32020`이다. (4) `dual` route의 GET은 modern 버전 헤더가 있을 때만 `Allow: POST`, 없으면 legacy의 `Allow: POST, DELETE`다. (5) `dual` route에서 `Mcp-Session-Id`가 두 번 온 요청의 400은 era를 알게 된 뒤(본문 읽기 뒤)에 판단한다. (6) modern 경로에서 `resources/subscribe`·`resources/unsubscribe`는 거절하지 않고 upstream에 넘긴다(항목 4는 두 가지 404만 허용한다). (7) modern 경로에는 세션이 없어서 `tools/list` 목록을 inventory에 쌓지 않는다. modern 호출의 tool은 `metadata_unavailable`(`no_complete_inventory`)이다.
- 하지 않은 것: 정책의 확인된 이름 확장(S5), `server/discover` route health(S6), 연결 끊김·SSE `X-Accel-Buffering`·MRTR 기록(S7), 실제 client 증명(S8), `X-Accel-Buffering`.

## 2026-12-02 P2 슬라이스 1 안내 문서와 e2e (`feat/proxy-p2-guide-e2e`, S6)

문서와 시험만 바꿨다. 제품 코드, wire, 계약 필드, reason, 이벤트는 바꾸지 않았다. **슬라이스 1은 어떤 호출도 거절하거나 바꾸지 않는다.** S2(#833), S3(#834), S4(#835), S5(콘솔 표시, #837)는 머지됐다.

- e2e: `crates/lodeline-proxy-e2e/tests/server_proxy_would_deny_e2e.rs`. 실제 `lifecycle::run_tuned` proxy와 실제 서버를 mTLS로 잇고, 관리 API로 route `policy`를 PUT한다(tool 이름 규칙 둘이 같은 tool에 맞음, `tools_except` 규칙, principal 규칙). 다섯 `tools/call`(맞는 것 셋, 안 맞는 것 둘, principal 둘)이 upstream에 클라이언트가 보낸 바이트 그대로 도착하고, 서버 조회에서 맞은 start는 config 순서의 첫 규칙을 `decision.rule_id`로 갖고 안 맞은 start는 `null`이며, 필터 `decision_rule`과 `has_decision`이 맞는 기록을 고른다. 응답에는 tool 이름이 없다.
- 변형 시험(시험이 실패하는 것을 직접 확인): proxy가 `decision`을 싣지 않음, 마지막 규칙을 고름, `tools_except` 무시, `principals` 무시, 서버의 `has_decision` 반전, `decision_rule` 필터 무시. 여섯 개 모두 실패한다.
- 안내 문서: [install-proxy.md](../../install-proxy.md) 7.1. 규칙 모양, 기록만 한다는 점, 읽는 방법(서버 조회와 필터), 배포 순서(서버, proxy 전부, 그 다음 규칙)와 옛 proxy·옛 서버의 반응, 규칙이 못 보는 것(proxy를 지나지 않는 client, `tools/call` 아닌 method, 인자, 아직 도착하지 않은 기록). 규칙 상한 64는 제안이고 호출 경로의 비용은 측정하지 않았다고 적었다.
- 측정하지 않은 것: 규칙이 있을 때와 없을 때의 속도. 이 PR은 loadgen 수치를 저장소에 넣지 않았고 속도 주장도 하지 않는다. 콘솔 표시(S5, #837)는 이 변경에 없고, 실제 client 거절 시험(S7)과 enforce도 없다.
- 다음: 관찰 기간(소유자가 데이터를 본다).

## 2026-12-02 P2 슬라이스 1 proxy 규칙 평가·기록 (`feat/proxy-p2-would-deny`, S3)

`crates/lodeline-proxy`와 그 시험(`lodeline-proxy-e2e` 포함)만 바꿨다. 서버는 건드리지 않았다. **슬라이스 1은 어떤 호출도 거절하거나 바꾸지 않는다.** 규칙에 맞는 호출도 규칙이 없을 때와 같은 바이트로 전달되고 같은 응답을 받는다.

- 컴파일: `policy.rs`의 `CompiledPolicy`가 route table을 만들 때(`RouteTable::build`, 곧 config 적용 때) route마다 한 번 만들어진다. `tools`, `tools_except`, `principals`는 정확한 이름의 해시 집합이고 패턴이나 정규식은 없다. 호출 경로는 I/O와 할당이 없다(맞았을 때 `rule_id` 복제만).
- 평가: `server.rs`에서 `request_started`를 부르기 직전, `tools/call`에서 검증된 tool 이름과 인증된 principal id로 한다. 맞는 규칙이 하나라도 있으면 match이고, config 순서의 첫 규칙을 `RequestStarted.would_deny`에 싣는다. 호출을 부른 table에서 읽으므로 config가 바뀌어도 이미 진행 중인 호출의 revision과 결정은 그대로다.
- 기록: `invocation_sink.rs`가 `tools/call` start에만 `decision: {kind: "would_deny", rule_id}`를 붙인다. 거절된 호출(`Observation::Refused`)에는 붙지 않는다.
- 시험: `policy.rs`의 매칭·순서·바이트 단위 비교·무작위 규칙 집합 대 단순 참조 구현, `config_sync.rs`의 적용과 잘못된 규칙 한 개의 전체 거절, `tests/mcp_relay.rs`의 바이트 동일 차분(무작위 규칙 집합 포함)·`tools/call`만 결정을 받음·principal·parser 차분(escape, 대소문자, 끝 공백, 중복 키, 긴 이름)·config 교체 중 진행 호출, `invocation_sink.rs`의 start 이벤트, `tests/inventory_e2e.rs`의 `would_deny_rules_are_recorded_on_the_start_and_change_nothing`(인자·결과·tool 이름 canary가 spool에 없음).
- 측정하지 않은 것: 규칙이 있을 때의 호출 지연이나 처리량. loadgen A/B는 S6에서 한다.
- 다음: S4 서버(ingest, ledger v4, 조회, PUT 감사), S5 콘솔.

## 2026-12-02 P2 슬라이스 1 proxy-api DTO (`feat/proxy-api-p2-policy`, S2)

`crates/lodeline-proxy-api`만 바꿨다(그리고 `InvocationStarted` 필드가 늘어서 `crates/lodeline-proxy/src/invocation_sink.rs`의 생성자 한 줄에 `decision: None`). proxy와 서버의 동작은 그대로이고 정책을 읽거나 적용하는 곳은 아직 없다. **슬라이스 1은 어떤 호출도 거절하거나 바꾸지 않는다.**

- `policy.rs`: `RoutePolicy`, `PolicyRule`, `PolicyMatch`와 닫힌 enum `RuleEffect`, `RuleEnforcement`, `PolicyMethod`. 규칙 상한은 이름 있는 상수 `MAX_POLICY_RULES_PER_ROUTE`(64, 제안값 그대로)다. `config.rs`의 `RouteSpec`과 `ConfigRoute`에 선택 필드 `policy`가 있고, 없으면 직렬화와 hash 입력에서 빠진다. 규칙 없는 config의 hash는 그대로다(`route_without_policy_keeps_wire_and_hash`).
- 검증은 control-plane 6.1a를 따른다: route 안에서 `rule_id` 유일, `tools`·`tools_except` 중 하나 필요, 빈 목록 불가, `methods`는 `["tools/call"]`만, `principals`는 config에 있고 그 route를 허용하는 principal만, 빈 `rules` 불가, 상한 초과 불가. 틀린 규칙 하나가 config 전체를 거절한다.
- `event.rs`: `invocation.started`의 선택 필드 `decision: {kind: "would_deny", rule_id}`. `tools/call`이 아니면 거절한다.
- 시험: `config.rs`의 policy 시험과 `tests/contract.rs`의 `would_deny_decision_*`가 `check_schema.py`의 거절 사례와 같은 이름을 쓴다.
- 다음: S3 proxy(적용·기록), S4 서버(PUT 검증·ingest·ledger), S5 콘솔.

## 2026-12-02 P2 슬라이스 1 계약과 문서 (`docs/proxy-p2-would-deny-contract`, S1)

문서, schema, 검사기만 바꿨다. Rust 코드, 제품 동작, 시험은 바꾸지 않았다. **슬라이스 1은 어떤 호출도 거절하거나 바꾸지 않는다.** 구현은 아직 없고 `Mode`는 `Observe`뿐이다. 소유자 결정 D1 A, D2 A, D3, D4 A, D5 A, D6 A, D7 A, D9 A와 슬라이스 2의 E1~E6, wire 항목 W1~W7 승인은 [decisions.md "P2 슬라이스 1 결정"](decisions.md)에 있다.

- [control-plane.md 6.1a](contracts/control-plane.md): route의 선택 필드 `policy`(없으면 생략, 기존 hash 불변), 규칙 `{rule_id, effect: "deny", enforcement: "would_deny", match}`, 닫힌 `match`, 검증(한 규칙이 틀리면 config 전체 거절), PUT 감사, 배포 순서. route당 규칙 상한 64는 제안이며 아직 정하지 않았고 측정하지 않았다.
- [contracts/README.md](contracts/README.md)와 [proxy-event.schema.json](contracts/proxy-event.schema.json): start의 선택 필드 `decision: {kind: "would_deny", rule_id}`. `tools/call` start에만 허용한다. 이 method 제한은 W2(규칙은 `tools/call`만 맞춘다)에서 따른 것이고 새 필드는 아니다. [check_schema.py](contracts/check_schema.py)에 긍정 5건, 거절 17건과 projection 모델 4건을 더했다. `decision`이 있는 호출의 completion은 없을 때와 같다.
- [ledger-and-query.md](contracts/ledger-and-query.md): L2의 예약된 `null`이던 `decision`에 의미를 주고(새 이벤트 없음), 열 `decision_kind`·`decision_rule`과 색인(schema version 4), 조회 필드 `decision`과 필터 `decision_rule`·`has_decision`.
- 다루지 않은 것: fleet API 계약(`docs/specs/fleet-api/contract.md`)은 proxy 조회를 정의하지 않으므로 바꾸지 않았다. 콘솔 표시(W7)의 wire는 ledger-and-query의 조회 DTO가 정한다. 콘솔, 안내 문서(`install-proxy.md`), spec.md의 PX-017~020 문구는 S5·S6 이후에 맞춘다.
- 다음: S2 proxy-api DTO와 golden(M), 그 뒤 S3 proxy와 S4 서버를 병렬로. 슬라이스 2 순서는 [plan.md](plan.md) P2 절에 있다.
- 확인하지 않은 것: 어떤 속도 수치도 없다. migration 전에 투영된 행의 `decision` 열을 다시 투영으로 채울지는 [OPEN](contracts/ledger-and-query.md)이다.

## 2026-11-28 소유자 결정 기록과 Q3·Q10 닫기 (`docs/proxy-owner-decisions`)

문서와 시험만 바꿨다. 제품 동작, reason, 필드, wire는 바꾸지 않았다(`server.rs`는 주석만). 결정은 [decisions.md "소유자 결정"](decisions.md)에 적었다: Q1(사설망 upstream은 route별 `allow_private_destination`, 구현은 다른 PR), Q3(observe는 fail closed 유지), Q10(지금의 거절 응답이 계약), proxy 방향(먼저 관찰, 규칙 단위로 opt-in enforce, would-deny 먼저, 첫 릴리스는 observe 전용). Q9는 정하지 않았다.

- Q10 닫기: [contracts/README.md](contracts/README.md)와 [support-matrix.md](support-matrix.md)의 [OPEN] 네 곳(batch 응답 형태, 헤더 누락·legacy의 reason 상수)을 확정 계약과 시험 인용으로 바꿨다. [validation.md](validation.md)의 a1619c89 기록 표는 그대로 두고 그 뒤에 Q10 문단을 덧붙였다. AC-15는 여전히 partial이다.
- 시험(기존 동작을 고정하므로 처음부터 통과): `mcp_relay.rs`의 `batch_refusal_is_a_fixed_invalid_request`(상태, content-type, 본문 전체 동등, upstream 0회, `Batch` 관찰), `missing_or_legacy_version_header_after_initialize_is_an_empty_400`(누락과 구버전 값, 빈 400, upstream 0회, `VersionHeader` 관찰), `invocation_sink.rs`의 `a_version_header_refusal_is_stored_as_protocol_error_not_sent_without_a_reason`(저장된 기록, reason 없음). `mcp_relay.rs`의 관찰 단위는 저장 기록을 보여 주지 않으므로 저장 기록은 sink 단위 시험이 맡는다.
- 각 단언이 실제로 막는지 코드를 일시적으로 바꿔 확인했다(커밋하지 않음): batch의 상태·message·code·본문·`data`, 헤더 거절의 본문·상태, 누락·legacy 거절 해제, sink의 reason 추가·outcome 변경이 모두 시험을 실패시켰다.
- Q3: [install-proxy.md](../../install-proxy.md) section 10에 observe 모드가 호출을 거절하는 세 경우(spool 가득, TTL 만료, 재시작 뒤)와 운영자 조치를 적었다. spec에 R-10 행은 없다.
- 방향: [plan.md](plan.md) P2 절에 계획 범위와 would-deny 먼저 규칙을 적었다. P1 범위와 인수 기준은 바뀌지 않았다.
- 건드리지 않은 것: `contracts/control-plane.md`, proxy-api config DTO, 서버 config PUT(Q1 구현 담당이 맡는다).

## 2026-11-22 https upstream과 사설 목적지 거절의 e2e (`test/proxy-e2e-private-dest`)

`lodeline-proxy-e2e/tests/server_proxy_dest_e2e.rs`에 시험 세 개를 추가했다. 제품 코드, reason, 필드, wire는 바꾸지 않았다. 서버가 내려 주는 config는 `allow_private_destination`을 정하지 못하므로(`config_sync::route_specs`는 항상 false), 이 시험은 실제 서버와 실제 proxy 사이에서 그 거절을 확인한다.

- `https_upstream_on_loopback_is_refused_before_any_connection`, `https_upstream_name_resolving_to_loopback_is_refused`: 루프백 주소나 `localhost`를 가리키는 https route는 502 `destination_refused`이고, 그 주소의 listener는 연결을 하나도 받지 않는다.
- `server_refuses_a_config_with_a_private_or_metadata_upstream_literal`: 서버는 사설(10/8, 192.168/16), 링크로컬(클라우드 metadata 주소 포함), ULA(fd00::/8) 리터럴 https upstream이 든 config를 422로 거절하고, 공개 리터럴은 받는다.
- 시험하지 못한 것: 로컬 https upstream으로의 성공 경로. 서버 config로는 루프백 https가 허용되지 않고, 이름이 사설 주소로 풀리는 경우는 DNS가 필요하다. 후자는 `relay_dest.rs`가 주입한 resolver로 덮는다.

## 2026-11-19 서버 재시작과 되돌려진 revision의 e2e (`test/proxy-e2e-server-restart`, #269)

#269의 통합 시나리오 중 두 개를 `lodeline-proxy-e2e/tests/server_proxy_e2e.rs`에 시험으로 추가했다. 제품 코드, reason, 필드, wire는 바꾸지 않았다.

- `proxy_serves_the_last_config_while_the_server_is_down_and_recovers`: 서버를 내리면 proxy는 마지막 config로 계속 전달하고(`config_state` valid, `forwarding` true, `last_update_error` `fetch_failed`), 같은 포트로 서버가 돌아온 뒤 넣은 revision 2를 다시 받아 적용한다. config TTL은 60초 이상이므로 이 시험은 만료 자체를 보지 않는다. 만료는 아래 2026-11-20 항목의 두 시험이 맡는다.
- `a_rolled_back_revision_is_refused_after_a_proxy_restart`: 서버를 revision 1 때의 백업으로 되돌리고 proxy를 같은 state_dir로 다시 시작하면, proxy는 `applied.json`의 revision 2를 읽어 revision 1을 `stale_revision`으로 거절한다. 아무것도 전달하지 않고, `applied.json`(revision과 hash)과 `sequence.json`의 bound는 그대로다. 서버 부팅은 audit보다 뒤처진 store를 거절하므로(`state_init` 없이), 시험은 서버 상태 파일 전체를 백업 시점으로 되돌린다.

## 2026-11-20 config TTL 만료 fail closed의 e2e (`test/proxy-e2e-ttl-expiry`, #269)

#269의 "TTL 만료" 항목을 `server_proxy_e2e.rs`의 시험 두 개로 덮었다. 제품 코드는 바꾸지 않았다. TTL 하한이 60초라서 tokio 시계를 `pause`/`advance`/`resume`으로 앞당긴다. 앞당긴 뒤에는 시계를 바로 되돌려, 서버와 proxy 사이의 실제 socket이 자기 timer를 유지한다. 이를 위해 e2e crate의 dev-dependency tokio에 `test-util` feature를 켰다.

- `proxy_fails_closed_at_the_config_ttl_when_the_server_stays_down`: 서버를 내린 채 시계를 TTL 15초 전까지 앞당기면 요청은 200이고 `config_state`는 valid다. 20초 더 앞당기면 `config_state`가 expired, `forwarding`이 false가 되고 요청은 401이며 upstream hit는 늘지 않는다.
- `proxy_fails_closed_at_the_config_ttl_while_a_config_fetch_is_in_flight`: 서버가 `/v1/proxy-config` 요청을 받고 답하지 않는 동안(fetch 제한 시간은 10초) 마감이 지나도록 시계를 100ms씩 앞당긴다. 마감이 지난 뒤에도 같은 요청이 계속 대기 중인 채로 proxy가 expired를 게시하고 401을 낸다.
- 지킬 점: 두 번째 시험은 fetch 제한 시간 안에 마감이 오도록 시계를 TTL 8초 전까지 앞당긴 뒤 hold를 건다. 남은 시간이 10초를 넘으면 fetch가 마감 전에 끝나므로 시험이 실패한다.

## 2026-11-22 proxy client 인증서 교체와 retire의 e2e (`test/proxy-e2e-cert-rotation`, #269)

#269의 `fp_next`·retire 항목을 `lodeline-proxy-e2e/tests/server_proxy_rotation_e2e.rs`의 시험 하나로 덮었다. 제품 코드, reason, 필드, wire는 바꾸지 않았다. 서버와 proxy는 실제 mTLS로 연결한다.

- `rotating_the_client_certificate_promotes_fp_next_and_retire_ends_it`: 옛 인증서로 등록하고 revision 1을 적용한 뒤 새 fingerprint를 `fp_next`로 등록한다. 새 인증서를 쓰기 전에는 `fp_current`가 옛 값 그대로이고 옛 인증서의 proxy가 계속 보고한다. proxy를 새 인증서로 다시 시작하면 첫 요청에서 `fp_next`가 `fp_current`로 승격하고 `fp_next`는 비며, audit에 `proxy.fingerprint_promote`가 한 건 남는다. 그 뒤 옛 인증서는 404 `proxy_unknown`, 새 인증서는 200이다. retire하면 새 인증서는 403 `retired`, 옛 인증서는 계속 404이고, proxy는 `config_state` disabled로 전달을 멈추며 `last_seen`이 멈춘다. retire된 proxy에 fingerprint를 다시 등록하면 409다.
- 변이로 확인한 가드: 승격 호출을 끄면 승격 대기에서, 승격 때 옛 fingerprint를 `fp_next`에 남기면 `fp_next` 비어 있음 검사에서, retired 거절을 통과시키면 403 검사에서 실패한다.

## 2026-11-09 proxy 상세에서 열린 gap을 닫힌 gap보다 먼저 (`fix/proxy-open-gaps-first`)

문제: `GET /v1/proxies/{id}`의 `audit_gaps`는 최신순 최대 50개였다. `Ledger::gaps_page`는 `open`과 관계없이 `ORDER BY rowid_seq DESC LIMIT 50`으로
골랐고, route는 proxy 보고 gap과 합쳐 `detected_at` 내림차순으로 정렬한 뒤 50개로 잘랐다. 별도 gap 목록 endpoint는 없다. 그래서 더 새로운 닫힌
gap 50개가 오래된 열린 gap을 목록 밖으로 밀어냈다. `open_gap_count`는 따로 세므로 맞았고, 상세는 열린 gap 수를 말하는데 목록에는 그 gap이 없었다.
순서가 바뀐 수집은 정상 부하에서도 닫힌 `sequence_gap` 기록을 남긴다.

수정(`ledger.rs` `gaps_page`, `query.rs` `get_proxy`): `gaps_page`는 `ORDER BY open DESC, rowid_seq DESC`로 고른다. route의 병합 정렬은 열린 gap
(`state == "open"`, proxy 보고 gap은 모두 열림)을 먼저, 그다음 `detected_at` 내림차순, `gap_id` 내림차순이다. 50개 상한, `audit_gaps_total`,
`audit_gaps_dropped`는 그대로다. 열린 gap이 50개보다 많으면 목록은 그 가운데 50개만 담고, 전체 수는 `open_gap_count`와 `open_gap_counts`다.
[ledger-and-query.md](contracts/ledger-and-query.md)의 `audit_gaps` 줄을 같이 고쳤다.

질의 계획: SQLite는 `gaps_proxy_open_kind (proxy_id, open, kind)` 색인으로 `open` 순서를 얻고 `rowid_seq`만 임시 B-tree로 정렬한다. 색인과 schema는
바꾸지 않았다. 한 proxy에 gap 20,000개를 둔 DB에서 이 질의는 0.64 ms, 같은 요청이 이미 하는 `COUNT(*)`는 0.32 ms였다(측정, 로컬 sqlite3 3.51 CLI,
run 하나, 서버에 묶인 SQLite 아님).

console: `ProxyDetailView`는 `audit_gaps`를 다시 정렬하지 않고 서버 순서대로 그린다. 목록 위 문구를 "open gaps first, then newest first"로 바꿨다.
`testdata/mock-proxies.json`과 parity golden의 gap 순서는 이미 새 순서와 맞으므로 바꾸지 않았다.

시험: `proxy_query_e2e.rs` `audit_gaps_list_open_gaps_before_newer_closed_ones`는 열린 gap 21개(sequence 6, 보고 outage 20개)와 더 새로운 닫힌
sequence gap 55개를 만든다. 수정 전에는 목록 50개 가운데 열린 gap이 0개였다(실패 확인). SQL만 되돌리면 20개, 병합 정렬만 되돌리면 1개였다(확인).
console `ProxyDetailView.test.tsx`는 오래된 열린 gap이 새로운 닫힌 gap 위에 남는지 보고, 시간순 재정렬을 넣으면 실패한다(확인).

## 2026-11-09 읽기 API의 `stale_after`를 서버 설정으로 (`feat/proxy-stale-after-538`, #538)

`GET /v1/proxies`와 `GET /v1/proxies/{id}`의 `connection_state`가 쓰는 `stale_after`가 `query.rs`의 상수 `STALE_AFTER_SECS`(90초)에서
서버 `proxy.stale_after_seconds`(정수 초, 기본 90, 범위 60..=300)로 바뀌었다. 범위 밖이면 boot가 실패한다. 값은 `ProxyContext::load`가
`ProxyContext::stale_after`에 넣고 두 route가 `summary_of`로 넘긴다. 상수는 지웠다.

하한: #538과 ledger-and-query.md는 5..300초라고 적었지만, proxy heartbeat가 30초(jitter 0.8..1.2, 즉 24..36초 간격)라서 36초보다
작은 값은 정상 proxy를 heartbeat 사이에 `disconnected`로 보이게 한다. 5..300은 heartbeat 쪽 값을 잘못 옮긴 것으로 보고(추정) 하한을
heartbeat 두 번인 60초로 정했다. ledger-and-query.md L3 문장도 이에 맞게 고쳤다. `store.rs`의 `LAST_SEEN_MIN_INTERVAL_SECS`(30초)는
이 하한보다 작아야 하며, 이를 문장 대신 compile-time assertion으로 둔다(`ProxyConfig::MIN_STALE_AFTER_SECONDS`).

시험: `proxy_config_e2e.rs`(59·301 거부, 60·300 허용, 없으면 90), `proxy_query_e2e.rs`
`connection_state_follows_the_configured_stale_after`(설정값 60초에서 61초 전은 목록·상세 모두 `disconnected`, 정확히 60초 전은
`connected`; 같은 초 안에서 읽힐 때까지 다시 시도하며 sleep 없음). mutation: context가 설정을 무시(90 고정), 목록만 무시, 상세만 무시,
`<=`를 `<`로, 하한 검사 제거가 모두 실패했고, `LAST_SEEN_MIN_INTERVAL_SECS`를 60으로 올리면 compile이 실패했다.

## 2026-11-08 spool `event_id`를 UUIDv7로 (`perf/proxy-event-id-v7`)

문제: invocation sink는 `event_id`를 UUIDv4로 만들었다. spool `events` 표의 `event_id` UNIQUE 색인(`sqlite_autoindex_events_1`)은
무작위 키라서 append마다 다른 leaf page를 고쳤다. 로컬 page 계측에서 checkpoint 주기마다 고친 서로 다른 page의 약 80%가 이 색인이었다.

수정(`invocation_sink.rs` `Shared::envelope`): `event_id`를 `uuid::Uuid::now_v7()`로 만든다. 다른 id(`invocation_id`, `gap_id`, `epoch_id`)는
그대로 v4다. 이미 spool과 서버에 있는 v4 id도 그대로 둔다.
`uuid` 1.23.1의 `now_v7`은 프로세스가 공유하는 context(mutex) 아래에서 밀리초 timestamp와 42 bit counter를 쓰므로, 한 프로세스 안에서는
thread와 관계없이 만든 순서대로 증가한다. 시계가 뒤로 가도 마지막 밀리초를 유지한다. workspace는 이미 `v7` feature를 켰으므로 의존성 변경은 없다.

로컬 측정(macOS, closed loop 동시성 64, 쪽마다 3 run, 1,024 명령당, 측정):

| 항목 | v4 | v7 |
|---|---|---|
| WAL에 쓴 서로 다른 page | 1,006 | 225 |
| 그 가운데 `event_id` 색인 leaf | 786 | 16 |
| WAL frame / 명령 | 1.90 | 0.75 |
| checkpoint DB page 쓰기 | 1,280 | 261 |
| checkpoint DB 연속 쓰기 구간 | 1,058 | 56 |

checkpoint 주기는 v4가 약 2,066 명령(WAL 상한 2,048에 닿음, pass 4번), v7이 약 1,147 명령(pass 2번)이었다(측정). v4는 로컬에서 WAL 상한
대기에 들어갔고 v7은 들어가지 않았다(주기 길이에서 추정). spool이 커질수록 v4 비용이 늘었다. run 하나 기준으로 보유 행 10만–20만에서 1,024 명령당 서로 다른
page 884, 40만 이상에서 1,251이었고, v7은 같은 구간에서 222로 그대로였다(측정, 중앙값 아님). open loop 100 calls/s(쪽마다 1 run)에서는 서로 다른 page가
273에서 188, DB 연속 쓰기 구간이 102에서 19로 줄었다(측정). 로컬 수치이며 처리량과 지연은 재지 않았다.

AWS 측정(노드 A, t4g.small, gp3, 일반 build, run마다 새 stack, 기준 `5a16b98`과 변경 `a2dbb19` 교대): closed loop c64(쪽마다 5 run) 중앙값은
calls/s 1,277(1,268–1,291)에서 3,238(3,197–3,371)로, p99는 236 ms에서 34.9 ms로, 호출당 디스크 쓰기는 2.38에서 0.44로 바뀌었다(측정).
c32는 calls/s 1,163에서 2,947, p99 84.8 ms에서 22.2 ms였다(측정, 순위합 p=0.0079, 범위 안 겹침). open loop 100 calls/s(쪽마다 3 run)의 p99는
11.85 ms와 12.86 ms로 범위가 겹쳐 차이를 재지 못했다. 34 run 모두 오류 0, upstream 수 일치. 기준은 쓰기 IOPS에 묶였고(w/s 약 3,040, gp3 상한 3,000,
collector state를 tmpfs에 둔 run 하나씩에서도 같음), 변경은 proxy CPU에 묶였다(cpu0 busy 97%, iowait 2%). 계측 build(run 두 번씩)에서 WAL 상한 대기는 30초당 31.5번에서 기록 없음으로,
checkpoint 요청당 pass는 4번에서 2번으로 줄었다. 120초 run(run 하나씩)에서 기준 calls/s는 1,090으로 떨어졌고 변경은 3,226으로 그대로였다. 다만 변경의 w/s는
collector 쓰기가 늘면서 처음 4분의 1 구간 약 1,400에서 마지막 4분의 1 구간 약 2,300으로 올랐고(p90 2,711), proxy scope의 memory.peak는 spool page cache 때문에 512 MiB 상한에 닿았다(proxy RSS 약 19 MB, 오류 0).
더 긴 부하에서는 collector 디스크 쓰기가 다음 한계가 될 것으로 본다(추정).

계약: schema `$defs/uuid`는 소문자 hyphen 형식만 검사하고, `lodeline-proxy-api` `scalar::Uuid`는 버전을 보지 않는다. 계약 README는
재전송 시 같은 UUID만 요구하고 중앙은 `(proxy_id, event_id)`로 중복을 제거한다. proxy, server, manager, fixture 가운데 `event_id`의 버전이나
무작위 순서에 기대는 곳은 찾지 못했다. registry conflict gap은 `event_ids`를 정렬해 `gap_id`를 만들지만 정렬은 결정성 때문이고 순서 의미는 없다.

개인정보: v7 id는 만든 시각을 밀리초 단위로 담는다. event는 이미 `occurred_at`을 가지므로 서버가 새로 아는 것은 없다. event 본문 없이 id만
나가는 곳은 status gap 보고(`registry_conflict`, `event_quarantined`의 `event_ids`), 수집 응답(`accepted_event_ids`, `duplicate_event_ids`),
수집 오류 `items[].event_id`, 서버 tombstone이다. tombstone은 이미 `received_at`을 가진다.

시험(`invocation_sink.rs` `event_ids_are_v7_and_sort_in_start_order`): 호출 32개를 차례로 기록하고 spool의 모든 `event_id`가 소문자
hyphen 형식의 버전 7인지, start의 id가 sequence 순서로 엄격히 증가하는지 본다. start는 commit 뒤에야 다음 start가 만들어지므로 순서가
정해진다. v4 코드에서 버전 검사와, 그 검사를 뺀 정렬 검사 모두 실패했다(확인).

## 2026-11-08 spool checkpoint를 writer thread 밖으로 (`perf/proxy-bg-checkpoint`)

문제: 묶음 transaction 하나(아래 `perf/proxy-group-tx` 절) 뒤 AWS closed loop 동시성 32의 p99가 160–197 ms에서 245–283 ms로 나빠졌다
(쪽마다 7 run 교대, 범위 겹침 없음, 측정). writer는 512 명령마다 PASSIVE checkpoint를 직접 했다. 한 번에 DB page 약 600개를 복사했고
gp3 3,000 IOPS에서 p50 86 ms(전 55 ms) 걸렸다(측정). 그동안 writer thread가 막혀, 진행 중인 호출은 모두 checkpoint 전체를 기다렸다.
256 명령마다 하면 p99는 돌아왔지만 calls/s가 16% 줄었다(측정).

수정(`spool.rs` `Checkpointer`, `copy_passes`, `copy_pass`, `sync_database`, `Writer::checkpoint_if_due`):

- checkpoint thread(`lodeline-ckpt`)가 자기 연결로 WAL page를 DB로 복사한다. 1,024 명령(`CHECKPOINT_EVERY`, 처음에는 512, 아래 AWS
  측정 뒤 변경)이 차면 writer는 요청 하나를 보내고 commit을 계속한다. 요청은 한 번에 하나이고 답도 하나다.
- 요청 하나에 PASSIVE checkpoint를 최대 4번(`CHECKPOINT_PASSES`) 한다. 뒤의 번은 앞 번 동안 commit된 것을 복사하므로 남는 양이 준다.
  64 frame(`CHECKPOINT_TAIL_FRAMES`) 이하만 복사한 번에서 멈춘다. 복사한 번마다 그 연결의 VFS로 DB 파일을 fsync한다. writer가 복사
  중에 commit하면 SQLite는 DB fsync를 건너뛰고(`sqlite3.c` `walCheckpoint`, 복사 끝이 그 순간의 WAL 끝일 때만 fsync), 그러면 writer의
  마무리 fsync가 복사된 page를 모두 써야 하기 때문이다.
- 답을 받으면 writer가 명령 사이에서 PASSIVE checkpoint를 한다. 남은 frame만 복사한다. 이것이 WAL 끝까지 덮으면 SQLite가 DB를
  fsync하고 다음 commit이 WAL을 처음부터 다시 쓴다. 이 마무리가 필요한 이유: SQLite는 writer의 read가 `nBackfill == mxFrame`일 때
  시작한 경우에만 WAL을 다시 시작한다. writer가 commit을 계속하는 동안 다른 연결의 PASSIVE만으로는 그 순간이 오지 않는다.
- WAL 상한은 2,048 명령(`WAL_CAP_COMMANDS`, 주기의 2배)이다. 거기서 답이 아직 없으면 writer는 답이 올 때까지 다음 명령을 받지 않는다. 그동안
  호출은 기다린다. 기다림의 끝은 요청 하나의 pass 수(최대 4)로 정해진다.
- `durable_seq`는 writer만 올린다. start(FULL) commit의 fsync 뒤 응답, NORMAL 묶음, 재시작 복구는 바뀌지 않는다.
- fail-stop: checkpoint thread의 fsync 실패(복사 전 WAL fsync, 복사 뒤 DB fsync)는 `Shared::sync_failed`를 켜고 thread를 끝낸다.
  writer는 명령을 받기 전과 받은 직후, commit 직전에 그 표시를 본다(`Writer::sync_failed`). 받은 명령은 실행하지 않고 멈춘다
  (`Unavailable`). 두 thread 모두 표시가 켜진 뒤에는 checkpoint하지 않는다. fsync가 아닌 오류면 checkpoint thread만 끝나고, writer가
  1,024 명령마다 전체를 직접 복사한다. thread나 연결이 시작하지 못해도 같다. 끝난 thread도 writer가 join한다. 그래야 그 연결이
  writer 연결보다 먼저 닫혀, 닫을 때의 checkpoint와 WAL 삭제가 writer 연결에서 돈다.
- 종료: writer는 Drop에서 checkpoint thread를 join한 뒤 자기 연결을 닫는다. 그래서 마지막 연결은 writer 것이고 close checkpoint도
  writer 연결이 한다. checkpoint 연결은 `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE`다. join은 진행 중인 pass(최대 4번)를 기다린다.
- 그대로 둔 것: maintenance pass(60초마다)와 수집 poll(durable 행이 없을 때)의 checkpoint는 writer에서 한다. checkpoint thread가 복사
  중이면 SQLite가 BUSY를 돌려주고, writer는 아무것도 하지 않고 다음 명령 사이에서 다시 한다. maintenance의 checkpoint는 1분에 한 번,
  마지막 마무리 뒤에 쌓인 frame만큼 writer를 막는다. 시작 시 maintenance도 그대로라 기존 fsync 수 시험은 바뀌지 않았다.

다른 안(택하지 않음):

- writer의 주기 줄이기(256 명령): AWS에서 p99는 돌아왔지만 calls/s가 16% 줄었다(측정). checkpoint 한 번이 복사하는 서로 다른 page 수는
  주기가 짧아져도 크게 줄지 않는다(512 명령에서 frame 약 1,103개, page 약 614개, 측정).
- 다른 thread의 PASSIVE만 쓰고 WAL이 상한을 넘으면 RESTART나 TRUNCATE: 위 이유로 부하 중에는 WAL이 다시 시작하지 않아 상한 경로가
  주기마다 돈다. RESTART와 TRUNCATE는 WRITER lock을 busy handler로 기다리므로 writer의 BEGIN이 복사 전체 동안 1 ms에서
  100 ms까지 늘어나는 단위로 잔다(SQLite 기본 busy handler, rusqlite 기본 timeout 5초). 막힘이 writer가 고르지 않은 때에 오고 길이도 잠 단위로 는다.
- 디스크 쓰기 예산을 남기도록 속도를 맞춘 PASSIVE: SQLite에는 frame 수를 제한하는 checkpoint가 없어 속도는 pass 사이에서만 조절된다.
  위와 같은 restart 문제가 있고, 늦출수록 WAL이 커진다. 택한 안에서는 `CHECKPOINT_PASSES`와 `CHECKPOINT_TAIL_FRAMES`가 이 조절이다.

시험(`spool.rs`, 시험 VFS `sync_vfs.rs`에 `block_writes` 추가: 그 파일의 `xWrite`가 풀릴 때까지 기다린다):

- `appends_wait_for_a_running_checkpoint_only_at_the_cap`: DB 쓰기를 막아 checkpoint가 끝나지 않게 한 채 start를 차례로 append한다.
  2,048번째까지 모두 Ok이고, 그다음은 300 ms 안에 답이 없으며, 막힘을 풀면 Ok다. WAL은 상한 안이다. 변경 전 코드에서는 511번째 뒤에
  멈춰 실패했다(측정).
- `the_wal_starts_over_under_sustained_appends`: thread 4개가 start 10,240개를 append한다. WAL 파일(최고 수위)이 상한 안이고, 전원
  손실 사본에 모든 start가 남는다.
- `a_failed_checkpointer_fsync_stops_the_writer`: checkpoint thread의 WAL fsync와 DB fsync를 각각 한 번 실패시킨다. `fsync_failed`로
  보고되고, 뒤 호출은 `Unavailable`, 뒤의 DB fsync는 없고, 재시작이 WAL을 복구한다.
- `a_failed_database_fsync_after_a_pass_a_commit_raced_stops_the_checkpointer`: DB 쓰기를 막아 첫 pass를 붙잡고 그사이 commit
  하나를 넣는다. 그러면 SQLite는 그 pass 뒤 DB fsync를 건너뛰므로, 실패시킨 다음 DB fsync는 `copy_pass`의 `sync_database`다.
  `fsync_failed`로 보고되고, 두 번째 pass(WAL fsync)는 없으며, 뒤 호출은 `Unavailable`이다. `sync_database` 호출을 지우면 이 시험만
  실패했다(두 번째 pass가 돌고 그 끝의 SQLite fsync에서 실패, 3번 반복, 측정).
- `close_joins_the_checkpointer_and_removes_the_wal`: checkpoint thread가 돈 뒤 `close`하면 WAL 파일이 없다(writer 연결의 close
  checkpoint가 돌았다). 재시작 뒤 행이 모두 있다.
- 바꾼 시험: `checkpoints_bound_the_wal`(writer의 checkpoint 횟수를 세던 시험)을 위 두 번째 시험으로 바꿨다. 나머지 spool 시험은
  그대로 통과한다.

mutation(한 번에 하나, 각각 하나 이상 실패, 측정): writer의 마무리 checkpoint 제거(WAL 135 MB로 상한 초과), 상한에서 기다리지 않음,
공유 실패 표시를 writer가 보지 않음, 명령을 받은 직후 확인 제거, Drop에서 join하지 않음, checkpoint thread를 시작하지 않음.

측정(로컬, 목표 환경 아님, 512 명령 주기): 로컬 macOS aarch64 12코어, APFS. `lodeline-proxy-loadgen`·`stack.sh`,
principal 16 × route 8, closed loop, run마다 새 stack, warm-up 5초 + 20초. 기준 `40bca8d`와 변경을 기준, 변경, 변경, 기준, 기준, 변경,
변경, 기준 순서로 교대해 쪽마다 4 run(load average 10–15, 대부분 같은 호스트의 loadgen). 16 run 모두 오류 0, upstream 수 불일치 0.
WAL 최대는 `spool.db-wal` 크기를 20 ms마다 읽은 값이다. 중앙값(범위):

| 항목 | 기준 | 변경 |
|---|---|---|
| 동시성 32 calls/s | 8,652 (7,762–8,988) | 11,664 (10,751–11,888) |
| 동시성 32 p50 / p99 (ms) | 2.1 / 18.3 (17.3–21.3) | 2.2 / 15.7 (15.0–18.8) |
| 동시성 64 calls/s | 7,763 (7,304–8,522) | 10,894 (9,968–11,053) |
| 동시성 64 p50 / p99 (ms) | 4.9 / 30.1 (22.9–46.2) | 4.9 / 22.6 (22.2–27.6) |
| WAL 최대 (MiB), 동시성 32 / 64 | 5.2 / 13.5 | 18.5 / 24.6 |

calls/s는 두 동시성 모두 범위가 겹치지 않는다. p99는 범위가 겹쳐 차이를 말할 수 없다.

로컬의 한계 요인(임시 계측 build, 같은 binary에서 checkpoint thread를 끈 run과 비교, 쪽마다 2 stack, 측정): 끈 쪽은 writer의
checkpoint가 stack마다 약 1,000–1,240번, p50 12–14 ms, 합 13.5–14.7초였다. 켠 쪽은 writer의 마무리가 약 460–480번, p50 5.5 ms,
합 약 2.5초, 상한 대기가 143–237번, p50 약 7.5 ms, 합 1.2–1.8초였다. checkpoint thread의 DB fsync는 p50 10–11 ms였고, 그 고정
비용 때문에 pass가 64 frame 이하로 줄지 않아 요청마다 4번을 다 돌았다. 그래서 로컬에서는 writer가 2,048 명령 상한에 자주 닿고
WAL 최대가 상한 근처다. 로컬에서 calls/s가 오른 것은 writer thread가 checkpoint에 쓰던 시간이 줄었기 때문으로 본다(추정). 로컬
NVMe는 쓰기 횟수 한도가 없으므로 이 수치는 AWS gp3의 효과를 보여 주지 않는다. checkpoint thread의 page 쓰기와 fsync가 commit의
fsync와 같은 3,000 IOPS를 나눠 쓰는 효과는 로컬에서 재지 못한다.

DB fsync는 SQLite VFS로 한다(`sync_database`). 처음에는 `std::fs::File::sync_data`였는데, macOS에서 그것은 `F_FULLFSYNC`라 SQLite의
fsync보다 훨씬 느렸다. 그 build로 잰 첫 교대 run(쪽마다 3번)에서는 변경의 동시성 32 p99가 나빴다(19.4 → 26.2 ms, 측정). 그 run은
버렸다. VFS로 하면 SQLite 자신의 checkpoint와 같은 호출이 되고, 시험 VFS가 그 fsync를 세고 실패시킬 수 있다.

AWS에서 확인할 것: 노드 A에서 위 `perf/proxy-group-tx` 절과 같은 harness로 기준 `40bca8d`와
변경을 새 stack 단위로 교대한다. 동시성 32는 쪽마다 7 run(회귀를 본 측정과 같은 수), 동시성 64는 쪽마다 3 run 이상, open loop
100 calls/s는 쪽마다 1 run. 볼 값: client p50/p99, calls/s, 오류와 upstream 수, WAL 최대, `memory.peak`, 디스크 w/s·wkB/s·w_await.
임시 계측 build로 따로: writer 마무리 시간, 상한 대기 횟수와 시간, pass 시간과 복사한 frame 수, 요청당 pass 수, checkpoint thread의
DB fsync 시간, start commit 시간. 예측(추정): 동시성 32 p99가 #518 전 범위(160–197 ms) 쪽으로 돌아오고, calls/s는 #518 변경 수준
(c32 약 1,197, c64 약 1,216)에서 run 사이 차이 이상 떨어지지 않는다. 반증 조건: pass가 gp3에서도 수렴하지 않거나(요청마다 4번, 마지막
pass가 64 frame 초과) 상한 대기가 잦으면, checkpoint thread의 쓰기가 commit과 IOPS를 다투는 것이 지배적이다. 그때는 pass 수와 상한을
바꿔 다시 잰다.

AWS 측정(2026-11-08, 512 명령 주기, 판정: 그대로는 확인 안 됨): 위 환경, t4g.small, gp3. 디스크 w/s p50이 양쪽 모두 3,030–3,060이라
쓰기 3,000 IOPS가 한계다. run마다 새 stack, warm-up 10초 + 30초, 기준 `40bca8d`와 변경을 교대했다. 모든 run에서 오류 0, upstream 수
불일치 0. 중앙값(범위):

| 항목 | 기준 | 변경 |
|---|---|---|
| 동시성 32 calls/s (쪽마다 7 run) | 1,195 (1,176–1,209) | 1,063 (1,051–1,069) |
| 동시성 32 p50 / p99 (ms) | 13.0 / 260 (242–271) | 22.1 / 142 (128–159) |
| 동시성 64 calls/s (쪽마다 3 run) | 1,218 (1,215–1,224) | 1,184 (1,174–1,188) |
| 동시성 64 p50 / p99 (ms) | 25.9 / 255 (213–273) | 48.7 / 226 (222–265) |
| WAL 최대 (MiB), 동시성 32 / 64 | 5.4 / 4.7 | 12.8 / 15.5 |
| open loop 100 calls/s p50 / p99 (ms, 쪽마다 1 run) | 3.6 / 12.3 | 3.6 / 14.3 |

동시성 32에서 calls/s, p50, p99 모두 범위가 겹치지 않는다(순위합 p=0.0006). 꼬리는 고쳐졌지만 calls/s가 11% 줄었다. 동시성 64의
3% 감소와 p99는 run 수가 적어 차이를 말할 수 없다(p=0.10, p=1.0). 호출당 디스크 쓰기가 2.54에서 2.87로 늘었고, 쓰기 한계에서는
calls/s가 w/s ÷ 호출당 쓰기로 정해진다(측정에서 계산). 임시 계측 build(동시성 32, 쪽마다 2–3 run, 정상 build와 calls/s 차이 1% 안)는
요청마다 pass 4번을 다 돌았고 pass 하나가 복사한 frame은 중앙값 약 335(330–339)였다(pass별 마지막 값은 재지 않음). 위의 반증 조건대로 일찍 끝난 요청이 없었다.

계측 build로 바꿔 본 값(동시성 32, 같은 binary에 환경 변수, 측정): pass 1번 1,100 calls/s, p99 177 ms(2 run). pass 2번 1,058, p99 122 ms
(2 run). 상한 1,024 명령 1,051, p99 224 ms(1 run). 주기 1,024 명령 1,179 (1,176–1,188), p99 84 ms (83–87)(4 run), 상한 대기는 run마다
1–2번. 같은 주기 1,024를 동시성 64에서 재면 1,270 calls/s (1,254–1,285), p99 227 ms (220–234)(2 run), WAL 약 16 MiB, 상한 대기 30초에
31–34번, 합 4.9–5.2초. 같은 주기 1,024를 checkpoint thread 없이 writer 혼자 하면 동시성 32에서 1,445 calls/s, p99 227 ms, 동시성 64에서
1,520 calls/s, p99 306 ms였다(각 2 run). 이 결과로 주기를 1,024 명령으로 옮겼다. 상한 2,048은 그대로 두었다(이유는
[decisions.md](decisions.md) spool 절).

AWS 재측정(2026-11-08, 주기 1,024 명령, 정상 build): 위 환경, t4g.small, gp3. 기준 `40bca8d`와 변경을 새 stack 단위로 교대했다. warm-up
10초 + 30초. 동시성 32는 쪽마다 7 run, 동시성 64는 쪽마다 3 run, open loop 100 calls/s는 쪽마다 1 run이다. 정상 build 22 run 모두 오류 0,
upstream 수 일치. 중앙값(범위):

| 항목 | 기준 | 변경 |
|---|---|---|
| 동시성 32 calls/s (7 run) | 1,193 (1,183–1,204) | 1,163 (1,157–1,172) |
| 동시성 32 p50 / p99 (ms) | 12.8 / 273 (261–279) | 19.4 / 86 (85–91) |
| 동시성 32 호출당 쓰기 | 2.55 | 2.62 |
| 동시성 64 calls/s (3 run) | 1,217 (1,215–1,221) | 1,276 (1,264–1,289) |
| 동시성 64 p99 (ms) | 264 (249–273) | 235 (231–257) |
| 동시성 64 호출당 쓰기 | 2.49 | 2.38 |
| open loop 100 calls/s p99 (ms, 1 run) | 12.39 | 12.42 |
| WAL 최대 (MiB), 동시성 32 / 64 | 5.1 / 4.9 | 16.9 / 15.9 |
| WAL 최대 (MiB), open loop | 15.6 | 31.0 |
| `memory.peak` (MiB), open loop / 동시성 64 (512 MiB scope) | 38 / 107 | 54 / 121 |

동시성 32에서 calls/s, p50, p99 모두 순위합 p=0.0006이다. 동시성 64의 calls/s와 p99는 p=0.1과 0.2라 run 3개로는 차이를 말할 수 없다.
한계는 디스크 쓰기다. 닫힌 loop run마다 w/s p50이 약 3,030–3,055였다(gp3 3,000 IOPS). 동시성 32의 calls/s 감소는 호출당 쓰기가 3%
늘어난 것과 맞는다(측정).

계측 build로 동시성 64를 따로 재면(2 run) 상한 대기가 30초에 32번(30–34), 한 번에 p50 150 ms, 합 약 4.7초였다. 요청마다 pass를 4번
다 돌았고 pass 하나가 복사한 frame은 중앙값 약 728이었다(pass별 마지막 값은 재지 않음). writer의 checkpoint 시간은 30초에 0.75초였다. 상한 대기가 동시성 64의 꼬리를 정한다는
것은 추정이고, 직접 재지 않았다.

판정: 미리 정한 기준 "동시성 32 calls/s가 기준보다 run 사이 차이를 넘어 떨어지지 않는다"는 **충족하지 못했다**. 기준에서 30 calls/s
(2.5%) 떨어졌고 기준 범위의 폭은 21이었다. 나머지 기준은 모두 충족했다. 그래도 받아들인다. 이 변경은 #518이 만든 동시성 32의 꼬리
회귀를 고치려는 것이고 p99가 273 ms에서 86 ms로 내려갔다. 동시성 64는 calls/s와 p99의 중앙값이 모두 나아졌지만 3 run이라 유의하지 않다. 동시성 32의 calls/s 손실은 호출당 쓰기
증가로 설명된다. 기준을 다시 쓰지 않는다.

## 2026-11-08 chain 끝 경계 시험과 sweep checkpoint 보고 (`test/proxy-retention-followups`, #279)

위 두 절(chain 끝내기, 내용 삭제)의 독립 리뷰 후속이다.

- 시험 셋(`proxy_inventory.rs`). 다른 chain의 `pending_previous` snapshot은 더 늦어도 chain을 끝내지 않는다. 한 proxy의 chain이
  끝나도 같은 scope key와 key를 가진 다른 proxy의 chain은 남는다. 두 chain의 `observed_at`이 같으면 `inventory_id`가 정하고 한
  chain만 끝난다(key 배치 두 가지, 도착 순서 두 가지). `n.state <> 'pending_previous'`를 빼거나, 끝 판정의 scope 비교에서
  `proxy_id`를 빼거나, 순서를 `observed_at`만으로(`<`, `<=` 둘 다) 비교하면 해당 시험이 실패함을 확인했다.
- metadata sweep과 ledger sweep의 `wal_checkpoint(TRUNCATE)`가 busy 열을 읽고, busy이거나 오류면 error 수준으로 남긴다(ref와
  내용은 남기지 않음). 삭제는 그대로 commit된다. 내용 삭제의 checkpoint와 같은 방식이다.

## 2026-11-08 metadata entry의 내용 삭제 (`feat/proxy-content-delete`, #279)

privacy 요청으로 entry 하나의 내용을 지우고 stub은 남긴다(registry.md R1, README N9 retention 행).

- 관리 route `POST /v1/proxies/{id}/metadata/{metadata_ref}/delete-content`, scope `identity`, CLI `lodeline-server proxy delete-content`.
  감사 action은 `proxy.metadata_content_delete`이고 record에 ref를 남긴다. definition은 남기지 않는다.
- metadata schema v3: `content_state TEXT NOT NULL DEFAULT 'present'`(`present`·`deleted`만). v1·v2 파일은 열 때 옮긴다.
- 삭제는 `content_state='deleted'`, 빈 `definition`, 그 proxy의 usage 재계산, commit 뒤 `wal_checkpoint(TRUNCATE)`다.
  `secure_delete`는 이미 켜져 있다(`open_hardened`). `observed_at`은 `NOT NULL`이고 proxy 시계 값이라 그대로 둔다.
- 같은 불변 필드의 재업로드는 `duplicate`이고 definition을 되살리지 않는다. 그 ref의 event는 계속 200이고, sweep은 stub도 지운다.
- 서버에는 definition을 읽는 경로가 없다(read view R6 미구현). 오류 코드 `metadata_ref_unknown`(404)을 더했다.
- 시험: 관리 route e2e(200, 감사, 멱등, 403, 404 두 종류, 422), 재업로드·event·sweep, v2 → v3 이전,
  DB 파일과 WAL 원본 bytes에 지운 definition의 marker가 없음(작은 entry와 overflow page entry). checkpoint를 빼거나 usage
  재계산을 빼면 시험이 실패함을 확인했다.

## 2026-11-08 key·canon 변경 뒤 inventory chain 끝내기 (`feat/proxy-chain-end`, #279)

문제: L1은 chain의 최신 snapshot과 첫 baseline을 "for the life of the chain" 보존한다. 그런데 chain을 끝내는 규칙이 없었다. key
rotation이나 canon 변경 뒤에도 옛 chain의 두 snapshot, 그 `inv_members`, 첫 snapshot의 `inv_links`가 계속 남았다. 이 행의 ref는 metadata
pass(아래 절)의 live 집합에 들어가므로 그 entry도 지워지지 않았다. key를 바꿀 때마다 저장량이 늘어 결국 503 `storage_limit`에 닿는다.

규칙(L1 "End of a chain"): chain C의 scope key에 다른 chain의 snapshot n이 있고, n이 `pending_previous`가 아니고,
`(observed_at, inventory_id)` 순서로 C의 모든 snapshot보다 뒤면 C는 끝났다. n의 `received_at`이 E보다 오래되면(기존 sweep과 같은 cutoff)
C의 snapshot 전부를 member, link와 함께 지운다. 최신 snapshot과 첫 baseline도 포함한다. C에 n보다 뒤인 snapshot이 있으면 끝나지 않았다.
저장된 행과 `received_at`만으로 정해지므로 도착 순서와 무관하다(`ledger_inventory.rs` 모듈 문서의 order independence).

수정(`ledger_inventory.rs` `sweep_proxy`): schema 변경 없음. `doomed`에 조건 하나를 더했다. `ended`는 `MATERIALIZED` CTE다. chain마다
최신 snapshot l(같은 chain에 더 뒤인 행이 없음, `chain_pred`와 `earlier_pred`)을 찾는다. 같은 scope key에 l보다 뒤이고, 대기 중이 아니고,
cutoff 전에 받은 snapshot이 있으면 그 chain을 담는다. snapshot d는 자기 chain이 `ended`에 있으면 지운다. `scope_pred`를 `chain_pred`에서
떼어 냈다. l보다 뒤인 행은 정의상 C의 행이 아니므로 "다른 chain" 조건은 따로 두지 않는다.

형태를 고른 근거(측정, 로컬 macOS, sqlite3 CLI 3.51, 각 한 번 실행, 크기 비교용): snapshot d마다 "d 뒤의 n이 있고 n 뒤에 같은 chain 행이
없음"을 보는 첫 안은 끝나지 않은 chain 20,000행에서 20.6초였다. d마다 같은 chain의 뒤 행을 훑기 때문이다(이차). d마다 chain의 최신 행을
찾는 correlated 형태는 그 경우 0.04초였지만, rotation 직후(옛 chain 20,000행, 아직 E가 지나지 않은 새 chain 20,000행)에는 27.4초였다.
옛 chain의 d마다 새 chain을 훑는다. CTE 형태는 두 경우 모두 0.02에서 0.04초였다. sweep은 ledger 쓰기 transaction 안에서 돌므로 이차 형태는
쓰지 않았다.

EXPLAIN QUERY PLAN(bundled SQLite 3.45.0, `DELETE FROM inv_snapshots` 문): d는 `inv_snapshots_proxy (proxy_id=?)`. 기존 조건의 f는
`inv_snapshots_chain`(chain key 전체와 `observed_at_s<?`). `ended`는 `MATERIALIZE`로 문마다 한 번 계산한다. 그 안의 l은
`inv_snapshots_chain (proxy_id=?)`, m은 `inv_snapshots_chain`(chain key 전체와 `observed_at_s>?`), n은 `inv_snapshots_scope`(scope key와
`observed_at_s>?`). d와 `ended`의 대조는 automatic covering index다. 처음에는 새 조건이 `d.proxy_id = ?1` 밖에 있어 d가 `SCAN`(모든
proxy의 snapshot)이었다. 조건 전체를 `d.proxy_id = ?1 AND (...)`로 묶어 고쳤다.

결과: 정상 상태에서 남는 것은 현재 chain, 새 chain 첫 snapshot의 link(`inv_links.from`, 한 번의 rotation 몫, 새 chain이 사는 동안), E 안에
끝난 chain이다. 저장량은 rotation 한 번 몫으로 묶이고 proxy 수명 동안 쌓이지 않는다. 끝난 chain의 report가 행이 지워지고 report id 기억
(max(E, T))도 지난 뒤 다시 오면, conflict가 아니라 새 행으로 받고 다음 sweep에서 다시 지운다.

기존 시험 변경: `a_rotation_link_keeps_its_entry_after_the_snapshot_is_gone`은 key 1이 key-2 snapshot 뒤에 다시 보고했다. 새 규칙에서는
key-2 chain이 끝나 그 link가 사라진다. rotation snapshot의 `observed_at`을 3에서 5로 옮겨 key 2를 현재 chain으로 두고, 끝난 key-1 chain에만
있던 ref 5가 지워짐을 확인한다.

시험(`tests/proxy_inventory.rs`): 선언한 rotation(`rebaseline`)으로 새 key가 되면 n 수신 + E에는 옛 chain이 남고 + E + 1에 전부 지워지며
새 chain과 첫 snapshot의 link는 남음, 선언 없는 key 변경(`initial_baseline`)도 같음, 다른 key 뒤에 다시 보고한 chain은 끝나지 않음(끼어든
chain이 끝남), 다른 scope key(다른 `credential_scope_id`)의 뒤 snapshot은 chain을 끝내지 않음, 세 report의 여섯 도착 순서 모두 같은 결과,
metadata pass까지 이어서 끝난 chain에만 있고 link가 없는 entry는 chain이 지워지고 G가 지난 뒤 지워지고 그 전에는 남음. 새 시험 다섯 개와
바꾼 시험 하나는 `sweep_proxy` 변경 없이 실패한다. 다른 scope key 시험은 변경 없이도 통과하는 회귀 방지 시험이다.

범위 밖: 보고를 멈춘 scope key(upstream 제거)는 이 규칙으로 끝나지 않는다. 그 최신 snapshot과 첫 baseline은 남고 scope key 수로 묶인다.
privacy 요청의 내용 삭제(`content_state`), `stale_after`도 이번 범위가 아니다.

## 2026-11-08 서버 metadata store 보존 기간 (`feat/proxy-metadata-sweep`, #279)

문제: 서버의 `proxy-metadata.sqlite`는 entry를 지우지 않았다(`metadata.rs` 모듈 문서 "There is no sweep"). 상한(proxy별 entry 수, 전체
bytes)에 닿으면 새 entry가 503 `storage_limit`이 된다. 사용자가 고른 안은 B다. ledger sweep 뒤에 같은 E로 metadata pass를 돌린다.

수정(`metadata.rs`, `ledger.rs`, `mod.rs`, `ingest.rs`, `inventory.rs`, `store.rs`): metadata schema v1 → v2. `entries.last_upload_at`을
더하고 v1 행은 `registered_at`으로 채운다. 새 파일과 migration이 같은 DDL을 쓴다. byte가 같은 중복 upload도 `last_upload_at`을 갱신한다.
`spawn_ledger_sweep`은 `ledger_sweep` 다음에 `metadata_sweep`을 부른다. pass는 보존 중인 행이 이름 붙인 `(proxy_id, metadata_ref)`
집합(`LiveRefs`)을 만들고, 그 집합에 없고 마지막 upload가 G = R + M보다 오래된 entry를 지운다. R은 proxy의 저장된 config 값(없으면 기본
30일), M은 `ack_loss_margin`이다. `now - last_upload_at <= G`이면 남는다(ledger sweep과 같은 경계). 지운 뒤 `usage`를 entries에서 다시
계산하고 `wal_checkpoint(TRUNCATE)`로 끝낸다. `secure_delete`는 원래 켜져 있었다(`open_hardened`).

참조 출처(코드에서 확인): start event의 `payload.tool.metadata_ref`(events 행 전체, `json_extract`), `inv_members`, `inv_links.from`,
`inv_drift`의 ref와 previous ref, store가 가진 proxy 보고 `registry_conflict` gap. projection의 `tool_ref`는 쓰지 않는다. 한 invocation에
서로 다른 start가 있으면 projection은 하나만 보이지만 events는 둘 다 가진다. 필요 없는 출처: tombstone(byte가 같은 재전송은 registry 확인
전에 tombstone과 맞는다, `ledger.rs` `existing_equal`, `ingest.rs` 그 다음의 lookup), `inv_links.to`와 `inv_snapshots.pending`(자기
snapshot 또는 이전 snapshot의 member이고, 이전 snapshot은 도착할 때 registry를 다시 확인한다), marker와 inventory gap `details`(ref 없음).

동시성: `MetadataStore`의 `RwLock` 하나. event ingest와 inventory ingest는 metadata lookup 앞에서 shared로 잡고 ledger 저장이 끝날 때까지
쥔다. pass는 exclusive로 잡고 live 집합을 읽는 것부터 delete commit까지 쥔다. 그래서 ingest가 확인한 ref가 그 행이 들어가기 전에 지워지지
않는다. 이 lock을 쥔 채로 다른 lock(ledger writer, metadata 연결, store)을 잡는 쪽만 있고 그 반대는 없다. upload(`register`)는 metadata
연결 mutex만 쓰고, pass의 후보 선택과 delete는 같은 transaction이라 중복 upload 갱신과 엇갈리지 않는다.

proxy 쪽: 바꾸지 않았다. event 424는 이미 이름 붙은 ref를 `mark_unacked`로 다시 올린다(위 "event 424 뒤 entry 재업로드", #514).
proxy는 snapshot이나 spool 행이 이름 붙인 entry를 지우지 않으므로 재업로드할 entry가 남아 있다(`registry_store.rs` `EntryRetention`).

시험(`tests/proxy_inventory.rs`, `tests/proxy_ingest_e2e.rs`): G 경계(정확히 G는 남고 G+1에 지움), 참조 entry는 event가 E로 지워질 때까지
남음, 중복 upload가 시계를 다시 시작함, 한 invocation의 두 start, snapshot이 지워진 뒤 drift 기록만 남은 ref(removed와 changed의 previous),
rotation link의 `from`만 남은 ref, store의 `registry_conflict` gap, pass 도중 들어온 event·inventory는 기다렸다가 424, 확인을 마친
ingest가 쥔 동안 pass는 live 집합을 읽지 않음, v1 파일 migration(전부 유지, `registered_at`으로 채움, 삭제 뒤 usage 재계산), mTLS e2e(지운
entry가 quota를 풀고, 그 ref의 start는 424, 재업로드 200 `registered`, 그 뒤 start 200). 기다림 확인 두 시험은 300 ms 안에 진행하지 않음을
본다(sleep 없음). mutation 13개(각 lock 생략, 중복 갱신 생략, 출처 하나씩 제거, `>`를 `>=`로, usage 재계산 생략, backfill 생략)가 모두
적어도 한 시험에서 실패했다.

측정(로컬 macOS, release, 측정): start event 200,000행에서 live 집합 계산이 약 175 ms. 기본 상한 500만 행이면 시간당 한 번 수 초 동안
ingest가 기다린다(추정, 선형 외삽).

남은 일(범위 밖): read view(R6). `stale_after` 90초 상수는 #538에서 설정값이 됐다. 이 pass를 넣을 때는 key rotation 뒤 옛 chain이 끝나지 않아
그 member entry가 남았다. 이는 위 "key·canon 변경 뒤 inventory chain 끝내기" 절에서 처리했다. privacy 요청의 내용 삭제는 위
"metadata entry의 내용 삭제" 절에서 처리했다.

## 2026-11-08 spool 묶음을 transaction 하나로 (`perf/proxy-group-tx`)

문제: group commit(아래 `perf/proxy-group-commit` 절) 뒤에도 묶음의 기록은 하나씩 commit했다. 같은 page(B-tree 오른쪽 끝 leaf, `seq`)가
기록마다 WAL에 다시 쓰였고, 호출당 proxy 쓰기는 group commit 전과 같았다(78.8 KB 대 76.8 KB). AWS 동시성 64에서 checkpoint가 writer 시간의
39.5%였다(아래 절의 측정).

수정(`spool.rs` `Writer::append_group`, `commit_group`, `append_record`): 묶음 하나가 IMMEDIATE transaction 하나다. 기록마다 savepoint를 열고,
거절(`Duplicate`, `TooLarge`, `Full`, `WrongIdentity`, 문장 오류)이면 그 savepoint만 되돌린다. 묶음에 start가 있으면 FULL로, 없으면 NORMAL로
commit한다. safety level은 transaction 안에서 바꿀 수 없으므로 묶음을 열기 전에 정한다. 혼자 온 append도 같은 길이다. 묶음 안의 admission은 앞
기록의 bytes를 더해 판단하고, acked 행 purge도 그 기록의 savepoint 안에서 돈다. counters와 `durable_seq`는 commit이 성공한 뒤에만 바뀐다.
fsync가 아닌 이유로 commit이 실패하면 writer는 계속 돌기 때문이다. 문장 오류로 SQLite가 transaction 전체를 되돌리면 남은 기록은 `Storage`이고
앞의 Ok도 `Storage`가 된다. commit 앞에서 `SYNC_FAILED`를 보고, 켜져 있으면 commit하지 않는다. 값 없는 FULL commit `sync_wal`은 지웠다.

계약 변경(사용자 승인, 2026-11-08): commit이 실패하면 같은 묶음의 completion과 cancel도 `Storage`다. 전에는 자기 NORMAL commit의 결과(Ok)를
받았다. sink는 completion 실패를 lost로 센다(`invocation_sink.rs` `note_lost`). fsync가 실패한 commit의 frame을 재시작 복구가 commit으로 읽으면
completion 행과 gap이 함께 남는다. 과다 기록 방향이며 전달된 호출을 잃지 않는다(추정, 재시작 뒤 서버 쪽 중복 처리는 확인하지 않음).
결정은 [decisions.md](decisions.md) "spool 기록별 내구성"의 group commit 항목.

WAL 쓰기(로컬 macOS, 시험 `a_group_writes_each_page_once`, 측정): start 32개 묶음 하나가 WAL frame 11개를 더했다. 같은 32개를 하나씩
append하면 170개였다. 시험 event는 `event_id`가 순차이고 boot stamp가 없다. 실제 UUID `event_id`는 색인 leaf가 흩어지므로 차이는 이보다
작을 것이다(추정). 지연과 처리량에 대한 효과는 재지 않았다. 로컬 macOS loadgen은 꼬리를 재현하지 못하므로 판정은 AWS 교대 측정으로 한다.

시험(`spool.rs`): `a_group_writes_each_page_once`(위 수치, 상한 32 frame), `a_refused_record_does_not_undo_its_group`(묶음 가운데에 중복,
`TooLarge`, 행을 쓴 뒤 실패하는 기록. 실패는 시험 trigger의 `RAISE(ABORT)`. 나머지는 Ok이고 sequence가 빈틈 없이 이어지며 전원 손실 사본에
남는다), `a_record_that_ends_the_transaction_refuses_its_group`(`RAISE(ROLLBACK)`, 묶음 전체가 `Storage`, counters는 그대로, writer는
계속 돈다), `a_full_spool_purges_acked_rows_inside_a_group`(묶음 안 purge와 admission, 재시작 뒤 counters 일치).
`a_failed_group_fsync_refuses_every_start`는 completion 기대를 `Err(Storage)`로 바꾸고 counters가 그대로인지 더 본다. 나머지 spool 시험은
그대로 통과한다.

mutation(한 번에 하나씩 되돌림): savepoint 제거(1개 실패), start가 있는 묶음을 NORMAL로 commit(8), counters를 commit 전에 더함(2),
기록마다 commit(4). 살아남은 것 하나: commit 앞 `SYNC_FAILED` 확인 제거. 묶음 안에서 commit 전에 fsync가 일어나는 길은 page cache spill뿐인데,
event schema가 id 길이를 제한해 시험 event로는 묶음이 cache(기본 약 2 MB)를 넘지 못했다. 실패한 fsync 뒤의 fsync를 믿지 않는다는
fail-stop 규칙을 지키려고 남겼다.

### AWS 전후 측정 (기준 `1f8f3f4`, 변경 `4737b7c`)

환경: t4g.small aarch64, AL2023. proxy는 CPU 1개와 512 MiB scope, state는 gp3, principal 16개 × route 8개, local collector는 같은 호스트다.
run마다 새 stack을 쓴다. closed loop 동시성 32와 64(warm-up 10초 + 30초)를 기준·변경·변경·기준·기준·변경 순으로 교대해 쪽마다 3 run, 새 stack open loop
100 calls/s 한 번씩(10 + 120초), collector를 tmpfs에 둔 동시성 64 대조 한 번씩 쟀다. 16 run 모두 오류 0이고 upstream 호출 수가 일치했다(측정).
t4g.small이라 [validation.md](validation.md)의 목표 환경(Rocky 9, 4 vCPU x86)이 아니다.

판정 기준은 run 전에 정했다. 동시성 64에서 p99 160 ms 이하이고 calls/s 1,183 이상이다. 두 값은 2026-11-07 측정의 기준 c64 p99와 변경 c64 처리량에서 가져온 이 실험의 기준이며 제품 합격 목표가 아니다. 반증 조건은 호출당 proxy 쓰기 bytes가 50% 넘게 줄지 않는 것이다.
결과는 처리량 충족, p99 미충족이다. 반증 조건은 걸리지 않아 bytes 예측은 맞았다.

동시성 64, 3 run 중앙값(범위, 측정):

| 항목 | 기준 | 변경 |
|---|---|---|
| calls/s | 1,176 (1,175–1,190) | 1,216 (1,214–1,219) |
| client p99 (ms) | 330 (324–335) | 237 (223–278) |
| checkpoint p50 / p99 (ms) | 77 / 333 | 103 / 279 |
| writer 시간 중 checkpoint | 0.389 | 0.509 |
| p99 초과 spool 대기 중 checkpoint와 겹친 비율 | 100% | 100% |
| 호출당 proxy write_bytes (KB) | 76.8 | 24.5 (-68%) |
| 호출당 디스크 쓰기 수 | 2.17 | 1.95 |
| 디스크 w/s p50 | 3,039 | 3,039 |
| 쓰기 하나의 크기 (KB) | 39.0 | 15.0 |
| wkB/s p90 | 128,533 | 44,930 |
| w_await p50 (ms) | 3.0 | 3.5 |
| WAL 최대 (MiB) | 19.1 | 4.8 |
| cgroup memory.peak (MiB) | 118 | 119 |

동시성 32(측정): client p99 175 (166–179) → 266 (262–270) ms로 변경이 나쁘다. calls/s는 1,129 → 1,197, checkpoint p50은 59 → 87 ms,
writer 시간 중 checkpoint는 0.30 → 0.48이다.

open loop 100 calls/s(1 run씩, 측정): client p99 13.7 → 11.8 ms. 호출당 proxy 쓰기 73.8 대 73.4 KB로 같다. 이 속도에서는 묶음이 기록 하나라
transaction 하나로 묶을 것이 없다.

collector를 tmpfs에 둔 동시성 64 대조(1 run씩, 측정): 기준 1,440 calls/s, p99 131 ms. 변경 1,472 calls/s, p99 140 ms. 디스크 w/s p50은
여전히 약 3,000이다(기준 3,093, 변경 3,016).

해석(추정):

- #518 뒤 디스크의 한계는 쓰기 바이트가 아니라 쓰기 횟수(ops)다(추정). w/s p50이 양쪽 모두 gp3 기준 3,000 IOPS 근처다. 기준 쪽은 wkB/s p90도 gp3 기준 처리량 125 MiB/s 근처라 바이트와 횟수가 함께 한도 가까이였고, 변경 쪽은 바이트만 한도에서 멀어졌다. #518은 쓰기 하나의 크기를 약 39 KB에서
  15 KB로 줄였을 뿐 횟수는 거의 그대로(호출당 2.17 → 1.95)다. 그래서 같은 w/s에서 calls/s가 3% 오르는 데 그쳤다.
- checkpoint가 복사하는 DB page 쓰기는 줄지 않는다. 설계가 처음부터 그렇게 예측했다(묶음의 WAL frame만 준다). checkpoint가 writer 시간의
  절반을 쓰는 구조는 그대로다.
- IOPS 한도 가설은 확정이 아니다. CloudWatch의 IOPS·Throughput ExceededCheck는 이번에도 데이터점이 없었다(측정). 한도는 w/s 값에서 추정했다.

설명하지 못한 것:

- 변경에서 checkpoint가 더 길어졌다(p50 77 → 103 ms). 이유를 확인하지 못했다.
- 동시성 32의 p99는 나빠지고 동시성 64의 p99는 좋아졌다. 이유를 확인하지 못했다.

재지 않은 것: checkpoint 한 번이 쓰는 서로 다른 page 수, 호출당 약 2회의 쓰기가 어떤 쓰기인지, checkpoint 쓰기가 임의 4 KiB 쓰기인지.

현재 계획(되돌릴 수 있음): 별도 checkpoint 설계(아래 "수정안과 계약 영향"의 1)는 지금 시작하지 않는다.

1. 측정이 가리키는 한계가 쓰기 횟수라면 checkpoint를 writer thread 밖으로 옮겨도 용량은 늘지 않는다. 별도 연결의 DB fsync가 쓰기 횟수를 더할 수
   있다(추정). PASSIVE checkpoint가 따라가지 못하면 WAL이 커진다. checkpoint를 끈 run이 2026-11-07에 state 약 2.1 GB와 memory.max 512 MiB에 닿았다(측정). 그 run은 512 명령 주기 checkpoint를 껐으므로 PASSIVE가 뒤처지는 경우와는 비유일 뿐이다.
2. closed loop 포화의 처리량과 꼬리는 보고 값이고 합격 목표가 아니다([validation.md](validation.md)의 후보 합격 목표). 합격 판단은 open loop
   100 calls/s로 한다. 이번 open loop 결과는 회귀가 없다(1 run씩).

#518은 유지한다. 동시성 64의 꼬리와 처리량이 좋아졌고 WAL이 약 4배 작다. 열린 항목은 동시성 32의 p99 악화와 길어진 checkpoint의 원인이다.
spool 성능을 더 바꾸기 전에 할 측정은 checkpoint 한 번의 서로 다른 page 수와 쓰기 횟수를 세는 것이다. 목표 환경(Rocky 9, 4 vCPU x86)이 생기면
같은 harness로 다시 잰다.

## 2026-11-07 로컬 status의 spool 상태 (`feat/proxy-status-spool`)

#512 리뷰 후속 A. 문제: fsync 실패로 writer가 멈춰도 호스트의 운영자는 그것을 볼 수 없었다. status report만 `spool.state: degraded`를
보냈고, 로컬 `status.json`과 `lodeline-proxy health`에는 spool 칸이 없었다(멈춘 writer 전체가 같았다).

수정: 새 원천을 만들지 않고 status report의 값을 그대로 쓴다. `status_report::SpoolView::of(snapshot, ingest_stopped)`가 report의
`spool.state`와 로컬 view를 함께 만든다(ingest가 멈추면 `ok`가 `degraded`가 되는 규칙도 한 곳). `SpoolSnapshot`은 `degraded_reason`을
가지며 `state`는 그 값에서 정해진다(reason이 있을 때만 `degraded`). reason 우선순위: `fsync_failed`(`Shared::sync_failed`, 첫 fsync 실패에
`set_degraded`가 켜고 끄지 않음, writer가 멈추기 전의 응답부터 보인다) > `writer_stopped`(`dead`) > `gap_reserve_exhausted` >
`storage_failed`(`degraded`, 다음 성공에 지워짐). `ingest_stopped`는 report 쪽 이유다. reason은 로컬에만 있고 wire `SpoolStatus`는 바뀌지
않는다. lifecycle의 `follow_spool_view`가 1초마다 snapshot을 읽어 바뀌었을 때만 `status.json`을 다시 쓴다(종료 신호에서 멈춘다).

`status.json` 예(fsync 실패 뒤): `"spool": {"state": "degraded", "reason": "fsync_failed"}`. 정상은 `{"state": "ok"}`. 칸은 선택이다.
이전 proxy의 파일과 시작 직후(첫 읽기 전)에는 없다. 이 build가 모르는 값(새 proxy의 reason)은 칸이 없는 것으로 읽어 파일의 나머지는 그대로
읽힌다(`absent_if_unreadable`). `health` 출력에는 `ingest_stopped` 다음 줄이 하나 는다: `spool: Ok`, `spool: Full`,
`spool: Degraded (FsyncFailed)`, 칸이 없으면 `spool: unknown`. 종료 코드는 그대로다. 계약이 상태별 종료 코드를 정하지 않으며, `health`는
"프로세스가 살아 있고 status를 읽을 수 있음"만 본다.

`status.json` 독자(확인): `lodeline-proxy`(`read_status`: 시작 시 이전 config state, `health`), e2e 시험(`read_status`), loadgen
`stack.sh`(`health`에서 `^forwarding: true`만 grep), [aws-smoke-test.md](aws-smoke-test.md)의 `health` 기대값. packaging·systemd·
`apps/manager`는 읽지 않는다.

시험: `lifecycle.rs` `a_failed_spool_fsync_is_shown_in_the_local_status`(실제 `run_tuned`, `health`가 먼저 `ok`, 시험 VFS
`fail_next_sync`로 WAL fsync를 실패시킨 뒤 `degraded`/`fsync_failed`), `a_status_file_with_an_absent_or_unknown_spool_section_reads`,
`status_report.rs` `spool_view_follows_the_ingest_stop`, `spool.rs`의 `assert_stopped`·`a_failed_fsync_reports_degraded_before_the_writer_stops`
(reason `fsync_failed`)·`dead_writer_is_reported_degraded`(`writer_stopped`), `tests/cli.rs` `run_lock_signal_and_health`(실행 중 binary의
`spool: Ok`)와 `health_prints_the_spool_state`(fsync_failed·full·칸 없음 파일). mutation(한 번에 하나씩, 각각 하나 이상 실패): snapshot의
`fsync_failed` 분기 제거(7), `set_degraded`의 `sync_failed` 기록 제거(7), `set_spool`이 쓰지 않음(1), 관대한 decode 제거(1), `SpoolView::of`의
ingest 규칙 제거(2), reason 버림(2), `health`의 reason 출력 제거(1).

후속 B(fail-stop 코드 추가)는 하지 않았다. bundled SQLite 3.45.0(`libsqlite3-sys` 0.28.0 `sqlite3/sqlite3.c`)에서 fsync 실패가 나오는
곳은 `unixSync`의 `SQLITE_IOERR_FSYNC`(41757), `unixDelete`의 dirSync `SQLITE_IOERR_DIR_FSYNC`(44517), `winSync`의 `SQLITE_IOERR_FSYNC`(49318)다.
`unixSync`의 디렉터리 fsync 실패는 무시된다(41770). 다른 코드로 나오는 경로는 `winSync`의 `FlushViewOfFile` 실패 `SQLITE_IOERR_MMAP`(49303)
하나인데, mmap 영역이 있을 때만이다. `SQLITE_DEFAULT_MMAP_SIZE`는 0(15052)이고 spool은 `mmap_size`를 설정하지 않는다. proxy-locking의
conch fsync(45572)는 결과를 버리고 이 build에서 쓰지 않는다. 그래서 지금 두 코드가 동기화 실패를 모두 덮는다. `SQLITE_IOERR`나
`SQLITE_IOERR_TRUNCATE`는 쓰기·자르기 실패로, 그 commit이 실패로 돌아오므로 이미 성공한 것으로 믿는 데이터가 없다.

## 2026-11-07 e2e 시험의 state_dir lock 재시도 (`test/proxy-e2e-lock-retry`)

문제: e2e 시험이 같은 시험 프로세스 안에서 같은 state_dir로 proxy를 다시 시작하면 가끔 `StateError::Locked`로 실패했다(CI macos-15에서
`inventory_e2e.rs`의 invocation 중복 제거 시험 1회). 같은 binary의 다른 시험이 openssl·cargo·proxy binary를 자식
프로세스로 띄운다. fork와 exec 사이에 자식이 lock fd 사본을 잠깐 가지므로, 부모가 푼 flock이 그동안 남는다. 운영 재시작은 새 프로세스이고
proxy는 자식을 띄우지 않으므로 제품 코드는 바꾸지 않았다.

수정(시험만): `tests/common/mod.rs`의 `retry_locked`가 `StateError::Locked`일 때만 20 ms마다, 최대 1초 다시 시도한다. 다른 오류는
바로 돌려준다. `inventory_e2e.rs`와 `spool_ingest_e2e.rs`의 `start_proxy`, 직접 `Lifecycle::start` 세 곳이 이것을 쓴다. 다른 e2e
binary는 시험마다 한 번만 시작한다. spool 실제 binary 시험은 in-process lifecycle을 놓은 뒤 `cargo build`를 거쳐 binary를 띄우므로
그 사이에 자식의 exec가 끝난다.

시험(`spool_ingest_e2e.rs`): `retry_locked_waits_only_for_a_held_state_dir_lock`은 100 ms 뒤 풀리는 lock을 기다려 열고, 계속 잡힌
lock에는 약 1초 뒤 `Locked`를, 다른 proxy_id에는 재시도 없이 `BoundToDifferentProxy`를 돌려줌을 확인한다.
`reopening_a_state_dir_while_children_spawn_succeeds_through_retry_locked`는 4개 thread가 `/usr/bin/true`를 계속 띄우는 동안 300번
다시 연다. 재시도를 끈 mutation에서는 300번 중 79, 86, 41번 실패했고, 재시도로는 0번이다.

## 2026-11-07 event 424 뒤 entry 재업로드 (`fix/proxy-event-424-reupload`)

문제: event batch의 424 `metadata_ref_pending`은 event만 보류했다. inventory 424는 이름 붙은 ref를 `mark_unacked`로 다시 올리지만,
event 경로에는 그 처리가 없었다. proxy가 acked로 아는 entry를 server가 갖고 있지 않으면, 그 ref를 쓰는 start는 R이 지날 때까지 보류됐다가
`spool_expired`로 잃는다. 계약은 [README "Not-yet-synced refs"](contracts/README.md)다: "The producer uploads the pending entries from local state
and retries with backoff".

도달 경로: server가 `proxy-metadata.sqlite` 없이 재시작하면 metadata store를 빈 파일로 새로 만든다. proxy registry(`proxies.json`)와
ledger는 남아 proxy는 그대로 인증된다. 파일 손실, 오래된 백업 복원, `metadata_path` 변경이 이 상태를 만든다.

재현(`c0af6e5`, 이 수정보다 먼저 커밋): `inventory_e2e.rs` `an_event_424_uploads_an_entry_the_server_lost`. 실제 `run_tuned`, 실제 server,
가짜 MCP upstream으로 tool 1개를 baseline까지 올린 뒤, server를 멈추고 metadata 파일을 지우고 같은 port로 다시 띄운다. tool call의 start는
수정 전 30초 동안 `unsent_events=1`, server metadata 0건, status `sync_stalled: true`로 남아 `timed out waiting for: the entry is uploaded again
and the start accepted`로 실패했다.

수정(`ingest_client.rs`, `registry_client.rs`): `IngestOutcome::Pending`이 `pending_metadata_refs`를 함께 가진다. ref는 보낸 event가 쓰는
ref만 남기고 중복을 없앤다(event id를 보낸 batch로 거르는 것과 같다). ingest client는 424마다 `EventSource::metadata_pending_async(refs)`를
부른다(기본은 동기 `metadata_pending`, 그 기본은 아무것도 안 함). `CheckedSource`가 이를 `spawn_blocking` 안의 `RegistryStore::mark_unacked`로
받아(`next_events_async`처럼 SQLite를 async worker 밖에서), 다음 registry sync가 entry를 다시 올린다. inventory 424와 같은 함수다. `mark_unacked`는 이 proxy의 acked entry만 pending으로 돌린다. proxy가 모르는
ref, pending·poisoned·quarantined entry는 바뀌지 않는다. 재업로드는 event 424 한 번에 최대 한 번이고, event 재시도는 기존 보류 backoff(최대
`max_backoff`)를 따르므로 반복이 늘어나지 않는다. server는 같은 entry의 재업로드를 200으로 받는다. 수정 뒤 같은 시험은 1.05초에 통과한다.
mutation(`metadata_pending_async` 호출 제거)으로 같은 시험이 다시 실패함을 확인했다.

## 2026-11-07 spool fsync 실패 뒤 fail-stop (`fix/spool-fsync-failure`)

문제: WAL이나 DB fsync가 실패한 뒤에도 spool writer가 계속 돌았다. `degraded`는 다음 append 성공에서 지워졌고, 다음 fsync 성공을 그대로 믿었다.
Linux는 writeback 오류를 한 번만 보고하고 page를 clean으로 표시할 수 있다([PostgreSQL wiki "Fsync Errors"](https://wiki.postgresql.org/wiki/Fsync_Errors)).
그래서 뒤의 fsync 성공은 실패한 page가 디스크에 있다는 뜻이 아니다. 전원 손실 뒤에는 Ok를 받은(전달된) start가 사라지고, 이미 넘긴 sequence가
재시작 뒤 다시 배정될 수 있다. 실패 뒤의 checkpoint는 WAL의 빈 구간 앞뒤를 섞어 DB를 깨뜨릴 수도 있다.

재현(`a0528b0`, 이 수정보다 먼저 커밋): `spool.rs` `no_later_fsync_is_trusted_after_a_failed_one`. 시험 VFS `fail_syncs`로 묶음의 공유 fsync를
실패시키고, `power_loss_after_lost_writeback`이 Linux식 손실(실패한 fsync의 page는 디스크에 없고, 다음 fsync는 성공)을 전원 손실 사본으로 만든다.
수정 전 `start 00000000-0000-4000-8000-000000000006 heard Ok and was lost`로 실패했다(SQLite 3.45.0 bundled).

수정(`spool.rs`, 결정은 [decisions.md](decisions.md) "spool fsync 실패 뒤 fail-stop"): fsync 실패(`SQLITE_IOERR_FSYNC`, `SQLITE_IOERR_DIR_FSYNC`)를 보면
writer thread의 표시(`SYNC_FAILED`)를 켜고 끄지 않는다. writer의 SQLite 오류는 모두 `note_sync_failure`를 거친다(`code_name`, `append_storage`,
`sync_wal`, `checkpoint`). writer는 다음 명령을 받기 전에 그 표시를 보고 `run`에서 나온다. 기존 멈춘 writer와 같은 경로라 `dead`가 켜지고, 남은 명령과
뒤의 호출은 `Unavailable`, `next_events`는 빈 목록, status의 `spool.state`는 재시작까지 `degraded`다(`dead_writer_is_reported_degraded`와 같음).
표시가 켜진 뒤에는 `set_degraded`가 `degraded`를 지우지 않는다. 묶음의 응답은 writer가 멈추기 전에 나가고, 같은 묶음의 뒤 NORMAL commit 성공이
그 사이 `degraded`를 지울 수 있었기 때문이다. 자기 checkpoint가 실패한 `next_events` 호출은 `durable_seq` 이하 행, 곧 앞서 성공한 fsync가 덮은
행만 넘긴다.

| fsync 경로 | 실패 뒤 |
|---|---|
| append 묶음 transaction의 commit(혼자 온 append 포함. start가 있으면 FULL. NORMAL이어도 checkpoint로 WAL이 처음부터 다시 시작되면 새 WAL header를 fsync) | 묶음의 기록은 모두 `Storage`(2026-11-08부터 completion·cancel 포함, `perf/proxy-group-tx`). writer가 멈춘다 |
| checkpoint(maintenance, 수집 poll, 1,024 명령마다)의 WAL·DB fsync | `durable_seq`가 오르지 않는다. 뒤의 checkpoint는 실행하지 않는다. writer가 멈춘다 |
| maintenance·quarantine·gap·hand-off·registry conflict의 FULL commit | 그 명령은 오류. writer가 멈춘다 |
| 닫을 때 SQLite의 checkpoint | `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE`로 끈다. 재시작이 WAL을 복구한다 |

운영자가 보는 것: relay는 새 호출에 503 `audit_unavailable`, 서버로 가는 status report는 `spool.state: degraded`, 로그에는 writer가 멈출 때
`spool fsync failed` error 한 줄. 로컬 `status.json`과 `lodeline-proxy health`에는 spool 상태 칸이 없다(기존 멈춘 writer와 같음, `feat/proxy-status-spool`에서 더함). 종료는 그대로 끝난다
(`spool.close()`는 이미 끝난 thread를 join한다). 재시작은 WAL을 복구하고, 실패한 묶음의 행은 start만 있는 기록으로 남는다(전달 없음, 과다 기록 방향).

시험(`spool.rs`, `sync_vfs.rs`에 한 번만 실패하는 `fail_next_sync`를 더함): `a_failed_group_fsync_refuses_every_start`(뒤 호출 거절·전달 없음·
degraded·close 뒤 재시작에서 행 1부터 6까지), `a_failed_start_fsync_stops_the_writer`(실패 뒤 1,024 명령째 checkpoint도, close checkpoint도 DB를 fsync하지
않음, 재시작이 WAL을 복구), `a_failed_checkpoint_fsync_stops_the_writer`, `a_failed_maintenance_fsync_stops_the_writer`(gap 기록 commit),
`a_failed_wal_header_fsync_refuses_the_group`, `a_failed_fsync_reports_degraded_before_the_writer_stops`(묶음 응답 뒤, writer가 멈추기 전의
snapshot이 `degraded`, 시험 전용 `Cmd::Hold`로 멈춤 직전에 세움). 공통 확인은 `assert_stopped`(뒤 start는 `Unavailable`, `next_events` 없음, ACK는 아무것도 하지 않음,
`degraded`, `close` 반환). 재현 시험은 이제 통과한다.

mutation(한 번에 하나씩 되돌림, 각각 위 시험 중 하나 이상이 실패): 명령 전 멈춤 확인 제거(6개 실패), checkpoint 생략 제거(1), close checkpoint 끄기
제거(2), `sync_wal` 앞 확인 제거(header 시험), `checkpoint`·`sync_wal`·`append_storage`·`code_name`의 `note_sync_failure` 각각 제거(1, 2, 2, 1), `set_degraded`의 표시 확인 제거
(`a_failed_fsync_reports_degraded_before_the_writer_stops`가 `left: Ok`로 실패).

남는 한계: 재시작의 WAL 복구와 첫 checkpoint는 WAL을 page cache로 읽는다. 실패한 fsync의 page가 cache에 남아 있으면 그 내용이 DB로 복사되고, 실제로
디스크에 있었는지는 알 수 없다. 재시작 전에 전원 손실이나 OS crash가 오면 그 구간을 잃는다. 그 구간의 start는 Ok를 받지 않았으므로 전달된 호출은 없다.
디스크 고장이 이어지면 재시작 뒤 다시 멈춘다. 실기(Linux 실제 writeback 오류)에서는 측정하지 않았고, 시험 VFS와 손실 모델로만 확인했다.

## 2026-11-07 종료 뒤 join 상한 확인 (`fix/proxy-shutdown-joins`)

#509 리뷰 후속. 질문: blocking 작업 대기 앞의 `inventory_handle.shutdown()`, 일곱 task join, 뒤의 `spool.close()`는 deadline 없이 기다린다.
어느 하나가 멈추면 `TimeoutStopSec=45`를 넘을 수 있는가. 결론: 코드 변경 없음. 기다림은 모두 stop을 보고 끊기거나 한정된 로컬 디스크 작업이다.

| 기다림 | 지금 무엇이 끝을 정하나 |
|---|---|
| `inventory_handle.shutdown()` | 큐 최대 256개(`QUEUE_DEPTH`)와 열린 chain 최대 8개(`MAX_COLLECTORS`)의 registry SQLite commit |
| `sync_task` | `run_sync`가 대기와 fetch를 모두 stop과 `select!`한다. fetch 자체는 10초(`FETCH_TIMEOUT`) |
| `report_task` | `run_status_reporter`가 대기와 `send_once`를 stop과 `select!`한다. 요청 자체는 10초 |
| `ingest_task` | `run_ingest`가 `send_once`와 대기를 stop과 `select!`한다. 요청 자체는 10초 |
| `pump_task` | 진행 중인 gap hand-off 한 번(spool 읽기, gap queue 기록, spool 삭제). 그 뒤 대기는 `select!` |
| `retention_task` | 대기만 있고 `select!`한다 |
| `registry_task` | `RegistryClient::run`이 `sync_once`와 대기를 stop과 `select!`한다. 요청 자체는 20초 |
| `entry_retention_task` | 진행 중인 pass 한 번(최대 500행 삭제 transaction 하나). 그 뒤 대기는 `select!` |
| `spool.close()` | writer가 받은 명령을 끝내고 `Shutdown`에서 나온다. maintenance는 500행 단위 |

측정(로컬 macOS, 연결은 받고 응답하지 않는 control plane, 시험 전용 단계 시각 출력, 3회): 신호에서 relay drain 11 ms, 감사 drain까지 11 ms,
inventory 종료까지 25–27 ms, 일곱 join은 합쳐 1 ms 미만, `spool.close()` 2 ms, 전체 38–40 ms. 대조: `run_sync`의 fetch `select!`에서
stop 가지를 빼면 sync join이 9.6초를 기다렸다. 빠진 stop 하나가 요청 시간 제한만큼 종료를 잡는다는 뜻이고, 지금 코드에는 그런 기다림이 없다.

디스크 작업은 개수로 한정된다. 앞 절의 AWS gp3 fsync 중앙값 2.12 ms로 추정하면 inventory는 1초 미만이고, 나머지는 commit 몇 개다.
남은 여유(기본 약 9.5초) 안이다. 멈춘 디스크는 프로세스 안에서 끊을 수 없다. `spawn_blocking`은 취소되지 않고, tokio runtime drop은 blocking 작업을
끝까지 기다리며, `stopped` 기록도 같은 디스크에 쓴다. join에 시간 제한을 걸어도 결과는 SIGKILL과 같다(`stopping`에 머물고 spool WAL은 FULL commit까지
남는다). 그래서 제한을 추가하지 않았다.

시험: `lodeline-proxy-e2e` `shutdown_stall_e2e::shutdown_does_not_wait_for_a_stalled_control_plane`. config fetch, status report, event post 세 연결이
handshake에서 멈춘 상태로 종료하고 5초 안에 끝나는지 본다. sync, report, ingest 각각에서 stop 가지를 빼면 9.9–10.0초로 실패하고, 지금 코드는 0.3–0.5초(시험 전체)로 통과한다.

## 2026-11-07 종료 grace 하나로 묶기 (`fix/proxy-shutdown-deadline`)

#507 리뷰 후속 N1·N2. 문제: `run_inner`의 종료 단계가 grace를 각자 새로 받았다. relay drain(`serve`, grace), 감사 producer drain
(`InvocationHandle::shutdown(grace)`), #507의 blocking 작업 대기(grace)가 이어져 최악 약 3 × grace(기본 90초)였다. 배포 유닛의
`TimeoutStopSec=45`를 넘으면 systemd가 SIGKILL하고 `stopped`와 durable 집계가 기록되지 않는다.

수정(`lifecycle.rs`): shutdown future가 끝난 시각(신호)을 `OnceLock`에 남기고 `deadline = 신호 + grace`를 한 번 계산한다. 감사 drain은
남은 시간만 받되 최소 0.5초(`AUDIT_DRAIN_FLOOR`)를 받고, blocking 작업 대기도 같은 deadline에서 끝난다. 늦은 단계는 남은 시간만 받으므로
진행 중 completion이 spool 기록 대신 집계된 gap으로 끝나는 경우가 늘 수 있다. `stopped` 전에 SIGKILL되지 않는 대가다. 감사 producer의
gap handover 5초 상한은 grace 밖에 그대로 남는다(기본 30 + 0.5 + 5초 < 45초). blocking 작업 대기가 끝날 때 경고에
gap queue·registry handle 수를 남긴다(N2). 유닛 주석과 `config/proxy.example.yaml`에 grace를 올리면 `TimeoutStopSec`도 올리라고 적었다.

시험: `lifecycle::tests::shutdown_phases_share_one_grace`(grace 2초, 요청 head 중간에 멈춘 client가 relay drain을 잡고, 시험 전용
`RunTuning::gaps_out`으로 받은 gap queue 사본이 blocking 작업 대기를 잡음). 수정 전 4.05초(2 × grace)로 실패, 수정 후 통과(시험 전체 2.3초). 상한은 floor와 느린 CI를 감안해 grace + 1.5초.

## 2026-11-17 종료 단계별 시간 기록 (`fix/proxy-shutdown-phase-timing`)

`shutdown_phases_share_one_grace`가 Rocky 9 CI에서 한 번 7.0초(grace 2초 + 5초)로 실패했다(최근 60회 중 1회). 실패 출력에 panic뿐이라 어느 단계인지
알 수 없었다. 원인은 찾지 못했다. 감사 producer의 5초 gap handover 대기(`invocation_sink.rs`)는 이 시험에서 닿지 않는다(호출이 없어
`lost.count == 0`, `gap_slot`은 permit 1). drain이 늦어 abort 경로로 들어가도 Stop 작업은 집계 대상이 아니라 같은 결과다.
단계 시간은 macOS에서 부하(CPU 점유 6개, 병렬 8개로 480회)에도 모두 grace 이후 35ms 이하였고 재현되지 않았다.

수정(`lifecycle.rs`): 종료 단계(relay drain, 감사 drain, inventory drain, task 정지, blocking 작업 대기, spool close, `stopped` 기록)마다 걸린 시간을 한 줄
`shutdown phase durations`(info, 시간만)로 남긴다. 시험은 `tracing` 출력을 모아 실패 메시지에 붙인다. 동작은 바뀌지 않는다. 다음 실패가 단계를
이름으로 알려준다. 오류로 끝나는 종료도 한 줄을 남긴다.

## 2026-11-07 spool start 기록 group commit (`perf/proxy-group-commit`)

목표: AWS gp3에서 closed loop 처리량이 초당 약 400회(동시성 32에서 378, tmpfs 2,049)에 묶인 것을 푼다. 내구성 계약([decisions.md](decisions.md)
"spool 기록별 내구성", 2026-11-06)은 바꾸지 않는다.

변경 전 상한: spool writer는 `invocation.started` append 하나마다 FULL transaction 하나를 commit했다. 동시 호출의 start는 writer 채널에서 줄을 서고
fsync를 하나씩 기다렸다. #499의 `recv_many`는 completion을 넘기는 sink writer에 있고 spool writer에는 묶음이 없었다(코드 확인). 로컬 macOS에서
동시성 32 closed loop 중 `sample`로 본 spool writer 스레드 표본 3,070개 중 2,422개가 `fsync`, 약 500개가 `pwrite`였다(표본기가 느리게 만든
run이라 처리량은 쓰지 않음). 앞 절의 AWS strace(WAL fsync/저장된 start 1.01, fsync 중앙값 2.12 ms, CPU 80% idle)와 같은 상한이다.

수정(`spool.rs` `Writer::append_group`): writer가 append 명령을 받으면 채널에 이미 와 있는 append를 `try_recv`로 최대 64개(`APPEND_GROUP_MAX`)까지
더 꺼낸다. 기다리는 타이머는 없다. append가 아닌 명령이 나오면 묶음을 닫고 그 명령을 다음에 처리하므로 명령 순서는 그대로다. 묶음의 기록은 차례로
NORMAL commit하고, start가 하나라도 저장됐으면 바꾸는 값 없는 FULL commit(`PRAGMA user_version = 0`, page 1을 늘 씀) 하나로 WAL을 fsync한다.
그 뒤에야 묶음의 모든 응답을 보낸다. start는 그 fsync가 성공했을 때만 Ok를 받고, `durable_seq`도 그때 오른다. 혼자 온 start는 전처럼 자기 FULL
commit을 한다. 같은 행을 바꾸지 않는 `UPDATE`는 SQLite가 page를 쓰지 않아 fsync가 일어나지 않았다(첫 시험에서 확인).

계약이 지켜지는 이유: 전달은 start append의 Ok 뒤에만 일어나고(`invocation_sink.rs` `record_start`), Ok는 그 행을 덮는 fsync 뒤에만 나간다.
fsync 전 process crash는 행을 page cache에 남기지만 응답이 없었으므로 전달된 호출이 없다(start만 있는 기록). fsync 전 전원 손실은 그 행을 잃지만
역시 전달된 호출이 없고, 넘기지 않은 sequence라 다시 배정돼도 된다. fsync가 실패하면 묶음의 start는 모두 `Storage`로 거절되고 spool은 degraded다.
이미 commit된 행은 재시작 뒤 start만 있는 기록이 될 수 있다(전달 없음, 과다 기록 방향). 실패 뒤 writer는 멈춘다(아래 `fix/spool-fsync-failure` 절). completion·cancel은 원래 NORMAL이라 결과가 그대로다.
completion은 자기 start가 Ok를 받은 뒤에만 queue에 들어가므로(`settle_start`) 앞 묶음에서 이미 durable한 start 뒤에 온다. checkpoint와
maintenance는 명령 사이에서 그대로 돌고, 묶음 하나는 checkpoint를 최대 63 명령 늦출 수 있다.

시험(`spool.rs`, 시험 전용 명령 `Cmd::Hold`로 writer를 잡아 명령을 쌓고, `sync_vfs.rs`에 `fail_syncs`를 더함):
`queued_starts_share_one_fsync`(start 9개와 completion 1개가 WAL fsync 1번, 그 fsync 뒤 전원 손실 사본에 Ok를 받은 start가 모두 있음),
`a_failed_group_fsync_refuses_every_start`(공유 fsync 실패: start 4개 모두 `Storage`, completion은 Ok, durable하지 않은 행은 넘기지 않음,
전원 손실 사본에는 묶음 전 행만 있음). mutation 2개(`APPEND_GROUP_MAX = 1`, fsync 실패를 무시)는 각 시험에서 실패했다.
`sustained_concurrent_calls_are_neither_refused_nor_lost`, `the_tail_a_status_names_survives_a_power_loss`, `only_a_start_commit_fsyncs`를
포함한 proxy·proxy-e2e 시험은 그대로 통과한다.

로컬 측정(macOS aarch64 12코어, APFS, `lodeline-proxy-loadgen`·`stack.sh`, principal 16 × route 8, run마다 warm-up 3초 + 15초, 기준 main
`9f85676`과 변경 바이너리를 stack 단위로 3번 교대, 오류 0, upstream 수 불일치 0). 같은 시간에 다른 작업이 CPU와 디스크를 크게 써서(load average
15–29) 절대값은 잡음이 크다. 양쪽이 같은 잡음을 보도록 교대했다. proxied 성공 호출/s, 중앙값(범위):

| 조건 | 기준 | 변경 |
|---|---|---|
| closed 동시성 1 | 120 (66–194) | 88 (54–470) |
| closed 동시성 8 | 171 (82–297) | 243 (184–298) |
| closed 동시성 32 | 202 (124–393) | 466 (336–662) |
| closed 동시성 64 | 222 (200–338) | 756 (736–861) |
| open 100 calls/s 동시성 32, p50 / p95 / p99 ms | 24.1 / 823 / 933 | 15.9 / 620 / 878 |

동시성 64는 3 round 모두 변경이 높았다(2.2–3.7배). 동시성 32는 2/3 round에서 높았다. 동시성 1은 묶을 start가 없으므로 차이가 없어야 하며,
범위가 겹쳐 측정된 차이는 없다. open loop 지연은 잡음 때문에 결론 없음이다. due 기준 지연도 같은 방향이다(보고서 `latency_from_due_ms`).

### AWS gp3 전후 측정 (2026-11-07)

환경: 노드 A만(t4g.small 2 vCPU, Neoverse-N1, AL2023 aarch64, kernel 6.18.54, rustc 1.99.1, CPU credit unlimited). state는 gp3 루트 볼륨
(xfs, 3,000 IOPS, 125 MB/s). 기준 `c24bd16`(merge의 부모)과 변경 `0fcacf6`을 노드에서 release로 빌드해 두 벌로 두었다. 한 호스트에
`lodeline-server`(local collector), proxy, load server, driver가 있다. proxy는 `systemd-run --scope`(MemoryMax 512M, AllowedCPUs 0)로
CPU 0, 나머지는 `taskset -c 1`. 모든 동시성에서 principal 16 × route 8. stack 하나에서 closed loop 동시성 1 → 8 → 32 → 64(각 warm-up
10초 + 30초)와 open loop 100 calls/s 동시성 32(warm-up 30초 + 300초)를 차례로 돌렸다. 바이너리는 stack 단위로 기준, 변경, 변경, 기준,
기준, 변경 순서로 교대했다(측정 3 round씩). 모든 run에서 오류 0, upstream 호출 수 = 성공 응답 수였다.

proxied 성공 호출/s, 3 round 중앙값(범위):

| 조건 | 기준 | 변경 |
|---|---|---|
| closed 동시성 1 | 355 (335–359) | 356 (354–359) |
| closed 동시성 8 | 432 (424–440) | 639 (638–643) |
| closed 동시성 32 | 468 (467–473) | 742 (737–748) |
| closed 동시성 64 | 471 (457–475) | 752 (743–756) |

추가 지연(proxied - direct), ms, p50 / p95 / p99, round 중앙값. closed loop는 due 기준 값도 같다. open loop는 양쪽 모두 proxied send lag p99가
1 ms를 넘어(4.0–5.8 ms) due 기준 값을 함께 적는다.

| 조건 | 기준 | 변경 |
|---|---|---|
| closed 동시성 1 | 2.24 / 4.18 / 10.8 | 2.24 / 4.05 / 10.3 |
| closed 동시성 8 | 16.0 / 25.9 / 43.9 | 7.31 / 40.0 / 77.7 |
| closed 동시성 32 | 58.8 / 92.6 / 124 | 15.8 / 157 / 338 |
| closed 동시성 64 | 117 / 178 / 212 | 27.0 / 340 / 557 |
| open, closed 뒤 같은 stack, 300초 × 3 round | 3.30 / 8.33 / 20.9 (due 3.09 / 9.01 / 17.1) | 3.40 / 31.6 / 115 (due 3.10 / 31.4 / 113) |
| open, 새 stack, 120초 × 2 round(변경, 기준, 기준, 변경 순) | 3.29 / 7.12–7.36 / 14.9–15.5 (due 2.61–2.98 / 7.08–7.59 / 14.2–14.8) | 3.25–3.29 / 7.06–7.11 / 13.9–15.0 (due 3.41–3.55 / 7.97–8.13 / 13.8–14.9) |

한계 요인(strace는 보고하지 않는 별도 run에서, `strace -f -T -y -e trace=fsync,fdatasync`):

- 동시성 1은 묶을 start가 없어 같다. WAL fsync/proxied 호출은 기준 1.01, 변경 1.01이고 처리량 범위가 겹친다.
- 기준은 start fsync 직렬이 상한이다. WAL fsync/proxied 호출이 동시성 1, 64, open 모두 1.01이고 fsync 중앙값은 1.3–2.5 ms다.
  fsync 하나가 호출 하나를 덮으므로 동시성 32·64의 평탄값 468–471 calls/s는 호출당 약 2.1 ms이고, 이 fsync 범위 안이다. 보고 run에서
  CPU 0 busy 35–37%, iowait 53–55%.
- 변경은 동시성 64에서 WAL fsync 335번에 호출 8,622회(0.039/호출, 묶음 평균 약 26)이고 fsync 시간 합은 run 약 25초 중 1.45초다.
  fsync는 더 이상 상한이 아니다. open 100 calls/s에서는 0.98/호출로 묶음이 거의 생기지 않는다. 보고 run(동시성 32·64)에서 CPU 0 busy 28–32%,
  iowait 58–65%, proxy CPU 0.43–0.45 ms/호출(기준 0.77–0.79), CPU 1(driver, load server, collector) busy 14–16%라 CPU도 driver도
  상한이 아니다. 0.1초 간격 thread 표본에서 proxy thread가 D 상태로 `rq_qos_wait`(block 계층 쓰기 throttle),
  `folio_wait_bit_common`(writeback 중인 page), `xlog_wait_on_iclog`(xfs log)에 있었다. 그래서 변경 뒤 상한은 gp3 쓰기 I/O로 본다
  (추정이다. 같은 볼륨을 collector도 쓰고, 한 자원으로 확정하지 못했다).
- 표의 closed 값은 앞 run이 남긴 쓰기 위에서 쟀다. 새 stack(빈 spool)에서 동시성 64 단일 run은 기준 502, 변경 1,415 calls/s였다
  (변경 CPU 0 busy 73%, 1 run씩이라 참고값).

closed loop의 꼬리: 변경은 p50이 줄고 p95·p99가 커졌다(동시성 64 p99 212 → 557 ms). 이 run에서는 원인을 계측하지 않았다. 로컬 계측과 AWS 계측은 아래 두 절.

open loop의 꼬리: closed 뒤 같은 stack에서는 변경의 p95·p99가 컸지만 run 순서 때문이다. 볼륨의 분당 VolumeWriteOps(CloudWatch)를
보면 open run의 direct 절반(proxy에 호출이 없음)에서도 디스크가 3,000 IOPS 한도에 붙어 있었다. 기준은 약 3.5분 뒤 풀려 proxied
절반이 약 2,120 IOPS였다. 변경은 closed 단계 네 개에서 upstream 호출을 약 48–50% 더 처리했고(warm-up 포함, 3 round, 이 stack의 spool이 더 커졌다) 330초 내내 약 3,015 IOPS였다. 호출이 없을 때 쓰는 프로세스는
local collector `lodeline-server`였다(write syscall 13,020/s, 26.6 MB/s, proxy는 314/s). 앞 run 없는 새 stack에서는 차이가 없다(위 표).

그 밖: proxy VmHWM 기준 16.3–16.7 MiB, 변경 18.6–19.2 MiB. cgroup memory.peak 172 MB → 221 MB(spool page cache 포함, 변경이 이 stack에서 호출을
더 처리함. closed 네 단계와 open 단계를 합친 upstream 호출이 3 round에서 33–34% 많았다). FD 25–26. 인스턴스 EBSIOBalance%는 100에서 57%로 줄었고(고갈 아님) EBSByteBalance%는 90% 이상이었다. 앞 절의
수치(281 / 313 / 378 / 416 calls/s)는 #503 전이고 principal 8 × route 4라 이 run과 직접 비교하지 않는다.

미검증: tmpfs 전후, closed loop 꼬리의 원인, collector를 다른 디스크나 호스트에 둔 구성, 실제 전원 차단(모사만 함), Rocky 9·목표 VM.

### closed loop 꼬리 로컬 계측 (2026-11-07, `perf/proxy-gc-tail`)

위 AWS run에서 커진 closed loop p95·p99의 원인을 로컬에서 찾으려 했다. 로컬에서는 그 꼬리 모양이 재현되지 않았고, AWS의 원인은
확정하지 못했다. 코드는 바꾸지 않았다.

환경: macOS arm64 12코어, APFS, release, `lodeline-proxy-loadgen`·`stack.sh`, principal 16 × route 8, round 1. 기준 `c24bd16`과
main `08a9167`의 proxy만 바꾸고 server와 driver는 같은 바이너리를 썼다. stack 단위로 교대했다. 모든 run에서 오류 0, upstream 호출 수 =
성공 응답 수였다. 다른 작업과 함께 돌아 load average가 6–13이었다. 절대값은 참고값이다.

기본 설정(warm-up 5초 + 20초, 기준, 변경, 변경, 기준, 기준, 변경 순서로 3 round씩). proxied 성공 호출/s와 전체 지연 ms, 중앙값(범위):

| 조건 | 기준 | 변경 |
|---|---|---|
| 동시성 32 calls/s | 6,124 (5,874–6,130) | 7,002 (6,860–7,113) |
| 동시성 32 p50 / p95 / p99 | 3.7 / 14.5 / 17.8 (17.0–23.0) | 3.0 / 15.7 / 17.9 (17.4–18.2) |
| 동시성 64 calls/s | 5,758 (5,652–5,832) | 6,460 (4,633–6,658) |
| 동시성 64 p50 / p95 / p99 | 7.6 / 21.2 / 29.0 (28.8–37.9) | 6.4 / 21.8 / 30.2 (27.3–48.8) |

p95·p99는 범위가 겹쳐 차이가 없다. 기준도 초당 약 6,000회라 fsync 직렬에 묶이지 않는다. macOS `fsync(2)`는 장치에 넘길 뿐 장치 cache를
비우지 않고(man page, 그 용도는 F_FULLFSYNC), 이 환경의 fsync는 gp3보다 훨씬 쌀 것으로 추정한다(직접 재지 않음). AWS 기준의 상한(fsync 직렬, 약 470
calls/s)과 다른 영역이다.

계측: 임시 계측(커밋하지 않음)을 기준과 변경 양쪽에 넣어 호출마다 start append의 spool 대기(호출부터 응답까지)와 그중 채널 대기,
`record_start` 전체, relay handler 전체를 기록했다. writer에서는 묶음 시간, 묶음 FULL commit, checkpoint 시간을 기록했다. 계측은 처리량을
낮추지 않았다(계측 빌드 동시성 64 7,567 calls/s, 1 run). 아래 수치는 warm-up을 포함한다. 변경, 동시성 64, 기본 설정 1 run(warm-up 3초 + 10초):

- client가 잰 지연 p50 / p90 / p99는 6.1 / 16.7 / 20.3 ms다. handler 시간은 5.2 / 15.1 / 19.0 ms, 그중 spool 대기가 4.3 / 14.1 /
  17.9 ms다. 지연의 거의 전부가 spool writer를 기다린 시간이다. registry lookup·admission·upstream(handler − spool 대기)과 proxy 밖
  (client − handler)은 분위마다 1–2 ms다.
- writer는 run 내내 바빴다. 묶음 시간 합 9.3초와 checkpoint 시간 합 3.5초가 proxied 약 13초를 채운다. 로컬 처리량의 상한은 writer
  thread다.
- 512 명령마다 하는 PASSIVE checkpoint가 writer thread에서 한 번에 약 10 ms(p50) 걸렸다. 그동안 대기열의 append가 모두 기다리는 것으로 추정한다.
  start 채널 대기 p90 11.3 ms가 이 길이와 맞는다. 기준도 같은 주기로 checkpoint를 해서 같은 mode가 있다(기준 동시성 32 p90 13.1–13.7 ms,
  p50 3.7 ms).

비싼 fsync 모사: 계측 빌드에서 환경 변수로 `PRAGMA fullfsync`와 `checkpoint_fullfsync`를 켰다(F_FULLFSYNC, 묶음 FULL commit 약 4 ms).
gp3 fsync(약 2 ms)와 같은 차수지만 gp3의 IOPS·대역 한도는 모사하지 않는다. 동시성 64 1 run씩: 기준 233 calls/s, p50 / p99 273 / 301 ms,
변경 3,683 calls/s, 13.8 / 42.9 ms. 변경이 모든 분위에서 낮아 AWS 꼬리 모양은 여기서도 재현되지 않았다. 로컬에서는 group commit 뒤에도
writer thread가 상한이다. AWS에서는 변경 뒤 gp3 쓰기 I/O가 상한이었다(위 절).

같은 모사에서 변경만 바꿔 쟀다(warm-up 3초 + 15초, 변형을 round마다 차례로 돌려 3 round씩). 동시성 64, 중앙값:

| 변경 동시성 64 | calls/s (범위) | p50 | p90 | p99 |
|---|---|---|---|---|
| 묶음 상한 64(현재) | 3,838 (3,830–3,907) | 12.9 | 33.1 | 39.5 |
| 묶음 상한 1024 | 3,787 (3,768–3,833) | 13.1 | 32.5 | 39.5 |
| checkpoint 끔 | 3,642 (3,220–3,686) | 17.8 | 20.1 | 24.2 |
| 별도 세트: checkpoint 512 명령마다(현재) | 3,987 (3,946–4,001) | 12.8 | 30.6 | 37.9 |
| 별도 세트: checkpoint 128 명령마다 | 2,591 (2,399–2,623) | 23.1 | 32.1 | 43.6 |

- 묶음 상한(늦게 온 start가 묶음 여러 개를 기다린다는 가설, 묶음이 클수록 FULL commit이 길다는 가설): 차이가 없다. 상한 1024에서도 묶음
  길이 p90이 126이라 대기열이 두 묶음을 넘는 일이 드물다.
- checkpoint를 끄면 p90·p99가 준다. 로컬의 p90 위 mode는 writer thread에서 도는 checkpoint 대기다. 끄면 WAL이 run마다 약 5 GB로 커지고
  다음 maintenance checkpoint 하나가 약 0.55초 걸려(최대 지연 576 ms) 쓸 수 있는 설정이 아니다. 128 명령마다로 자주 하면 checkpoint마다
  fsync 2번이 붙어 처리량이 35% 줄고 p99도 커진다.

결론: 로컬에서 꼬리는 spool writer 대기에서 오고, 그중 p90 위 mode는 writer thread의 checkpoint다(측정). AWS p99 557 ms가 같은 원인인지는
측정하지 않았다. 같은 원인이라면 gp3에서 checkpoint 하나가 수백 ms 걸려야 한다. 변경 뒤 볼륨이 3,000 IOPS 한도에 붙어 checkpoint의 DB 쓰기와
fsync가 느려졌다는 설명과 맞지만 추정이다. checkpoint를 다른 연결로 옮겨 writer를 막지 않게 하는 수정은 `durable_seq` 갱신 규칙을 건드리는
작은 변경이 아니라서 AWS 측정 전에는 하지 않았다.

AWS 측정 계획(노드 A, 위 절과 같은 구성과 순서):

- 이번 로컬 run과 같은 임시 계측 patch(저장소에 커밋하지 않음, 다시 만들어 넣어야 함)를 넣은 기준·변경 빌드로 closed loop 동시성 32·64를 stack 단위로 교대해 3 round씩 잰다.
- checkpoint 시간 p50이 수백 ms이고 handler 시간의 p95 위가 그만큼 떨어져 있으면 writer thread의 checkpoint가 원인이다.
- 묶음 안 NORMAL commit 시간이 ms 단위로 튀면 writeback 중인 page를 기다리는 쓰기가 원인이다(위 절의 `folio_wait_bit_common`).
- handler 시간이 client 지연보다 크게 작으면 원인은 proxy 밖이다.
- 같은 시간에 `iostat -x 1`(w/s, w_await)과 CloudWatch VolumeWriteOps를 남긴다. collector state를 tmpfs에 둔 대조 run 1개로 collector 쓰기의
  영향을 가른다.

### closed loop 꼬리 AWS 계측 (2026-11-07)

위 계획대로 노드 A에서 쟀다. 꼬리 대기의 거의 전부가 writer thread에서 도는 PASSIVE checkpoint와 겹친다(측정). group commit 뒤 처리량이 두 배를 넘자 spool 쓰기가
gp3 기준 한도(3,000 IOPS, 125 MiB/s) 근처에 붙었다(측정). 이 때문에 checkpoint 하나가 수십에서 수백 ms로 길어졌다는 설명은 추정이다.
checkpoint 중 writer는 묶음을 처리하지 않으므로 대기열의 start가 모두 기다린다. 코드는 바꾸지 않았다.

환경은 위 AWS 절과 같다(노드 A만, t4g.small, gp3 xfs 루트 볼륨, proxy는 CPU 0·512 MiB scope, 나머지는 CPU 1, principal 16 × route 8).
기준 `c24bd16`과 main `2ab6f4e`에 임시 계측 patch(커밋하지 않음, 로컬 절과 같은 측정점에 기록 시각을 더함)를 넣어 노드에서 release로
빌드했다. 앞 절과 달리 run마다 새 stack(빈 spool, 새 collector)을 띄웠다. closed loop 동시성 32와 64, warm-up 10초 + 30초 run 하나가 1 round다.
바이너리는 stack 단위로 기준, 변경, 변경, 기준, 기준, 변경 순서로 교대했다(동시성마다 기준 3 round, 변경 3 round). 모든 run에서 오류 0, upstream 호출 수 =
성공 응답 수였다. 계측 값은 proxied 측정 30초 창 안의 기록만 쓴다. 디스크는 `/proc/diskstats`를 1초마다 읽어 `iostat -x`의 열을
계산했다(sysstat는 설치하지 않음). 계측 자체의 부하는 따로 재지 않았다.

proxied 성공 호출/s와 client가 잰 지연(ms), 3 round 중앙값(범위):

| 조건 | 기준 동시성 32 | 변경 동시성 32 | 기준 동시성 64 | 변경 동시성 64 |
|---|---|---|---|---|
| calls/s | 491 (491–502) | 1,118 (1,107–1,119) | 510 (503–515) | 1,183 (1,181–1,186) |
| p50 | 61.4 | 17.8 | 122.0 | 33.8 |
| p90 | 80.6 | 61.2 | 141.2 | 111.0 |
| p99 | 99.6 (96.3–104.4) | 165.2 (153.2–168.7) | 160.0 (159.1–167.8) | 323.8 (311.8–341.0) |
| max | 133.5 | 356.4 | 226.9 | 381.7 |

새 stack에서도 앞 절과 같은 모양이다. p50은 줄고 p99는 두 배가 됐다. 앞 절의 p99 557 ms는 앞 run이 남긴 collector 쓰기 위에서 쟀다는 것이 앞 절의 설명이며, 이번에 다시 확인하지는 않았다.

변경 동시성 64의 분위별 분해(ms, 3 round 중앙값). 열마다 따로 정렬한 분위라 한 호출을 따라간 값이 아니다. checkpoint와 묶음 열은 writer가
한 번 하는 일의 길이다.

| 분위 | client | handler | start spool 대기 | 그중 채널 대기 | checkpoint 1회 | 묶음 전체 | 묶음 FULL commit | 묶음 안 NORMAL commit 1회 |
|---|---|---|---|---|---|---|---|---|
| p50 | 33.8 | 30.9 | 27.4 | 10.4 | 75.3 | 12.2 | 5.4 | 0.1 |
| p90 | 111.0 | 107.8 | 103.7 | 88.9 | 209.9 | 18.0 | 10.7 | 0.1 |
| p95 | 132.2 | 127.9 | 125.6 | 109.2 | 271.7 | 22.8 | 17.5 | 0.1 |
| p99 | 323.8 | 321.1 | 316.4 | 298.1 | 333.3 | 43.7 | 40.3 | 0.6 |
| max | 381.7 | 378.2 | 377.3 | 364.2 | 349.1 | 76.6 | 55.3 | 21.3 |

기준 동시성 64는 client 122.0 / 141.2 / 146.4 / 160.0 ms(p50 / p90 / p95 / p99), handler와 spool 대기가 분위마다 1 ms 안이다.
checkpoint 1회는 21.0 / 24.5 / 25.5 / 34.8 ms, append 하나의 FULL commit은 1.5 / 2.5 / 2.7 / 5.2 ms다. 기준의 꼬리는 fsync 직렬 대기열이다.

start spool 대기를 분위 구간으로 나누고, 각 대기가 writer의 checkpoint와 겹친 시간을 기록 시각으로 셌다(변경 동시성 64, 3 round 중앙값):

| spool 대기 구간 | 평균 대기 | checkpoint와 겹친 시간 | 묶음과 겹친 시간 | checkpoint와 겹친 대기 비율 |
|---|---|---|---|---|
| p50 이하 | 20.0 | 0.3 | 19.5 | 10% |
| p50–p90 | 49.4 | 16.3 | 32.7 | 43% |
| p90–p99 | 156.7 | 118.6 | 37.6 | 99.7% |
| p99 초과 | 347.0 | 300.4 | 44.7 | 100% |

변경 동시성 32도 같다. p99 초과 구간 평균 210.8 ms 중 185.3 ms가 checkpoint와 겹쳤다. 기준 동시성 64의 p99 초과 구간은 183.1 ms 중
22.0 ms다.

계획의 판정 규칙:

- checkpoint: 변경의 checkpoint는 p50 75 ms, p95 272 ms, p99 333 ms다. p50은 수백 ms가 아니지만 p90 위의 대기는 거의 모두 checkpoint와
  겹치고, 겹친 시간이 대기의 76–87%다. 원인은 writer thread의 checkpoint로 읽는다(겹침은 측정, 인과는 그 겹침과 tmpfs 대조에서 따른 해석).
- 묶음 안 NORMAL commit: p99 0.6 ms, max 21 ms라 꼬리를 설명하지 못한다. writeback 대기 가설은 기각한다.
- proxy 밖: client와 handler의 차이가 분위마다 5 ms 이하다. 기각한다.

checkpoint가 왜 길어졌나: 주기는 양쪽 모두 512 명령이다. 30초에 기준 60회(평균 20.6 ms), 변경 132회(평균 89.8 ms)였다. 변경에서
writer thread의 시간은 checkpoint 39.5%(37.8–39.6%), 묶음 59.6%, 나머지 0.7%로 쉬는 틈이 없다. 기준은 checkpoint 4.1%, append 87.6%다.
디스크(1초 표본, 동시성 64의 run 3개 범위): 변경 w/s p50 3,019–3,085, wkB/s p90 128,669–129,048(125 MiB/s 근처), w_await p50 2.9–3.1 ms.
기준 w/s p50 1,666–1,713, wkB/s p50 48,492–49,491, w_await p50 1.1 ms. proxy의 write_bytes를 upstream 호출 수로 나누면 호출당 기준 78.8 KB, 변경 76.8 KB로
같다(round 1). 변경은 같은 호출당 쓰기를 2.3배의 호출에 하므로 w/s와 wkB/s가 gp3 기준값 근처에 있다(측정). 1,183 calls/s × 76.8 KB는 약 91 MB/s이고 디스크가
본 쓰기 약 95 MB/s와 맞는다(collector 포함). checkpoint의 DB 쓰기와 fsync가 한도에 묶인 대기열 뒤에 서서 길어진다는 설명은 추정이다.
CloudWatch VolumeWriteOps(분당 합)는 변경 run이 든 분에 최대 126,971(분 평균 2,116/s, run 하나가 약 100초 주기 중 proxied 약 40초)이었고,
VolumeIOPSExceededCheck와 VolumeThroughputExceededCheck는 이번에도 데이터점이 없었다. 그래서 볼륨이 실제로 throttle했다는 직접 증거는 없다.

처리량의 상한: 변경은 writer thread에 쉬는 틈이 없고(측정) CPU 0 busy 46–48%, iowait 46–48%(동시성 64, 측정)다. 디스크는 위처럼 gp3
기준값 근처에 있다. 그래서 상한은 gp3 쓰기라고 추정한다. throttle 지표가 없고, 아래 tmpfs 대조에서 변경이 1,441 calls/s까지 올랐는데
디스크 w/s p50은 3,040으로 그대로여서 상한이 증명되지는 않았다. writer 시간의 약 40%가 checkpoint다(측정).

collector를 tmpfs에 둔 대조(stack 디렉터리를 `/dev/shm`에, proxy state는 gp3 그대로, 동시성 64, 1 run씩):

| 조건 | calls/s | client p50 / p90 / p99 | checkpoint p50 / p99 | w_await p50 |
|---|---|---|---|---|
| 기준, collector gp3 (위 중앙값) | 510 | 122.0 / 141.2 / 160.0 | 21.0 / 34.8 | 1.1 |
| 기준, collector tmpfs | 519 | 120.1 / 140.8 / 147.5 | 21.2 / 25.9 | 1.1 |
| 변경, collector gp3 (위 중앙값) | 1,183 | 33.8 / 111.0 / 323.8 | 75.3 / 333.3 | 3.0 |
| 변경, collector tmpfs | 1,441 | 32.6 / 105.5 / 132.2 | 71.9 / 107.7 | 2.3 |

collector 쓰기(run마다 0.28–0.43 GB)를 빼도 변경의 디스크는 w/s p50 3,040이다. proxy 혼자 볼륨 한도에 닿는다. collector를 빼면
checkpoint의 긴 꼬리가 줄고 client p99가 324 → 132 ms가 된다. p90 위 대기의 checkpoint 겹침은 그대로 크다(p99 초과 구간 131.3 ms 중
101.4 ms). 기준은 거의 변하지 않는다.

checkpoint를 끈 run(계측 knob로 512 명령 주기만 끔, 변경 동시성 64, 1 run): 89.6 calls/s, p50 670 ms로 무너졌다. state가 약 2.1 GB가 됐고
proxy cgroup memory.peak가 memory.max(512 MiB)에 닿았다. 묶음 안 NORMAL commit이 p50 4.4 ms(평소 0.1 ms)였고 CPU 0 iowait 91%인데 w/s p50은
51이었다. WAL을 cgroup 한도 안에서 page cache에 두지 못해 다시 읽는 것으로 추정한다. 로컬과 달리 이 구성에서 WAL 상한을 푸는 것은 수정안이
아니다.

수정안과 계약 영향(아직 구현하지 않음, 효과는 모두 미측정):

1. checkpoint를 writer thread 밖으로 옮긴다(별도 연결과 thread). start가 checkpoint를 기다리지 않는다. 디스크 경쟁은 남아서 묶음 FULL commit의
   fsync는 여전히 느릴 수 있다(추정). 계약: 2026-11-06 결정의 "checkpoint는 writer의 명령 사이에서 돈다"를 고쳐야 한다. `durable_seq`는 부하
   중에는 묶음 FULL commit이 올리므로, checkpoint가 올리는 경우(idle poll, maintenance)를 writer에 남기거나 checkpoint thread가 덮은 sequence를
   writer에 넘겨야 한다. 2026-11-07 fail-stop: fsync 실패 표시가 writer thread의 지역 값이라, checkpoint thread의 fsync 실패도 writer를 멈추도록
   공유 표시로 바꾸고, 실패 뒤에는 두 연결 모두 닫을 때 checkpoint하지 않아야 한다. start의 upstream 전달 전 durable 조건은 그대로다.
2. 호출당 쓰기를 줄인다. 지금 호출당 약 77 KB다. 묶음을 기록마다 commit하지 않고 한 transaction으로 commit하면(기록마다 savepoint로 실패를
   가둠) 같은 page(색인 leaf, counter)를 묶음마다 한 번만 쓴다. WAL frame과 checkpoint가 복사할 page가 함께 준다(추정). 계약: 2026-11-07
   group commit 항목의 "묶음의 기록은 차례로 NORMAL commit"이 바뀐다. process crash 때 묶음 중간까지 commit된 행이 남지 않지만, 그 행은
   응답 전이라 잃는 확인 응답은 없다. completion과 ACK 표시의 응답이 묶음 commit 뒤로 조금 늦어진다. fsync 실패 때 묶음 전체를 거절하고
   writer가 멈추는 것은 지금과 같다.
3. checkpoint 주기를 늘린다. writer에 있는 한 한 번의 멈춤이 더 길어지고, 위 run처럼 WAL이 커지면 512 MiB cgroup에서 무너진다. 1과
   함께일 때만 검토할 값이다.
4. 배치: collector를 spool 볼륨 밖에 두거나(tmpfs 대조 p99 324 → 132 ms, 1 run), 볼륨 IOPS와 처리량을 기준보다 높게 잡는다. 계약 변경은 없고
   운영 문서 사항이다.
5. admission 상한을 낮춰 볼륨 한도 밑에서 돌게 한다. 처리량을 내준다. 계약 변경은 없다.

갱신(2026-11-08): 2는 구현해(#518) 쟀다. 결과와 1을 지금 시작하지 않는 현재 계획은 위 "2026-11-08 spool 묶음을 transaction 하나로"의 AWS 절이다.

(2026-11-07 판단) 1이 꼬리의 직접 원인을 없애고, 2가 한계 요인인 쓰기 양을 줄인다. 1 다음 2를 이 harness로 하나씩 재는 순서를 권한다. open loop 100
calls/s의 새 stack에서는 앞 절에서 차이가 없었으므로, 이 꼬리는 gp3 기준 한도에서 포화로 돌 때의 문제다.

미검증: 계측 부하, 볼륨 throttle의 직접 지표, 수정안의 효과, 목표 VM.

## 2026-11-07 upstream 연결 재사용 (`fix/proxy-upstream-pool`)

아래 loadgen 절의 관찰(macOS closed loop에서 TIME_WAIT가 ephemeral port를 채우고 502 `upstream_unavailable`)을 고쳤다.

원인: `server.rs`의 relay가 호출마다 `connect`로 TCP(https면 TLS도)를 새로 열고 `http1::handshake`를 했다. 응답이 끝나면
`SendRequest`가 버려져 proxy 쪽에서 연결을 닫았고, 닫은 쪽인 proxy의 local port가 TIME_WAIT(macOS MSL 15초, 30초)에 남았다.

수정:

- route마다 idle 연결 pool(`upstream_pool.rs`)을 둔다. pool은 `RouteTable::build_carrying`이 route를 만들 때 새로 만들므로
  config apply(새 revision)마다 비어서 시작한다. 같은 revision의 TTL refresh는 table을 다시 만들지 않으므로 pool이 유지된다.
- 연결은 hyper `SendRequest::ready()`가 끝난 뒤에만 pool에 돌아간다. 응답 body를 끝까지 읽은 뒤다. 끝까지 읽지 않은 응답,
  `Connection: close`, 오류는 연결을 닫고 pool에 넣지 않는다. route마다 idle 연결은 route 동시 호출 한도
  (`max_calls_per_route`, 기본 16) 이하로 두고, 넘으면 가장 오래된 것을 닫는다.
- DNS 해석과 목적지 검사는 지금처럼 호출마다 한다(AC-08). pool에서 꺼내는 연결은 이번 호출의 검사를 통과한 주소로 연결된
  것뿐이다. idle 1초가 지난 연결과 닫힌 연결은 버린다.
- 호출은 한 번만 보낸다(PX-015). pool 연결이 실패해도 새 연결로 다시 보내지 않는다. hyper가 요청을 한 byte도 쓰지 않고
  돌려준 경우(pool 연결이 먼저 닫힘)는 `not_sent`/`connect_failed`, 그 밖의 실패는 지금처럼 `unknown`/`send_failed`다.

pool을 route 단위로 둔 이유: 연결에 묶이는 값(scheme, host, port, TLS server name, 목적지 검사, `allow_private`)은 모두 route가
정한다. upstream TLS client 인증서는 없다. upstream credential, upstream `Mcp-Session-Id`, 나머지 header는 요청마다 넣는다.
HTTP/1.1이라 연결 하나에 동시에 한 요청만 있고, 다음 요청은 이전 응답이 끝난 뒤에만 쓴다. 그래서 같은 route의 principal끼리
연결을 나눠 써도 응답이나 session이 섞이지 않는다.

남은 한계:

- upstream이 idle 연결을 닫는 순간 proxy가 그 연결을 다시 쓰면 502다. 요청이 나갔을 수 있으면 `unknown`으로 남고 성공으로
  기록되지 않는다. idle 1초 상한은 gunicorn 2초, Node `http`와 uvicorn 5초보다 짧게 잡았다(기본값은 공식 문서로 재확인하지 않음).
- 응답이 끝나기 전에 연결이 pool로 돌아가는 경우는 없다(hyper 1.9.0 소스로 확인). `ready()`는 dispatcher가 다음 요청을
  queue에서 꺼내려다 비어 있을 때만 끝나고(`client/dispatch.rs` `Receiver::poll_recv`), dispatcher는 연결의 쓰기 상태가
  `Writing::Init`일 때만 꺼내려 한다(`proto/h1/dispatch.rs` `poll_write`, `proto/h1/conn.rs` `can_write_head`). 첫 요청 뒤
  `Writing::Init`으로 돌아가는 곳은 요청 쓰기와 응답 읽기가 모두 끝난 뒤의 `try_keep_alive`/`idle()`뿐이다.
- 남는 경우는 하나다. upstream이 응답 framing보다 긴 byte를 보내면, idle 상태에서 hyper가 그 byte를 보고 연결을 닫는다
  (`require_empty_read`: 이미 받은 byte는 `ready()` 전에, idle 중 도착한 byte는 `force_io_read`로). 그래서 그 byte가 다른
  호출(다른 principal일 수 있음)에 닿는 것은, 결함 있는 upstream이 proxy가 다음 요청 head를 쓴 뒤에 요청하지 않은 응답을 보낼
  때뿐이고, 그 byte는 다음 요청의 응답으로 읽힌다. upstream은 원래 모든 principal의 data를 다루는 쪽이라 새 권한은 아니다.
- 트래픽이 끊긴 route의 idle 연결은 다음 호출이 올 때까지 닫지 않는다(sweep timer 없음). 수는 위 상한 이하다.
- 세션 DELETE와 `initialize` 거절 뒤 cleanup은 지금처럼 호출마다 새 연결이다.

시험: `tests/relay_pool.rs` 6개. principal 2개가 번갈아 한 순차 호출 40회가 upstream 연결 4개 이하를 쓰고(수정 전 42개,
수정 후 1개) 각 호출이 자기 id의 응답을 받음, client가 읽기를 멈춘 SSE의 upstream 연결은 닫히고 다음 호출은 자기 응답 전체를
받음, route를 다른 upstream으로 바꾼 table 적용 뒤 호출은 새 upstream에만 감, `Connection: close` 응답의 연결은 다시 쓰지 않음,
idle 1초가 지난 연결은 다시 쓰지 않음, DNS 답이 바뀌어 이번 호출의 검사 목록에 없는 주소로의 pool 연결은 쓰지 않음.
`upstream_pool.rs` unit test 1개는 idle 상한을 넘긴 연결을 닫는지 본다. 기존 "재시도 안 함" 시험 2개는 upstream이 받은
호출 수 1만 확인한다(연결 수는 pool 때문에 1 또는 2).

로컬 측정(macOS 26.6.2 arm64, 12 core, release, load average 4.5–7.3, 다른 세션의 cargo test가 같이 돌았음, state는 APFS).
수정 전(`1808577`)과 수정 후 바이너리를 run마다 번갈아 돌렸고 driver는 같은 바이너리다. TIME_WAIT는 1초마다
`netstat -an -p tcp`에서 load server port(18090)의 TIME_WAIT를 센 최댓값이다.

| 조건 | 수정 전 | 수정 후 |
|---|---|---|
| closed loop 동시성 8, 30초, run 3개씩 | 측정 116,101–121,032회 중 502 99,768–104,696회(86%), 성공 16,332–16,336회, TIME_WAIT 최대 16,331–16,336 | 오류 0, 5,559–5,965 calls/s, TIME_WAIT 최대 22–46 |
| closed loop 동시성 32, 30초, run 3개씩 | 측정 124,324–124,960회 중 502 108,013–108,653회(87%), TIME_WAIT 최대 16,303–16,311 | 오류 0, 5,765–5,903 calls/s, TIME_WAIT 최대 47–52 |
| open loop 100 calls/s, 동시성 32, 30초 × 3 round, run 2개씩 | 오류 0, 추가 p50 0.913 / 0.811 ms(round 0.726–0.923), p95 1.56 / 2.50 ms | 오류 0, 추가 p50 0.737 / 0.742 ms(round 0.729–0.752), p95 1.18 / 1.16 ms |

위 수정 후 열은 리뷰 반영(idle 상한 2초 → 1초, 쓰지 않은 요청은 `not_sent`) 전 바이너리다. 반영한 최종 바이너리로 한 번씩
다시 쟀다. closed loop 동시성 8은 오류 0, 5,566 calls/s, TIME_WAIT 최대 33. 동시성 32는 오류 0, 5,534 calls/s, 최대 67.
open loop는 오류 0, 추가 p50 0.748 ms(round 0.727–0.760), 최대 45.

모든 run에서 load server 호출 수 = 성공 응답 수. 수정 전의 성공 수가 run마다 약 16,330인 것은 macOS ephemeral port 범위
(49152–65535, 16,384개)와 맞는다. 포트가 차면 그 뒤 호출은 거의 다 실패한다. 수정 후 closed loop 처리량은 동시성 8과 32에서
같고 p50만 0.90 ms에서 3.7 ms로 늘어, 직렬 구간 하나가 상한이다. 호출마다 하는 start record의 내구 commit으로 추정하며
프로파일하지 않았다. proxy CPU는 run당 약 47초(약 1.3 core)라 CPU 한계는 아니다. open loop 추가 p50 차이 약 0.1 ms는 round
범위가 거의 맞닿아 작은 차이이고, loopback TCP 연결 비용만큼이다. 두 쪽 모두 driver send lag p99가 3–6 ms라 경고가 났다.
loopback이 아닌 upstream과 https upstream의 연결·TLS 비용 절감은 재지 않았다.

## 2026-11-07 성능 측정 도구 (`feat/proxy-loadgen`)

[validation.md](validation.md)가 요구한 synthetic load server와 driver다. Python fixture는 성능 측정에 쓰지 않는다는 조건에 맞춰
Rust crate `crates/lodeline-proxy-loadgen`(publish 안 함, release·패키지 목록에 없음)으로 만들었다. 사용법은
[그 README](../../../crates/lodeline-proxy-loadgen/README.md), validation.md 대응과 차이는 [validation.md](validation.md) "성능 측정 도구" 절.

- `serve`: `load_echo` 도구 하나, 응답을 요청한 크기로 채움, `/_load/counters`로 받은 호출 수 공개.
- `principals`: principal마다 256-bit token(0600 파일)과 SHA-256 verifier. config에는 verifier만 들어가고 control plane의
  `PUT /v1/proxies/{id}/config`로 적용한다. principal `i`는 route `i % R`만 쓴다. principal 하나의 동시 호출 한도 8과
  route 하나의 한도 16 때문에 동시성 C에는 principal C/8개, route C/16개 이상이 필요하다. 기본값 8 × 4는 동시성 32까지,
  64에는 16 × 8을 쓴다.
- `run`: lane 하나가 principal 하나의 MCP session이다. open loop(고정 rate, 동시성 상한)와 closed loop. round마다 direct와
  proxied를 돌리고 짝수 round는 proxied가 먼저다. 응답마다 id와 marker를 확인하고 오류를 종류별로 센다. 성공 응답 수와 load
  server 호출 수를 비교한다. 측정 구간 오류(`--allow-errors`가 없을 때)나 호출 수 불일치가 있으면 0이 아닌 값으로 끝난다.
  timeout은 latency 분포에 경과 시간으로 들어가고, 예정 시각부터 잰 `latency_from_due_ms`를 함께 낸다.
- `stack.sh`: 시험 PKI, local collector `lodeline-server`, proxy, load server를 loopback에 띄운다. `PROXY_WRAP`로 systemd scope.
  pid 파일로 자기가 띄운 프로세스만 멈추고, `up`이 중간에 실패하면 띄운 것을 거둔다.

시험: 단위 21개(scheduler의 open-loop 시각·상한·warm-up·closed loop·lane 수, 분위수, timeout 집계, 예정 시각 기준 latency,
오류 분류, principal 파일, 응답·요청 크기), load server 직접 3개(호출 수, round 순서 교대, 종료 코드), e2e `loadgen_e2e.rs` 1개(실제 relay·spool·server. 동시성 32 open loop 오류 0, 40 worker closed loop는 429만),
긴 run 1개는 `#[ignore]`.

로컬(macOS 26.6.2 arm64, release, 12 core, load average 1.8–2.7, state는 APFS): 100 calls/s, 동시성 32, warm-up 5초 + 30초 × 3 round.
오류 0, load server 호출 수 = 성공 응답 수. direct p50 0.26 ms, 추가 p50 0.94 ms(0.935–0.945), p95 1.48 ms(1.31–1.56),
p99 4.41 ms(4.12–4.92). driver timer 지연(`send_lag_ms`)은 macOS에서 p50 약 2.5 ms라 latency 시작점을 task 실행 시각으로 했다.
principal 하나에 closed loop 동시성 16을 걸면 429 `too_many_requests` 132,057회와 성공 9,297회로 셌다(upstream 9,297).

관찰(macOS): closed loop 고속 run에서 proxy는 호출마다 upstream 연결을 새로 연다. 약 2초 만에 load server 쪽 TIME_WAIT가 16,332개로
macOS ephemeral port 범위(16,384)를 채웠고, 그 뒤 호출은 502 `upstream_unavailable`이었다(동시성 8, 8초, 35,708회 중 19,400회).
Linux loopback은 `tcp_tw_reuse` 기본값 2로 TIME_WAIT를 재사용하므로 아래 AWS run에서는 나지 않았다. loopback이 아닌 upstream에서
같은 상한이 걸리는지는 측정하지 않았다. 이 문제는 `fix/proxy-upstream-pool`(위 절)에서 고쳤다.

AWS(노드 A만, t4g.small 2 vCPU, AL2023 aarch64, kernel 6.18.54, Neoverse-N1, gp3 xfs, rustc 1.99.1, `cb55a10`): server, proxy,
load server, driver를 A 한 대에. proxy는 `systemd-run --scope`(MemoryMax 512M, MemorySwapMax 0, AllowedCPUs 0), 나머지는 `taskset -c 1`.
validation.md의 목표 환경(Rocky 9, 4 vCPU x86_64, proxy 2 vCPU)이 아니다. 아래 수치는 이 환경의 baseline이고 목표 판정이 아니다.
위 로컬 run과 아래 AWS run은 이 절의 수정 전 도구로 쟀다. round마다 direct가 늘 먼저였고, `latency_from_due_ms`가 없었다.
두 run 모두 timeout을 포함한 오류가 0이라 timeout 집계 변경의 영향은 없다. 예정 시각 기준 추가 지연과 순서 교대 결과는 다시 재야 한다.

| 조건 | 결과 |
|---|---|
| 100 calls/s, 동시성 32, warm-up 30초 + 300초 × 3 round, state gp3 | 측정 호출 180,000회 오류 0, round마다 load server 33,000회 = 성공 응답 33,000회. direct p50 0.27 ms |
| 같은 run, 추가 지연 round 중앙값(범위) | p50 3.33 ms (3.328–3.332), p95 7.93 ms (7.36–8.05), p99 20.8 ms (15.8–22.9), max 71.6 ms (58.2–80.1) |
| state tmpfs 대조, 60초 × 2 round | 추가 p50 0.77 ms (0.763–0.777), p95 3.5 ms (2.5–4.5), p99 9.9 ms (9.5–10.3), 오류 0 |
| closed loop 30초, gp3, 동시성 1 / 8 / 32 / 64 | proxied 281 / 313 / 378 / 416 calls/s, p50 2.5 / 16.9 / 62.3 / 129 ms, 오류 0 |
| closed loop 30초, tmpfs, 동시성 32 | proxied 2,049 calls/s, p50 15.2 ms, 오류 0 |
| proxy 자원(gp3 run 전체 뒤) | VmHWM 16 MiB, cgroup memory.peak 238 MB(spool page cache 포함), FD 17 |

한계 요인: gp3의 추가 p50 3.33 ms 중 tmpfs와의 차이 약 2.56 ms가 저장장치다. 2026-11-06 측정의 격리 start fsync 2.2 ms와 맞는다.
gp3 closed loop 처리량 약 400 calls/s도 같은 날 측정한 start fsync 직렬 상한(약 400)과 같다. tmpfs 2,049 calls/s의 상한은 proxy가
쓰는 CPU 0 한 개로 추정한다(측정 안 함). driver와 load server는 CPU 1 하나로 direct 9,200–10,700 calls/s를 냈으므로 proxied run의
상한이 아니다. 추가 p99와 max의 원인은 이번에 밝히지 않았다.

미검증: 목표 VM(Rocky 9, x86_64, SELinux Enforcing), proxy 2 vCPU, validation.md 3·4단계, TLS listener, loopback이 아닌
upstream의 연결 재사용, Linux에서 ignored 긴 e2e.
노드는 A만 14:52–15:49 UTC에 켰다(약 0.95 노드시간, 약 $0.03). 끝난 뒤 A·B 모두 stopped를 확인했다.

## 2026-11-06 지속 부하에서 감사 writer queue가 차서 나던 503 수정 (`fix/proxy-writer-queue`)

증상: 동시 호출을 오래 걸면 정상 호출이 503 `audit_unavailable`로 거절됐다. 로컬에서 relay를 지나는 8 client × 400 `ping`은 3,200회 중 1,295–1,330회,
AWS gp3에서 동시성 8 `tools/call`은 3,200회 중 1,239–1,510회였다. [validation.md](validation.md)는 정상 부하에서 거절 0을 요구한다.

client 요청에서 spool까지의 경로:

1. relay는 upstream에 닿기 전에 `request_started`를 기다리고, 거절이면 503 `audit_unavailable`로 답한다(`server.rs`).
2. `record_start`(`invocation_sink.rs`)는 기다리지 않고 바로 거절한다: 종료 중, writer queue가 가득 참(`tx.capacity() == 0`, `QUEUE_DEPTH` 1024),
   진행 중 호출 4,096개(`MAX_INFLIGHT`), 같은 호출 번호.
3. `tools/call`만 registry 조회를 한다. slot 4개를 `LOOKUP_TIMEOUT`(2초) 안에서 기다린다(`fix/proxy-lookup-503`).
4. start는 자기 task에서 spool에 append하고 commit과 fsync를 기다린다. spool 명령 channel은 상한이 없고, spool writer thread 하나가 FIFO 순서로
   명령마다 transaction 하나를 commit한다. spool이 거절하는 것은 가득 참(`Full`)과 저장 불가(`Unavailable`)뿐이다.
5. cancel, completion, 거절 쌍은 relay가 기다리지 않는 bounded queue(1024)에 들어가고, 넘치면 `local_record_failed` gap으로 센다.
   writer task 하나가 이를 spool에 append한다.

원인: 5의 writer task는 기록 하나를 append하고 그 응답을 받은 뒤에야 다음 기록을 꺼냈다. start는 호출마다 자기 task에서 같은 spool FIFO에
들어가므로, completion 하나는 앞에 줄 선 start를 모두 기다렸다. 로컬 e2e에 임시 계측을 넣어 확인했다. completion 두 개 사이에 spool이 commit한
start는 0–8개(대부분 3–6개)였고, writer queue는 completion 40개마다 0, 175, 384, 565, 751, 937, 1024로 늘어난 뒤 가득 찬 채로 남았다.
거절은 모두 2의 `tx.capacity() == 0`에서 나왔다(`ping` 3회 1,295–1,330회 전부, `tools/call` 1회 1,173회 전부). `ping`은 조회를 하지 않으므로
조회 slot 문제가 아니다. queue가 찬 동안 들어온 completion은 버려져 `local_record_failed`가 됐다. gp3에서는 start fsync가 약 2 ms라
completion 하나가 기다리는 시간이 길어 더 빨리 찬다. 위 `perf/proxy-spool-sync` 절의 동시성 8 503도 이것이다.

수정: writer task는 queue에 쌓인 job을 모두 꺼내(`recv_many`) 그 event를 모두 spool에 보낸 뒤에 응답을 기다린다. spool 왕복 한 번에 backlog
전체를 넘긴다. `Spool::append_async`와 `Admission::append`는 처음 poll할 때가 아니라 호출하는 순간 명령을 보내므로 event 순서는 queue 순서
그대로다. 거절 쌍은 전처럼 start가 저장된 뒤에만 completion을 append한다. `Stop` 뒤에 들어온 job은 버리지 않고 함께 쓴다.
바꾸지 않은 것: queue 상한과 `tx.capacity() == 0` 거절(이제 spool이 실제로 뒤처질 때만 난다), start fsync 뒤 전달, completion·cancel·ACK의
NORMAL commit, `durable_seq`와 넘김 규칙. group commit(start 여러 개를 fsync 하나로)은 이 503의 원인이 아니어서 넣지 않았다. spool만 group
commit하면 writer는 여전히 왕복마다 completion 하나만 넘기므로 queue가 같은 방식으로 찬다(모델 추론, 시험하지 않음). 아래 AWS 수치처럼
지금 처리량 상한은 start fsync 직렬이라 group commit은 별도 성능 작업 후보다.

status `last_assigned_sequence`(#498 리뷰 후속): 바꾸지 않았다. 서버는 tail gap을 `last_assigned_sequence − spool.unsent_events`까지만 연다
([ledger-and-query.md](contracts/ledger-and-query.md), 2026-10-21 결정). durable하지 않은 행은 넘기지 않으므로 늘 `unsent_events`에도 들어 있고,
tail 끝은 전원 손실 뒤에도 남는 sequence만 가리킨다. `min(last_seq, durable_seq)`만 보고하면 tail을 durable하지 않은 행 수만큼 덜 보고한다.
[decisions.md](decisions.md) 문구를 이에 맞게 고쳤다.

시험: `sustained_concurrent_calls_are_neither_refused_nor_lost`(sink 단위, 16 × 400 `ping`, 거절 0·손실 0·gap 없음·event 12,800개. 수정 전
6,400회 중 5,246회 거절, 3/3회), e2e `sustained_concurrent_calls_are_not_refused`(relay 경유 8 × 400 `ping`과 `tools/call`. 수정 전 `ping`
1,295–1,330회 거절, 3/3회), `the_tail_a_status_names_survives_a_power_loss`. `only_a_start_commit_fsyncs`,
`power_loss_never_reissues_a_handed_out_sequence` 등 #498 시험은 그대로 통과한다. mutation 7개 중 5개가 실패했다. 살아남은 둘(거절 쌍에서 start
실패 뒤 completion append, 종료로 포기한 writer의 submit)은 이 PR이 옮기기만 한 분기였고, 뒤에 시험을 더했다(`test/proxy-sink-fault-paths`).
`a_refusal_whose_start_is_not_stored_stores_no_completion`: spool이 거절 쌍의 start를 `Full`로 거절하고 더 작은 completion은 들어갈 자리가
남은 상태(`set_capacity_for_test`). spool에는 completion만 남는 행이 없고, 그 호출은 `local_record_failed` gap 1건으로 센다. fsync 실패 주입은
쓰지 않았다. #512 뒤에는 writer가 멈춰 completion도 `Unavailable`이 되므로 이 분기를 가르지 못한다.
`a_record_left_to_an_abandoned_writer_is_counted_not_stored`: writer가 queue의 completion을 꺼내 append 직전(시험 전용 `append_gate`)에 있을 때
`InvocationHandle`을 drop한다. writer는 그 completion을 spool에 쓰지 않고 gap 1건으로 센 뒤 멈춘다. `shutdown`의 abandon 뒤에는 `join.abort()`가
writer를 곧바로 취소하므로, `submit`의 확인이 보이는 경로는 이 drop뿐이다(`shutdown`에서는 다른 worker thread와의 경합만 막는다).
mutation(한 번에 하나씩): completion을 start 결과와 상관없이 append(앞 시험이 세 번째 행 `invocation.completed`로 실패), `submit`의
abandon 확인 제거(뒤 시험이 `lost_records` `left: 0, right: 1`로 실패). 두 시험은 100회 반복에서 실패 0.

AWS 측정(노드 A, t4g.small, AL2023 aarch64, gp3 xfs, 기준 `db9e804`과 브랜치 바이너리를 같은 노드에서, 운영자의 로컬 harness, Python client가
호출마다 새 연결, proxy 하나에 principal 하나):

| 조건 | 기준 `db9e804` | 변경 |
|---|---|---|
| gp3, 동시성 8 × 400 `tools/call`, 기준과 변경을 단독으로 3회 교대, 503 | 3,200회 중 1,354–1,510 | 0 |
| 같은 run, 성공 호출 p50 / p99 | 13.7–14.1 / 41.5–51.4 ms | 16.8–17.3 / 52.5–54.1 ms |
| 같은 run, 저장된 호출/s | 369–408 | 385–405 |
| proxy 4개(gp3·tmpfs × 기준·변경) 교대, `tools/call` 3 round, 503 | gp3 1,239–1,389, tmpfs 0 | gp3 0, tmpfs 0 |
| 같은 방식 `ping` 2 round, 503 | gp3 1,374–1,685, tmpfs 0 | gp3 0, tmpfs 0 |
| 동시성 8, 약 100 calls/s, 300초(30,000회), 1회 | 거절 0, p50 5.26, p99 25.5 ms | 거절 0, p50 5.31, p99 28.3 ms |
| 동시성 1, 200회 × 5 교대, 추가 p50 중앙값(범위) | 2.97 ms (2.28–3.22) | 3.03 ms (1.82–3.42) |
| strace, 동시성 8 × 400: WAL fsync / 저장된 start | 1,678 / 1,649 | 3,244 / 3,200 |

변경 쪽 처리량 상한은 spool writer의 start fsync 직렬이다. 저장된 호출은 두 쪽 모두 초당 약 400회로, 격리 FULL commit 2.05 ms에 맞고,
strace의 fsync 중앙값은 2.12 ms였다. 그동안 CPU는 80% idle, IO pressure full은 약 10%였다. 기준은 같은 속도로 저장하고 나머지를 503으로
빨리 돌려보내므로 성공 호출의 p50이 낮다. 약 100 calls/s에서는 기준도 거절하지 않았다. queue는 부하가 start fsync 처리량에 가까울 때만 찬다.
proxy 4개를 한 round에 차례로 돌린 run에서는 뒤 round로 갈수록 두 쪽 모두 느려졌다(변경 `tools/call` 388 → 211 → 141 calls/s). 단독 교대
run에서는 재현되지 않았다(385–405 calls/s). 앞 proxy가 남긴 서버 수집 작업이 같은 디스크를 쓴 탓으로 추정하며 확인하지 않았다.
동시성 32 run(약 100 calls/s)은 무효다. principal 하나의 동시 호출 한도 8 때문에 429가 나고(기준 2, 변경 5), session 시작에서 429를 받은
client는 끝나 버려 호출의 약 절반만 돌았다. 그 run의 503은 두 쪽 모두 0이었다.
노드는 11:26–12:18 UTC에 켜졌고(약 1.7 노드시간, 약 $0.04), 끝난 뒤 둘 다 stopped를 확인했다.

미검증: 동시성 32(principal 하나의 동시 호출 한도 8 때문에 이 harness로는 만들 수 없다), Rocky 9·목표 VM, Linux에서 e2e 반복, 실제 전원 차단.

## 2026-11-06 spool 기록별 내구성 (`perf/proxy-spool-sync`)

사용자 결정(안 3, [decisions.md](decisions.md) "spool 기록별 내구성")의 구현이다. `invocation.started`만 `synchronous=FULL`로 commit하고,
completion·cancel_requested·수집 ACK 표시는 같은 writer 연결에서 그 transaction만 `synchronous=NORMAL`로 commit한다(`spool.rs` `Writer::deferred`).
writer는 fsync로 덮인 가장 높은 sequence(`durable_seq`)를 기억한다. start commit이 끝나거나 checkpoint가 WAL을 모두 옮기면 올라간다.
수집 client에는 `sequence <= durable_seq`인 행만 넘기고, 그런 행이 없는데 덮이지 않은 행이 있으면 먼저 checkpoint한다.
`wal_autocheckpoint=0`이고 checkpoint는 명령 사이에서만 돈다: maintenance pass, 위의 poll, 1,024 명령마다(응답 뒤).

시험(`spool.rs` tests, 시험 전용 VFS `sync_vfs.rs`가 파일별 `xSync`를 세고 마지막 `xSync` 때의 파일 내용을 보관해 전원 손실을 모사한다):
`only_a_start_commit_fsyncs`, `power_loss_never_reissues_a_handed_out_sequence`(process crash 사본은 모두 유지, 전원 손실 사본은 start만 남고 sequence 2를 다시 배정하지만 넘긴 행은 모두 같은 sequence로 남음, idle poll이 checkpoint 뒤 나머지를 넘김),
`rows_wait_while_a_reader_stops_the_checkpoint_short`, `checkpoints_bound_the_wal`, `maintenance_checkpoints`. mutation 11개 중 10개가 실패했다.
살아남은 하나는 open 직후 `durable_seq`를 0 대신 최댓값으로 두는 것이다. 시작 때 maintenance pass가 첫 명령 전에 checkpoint하므로 다른 연결의 reader가 그 checkpoint를 막지 않는 한 동작이 같다.

AWS 측정(노드 A, t4g.small, gp3 xfs, `6632638` 기준 바이너리와 브랜치 `9d1bd54` 바이너리를 같은 노드에서, 운영자의 로컬 harness, state를 gp3와 tmpfs에 둔 proxy 4개, 호출마다 새 연결, 오류 0):

| 조건 | 기준 | 변경 |
|---|---|---|
| 동시성 1, 200회 × 5 교대, 추가 p50 중앙값(범위) | 3.44 ms (3.24–3.86) | 2.95 ms (2.67–3.50) |
| 같은 조건 p99 중앙값(범위) | 10.36 ms (9.70–12.98) | 10.72 ms (8.17–12.04) |
| 동시성 1, 1000회 × 5 교대, 추가 p50 | 3.54 ms (3.46–3.56) | 3.23 ms (3.08–3.39) |
| tmpfs 대조, 추가 p50(200회) | 0.62 ms | 0.64 ms |
| strace, 동시성 1, 1000회: WAL fsync/호출, `spool.db` fsync | 2.07, 16 | 1.01, 5 |
| strace, 동시성 8, 800회: WAL fsync/호출 | 2.04 | 1.03 |

run마다 변경 쪽 p50이 낮았다(200회 5/5, 0.36–0.77 ms. 1000회 5/5, 0.15–0.48 ms). tmpfs 쪽 차이는 −0.10–0.35 ms로 차이가 없다. 남은 추가 시간은 start fsync 하나(앞에 fsync가 없을 때 p50 2.42 ms)와 proxy 자체 약 0.6 ms다.
p99는 200회에서 차이가 없고, 1000회에서는 기준 42.0 ms(17.4–42.2), 변경 24.0 ms(23.6–25.5)다. 꼬리의 원인은 밝히지 못했다. strace를 걸면 호출이 7–8 ms로 느려져 귀속이 안 됐고, tmpfs 쪽 p99도 4.7–16.3 ms라 저장장치 밖의 잡음도 섞인다.

동시성 8(8 × 200, 5회)은 **결론 없음**이다. 두 바이너리 모두 gp3 쪽에서만 503 `audit_unavailable`이 났다. `tools/call` 기준 8000회 중 1609회, 변경 1221회. `ping`도 기준 1587회, 변경 877회이고 tmpfs 쪽은 `ping` 0회다.
`ping`은 registry 조회를 하지 않으므로 이 503은 조회 slot 한도가 아니다. 아래 `fix/proxy-lookup-503` 절이 계측한 writer queue 가득 참(`tx.capacity() == 0`)과 맞는다(추정, 이 run에서 계측하지 않음): completion을 writer task 하나가 차례로 append하므로, start fsync가 느린 gp3에서 지속 부하가 걸리면 queue가 먼저 찬다. proxy log의 "could not be stored locally" 경고는 기준 328, 변경 190회였다. 진단 때(8 × 100, proxy 2개)는 gp3 쪽 0회였다.
노드는 10:23–10:48 UTC에 켜졌고(약 0.8 노드시간, 약 $0.02) 끝난 뒤 둘 다 stopped를 확인했다.

미검증: 실제 전원 차단(모사만 함), Rocky 9·목표 VM, macOS의 `F_FULLFSYNC`, group commit(별도 PR).

## 2026-11-06 registry lookup 슬롯 부족으로 인한 503 수정 (`fix/proxy-lookup-503`)

증상(AWS node A, AL2023 aarch64, `3500adb`, state를 tmpfs에 둔 proxy): 동시성 8에서 `tools/call` 800회마다 4–13회가 503 `audit_unavailable`이었다. 같은 조건의 `ping` 1,600회와 state를 gp3에 둔 proxy는 0회였다. [validation.md](validation.md)는 정상 부하에서 거절 0을 요구한다.

원인: `invocation_sink.rs`의 registry lookup은 blocking pool 슬롯 4개(`LOOKUP_CONCURRENCY`)를 `try_acquire_owned`로 기다리지 않고 잡았고, 슬롯이 없으면 lookup 실패(`None`)로 처리해 start를 거절했다. registry 읽기는 하나의 mutex 아래에서 직렬로 돌기 때문에, 정상 registry에서도 5번째 이후의 겹친 lookup이 바로 거절됐다. gp3에서는 start가 fsync 뒤에 줄을 서서 겹침이 드물었다. 로컬 재현: 기존 코드에서 relay를 지나는 8 client × 100 `tools/call` e2e가 20회 중 5회 실패(503 1회 4번, 16회 1번)했고, 임시 계측에서 그 503은 슬롯 획득 실패에서 나왔다.

슬롯 상한이 지키던 것(T-13d producer 리뷰 F2, "lookup timeout 잔존 작업 상한"): timeout으로 포기한 lookup도 blocking 읽기가 끝날 때까지 슬롯을 쥐므로, 멈춘 registry가 잡는 blocking thread는 4개 이하다. 또 멈춘 registry에서는 client 재시도와 writer의 refusal 기록 경로가 기다리지 않고 바로 실패한다(writer task가 2초씩 멈추지 않음).

수정: lookup은 이제 자기 `LOOKUP_TIMEOUT`(2초) 안에서 슬롯을 기다린다(deadline은 슬롯 대기와 읽기를 합친 시간). 슬롯은 semaphore 대신 `LookupSlots`(빈 슬롯 수와 "슬롯을 잡은 lookup 중 가장 늦은 deadline"을 한 lock 아래에 둠, 해제 시 `Notify`로 대기자를 깨움)로 관리한다. 바로 실패하는 경우는 빈 슬롯이 없고 그 가장 늦은 deadline도 지났을 때, 즉 모든 슬롯이 자기 deadline을 넘긴 읽기에 잡혀 있을 때(registry가 멈춤)뿐이다. 슬롯 획득과 deadline 기록, 멈춤 판정이 같은 lock 안에서 일어나므로, 다른 lookup이 슬롯을 잡았지만 아직 시각을 기록하지 않은 틈에 판정해 정상 registry에서 503을 내는 경합(독립 리뷰 지적, 첫 수정의 `acquire_owned` 뒤 timestamp 방식)이 구조상 없다. blocking thread 상한 4는 그대로다. writer 동작: 멈춘 registry에서 슬롯이 찬 뒤 처음 최대 2초 동안은 즉시 실패가 아니므로 writer는 멈춘 구간마다 한 번 최대 2초를 기다릴 수 있고, 바쁜 정상 registry에서는 refusal 기록을 버리던 자리에서 최대 2초를 기다린다. writer의 refusal 기록 lookup도 같은 함수를 쓰므로, 겹침 때문에 refusal 기록이 `local_record_failed`로 잃어지던 경로도 같이 고쳐졌다(이 경로는 따로 측정하지 않음).

테스트: `lookups_beyond_the_slots_wait_for_a_busy_registry_and_proceed`(registry lock을 모든 슬롯이 찰 때까지만 잡음, 수정 전 `Refuse`), `a_lookup_arriving_as_a_slot_frees_waits_instead_of_failing_fast`(위 경합을 결정적으로 재현, 첫 수정에서 `Refuse`), e2e `concurrent_tool_calls_on_a_healthy_registry_are_not_refused`(8 × 100, AWS와 같은 모양), 기존 `a_stuck_registry_holds_a_bounded_number_of_lookups`는 슬롯 수 읽는 방법만 바꾸고 통과. mutation 8개는 PR 본문에 기록했다.

새로 찾은 별도 문제(이 PR에서 고치지 않음): 같은 e2e를 8 × 400으로 돌리면 3,200회 중 약 1,100회가 503이고, 계측상 원인은 lookup이 아니라 writer queue 가득 참(`tx.capacity() == 0`, `QUEUE_DEPTH` 1024)이다. 추정: start는 8개가 동시에 spool에 commit되지만 completion은 writer task 하나가 한 번에 하나씩 append하므로, 빠른 storage에서 지속 부하가 걸리면 queue가 쌓인다. 800회 이하 묶음에서는 1024에 닿지 않아 AWS run에서는 보이지 않았다. 이슈 등록과 수정 방향(group commit 등)은 orchestrator 판단으로 남긴다.

미측정: AWS 재확인, 동시성 32, Linux에서의 e2e 반복.

## 2026-11-06 AWS 실기 run I (상태 유지, 변형, 패키지)

`3500adb`(main, #495)에서 운영자가 로컬 harness로 같은 2노드 환경(t4g.small 2대, AL2023 aarch64, 커널 6.18.54, systemd 252)을 다시 띄워 세 단계를 실행했다. 시험서는 [aws-smoke-test.md §19](aws-smoke-test.md#19-aws-run-i-2026-11-06-utc)다. 빌드는 A에서 `cargo build --release --locked -p lodeline-server -p lodeline-proxy`(증분 193초, `lodeline-proxy 0.13.0`, rustc 1.99.1)다. 1·2단계는 SELinux Permissive(이전 실행과 같음), 3단계는 A만 Enforcing으로 돌렸고 끝나고 Permissive로 되돌렸다.

| 단계 | 구성 | 결과 |
|---|---|---|
| 1 상태 유지 §4–§13 | B의 proxy, D1 | 모두 통과. 10-25 H와 10-31 재시험과 숫자가 같다. 시나리오 27/27, ledger 22 completed·중복 0·canary와 도구 이름 0, drift added→removed(member_count 5, 6, 5), fixture `smoke_echo` 1·`deletes` 2·`cancels_matched` 1, privacy B 15·A 12 파일 0건(대조군 FOUND), offline replay 6(중복 0), 서버 없이 재시작 `Expired`·`forwarding: false`·401 → 복구 뒤 `Valid`·200, spool 32×200/48×503(upstream delta 32 일치)과 경계 호출 1건 `started`, disable 401 → enable 200, 관리 감사 seq 0–4 ok |
| 2 fixture 변형 §9–§10 (AWS 첫 실행) | B의 proxy, D1. 변형마다 fixture와 proxy를 재시작 | `--stateless`, `--initialize-sse`, 둘 다 모두 시나리오 27/27, ledger 22(표 동일), privacy B 15·A 12 파일 0건. fixture `deletes`는 stateless 0(proxy가 DELETE에 직접 응답), initialize-sse 2, 둘 다 0. `cancels_matched`는 모두 1. 둘 다 변형은 §17 로컬 리허설과 같다 |
| 3 패키지 + systemd | A 한 대, RPM(`packaging/build.sh proxy rpm`, 110초), A의 loopback fixture, Enforcing | 모두 통과, AVC 0건. 설치 직후 `disabled`·`inactive`, 라이브 `proxy.yaml` 없음, 8480 listen 없음. 시작 후 `Valid`·`forwarding: true`, NRestarts 0, 프로세스 context `unconfined_service_t`, state dir 0700. §9 27/27, ledger 22, privacy 16 파일(state dir, journal, `proxy.yaml`) 0건, offline replay 6, `systemctl restart`를 서버 없이 해도 유닛이 active로 남고(crash loop 없음) 401 → 복구 뒤 200, spool 32/48·delta 32, disable/enable, 감사 seq 5–9 ok. `systemctl stop` 0.04초, `outcome=Drained`, Result=success |

AVC는 Enforcing 구간(05:57:39–06:02:29 UTC)과 당일 전체에서 `ausearch -m avc,user_avc` 0건이다. 같은 구간에 `lodeline-proxy`의 SERVICE_START 4건이 잡혀 검색이 동작함을 확인했다. 처음 AVC 단계는 날짜 형식 오류로 실패해 시각만 쓰도록 harness를 고친 뒤 다시 조회했다.

관찰값(validation.md의 성능 조건이 아님, 패키지 proxy, release 빌드, 기본 한도). RSS 9.2 MiB(§9–§13 뒤) → 12.1 MiB(호출 2,000회 뒤), fd 17, 스레드 7로 뒤에도 같다. soak이 아니다. 순차 호출(동시성 1, 요청마다 새 연결) 200회를 5번 교대로 쟀고 전부 200이다. 직접 1.5–1.6 ms/호출, proxy 경유 5.0–5.8 ms(중앙값 5.2), 추가 약 3.6 ms다. 지연의 원인은 **프로파일하지 않았다.** proxy CPU는 약 1.04초 실행당 약 0.29초라 CPU 한계는 아니다. 같은 gp3 볼륨의 600 byte write+fsync 중앙값이 1.99 ms라서, 호출마다 하는 fsync가 추가 시간의 큰 몫일 것으로 추정한다. 프로파일이나 spool을 tmpfs에 두는 비교로 확인하기 전에는 추정이다.

성능 목표(100 calls/s 동시성 32의 p50/p95/p99, 32×60초 SSE, 1·8 MiB 경계 부하, 65-call 포화)는 측정하지 않았다. 고정 환경(Rocky 9, 4 vCPU/8 GiB, proxy cgroup 2 vCPU/512 MiB)을 t4g.small(2 vCPU/2 GiB 전체)이 만족하지 못하고, 별도 부하 서버·driver가 필요한데 validation.md가 Python smoke fixture를 성능 서버로 쓰지 못하게 하며 저장소에 load driver도 없다.

이번에 다시 읽지 않은 것: harness가 proxy-detail의 gap 목록을 출력하지 않아 `local_record_failed`와 `central_outage` gap은 확인하지 못했다(`started` 경계 호출은 확인함).

시험이 끝난 뒤 패키지, 유닛, listen, 파일 목록이 두 노드 모두 실행 전과 같음을 확인하고 노드를 중지했다.

미측정: vendor client(R, 별도로 승인된 compatibility probe 필요), D2 공개 HTTPS(공개 DNS 이름, 해당 이름의 인증서, 고정 IP, 방화벽 규칙 필요), x86_64, 성능 목표(load driver와 4 vCPU/8 GiB Rocky 9 호스트 필요), 제한된 proxy SELinux 도메인(존재하지 않음), 호스트 사이 패키지 경로, Rocky 9.

## 2026-10-29–31 spool hardening·실기 재시험

| PR | 작업 | 이슈 |
|---|---|---|
| #334 | agent spool GC가 sender의 실제 offset(경로·필드)을 읽도록 수정, 같은 날 rotation 세그먼트를 (날짜, seq) 순으로 정렬(sender 미전송 버그 포함) | #331 |
| #336 | spool·registry DB를 Unix에서 `SQLITE_OPEN_NOFOLLOW`로 열기(state dir은 canonicalize). Windows는 대응 수단이 없으나 support-matrix.md상 미지원이라 조치하지 않음 | #302 |
| #337 | `lodeline-proxy.service`에 `After=time-sync.target`. 대기 서비스는 chrony-wait(180초 상한)를 권장하고 systemd-time-wait-sync(timeout 없음)는 시계 없는 호스트에서 쓰지 않는다. AL2023(systemd 252, chrony 4.3)에서 확인 | #302 |
| #342 | quarantine 행을 `quarantined_at`이 Q(= 서버가 내려준 E, `event_retention_seconds`)보다 오래되면 maintenance pass에서 삭제(모든 code, `registry_conflict_original` 포함). E를 받기 전에는 삭제하지 않음. 결정 1 | #302 |
| #360 | by-index 422도 `MAX_CONSECUTIVE_SINGLE_QUARANTINES`(응답 8개, event 8개가 아님)에 응답 단위로 세고 count를 지우지 않는다. 200만 지운다. 409 by item과 424는 세지도 지우지도 않는다. 한도를 넘으면 stopped 상태로 backoff하고, status에 `central.ingest_stopped: true`와 `spool.state: degraded`를 보고하며, max backoff 주기(기본 300초)마다 event 1개만 quarantine해 뒤의 정상 event가 재개된다. 업그레이드 후 대기는 최대 360초(300초 + jitter 20%) | #339 |
| #356 | spool `events(acked_at) WHERE state = 1` 부분 인덱스 `idx_acked_at`을 추가하고 ack purge를 `acked_at` 순으로 바꿔 maintenance pass의 전체 scan 제거(기존 DB는 open 시 추가, `SCHEMA_VERSION` 유지). 1M unsent + 1M quarantined 600 byte에서 pass 120 ms → 18 ms(release, macOS). 남은 시간은 `oldest_unsent` | #345 |
| #387 | `oldest_unsent`가 ack batch마다 `idx_unsent_created`를 정렬하던 것을 `INDEXED BY idx_unsent`로 고쳐 순서대로 한 행만 읽게 함. plan 테스트 추가. 1M unsent(600 byte)에서 중앙값 21.5 ms → 0.002 ms(SQLite 3.45.0 bundled, opt-level 2 test build, 30회) | #359 |
| #387 | spool status의 `Full`과 admission 거절이 하나의 규칙 `admits(unsent, size, limit)`을 쓰도록 통일. status는 `event_max_bytes` 크기의 event가 들어가지 않으면 `Full`이고, 그보다 작은 event는 `Full` 중에도 들어갈 수 있다. `Ok`이면 허용된 모든 event가 들어간다 | #362 |
| #387 | stopped 상태에서 이름 없는 409/422 응답이 backoff를 지워 5초에 요청 2개가 나가던 것을 수정. 여러 event batch의 이름 없는 응답은 stopped이면 progress가 아니고, stopped의 느린 quarantine도 progress가 아니다. 이제 stopped는 max backoff(300초, jitter 20%)당 요청 1개이고 손실은 주기당 event 1개 이하. paused clock 테스트: 4500초 구간 요청 1750 → 11–19 | #363 |
| #389 | stopped 요청 간격 테스트가 가끔 실패하던 것(run 41317778315)을 수정. 원인은 테스트다: `jitter`의 하한은 정수 permille 800이라 300초 주기에서 정확히 240초 지연이 나올 수 있는데, 테스트는 `mul_f32(0.8)`(240.0000036초)과 비교했다. 하한을 `period * 4 / 5`로 바꿨고 제품 코드와 수치는 그대로. 수정 전 paused clock 2000회 중 60회 실패(회당 3.0%), 수정 후 24000회 실패 0 | #387 |
| #420 | `MAX_CONSECUTIVE_SINGLE_QUARANTINES` count를 `gap_queue.json`의 `single_quarantines`에 영속화. 응답이 event를 옮기기 전에 쓰고(crash 시 과대 계산만 가능), 200의 reset도 기록한다. 한도에서 재시작하면 바로 stopped이고 다음 느린 quarantine까지 max backoff 전체를 기다리므로 crash loop에서 추가 손실이 없다. 읽을 수 없는 `gap_queue.json`은 기존대로 시작 거부. 복구는 server 수정·업그레이드 후 다음 200. 재시작 단위 테스트 2개(수정 전 8 대신 12 quarantine) | #361 |
| `fix/proxy-registry-retention` | registry `entries` 보존(README "D-05 metadata registry (N9)" Retention 행). 60초마다 도는 retention pass가 ACK된 entry 중 snapshot과 대기 report가 부르지 않는 것을 표시하고 그때의 spool `last_assigned_sequence`를 기억한다. 다음 pass에서 spool에 그 sequence 이하의 행(unsent, 보존 중인 acked, quarantine)이 없으면 지운다. 두 pass 사이에 snapshot에 다시 나온 entry는 표시를 버리고 다음 pass에서 다시 표시한다(그사이 start가 그 entry로 조회되었을 수 있음). 서버 보존 기간 E는 확인하지 않는다(README Retention 행도 E를 조건으로 두지 않음). ACK되고 snapshot·대기 report·spool 행 어느 것도 부르지 않는 entry는 E를 받기 전에도 지운다. E는 quarantine 행을 통해서만 영향을 준다. quarantine 행은 Q = E가 지나야 사라지므로, E를 받기 전에는 quarantine 행이 부를 수 있는 entry만 남는다. 표시는 메모리에만 있고 재시작하면 더 높은 sequence로 다시 표시한다(더 오래 보존할 뿐). 표시 직전에 조회한 start가 표시 뒤에 append되면 지운 entry를 부를 수 있으며, 이때는 README "Not-yet-synced refs"대로 그대로 보내고 서버가 판정한다(서버는 ACK한 entry를 보존). 같은 정의가 다시 목록에 나오면 새로 저장하고 다시 올린다. 수정 전 실패 테스트 3개 | #307 |
| `fix/proxy-registry-retention` | inventory report backlog 상한. 대기 complete report는 256개(서버 `pending_previous` 한도와 같은 P1 시험값)까지 두고, 넘으면 scope key의 최신 snapshot이 아닌 가장 오래된 report를 거절된 report와 같은 경로로 버린다(chain의 다음 report는 `initial_baseline`이 되고 서버는 `baseline_restated`로 본다). 최신 snapshot의 report는 버리지 않으므로 상한은 256 + scope key 수다. 이 경우와 incomplete 64개 상한에서 버린 report를 status `registry.discarded_reports`에 센다(새 필드 없음, [decisions.md](decisions.md) 2026-11-03). report 하나를 버리는 일(report 삭제, snapshot 정리, 다음 report 재작성)은 transaction 하나다. client가 report를 읽어 보내고 정리하는 동안에는 listing의 상한 정리를 건너뛰고 다음 listing에서 한다(보내는 중인 report를 버리거나 그 다음 report를 바꾸지 않음). 수정 전 실패 테스트 2개(259개 보관, 0개 계산; 전송 중 정리로 1개 버림) | #307 |

- clock-jump guard는 시도 후 리뷰에서 되돌렸다(suspend가 jump로 계산되어 R 이후 재전송 위험). 대신 결정 4로 boot-clock age를 구현했다: 행마다 `(boot_id, boot clock)` stamp를 side table에 두고 같은 boot 안에서는 boot clock, boot가 다르거나 stamp가 없으면 wall clock으로 R·Q를 잰다(macOS는 개발 환경, Windows는 wall clock만). quarantine 정책은 #302 결정 1–4로 정함(https://github.com/Ju571nK/lodeline/issues/302#issuecomment-6537627891): Q = E purge, byte 상한 없음(`quarantined_bytes` 노출), replay·upload 없음, boot-clock 기반 age.
- 운영자 로컬 harness로 main에서 AWS 2노드 smoke 재실행(§3–§13, D1): 시나리오 27/27, ledger 22, privacy 0, outage replay 6, 재시작 fail-closed, spool 32×200/48×503(delta 32), disable/enable 정상, 감사 seq 0–4 ok.
- 미측정: vendor client, D2, stateless/SSE 변형, SELinux.
- 남은 P1: T-15(lodeline-manager#37), T-16, 후속 #302, #307, #279, #269.

## 2026-10-25 AWS 2노드 실기 (H)

`b17b2d2`에서 운영자가 EC2 2대(t4g.small, AL2023 aarch64)로 [시험서](aws-smoke-test.md#18-aws-run-h-2026-10-25-utc) §4–§13을 D1로 실행했다.
시나리오 27/27, ledger 22 completed·중복 0, privacy 0건, offline replay 6, 재시작 fail-closed, spool 32×200/48×503(upstream delta 32),
disable/enable, 관리 감사 seq 0–4 모두 통과. spool 경계 호출 1건이 `started` + `local_record_failed` gap으로 남았고
`central_outage` gap은 계약대로 `state: open`이며(close는 `sequence_gap`만), `started_at`/`ended_at`이 §12 서버 중지와 일치해 정상 기록·종료됐다. 서버 중지 3회 중 outage gap은 1건뿐인데, 연속 ingest 실패 3회(`OUTAGE_THRESHOLD`) 기준에 짧은 §11 중지가 못 미친 것으로 추정한다(재시도 횟수 미측정). Vendor client(R), D2, manager UI, systemd는 미측정.

## 2026-10-24 T-13d / T-12b2 착수

기준: main `e5612f8` (#313 merged), 작업 브랜치 `feat/proxy-invocations-sessions`.
사용자 요청: 두 작업의 구현·독립 리뷰·검증을 마무리한다. 외부 배포·실기 완료나 P1 전체 완료를 뜻하지 않는다.
Orca Run: `run_284f3b0923d3`.

| 작업 | 역할 / Dispatch | 소유 파일 | 상태 |
|---|---|---|---|
| T-12b2 호환성 gate | researcher / `ctx_b3121a18faa1` | `docs/research/sigil-proxy-t12b2-compatibility-2026-10-24.md` | 완료, 인용 정리 `ctx_3f6967d4e22e` completed/released |
| T-13d/T-12b2 분해·계약 점검 | planner / `ctx_1a60a1718a30` | 읽기 전용 | 완료, 사용자 요청으로 보존 terminal 종료 |
| 계약·실행 기록·통합 | orchestrator | 이 문서 및 필요한 proxy 스펙 문서 | 진행 중 |
| T-13d/T-12b2 구현·통합 | coder / `ctx_ac452c5b9280` | `crates/lodeline-proxy/**`, `crates/lodeline-proxy-e2e/**` | provider 세션 한도로 worker_done 없이 종료, abandoned/failed; WIP 보존 후 재배정 |
| initialize gate | coder / `ctx_a2df824d06cb` | `crates/lodeline-proxy/src/mcp/initialize.rs`만 | 격리된 base export에서 단위 18개·clippy·MSRV 통과, released |
| initialize buffer 상한 보완 | coder / `ctx_d0cc17fbd9a0` | 같은 parser 파일 단일 작성자 | 격리 base 단위 19개·fmt/clippy 통과, released; 통합 coder에게 소유권 반환 |
| 구현 계약 독립 검토 | reviewer / `ctx_4ecc09b97238` | 읽기 전용 | needs_changes R1/R2 문구 보완, 최종 코드 리뷰에서 재확인; released |
| producer 조기 독립 검토 | reviewer / `ctx_077cd7d07136` | `invocation_sink.rs` 중심 읽기 전용 | needs_changes (ACK 취소 중 orphan, lookup timeout 잔존 작업 상한 등); released |
| session/health 조기 독립 검토 | reviewer / `ctx_d86213826a64` | session·health·cancel 모듈 읽기 전용 | needs_changes (late binding mark, initialize session oracle, Debug redaction); released |
| AWS 시험 준비 | writer / `ctx_de36f4a2f324` | `aws-smoke-test.md`, `scripts/proxy-smoke/**` | provider 한도 abandoned/failed 이력; retry에서 scripts 복구·재검증 완료, terminal 종료 |
| 구현 재개·통합 | coder / `ctx_40bca12dbac6` | proxy/e2e 코드 (producer 파일 제외) | 구현 및 표적 테스트 완료, released; H1 별도 보완까지 최종 승인 |
| producer 마무리 | coder / `ctx_9d479bc88b33` | `crates/lodeline-proxy/src/invocation_sink.rs`만 | 구현 완료, 표적 회귀 12개 통과; 독립 검토 `ctx_60ce3b1dbc7a` needs_changes; H1/M2 보완 `ctx_4f8cba8e644f` 및 최종 H1 `ctx_dacf0769c76e` 완료, terminal 종료 |
| AWS 시험 준비 재개 | writer / `ctx_a99d825b0319` | runbook·`scripts/proxy-smoke/**` | 완료, 도구 단위 13개 통과; released. 최종 코드 로컬 예행 별도 |
| 통합 독립 리뷰 | reviewer / `ctx_bb6ebe5bdca9` → `ctx_6618094b71e4` | 읽기 전용 | 초기 needs_changes 수정 후 최종 approve; 모두 종료 |

최종 상태: H1 보완 `ctx_dacf0769c76e`, 독립 리뷰 `ctx_6618094b71e4`, 로컬 예행 `ctx_d8d4dce093de` 모두 완료/released. AWS 자원은 생성하지 않았다.
`/scripts/*` ignore의 예외로 시험 도구 소스만 추적한다. 생성한 토큰·인증서·실행 결과는 커밋하지 않는다.

### 최종 독립 리뷰 (2026-10-24)

`ctx_6618094b71e4`가 현재 변경 소스와 회귀 테스트를 읽고 **approve**했다.
초기 리뷰 결함을 수정한 후 현재·대기 작업 RAII loss accounting, pending start의 ACK/취소 경쟁,
포화 gap queue의 accepted-or-counted 인계와 lifecycle `Stopping` 오류 경계를 재검토했다.
독립 표적 실행은 producer 16, 실패 종료 1, HTTP session 14 + health 2, inventory queue 2,
initialize parser 19개 통과(exit 0). 실기·AWS·vendor client·전체 workspace 검증은 이 리뷰에 포함되지 않는다.
Inventory Drop/coalescing의 정확한 수명 경계는 정적 검토이며 saturation 회귀가 보조한다.
최종 producer SHA256 `7f0ac803370bd90053d49903415c980fed43aceafe46198c42809ad18b9632b3`,
lifecycle `3f2171a06f67d127bce535847805175d39f607d6b37b238968d9914ee129af29`.

### 확정 소스 통합 검증

- `cargo test -p lodeline-proxy -p lodeline-proxy-e2e --all-features`: **572 passed, 0 failed**, exit 0.
  실제 binary build 실패를 skip하던 두 E2E를 assertion으로 보완했고 현재 둘 다 실행·통과했다.
  중첩 compile 실패 0. 사전 workspace 검증 이후 변경된 proxy/e2e 전 범위를 다시 검증했다.
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`,
  `cargo +1.88 check --workspace --all-targets --locked`, `cargo fmt --all -- --check`,
  `git diff --check`: 모두 exit 0.
- 확정 소스 로컬 바이너리 예행 완료: stateful/stateless SSE 각각 27/27, ledger 각각 22 completed,
  privacy 0건. Offline replay 6 completed, spool 제한 31×200/49×503와 upstream delta31 일치,
  재시작 fail-closed 및 복구 통과. [시험서 최종 예행](aws-smoke-test.md#17-final-source-local-rehearsal-l-2026-10-24-utc). AWS 미실행.
- 사용자 요청으로 완료·중단 상태에 남아 있던 terminal 6개를 명시적으로 닫았다.
  예행 verifier도 완료 후 released. 현재 하위 에이전트는 모두 종료했다.

### 사전 통합 검증 이력

- Orchestrator fixture/helper 테스트 14개 통과 (exit 0). 누락·읽기 실패·빈 scan target은 실패로 처리한다.
- Workspace all-features 사전 검증 exit 0, 합산 2,477 passed. 다만 실행 중 source 변경으로
  중첩 binary build 두 번이 실패했고 기존 테스트가 local skip 처리했다. 이 결과는 최종
  production-binary 검증이 아니다. 해당 테스트를 fail-closed로 보완하고 최종 소스로 다시 실행한다.
- Producer H1/M2 보완 `ctx_4f8cba8e644f`: 14개 회귀 및 좁은 strict clippy 통과,
  SHA256 `994e798cb0534445fe5fd5d2dc9f10c2c9bbf800eecf6a242b9d92f2f9ecfb11`.
- MSRV `cargo +1.88 check --workspace --all-targets --locked` 및
  `cargo clippy --workspace --all-targets -- -D warnings` exit 0 (H1 최종 변경 전).
- 최종 통합 독립 검토 `ctx_6618094b71e4` 진행. Inventory worker Drop 및 connection JoinSet
  완료 항목의 지속 회수까지 확인한 뒤 코드 확정·로컬 예행을 진행한다.

### 2026-10-24 복구 체크포인트

Claude 작업자 두 명은 provider 세션 한도 메시지로 턴이 종료됐고 worker_done은 없었다.
실행 중 프로세스 종료를 추정하지 않고 Dispatch를 fence(abandon)했으며 파일을 보존했다.
이 WIP는 완료나 승인된 구현이 아니다. 같은 Task를 다른 사용 가능한 provider로 이어간다.

- initialize gate 단위 19개는 별도 base export에서 통과했다. 실제 tree 통합은 별도 확인한다.
- `inventory_route_scope` 구형 테스트는 초기 세션 미수립 대기로 멈춰 해당 테스트 프로세스만
  종료했다. 이후 작성자가 handshake+시간 상한을 보완해 4개 통과를 보고한 도구 출력이 있다.
- producer F1(ACK 중 future drop과 orphan start), F2(timeout 뒤 blocking 작업 상한),
  F3(inflight 예약 상한), loss retry/건강 표시를 현재 소스·회귀 테스트로 재확인한다.
  WIP에 Pending 상태와 lookup semaphore가 추가됐으나 최종 검증 전이다.
- session initialize oracle·Debug·마지막 active call 뒤 종료 hook은 수정 중이었다.
  route_health의 current-binding 검사와 table snapshot은 health mutex **안에서** 해야 한다
  (check-before-lock이면 늦은 이전 binding mark 또는 current() prune이 새 unsupported 상태를 지운다).
- 새 HTTP session/init/DELETE/health 회귀, 실제 server로 invocation 기록·offline replay·privacy E2E,
  full workspace·MSRV·CI 및 통합 독립 리뷰는 아직 완료가 아니다.
- AWS 시험서의 임시 로컬 예행은 실제 AWS/실제 vendor client 검증이 아니다.
  `scripts/proxy-smoke/` 링크가 실제로 갖춰졌는지, scratch 파일과 남은 테스트 프로세스를 확인한다.

인수 범위: PX-003/004/006–011/013–016, AC-03/04/05/06/07/08/12/15.
T-13d는 실제 중계 요청의 start durable ACK → 단일 upstream dispatch → cancel/completion 기록,
검증된 설정/협상에서만 actor·revision·protocol provenance를 가져오는 경로와 spool 실패 차단을 포함한다.
T-12b2는 세션의 principal·route 격리, cancel key의 세션 구분, JSON/SSE initialize 판정,
미지원 capability/version 거절·upstream cleanup, 초기화 이후 version header 규칙,
GET 405·DELETE 및 inventory session 종료 연결을 포함한다.
지원 revision(2025-11-25), relay-first 원문 보존, P1 observe 및 제품별 기존 compatibility gate를 유지한다.
세션 누락·stateless upstream·upstream POST404 등 세부 선택과 인수 기준은
[T-13d/T-12b2 계약](t13d-t12b2.md)에 고정했다. 현재 client 버전 확인은 로컬 정적 근거이며
기존 probe와 다른 버전의 proxy-path 실기 호환성을 주장하지 않는다.

## 2026-10-23–24 PR #313 병합 전 회귀 수정

기준: `d9e98f3`, T-13c / #312 / PR #313. 요구사항 PX-005/006/010/011,
인수 기준 AC-05/06, 계약 scope key·M2b·N11. 기존 호환성 gate와 P1 한계를 유지한다.

| 작업 | 역할 / Dispatch | 소유 파일 | 상태 |
|---|---|---|---|
| T-13c-fix | coder / `ctx_e37a41641c1f` | `crates/lodeline-proxy/**`, `crates/lodeline-proxy-e2e/**` 중 필요한 구현·회귀 테스트 | completed, 사용자 인계로 terminal retained |
| 실행 기록·통합 | orchestrator | 이 문서 | 로컬 검증 완료, PR 업데이트 |
| 독립 재리뷰 | reviewer / `ctx_05ece3268fd2` | 코드·회귀 테스트 읽기 전용 | approve (정적 검토, 테스트 재실행·실기 검증 아님), released |
| 자동 검증 | orchestrator / verifier | 읽기 전용 테스트 실행 | workspace 2,417 passed, 0 failed |

수정 대상:

- 요청 완료 시 최신 route scope를 조회하여 이전 upstream 응답을 새 upstream/credential scope의
  기준 목록으로 기록하는 경쟁 조건. 실제 전달에 사용한 불변 라우트와 같은 scope를 유지해야 한다.
- 일시 재시도 중단인 `Poisoned`를 `Quarantined`로 취급하여 conflict 없이 spool 이벤트를
  영구 rewrite하는 회귀. 실제 quarantine만 conflict rewrite를 허용한다.

수정 전 증거: 기존 표적 테스트 51개 통과와 별개로 scope 변경 중 요청 재현 테스트 실패.
Poisoned 경로는 독립 정적 리뷰와 orchestrator 코드 확인으로 확인했고 회귀 테스트를 추가한다.
완료 결과 (2026-10-24):

- `RouteSpec`/불변 `Route`가 scope를 보존하고, 실제 선택된 라우트의 scope를
  `CallRef`에 복사한다. `InventorySink`의 가변 scope map과 별도 publish 경로를 제거했다.
- `EntryCheck::Poisoned`를 분리해 재시도 중인 메타데이터의 이벤트를 변경 없이 전달한다.
  실제 `Quarantined`만 conflict rewrite를 허용한다.
- 신규 HTTP 회귀 테스트 4개는 `ConfigSync::on_fetch`로 설정을 적용하고 요청 전달 직전
  credential scope·upstream 변경과 route 삭제를 끼워 넣어 이전 scope 보존을 확인한다.
- Poisoned 회귀는 sync/async `CheckedSource` 모두 원문·ref 보존, gap 부재,
  unpoison+ACK 복구, 이후 실제 conflict의 원문 보존·rewrite·gap을 확인한다.
  이전 `verify_entry` 매핑으로 잠시 되돌렸을 때 실패하고 복원 후 통과했다.
- coder: `cargo test -p lodeline-proxy --all-features` 473 passed;
  `cargo test -p lodeline-proxy-e2e --test inventory_e2e` 4 passed.
- orchestrator: `cargo fmt --all -- --check`, `git diff --check`,
  `cargo clippy --workspace --all-targets -- -D warnings` 통과;
  `cargo test --workspace` 2,417 passed, 0 failed, 0 ignored.
- 독립 정적 리뷰 approve. GitHub 승인 리뷰나 실기 검증을 뜻하지 않는다.
  PR push 후 Windows·Linux·MSRV 등 원격 CI는 별도로 확인한다.

유지되는 한계: principal을 session 대신 사용하는 P1 동작, Windows inventory 미지원,
실제 클라이언트·운영 환경 실기 미검증. Poisoned 복구 회귀의 ACK는 store에 직접 적용하며,
기존 registry client retry 테스트를 대체하지 않는다. Poisoned member를 포함한 inventory
report 제외·drop 동작은 이번 event rewrite 수정 범위 밖으로 유지했다. 실제 병합은 하지 않았다.

## 2026-10-11 P1 1회차 배정 (기준 `2120415`)

| 작업 | 모델/역할 | 목표 | Spec | 소유 파일 | 이슈 |
|---|---|---|---|---|---|
| P0-exit-audit | sonnet (spec auditor, 읽기 전용) | P0 종료 조건·잔여 분류·추적성 | 전체 | 없음 | — |
| P1-plan | sonnet (planner, 읽기 전용) | T-10/T-11 구현 계획·슬라이스 | T-10/T-11 | 없음 | — |
| PR0 | sonnet (coder, worktree) | `lodeline-proxy-api` wire DTO crate + golden 테스트 | PX-005/006/010/011/016, AC-05/06 | `crates/lodeline-proxy-api/**`, workspace `members` | #244 |
| T-10 A–D | sonnet (coder, worktree, PR0 브랜치 기반) | `lodeline-proxy` 골격·bootstrap·limits·state_dir·rpm/systemd | PX-001/013/016, AC-07/12/14 | `crates/lodeline-proxy/**`, `packaging/` proxy 파일 | #245 |
| T-11 S1 | sonnet (coder, worktree, PR0 브랜치 기반) | server proxy 신원·등록, 404 `proxy_unknown` 선검사 | PX-008/009, AC-04 | `crates/lodeline-server/src/proxy/**` 외 배정 시 명시 | #246 |

진행: P0-exit-audit completed(코딩 착수 차단 항목 없음, 문서 gate 문구만 남음 → P0 종료 문서 반영). P1-plan completed(PR0 → T-10 갈래 A와 T-11 S1 병렬 → S2–S5 순차; app.rs·config.rs는 한 작성자). fixture 14 tests orchestrator 재실행 통과. PR0 coder completed → 독립 리뷰 needs_changes(M-1 serde 오류의 값 echo, M-2 validate 비재귀, L-1–L-4) → fix → 재확인 **approve**(차등 298건·canary 18건) → PR #248. T-10 A–D(#245): coder → 리뷰 accept with fixes(M1 origin 정규화·http 정책, M2 fd 기반 파일 검사) → fix(공유 verifier를 lodeline-proxy-api로) → 재확인 accept → PR #249(#248 위 stacked). T-11 S1(#246): coder → 보안 리뷰 approve-with-fixes(M1 판정 불가 issuer, M2 e2e 격리, M3 registry 로드) → fix → 재확인 approve(release 빌드에 test seeding 없음 확인) → PR #250(#248 위 stacked). T-10 E 패키징(#245): coder → 리뷰 request changes(H1 CI 포트 상수 오류, H2 릴리스가 미완성 binary 공개) → fix(전용 `lodeline-proxy` 사용자, 릴리스 제외) → 재확인 approve → PR #253 머지. T-11 S2a(#251): coder → 보안 리뷰 approve with changes(M1 fsync 중 registry 잠금, M2 승격 감사 트랜잭션 밖) → fix → 재확인 approve → PR #255 머지(Windows 빌드 import 수정 포함). 후속 이슈 #252(deb sysusers 공유 파일 충돌), #254(감사 체인 helper 공유).

### 1회차 머지 결과 (2026-10-11)

| PR | 작업 | 이슈 |
|---|---|---|
| #247 | P0 종료 문서 | — |
| #248 | PR0 `lodeline-proxy-api` | #244 |
| #249 | T-10 A–D `lodeline-proxy` 골격 | #245 |
| #250 | T-11 S1 신원·등록·404 guard | #246 |
| #253 | T-10 E 패키징(설치만, 비활성, 릴리스 제외) | #245 |
| #255 | T-11 S2a 관리 인증·감사·lifecycle·운영자 CLI | #251 |

남은 P1: T-11 S2b(CSR 서명), S3(config·status), S4(ledger·ingest), S5(projection·조회), T-12 relay, T-13, T-14, T-15(manager, lodeline-manager#37), T-16.
실기 미검증: Rocky 9 SELinux enforcing·systemd `is-enabled`(컨테이너에 systemctl 없음), x86_64 baseline.
교훈: unix 전용 코드의 import도 `cfg(unix)`로 막는다(Windows CI 실패 2회). 후속: `parse_entry_view`, ParseError 분류 marker 위조(T-11 S4), upload proxy_id 대조(server).

## 2026-10-12 P1 3회차 배정 (기준 `bbe48c8`)

| 작업 | 모델/역할 | 목표 | Spec | 소유 파일 | 이슈 |
|---|---|---|---|---|---|
| T-12c1 | sonnet (coder, worktree) | proxy config fetch·apply, #260 한도 min·verifier `not_after`·origin 공유 | PX-005/008/012/016, AC-04/12 | `crates/lodeline-proxy/**`, `crates/lodeline-proxy-api/**` | #263 |
| T-12c2 | sonnet (coder, worktree, T-12c1 뒤) | proxy status 보고, #260 503 `storage_limit`·422 처리 | PX-012/016, AC-12 | 같음 | #265 |
| 통합 e2e | sonnet (coder, worktree) | 실제 server + proxy, loopback mTLS 수명주기 | PX-005/008/009/012, AC-04 | `crates/lodeline-proxy-e2e/**`, `lifecycle.rs` test-util | #267 |
| 리뷰 | sonnet (reviewer, 읽기 전용) | 세 작업 독립 리뷰·재확인 | 해당 ID | 없음 | — |

진행:
- T-12c1: 리뷰 approve with fixes(M1 만료를 한 task에만 의존 → `TableHandle::current()`가 deadline 검사, M2 진행 중 fetch 만료 테스트, M3 재시작 rollback → `applied.json`에 `{revision, config_hash}`만 저장, M4 semaphore 이월, M5 테스트) → 재확인에서 M4가 적용 경로에 연결되지 않음 발견(R1) → 수정 → orchestrator 확인 → PR #264. control-plane §6.2에 applied mark와 복구 절차 추가.
- T-12c2: 리뷰 approve with fixes(M1 재시작 후 `status_sequence` 정체 → `sequence.json` 상한 저장·`accepted_snapshot_ignored`, M2 항목 없는 422의 gap 전체 격리 → snapshot-only 판별 후 단건 격리, L1·L3) → 재확인 approve → PR #266. §6.2에 sequence 행 추가.
- 통합 e2e: server·proxy 불일치 없음. 리뷰 approve(M1 disable 단계 주장 과장 → 주석·로컬 상태 assert, knob을 `test-util` feature로, 포트 경쟁 → pre-bound listener) → PR #268. 릴리스 workspace 빌드에서 `test-util` 비활성 확인(`cargo tree -e normal`).

### 3회차 머지 결과 (2026-10-12 ~ 10-14)

| PR | 작업 | 이슈 |
|---|---|---|
| #262 | 2회차 상태 문서 | — |
| #264 | T-12c1 config fetch·apply | #263 |
| #266 | T-12c2 status 보고 | #265 |
| #268 | server–proxy 통합 e2e | #267 |

후속: #260(T-11 S4 gap producer·queue 영속·placeholder 상태 필드·F1 연속 `state_applied=false` 경고·F2 단건 격리 모드 처리량), #269(e2e 미커버: TTL 만료·server 재시작·gap·`fp_next`·retire·TLS·503 boot gate·read API).
남은 P1: T-11 S4(ledger·ingest), S5(projection·조회, server 프록시별 read API 없음), S2b(CSR 서명), T-12b(MCP protocol), T-13–T-16.
실기 미검증: 변화 없음(Rocky 9 SELinux·systemd·x86_64 baseline). 통합 e2e는 로컬 프로세스 검증이며 실기가 아니다.
교훈: 작업자의 "연결했다" 보고는 production 경로 호출을 직접 확인한다(T-12c1 R1). 테스트 전용 진입점은 feature 뒤에 두고 릴리스 빌드에서 꺼져 있는지 확인한다.

## 2026-10-14 P1 4회차 배정: T-11 S4 ledger·ingest (기준 `4cea9de`)

| 작업 | 모델/역할 | 목표 | Spec | 소유 파일 | 이슈 |
|---|---|---|---|---|---|
| S4-plan | sonnet (planner, 읽기 전용) | S4 범위·슬라이스·미결 계약 | PX-010/011, AC-05/06 | 없음 | — |
| S4 A | sonnet (coder, worktree) | parse 오류 분류를 typed 신호로(marker 위조 차단), 413/429/503 code | PX-010/011, AC-05/06 | `crates/lodeline-proxy-api/**`, server `status.rs` 호출부 | #271 |
| S4 B1 | sonnet (coder, worktree, A 뒤) | server SQLite ledger: 중복·tombstone·gap·보존·한도·SV-1 | PX-010/011, AC-05/06 | `proxy/ledger.rs`, `proxy/mod.rs`, `config.rs`, `config_api.rs`(PUT 검사) | #274 |
| S4 C | sonnet (coder, worktree, B1과 병렬) | proxy ingest client·gap queue 영속·#260 F1/F2·상태 필드 | PX-011/012/016, AC-06/12 | `crates/lodeline-proxy/**` | #275 |
| S4 B2 | sonnet (coder, worktree, B1 뒤) | `POST /v1/proxy-events`·`/v1/proxy-metadata`·SV-2–5·sweep 예약 | PX-005/010/011, AC-05/06 | `proxy/{ingest,metadata,guard,mod,store}.rs`, `main.rs`(sweep spawn) | #278 |
| 리뷰 | sonnet (reviewer, 읽기 전용) | 각 갈래 독립 리뷰·재확인 | 해당 ID | 없음 | — |

결정(사용자, 2026-10-14): planner 추천안 전부 채택 — [decisions.md "T-11 S4 범위", "오류 code"](decisions.md).

진행:
- A: 리뷰 approve with fixes(L만: `storage_unavailable` 호출부, 진짜 Limit 유지 테스트, 테스트 이름) → PR #273. 오류 code 표는 PR #272.
- B1: 리뷰 approve with fixes(M1 PUT이 T ≥ R+M 미검사 → 다음 부팅 거부, M2 gap 닫기 range COUNT → 이차 비용·전 proxy 정체, M3 닫힌 gap까지 cap 집계 → 장기 backpressure, L 파일 크기 backstop·tombstone 별도 한도·NOFOLLOW·WAL TRUNCATE) → 재확인 approve(+단일 index 조회) → PR #276.
- C: 리뷰 approve with fixes(H1 닫힌 `central_outage` 재전송이 원본과 달라 409 → 서버에서 영구 open, M1 전송 중 갱신된 gap 삭제, M2 재시작 시 open outage 소실, M3 424 재전송 루프, M4 `persist_failed` 미표시, M5 서버 한도로 정상 이벤트 단건 격리 소진) → 재확인 approve(+marker 선기록) → PR #277. `run_ingest`는 producer(T-13/T-14) 전까지 production에서 시작하지 않음을 orchestrator가 확인.
- B2: 리뷰 approve with fixes(M1 body 읽기 timeout 없음 → slot 고갈, M2 재전송 중복에 SV-5 적용 → 422·격리, M3 flaky 테스트, M4 metadata 한도 전역·definition만 집계) → 재확인 approve → PR #280. 본문 `proxy_id` 불일치는 404 `proxy_unknown`(L5), 100개 초과는 413, body 읽기 timeout은 429 `rate_limited`.

### 4회차 머지 결과 (2026-10-14 ~ 10-15)

| PR | 작업 | 이슈 |
|---|---|---|
| #270 | 3회차 상태 문서 | — |
| #272 | S4 결정·오류 code 표 | — |
| #273 | S4 A parse 분류·오류 code | #271 |
| #276 | S4 B1 ledger store | #274 |
| #277 | S4 C ingest client·gap queue | #275 |
| #280 | S4 B2 ingest route·metadata·sweep | #278 |

후속: #279(registry 409 `metadata_ref`, metadata 보존, ingest `last_seen`, status 기반 tail gap→S5), #269(e2e 미커버), #260 남은 항목(상태 저장소 DB 이전, T-12b 항목, hardening).
남은 P1: S5(projection·조회), S2b(CSR 서명), T-12b(MCP protocol), T-13(registry entry 생성)·T-14(spool·이벤트 생성), T-15, T-16. 통합 e2e로 ingest 경로(이벤트 fixture → server ledger) 확인 필요.
실기 미검증: 변화 없음. ledger의 `synchronous=FULL` 내구성은 실제 전원 차단으로 검증하지 않았다.
교훈: 계약상 "같은 것의 재전송"은 원본과 바이트 단위로 같아야 한다(C H1, B2 M2). 공유 자원(slot·mutex·전역 한도)은 한 proxy가 독점할 수 없게 proxy별 상한을 함께 둔다(B1 M2, B2 M1·M4).

## 2026-10-17 P1 5회차 배정: T-11 S5 projection·조회 (기준 `37a3761`)

4회차 마무리: #283(ingest 403 문구), #285(ingest 통합 e2e, #282) 머지. #285는 로컬 rustc가 CI stable보다 오래되어 deprecated `fetch_update` 경고를 놓쳤다가 수정했다.

| 작업 | 모델/역할 | 목표 | Spec | 소유 파일 | 이슈 |
|---|---|---|---|---|---|
| S5-plan | sonnet (planner, 읽기 전용) | S5 범위·슬라이스·미결 계약 | PX-006/010/011/012/016, AC-05/06/12 | 없음 | — |
| S5 A | sonnet (coder, worktree) | ledger v2·저장 projection·invocation 단위 보존 정리·읽기 API | PX-006/010/011/012/016, AC-05/06/12 | `proxy/ledger.rs`, `proxy/projection.rs` | #286 |
| S5 B | sonnet (coder, worktree, A 뒤) | status 기반 tail gap·ingest `last_seen` | PX-011/012, AC-06/12 | `proxy/{status,store,ingest}.rs`(+ledger tail 경로) | #289 |
| S5 C | sonnet (coder, worktree, B와 병렬) | 조회 API 4개·cursor·필터·인증·`route_of` 수정 | PX-006/010/016, AC-05/06/12 | `proxy/query.rs`, `app.rs`, `mgmt.rs`, `registry.rs`(+B 머지 뒤 ledger·store·status 일부) | #290 |
| S5 e2e | sonnet (coder, worktree) | 실제 mTLS로 ingest→projection→조회 | AC-05/06/12 | `crates/lodeline-proxy-e2e/tests/server_proxy_query_e2e.rs` | #293 |
| 리뷰 | sonnet (reviewer, 읽기 전용) | 각 갈래 독립 리뷰·재확인 | 해당 ID | 없음 | — |

결정(사용자, 2026-10-17): planner 추천안 전부 채택 — [decisions.md "T-11 S5 범위"](decisions.md). 계약 [OPEN] 정리: `proxy.read` P1 모델, `limit` 범위 밖 422, 서버 시각 `status_as_of`, gap endpoint 없음, `invalid_cursor`·`invalid_filter` 확정, flag `event_limit`(P-8).

진행:
- A: 리뷰 approve with fixes(M1 invocation당 재계산 이차 비용 → writer 정체, M2 다중 proxy 범위 불가, M3 tail 닫힘 기록이 빠진 범위를 닫힘으로 표시, M4/M5 필터·gap 조회 전체 scan·단일 읽기 mutex) → 수정(256개 상한·`event_limit`, 읽기 pool 4·조회 5 s 제한, index) → 재확인(R1 cancel이 완료를 밀어냄, R2 batch마다 O(k) COUNT, 필수 scope) → approve → PR #288.
- B: 리뷰 approve with fixes(M1 ledger에 없는 epoch로 닫힐 수 없는 tail gap 반복 생성 → 자기 gap 한도 소진, L1 `last_seen` 수 ms 역행) → 수정(모르는 epoch tail은 proxy당 하나) → approve → PR #291.
- C: 보안 리뷰 approve with comments(M1 `status_as_of`가 proxy 시계, M2 목록 행마다 ledger 호출, M3 단건 조회가 proxy 수만큼 조회) → B 머지 뒤 rebase하여 수정(서버 시각 `status_received_at`, 일괄 gap 수, 단일 owner 조회, 요청당 ledger 호출 상한 테스트) → approve → PR #292.
- e2e: 리뷰 approve with fixes(M1 AC-05 검사가 header 미포함, L1 양성 대조 약함, L3 재시작 rebind, L4 고정 날짜의 gap이 보존 기간 뒤 사라질 시한폭탄) → 수정 → PR(아래).

### 5회차 머지 결과 (2026-10-17 ~ 10-18)

| PR | 작업 | 이슈 |
|---|---|---|
| #283 | ingest 403 문구 | — |
| #285 | S4 ingest 통합 e2e | #282 |
| #287 | S5 결정·`event_limit` | — |
| #288 | S5 A ledger v2·projection·읽기 API | #286 |
| #291 | S5 B tail gap·`last_seen` | #289 |
| #292 | S5 C 조회 API | #290 |

후속: #279(registry 409 `metadata_ref`→T-13, metadata 보존, `stale_after` 설정값화 → #538에서 완료), #260(proxy status 보고의 `last_assigned_sequence`·spool이 T-13/T-14 전까지 고정값 → 실제 proxy로는 tail gap이 아직 생기지 않음), #284(e2e helper 공유), #269.
남은 P1: S2b(CSR 서명), T-12b(MCP protocol), T-13(registry entry 생성)·T-14(spool·이벤트 생성), T-15(manager, lodeline-manager#37), T-16.
실기 미검증: 변화 없음. 조회 API의 실제 TLS 검증은 e2e(macOS 로컬·CI)까지이며 Rocky 실기·SELinux·systemd는 하지 않았다.
교훈: 병렬 갈래가 같은 파일을 필요로 하면 먼저 끝난 갈래를 머지하고 rebase한 뒤 소유권을 넘긴다(C 2단계). 고정 날짜 fixture는 보존 정리가 있는 경로에서 시간이 지나면 깨진다(e2e L4).

## 2026-10-20 P1 6회차 배정: T-12b1·T-13·T-14 (기준 `ad63551`)

결정(사용자, 2026-10-20·10-21): [decisions.md "T-13/T-14 범위"·"T-13a/T-13b 후속 결정"](decisions.md).

| 작업 | 모델/역할 | 목표 | Spec | 소유 파일 | 이슈 |
|---|---|---|---|---|---|
| 골격 | orchestrator | `mcp`·`spool` 모듈 자리, 결정 기록 | — | `lib.rs`, `Cargo.toml`, decisions.md | — |
| API DTO | sonnet (coder, worktree) | inventory 보고 DTO, `ErrorItem.metadata_ref` | PX-005/016, AC-02 | `crates/lodeline-proxy-api/**` | #298 |
| T-14a | sonnet (coder, worktree) | SQLite WAL spool, fsync 뒤 ack, 한도·격리 | PX-011/012, AC-06/12 | `lodeline-proxy/src/spool.rs` | #297 |
| T-12b1 | sonnet (coder, worktree) | MCP 요청·응답 분류, `ObservationSink`, cancel | PX-003/004, AC-07 | `lodeline-proxy/src/mcp/**` | #299 |
| T-14b | sonnet (coder, worktree) | spool을 lifecycle·status 보고에 연결 | PX-011/012, AC-06/12 | `lifecycle.rs`, `status_report.rs`, `ingest_client.rs`, `state_dir.rs`, e2e | #305 |
| T-13a-server | sonnet (coder, worktree) | inventory 수신·snapshot/drift projection·조회 | PX-005/006, AC-02 | `lodeline-server/src/proxy/inventory*.rs`, `ledger*.rs`, `query.rs`, e2e | #304 |
| T-13b | sonnet (coder, worktree) | registry key·JCS·registry 저장소·inventory 엔진·upload client | PX-005, AC-02/05 | `lodeline-proxy/src/{jcs,registry_key,registry_store,inventory,registry_client}.rs` | #306 |
| 리뷰 | sonnet (reviewer, 읽기 전용) | 각 갈래 독립 리뷰·재확인 | 해당 ID | 없음 | — |

진행:
- T-14a·T-12b1·DTO: 리뷰 지적(spool 유지보수 굶주림·조용한 재생성·용량 계산, id 없는 요청 미관측·중복 key·중복 in-flight id) 수정 뒤 재확인 → 머지.
- T-14b: 리뷰 지적(gap 인계 overflow, set-aside 충돌 구간, 쓸 수 없는 URL은 시작 오류) 수정. Rocky CI에서 일시적 tail gap으로 e2e가 실패해 "열린 gap 없음"으로 고침 → 머지.
- T-13a-server: 리뷰 지적(이차 비용 resolve, gap 한도가 snapshot을 막음, 대기 노화, 멱등 table) 수정. 후속 결정 1·2 반영 뒤 rebase하면서 #308의 e2e가 이전 tail 규칙을 기대해 고쳐 씀.
- T-13b: 리뷰 지적(discard 뒤 chain 끊김, 단일 413/422 정체, 충돌 gap 충돌 안전, cursor 정체성, 424 반복, poison은 일시 정지, 결정적 `gap_id`) 수정. 후속 결정 3·4 반영.

### 6회차 머지 결과 (2026-10-20 ~ )

| PR | 작업 | 이슈 |
|---|---|---|
| #296 | 골격·T-13/T-14 결정 | — |
| #300 | inventory DTO | #298 |
| #301 | T-14a spool | #297 |
| #303 | T-12b1 MCP 분류 | #299 |
| #308 | T-14b spool 연결 | #305, #260 |

후속: #302(spool 만료 시계·NOFOLLOW·격리 한도), #307(registry entry 보존·보고 backlog).
T-12b2로 넘김: cancel key에 session 포함, upstream initialize 판정, m5 version header 누락 규칙.
T-13c로 넘김: `StatusBuilder::set_registry(client.health_probe())` 연결, `sync_stalled`에 ingest 424 보류 정체 합산, probe를 `spawn_blocking`으로.
T-13d로 넘김: `Admission`을 `Proxy`에 전달, 비울 수 없는 spool은 fail closed.
실기 미검증: spool fsync·재시작 복구, inventory 수신은 macOS 로컬·CI e2e까지. Rocky 실기·SELinux·systemd는 하지 않았다.
교훈: stacked PR의 base를 `--delete-branch`로 머지하면 위 PR이 자동으로 닫힌다. base를 지우기 전에 위 PR의 base를 main으로 바꾼다. 규칙을 바꾸는 갈래는 rebase 뒤 전체 workspace 테스트를 돌린다(다른 갈래의 e2e가 이전 규칙을 기대했다).

## 2026-10-11 P1 2회차 배정 (기준 `f656b5c`)

| 작업 | 모델/역할 | 목표 | Spec | 소유 파일 | 이슈 |
|---|---|---|---|---|---|
| T-12a | sonnet (coder, worktree) | raw relay·목적지 검사·한도·listener TLS | PX-003/004/008/014/015, AC-07 | `crates/lodeline-proxy/**` | #258 |
| T-11 S3 | sonnet (coder, worktree) | server config 발급·status 수신 | PX-005/008/012, AC-04/12 | `crates/lodeline-server/src/proxy/**` 외 배정 시 명시 | #257 |

진행: 두 작업 모두 coder → 독립 리뷰(sonnet) → fix → 재확인 blocker 없음 → PR. CI 1차 실패 2건은 orchestrator가 수정했다.
- #261(ubuntu): verifiers 파일 stamp가 ctime만으로 권한 변경을 감지해, 한 timestamp tick 안의 chmod 두 번이 구분되지 않았다(실제 결함). stamp에 mode·uid 추가.
- #259(macOS): TLS 테스트 인증서를 runner의 PATH `openssl`이 만들면 webpki가 `ExtensionValueInvalid`로 거부. server e2e와 같은 openssl 탐색 순서·`OPENSSL_CONF` 제거·CA 서명 leaf(RSA, 고정 serial)로 수정. runner openssl의 정확한 원인은 미확정.

### 2회차 머지 결과 (2026-10-12)

| PR | 작업 | 이슈 |
|---|---|---|
| #259 | T-12a proxy relay | #258 |
| #261 | T-11 S3 config·status | #257 |

후속 #260: 한도 min(local, remote), verifier `not_after`, origin 함수 공유, SV-5 이전 scope id 허용, 503 storage_limit, 인코딩된 body 관측 불가, T-12b(session·DELETE·GET·cancel·batch), 대역폭·IP별 한도, https upstream 테스트.
남은 P1: T-12c(proxy 측 config 적용), T-12b, T-11 S2b(CSR 서명), S4(ledger·ingest), S5, T-13–T-16.
교훈: 테스트용 인증서는 openssl 구현(LibreSSL/OpenSSL)마다 결과가 다르다. 기존 server e2e helper 방식을 따른다.

## 2026-10-10 3회차 배정 (기준 `46cc990`, 브랜치 `docs/proxy-p0-round3`)

orchestrator가 작업별로 하위 모델을 직접 지정한다(판단 작업 sonnet, 기계적 검증 haiku). 하위 에이전트는 추가 위임하지 않는다.

| 작업 | 모델 | 목표 | Spec | 소유 파일 |
|---|---|---|---|---|
| W1 | sonnet (researcher) | server·manager 인증 표면 재조사, D-02 선택지 | PX-008/009/012/014/016, AC-04/08/13, D-02 | `docs/research/sigil-proxy-auth-surfaces-2026-10-10.md` |
| W2 | sonnet (coder) | D-03 retention·projection·query DTO·semantic validation·m6 집계, D-05 registry DTO·key rotation·drift 이벤트, status DTO | PX-005/006/010/011/012/016, AC-02/05/06/12, D-03/05 | `contracts/{ledger-and-query.md, registry.md, registry-entry.schema.json, proxy-status.schema.json, check_schema.py}` |
| W4 | sonnet (coder) | PX-001·PX-004 인수 시나리오, P1 support matrix, AC-12 P1 범위, 추적표 | PX-001/004/013, AC-12 | `spec.md`, `validation.md`, `support-matrix.md` |
| W3 | sonnet (coder) | D-02 control-plane 계약 (W1 이후) | PX-008/009/012/014, AC-04/08/13, D-02 | `contracts/control-plane.md` |
| 리뷰 | sonnet (reviewer) | W2·W3·W4 독립 리뷰 | 해당 ID | 없음 |
| 검증 | haiku (verifier) | checker 재실행·위생 스캔·링크 검사 | — | 없음 |
| W5 | sonnet (researcher, 읽기 전용) | support-matrix undecided 7개 기능의 P1 범위 권고 → completed, decisions.md "P1 기능 범위"로 확정(subscribe·GET은 사용자 결정) | PX-003/004, AC-07/15, D-01 | 없음 |

진행: W4 completed (AC-14·AC-15 추가, support-matrix 신규, orchestrator가 plan.md AC 연결·기타 OS=P1 미지원 반영) → 리뷰(sonnet) 진행 중. W1 completed ([인증 표면](../../research/sigil-proxy-auth-surfaces-2026-10-10.md)) → W3 배정. W4 리뷰 F1–F8 반영 + support-matrix 7개 행 결정 반영(남은 undecided: D-04 한도 수치 1개). W2·W3 completed → 독립 리뷰(sonnet). W3 리뷰 needs_changes(H1–H3, M-1–M-10, L1–L5; W1 소스 주장 전부 확인) → W3-fix completed(control-plane v0.2, status endpoint `POST /v1/proxy-status`로 통일) → 재확인: 기존 지적 전부 해결, 신규 N-1(high: config 범위로 upstream 자격증명 유출)·N-2·N-3 → W3-fix-2·3 completed → 재확인 **approve**(control-plane, D-02 자체는 사용자 결정 대기). W2 리뷰 needs_changes(F1 high + F2–F14) → W2-fix completed(+status 정렬: config_hash·apply_failed·config_hash_mismatch·disabled) → 재확인 **approve**(checker 독립 재실행 exit 0, F1 회귀 시 exit 1 확인). flag-not-reject 결정 decisions.md 기록. W6 contracts README 통합(sonnet, v0.4) → 독립 리뷰 needs_changes(H1: 404 proxy_unknown을 규칙화 → 후보로 환원, 동결 403 기준 유지; M1–M5, L1–L4) → W6-fix·fix-2 → 재확인 blocker 없음. W2-fix-2(invocation GET 범위 밖 404, 존재 oracle 제거), W3-fix-4(404를 recommended/candidate로 표기). haiku 검증: checker exit 0·`-O` exit 2, JSON 4/4, 링크 75/0 broken, 경로·IP·토큰·금지 용어 없음. **사용자 결정(2026-10-10): 추천안 전부 채택** — D-02 항목 1–8(contract 수준 확정), 404 `proxy_unknown`(D-03 ingest 403 대체), O-1 A, D-04 한도=P1 초기 기본값. W2-fix-3·W3-fix-5/6·W6-fix-3/4로 전파, 최종 교차 일관성 검사 stale 문구 5건 정리. 남은 [OPEN]: 경로 이름, message 문구, disabled/retired HTTP status, batch client 응답, legacy 헤더 감사 reason 상수, SV-1/3/5.

## 2026-10-10 배정

| 작업 | 역할/인스턴스 | 목표 | Spec | 소유 파일 |
|---|---|---|---|---|
| P0-spec-audit | spec-auditor (읽기 전용) | 추적성·P0 종료 조건·배정 적합성·선행 가능한 P1 작업 점검 | 전체 PX/AC, D-01–05 | 없음 (orchestrator에 보고) |
| P0-targeted-rereview | review-lead (reviewer) | R1–R3 수정·lifecycle·fixture 독립 재리뷰 | PX-003/006/007/010/011/015, AC-03/05/06, D-02/03 | `review-p0-followup.md` |
| T-01 resume | coding-lead (coder, probe 한정) | SDK vs raw relay, MSRV 빌드, 실제 client HTTP 왕복 | PX-003/004/008/015, AC-07, D-01/02 | `scripts/proxy-p0/probes/**`, `docs/research/sigil-proxy-t01-probe-2026-10-10.md` |

## 작업 보드

| 작업 | 상태 | 산출물/증거 | 남은 조건 |
|---|---|---|---|
| T-00 | done: source survey | [저장소 조사](../../research/sigil-proxy-repository-survey-2026-09-27.md) | 실기 결과를 뜻하지 않음 |
| T-01 | done: evidence + 독립 리뷰 + fix (2026-10-10) | [T-01 probe](../../research/sigil-proxy-t01-probe-2026-10-10.md): rmcp 0.16 typed 경로는 unknown field 유실·version allowlist 없음; raw hyper relay 10/10 byte 동일; Claude Code 2.1.296·codex 0.162.0 실제 HTTP 왕복(macOS loopback) | 프록시 경유 재측정·Linux는 P1 실측(decisions.md "P0 종료"). MSRV #240 해결(PR #241) |
| T-02 | done: contracts v0.4 + control-plane·ledger·registry (독립 리뷰 approve, PR #243) | [계약](contracts/README.md), checker PASS 53/271 + W2 | 남은 [OPEN]은 P1 담당 작업에서 확정 |
| T-03 | done: fixture preparation | [검증 계획](validation.md), smoke + 14 self-tests 통과 | T-01 revision 정합성, 실제 proxy benchmark/E2E |
| P0-review | done: needs_changes | [초기 리뷰](review-p0.md), R1–R3 | 후속 수정 독립 검토 |
| T-02-fix | done: coder report + tests | contracts/만 수정, coordinator checker 재실행 통과 | 독립 승인 아님 |
| P0-targeted-rereview | done: needs_changes (2026-10-10 review-lead) | [재리뷰](review-p0-followup.md): R1–R3 해결, 신규 major N1–N4·N9(metadata registry offline 모순), minor N5–N8. checker 24/60, smoke, 14 tests 통과 (승인 아님) | contract owner가 N1–N4·N9 수정 → 표적 독립 재확인. D-02는 N3, D-05는 N9 결정 전 종료 불가. N4·revision 고정은 D-01 결과와 함께 처리 |

## 결정과 다음 작업

[결정 기록](decisions.md)의 "P0 종료" 절이 잔여 항목과 담당 작업을 기록한다.

1. PR0 `lodeline-proxy-api`(#244): coder → 독립 리뷰 → 검증 → PR.
2. PR0 뒤 병렬: T-10 `lodeline-proxy` 골격(#245), T-11 S1 신원·등록(#246). 파일 소유가 겹치지 않게 배정한다.
3. 이후 T-11 S2(관리 인증·운영자 CLI) → S3(config·status) → S4(ledger·ingest) → S5(projection·조회). app.rs·config.rs는 한 작성자.
4. T-12 relay는 T-10 골격 뒤. T-15 manager는 lodeline-manager#37과 그 저장소 지침에 따른다.

## 실행 이력

| 역할/작업 | Task | Dispatch | 결과/정리 |
|---|---|---|---|
| T-00 | task_8effdc8ddb34 | ctx_7cca1b7a0087 | succeeded, released |
| T-01 | task_8a942cd9d0a2 | ctx_3e7856e537a5 | session restore failure, stopped |
| T-01 retry | task_8a942cd9d0a2 | ctx_64bc0eeaa75a | session restore failure, stopped |
| T-03 | task_8ef4195c1ee4 | ctx_913145acde55 | tests written, session restore failure, stopped |
| T-03 retry | task_8ef4195c1ee4 | ctx_d26b47a10bb9 | docs completed, succeeded/released |
| review | task_e8c5761b056a | ctx_ae5cff21b3e8 | findings delivered, succeeded/released |
| fixes | task_3fd3cf9f0136 | ctx_6f6279a00c6f | fixes delivered, succeeded/released |
| re-review | task_019b8018bdcc | ctx_ced4fae98e2a | observed shell parse failure, stopped |
| re-review retry | task_019b8018bdcc | ctx_4876e7ff14cd | session restore failure, stopped |
| spec-audit | 2026-10-10 | spec-auditor | needs_changes 보고 (D-01 MSRV 모순, 추적성·stale 문서, 배정 보정), completed |
| re-review (resume) | 2026-10-10 | review-lead | needs_changes 보고, completed. 기존 체크포인트를 덮어썼다가 정정 지시 후 원문을 맨 위로 복원 |
| T-01 (resume) | 2026-10-10 | coding-lead | completed; 하위 위임 sonnet(raw relay)·haiku(MSRV 빌드). toolchain 1.78/1.85/1.88/1.89.0 추가 설치 |
| T-01-review | 2026-10-10 | review-lead | needs_changes 보고 (B1 blocker, M1–M4, m1–m8), completed. 핵심 측정 3종 재현 일치 |
| T-01-fix | 2026-10-10 | coding-lead | completed: B1/M1–M4/m1–m8 반영, compare.py·server_probe.py 재실행 통과, client 재실행 없음 |
| T-02-fix-2 re-check | 2026-10-10 | review-lead | completed: N1–N4·N7–N9 계약 범위 해결(주장 전부 재현), 신규 major M1(state loss)·M2(batch/registry liveness)·M3(cancel 순서), minor m1–m6. D-03/D-05 종료 불가 권고 |
| D-01 후속 결정안 + T-01 정정본 리뷰 | 2026-10-10 | review-lead | completed: B1·m5 승인(m5 근거 정정), M3 보완 후 승인, M4 수정(dispatch 안 함), M2는 codex 2025-06-18 결과 명시 필요, tasks는 route 단위 거절 권고. T-01 정정 전부 반영 확인. R1은 keyed ref에서도 유지 |
| T-02-fix-3 (M1–M3, m1–m5) | 2026-10-10 | contract-coder (소유: contracts/**) | completed: contract v0.3, checker PASS 43/196 (+dedup 10, batch 4, registry 4, ref 5), -O/-OO·no-format exit 2. 중간 정정 2–5 미반영 |
| T-02-fix-3b (tasks route 거절, upstream_version_unsupported, modern 요청 감사, key_id 고유성) | 2026-10-10 | contract-coder | completed: checker PASS 48/234, -O·no-format exit 2 |
| v0.3 + fix-3b 표적 재확인 | 2026-10-10 | review-lead | completed: M1·M2a·M2b·M3·m1–m5 해결, 신규 major N10(params.task 거절이 2025-11-25 tasks 규칙 위반), minor N11–N14. D-03/D-05 종료 불가 |
| T-02-fix-4 (N10–N14, task handle route 표시, entry hash 검사) | 2026-10-10 | contract-coder | completed: checker PASS 53/271 (+model 35), -O·no-format exit 2 |
| T-02-fix-4 최종 재확인 | 2026-10-10 | review-lead | completed: 신규 finding 없음, D-03 ingest 하위 계약 동결 권고 |
| T-02-fix-2 (N1–N4·N7–N9) | 2026-10-10 | contract-coder (소유: contracts/**, design.md:47) | completed: schema 후보 v0.2, checker PASS 40/169 (+dedup 7, ref 5), format 미설치 시 exit 2 |

복구 중 파일을 덮거나 작업을 성공으로 재분류하지 않았다. P0 산출물은 `97db268`로
main에 커밋·push되었다. 외부 배포·manager 변경·사용자 MCP 설정 변경은 하지 않았다.

## 2026-11-28 Per-route private destinations (PX-014, AC-08)

Config PUT accepts `allow_private_destination` per route and records the effective values in the management audit. The config DTO omits false values to preserve existing hashes. A follow-up will apply the field in the proxy and verify forwarding end to end.

## 2026-11-28 Apply private destinations in the proxy (PX-014, AC-08)

Config sync carries `allow_private_destination` into the route table. The proxy uses it to allow private HTTPS destinations on opted-in routes. HTTPS loopback, link-local, unspecified and cloud metadata stay refused for both field values. Plain HTTP loopback stays allowed. HTTPS loopback PUT acceptance remains part of the server's tested contract.

The real server and proxy test sends an opted-in private literal through config PUT, waits for the proxy to apply the route, and checks that the request reaches the connection step. The relay test covers the two flag values with a private DNS answer.

## 2026-11-28 Describe per-route private destinations in the guide and smoke runbook (PX-014, AC-08)

The install guide section 2.1 and the AWS smoke runbook sections 1.1 and 16 now describe the shipped `allow_private_destination` route field: default false, `true` allows RFC 1918, RFC 6598 and `fc00::/8` for HTTPS, and loopback over HTTPS, link-local, `fd00::/8` and cloud metadata stay refused for both values. The guide's config section names the field and the upgrade-the-proxy-first rule. Docs only. No code, reason, field or wire change.

## 2026-11-28 Record AWS run J in the proxy spec docs (PX-014, AC-08)

The AWS smoke runbook gains section 20, the record of run J on `5f151ba5`: per-route private destinations, config PUT by the management CLI, TTL expiry, the fail-closed cases, the JSON-RPC batch response, the fixture variants and the packaged proxy under SELinux Enforcing. It states what the run did not cover, mainly an upstream 200 through a private route. validation.md gets one dated paragraph that names the AC rows run J supports and says the results tables above it were not rerun. Docs only. No code, reason, field or wire change.

## 2026-11-28 Smoke fixture sends without Nagle, and a Troubleshooting entry (PX-014)

The smoke fixture handler sets `disable_nagle_algorithm = True`. On Linux the proxied smoke calls took about 50 ms each with the old fixture and 3 to 4 ms with the setting, against about 1 ms direct; the stall was the fixture's second write waiting for the proxy's delayed ACK on a reused upstream connection. The install guide's Troubleshooting table gains a row for "proxied calls take about 40 ms more than direct calls". The AWS smoke runbook section 20.2 gains one dated note. No proxy code change. The older P0 fixture under `scripts/proxy-p0` is not changed: it is a pinned probe of the P0 spike, not the smoke upstream.

## 2026-11-30 Record the vendor-client run in the proxy docs

The support matrix section 3 gains rows for Claude Code 2.1.332, Codex 0.172.0 and Cursor agent 2026.11.22, each measured once through the proxy with a fixture upstream on macOS arm64 at `d4def69a`. Claude Code got the empty 400 for the modern request, recorded as `protocol_error`/`not_sent`/`modern_request_unsupported`, then fell back and completed initialize, tools/list and tools/call. Codex completed the three requests; whether it offered 2025-06-18 first was not observable. Cursor opened a session for each of `mcp enable`, `mcp list-tools` and `-p`, completed one tools/call and sent no `/.well-known` or `/register` request; it ran with an API key because its browser login could not write the Keychain from a scratch home. The sentences that said no vendor client was measured through the proxy now point at these rows, and the install guide section 1 names the three clients. `validation.md` is unchanged. Docs only.

## 2026-11-30 Release plumbing for the experimental Linux proxy assets (Q8 A)

The release workflow now packs a `lodeline-proxy-<version>-<target>.tar.gz` for the two musl targets, keeps the proxy `.deb` and `.rpm` instead of removing them, and runs `packaging/check_proxy_package.sh` on each package before upload. The signed build manifest lists `lodeline-proxy` for those two targets and for no other target. The release notes call the proxy experimental, observe only and Linux only. `install.sh` and its profiles are unchanged. No proxy code, reason, field or wire change.

The check reads each package and fails on a live `/etc/lodeline/proxy.yaml`, a missing unit or example config, or scripts that enable or start the service or load an SELinux module. It does not install the package, so "the service never starts" on the musl packages is shown by their scripts, not by a run. The musl proxy binary is started only by `lodeline-proxy --version` on the native Linux runners. Nothing was released: the next `v*` tag after a merge would publish the proxy, so the merge and the tag wait for the owner.

## 2026-12-02 소유자 결정 Q4·Q5·Q6·Q7 기록 (`docs/proxy-q4-q7`)

문서만 바꿨다. 코드, 제품 동작, 필드, wire는 바꾸지 않았다. 결정은 [decisions.md "소유자 결정"](decisions.md)에 적었다: Q4(인증서는 `openssl`로 서명, CSR 경로와 서명 명령 없음), Q5(기존 시험 구성(aarch64, AL2023)에서 다시 실행함, 목표 호스트와 성능 목표는 4 vCPU Rocky 9 호스트를 확보할 때까지 보류, 그때까지 성능은 측정하지 않음), Q6(공개 HTTPS run은 지금 하지 않음), Q7(Rocky 9에서 unconfined로 냄).

- [install-proxy.md](../../install-proxy.md) section 12에 공개 HTTPS 미시험과 성능 미측정을 한 문장씩 적었다. 인증서 서명(openssl)과 unconfined는 이미 적혀 있어 그대로 뒀다.
- [support-matrix.md](support-matrix.md) 4절 Rocky 9 행에 Q5·Q7 결정을 덧붙였다.
- `packaging/systemd/lodeline-proxy.service`의 주석은 이미 unconfined라고 적고 있어 바꾸지 않았다.
- [validation.md](validation.md)의 기록 표는 건드리지 않았다.

## 2026-12-03 Bound the lists in a would-deny match (`fix/proxy-policy-bounds`)

A review of the 64 rules per route proposal found that the lists inside a rule had no bounds. `PolicyMatch` now refuses a tool name that is empty, longer than 256 bytes or holds a control character, more than 1024 entries in `tools` or in `tools_except`, more than `MAX_PRINCIPALS` entries in `principals`, and a repeated entry in any of the three lists. The tool name rule is one function in `lodeline-proxy-api` that the proxy's call parser also uses, so a rule entry that can never match a call cannot be stored. A violation rejects the whole config like the other rules: 422 `semantic_invalid` on PUT, and the proxy keeps its last config.

The server reads and checks every stored config when it starts, and the wire types check on read, so a stored config over a new bound stops the server with an error that contains `parse proxy state JSON`. There is no lenient start. The upgrade step is in the CHANGELOG and in `install-proxy.md` section 7.1, with a `jq` command that finds the rules to fix, and the same section now gives the steps to roll the server back below 0.24.1 (PUT every config without `policy`, confirm the apply, restore the ledger backup). The contract 6.1a states that a bound may be raised and is never lowered. One rule with every list at its bound is 943,517 bytes, under the 1 MiB PUT cap, and a second such rule does not fit (test `one_rule_at_every_list_bound_fits_the_put_cap_and_two_do_not`). The 64 rule limit stays a proposal and the speed of rule matching stays unmeasured.

## 2026-12-03 Raise the would-deny rule limit to 256 per route (`feat/proxy-policy-256-rules`)

The owner asked for more than 64 would-deny rules on a route, so `MAX_POLICY_RULES_PER_ROUTE` is now 256, the same number as the route count cap. The server answers 422 `semantic_invalid` on a PUT with 257 rules, and the proxy checks the same bound when it applies a config. The tests are `rule_maximum_is_one_named_const` in `lodeline-proxy-api` and `the_rule_limit_is_256_per_route_and_256_short_rules_fit_the_put_cap` in `lodeline-server`. Contract 6.1a, `install-proxy.md` section 7.1, the decisions file and the CHANGELOG state the new limit and the upgrade order: a 0.24.1 server and proxy reject more than 64 rules on a route, so upgrade the server, then every proxy, before you use more than 64, and cut routes back to 64 rules before you roll back below this version. The 1 MiB PUT body cap can be reached before 256 rules when the tool lists are long. The speed of rule matching stays unmeasured and no speed is claimed.

## 2026-12-06 Record the target-VM measurement and the spool retention (`docs/proxy-target-vm-numbers`)

`validation.md` has a dated paragraph for the x86_64 target-VM run on `971780c2`: at 100 calls/s and concurrency 32 the added p50 is 3.643 ms (over the 2 ms candidate), p95 and p99 are within their targets, and 180,000 calls had no errors. The paragraph states the measured cause of the p50 (one fsync on gp3 is 2.242 ms, the tmpfs control adds 0.748 ms), that closed-loop 300 s runs at concurrency 32 and 64 fill the 1 GiB spool, that "RSS < 512 MiB" is read as `VmHWM`, and what was not run. The result tables, candidate targets and verdict bullets are unchanged. `install-proxy.md` (the full-spool case and section 12) now says acknowledged records stay 24 hours and go first under space pressure, that the state directory file does not shrink, and that full means records not yet sent. The loadgen README notes that closed-loop saturation runs must fit the spool. No code or behavior changed.

## 2026-12-07 State that the p50 floor is the state_dir fsync (`docs/proxy-fsync-floor`)

The owner chose to keep the 2 ms p50 candidate target and the start-record durability rule unchanged and to say what sets the floor. `validation.md` gets two sentences on the 2026-12-06 paragraph: the p50 floor is the fsync latency of the storage under `state_dir`, because the proxy fsyncs a call's start record before it relays the call, and group commit batches records only when calls overlap, so at 100 calls/s each call pays one fsync. The target stays and the result depends on the storage class. `install-proxy.md` section 12 gets the same fact for operators with the advice to put `state_dir` on low-latency local storage, and its stale "Performance is unmeasured" line now says the target host was measured once. The result tables, targets and verdict bullets are unchanged. No code, config or contract changed.

## 2026-12-07 Status capabilities and the policy PUT guard (`feat/proxy-status-capabilities`)

The owner approved one optional wire field, `capabilities`, on the proxy status body (D7 B). The token set is closed and has one value, `policy_v1`; the array holds at most 16 unique tokens, absent reads as empty, and an unknown token is refused with the whole report like any other closed value. The current proxy always sends `["policy_v1"]`. The server keeps the latest applied capabilities as a field of the proxy entry in the existing state file, not inside the stored status snapshot: the status type is closed, so an older server refuses a snapshot that carries the field and would not start after a rollback, while it ignores an unknown entry field. Only an applied status changes the field, it survives a restart, and after a rollback and a new upgrade it is empty until the proxy's next applied report. A config PUT with policy rules on any route is refused with 409 `invalid_state`, through the same audit path as the other refusals, unless the latest applied status lists `policy_v1`; a config without rules is never refused by this check. The check runs after the body, retired and retention checks and before the revision check. A new proxy that sends the field to a server that predates it has its report refused, so the upgrade order is the server, then the proxies, then the rules (`install-proxy.md` section 7.1, contract 6.1a). No new error code, reason kind, audit field, event field, store file or console panel. The tests are `status_capabilities_are_optional_closed_and_unique` in `lodeline-proxy-api`, `the_latest_applied_status_decides_the_stored_capabilities` and `a_status_that_is_not_applied_never_updates_the_capabilities` in `lodeline-server`, and the `a_put_with_rules_*`, `the_capability_check_*` and `capabilities_survive_a_restart` tests in `proxy_config_e2e`.

## 2026-12-08 Draft SELinux domain for the proxy (`feat/proxy-selinux-domain`)

The owner chose on 2026-12-02 (Q7 A) to ship the proxy unconfined and add a confined domain once a Rocky 9 host exists. This change writes the domain from the code and does not test it: no host was available, and the policy was not compiled (no `checkmodule` on the build machine). `packaging/selinux/lodeline.te` gains `lodeline_proxy_t` and `lodeline_proxy_exec_t` with `init_nnp_daemon_domain`, a config type `lodeline_proxy_conf_t` for `/etc/lodeline/proxy.yaml` and `/etc/lodeline/proxy/`, and `lodeline_proxy_var_lib_t` for the state directory; `lodeline.fc` labels them; the module version is 0.2.0.

Upstream connections use `corenet_tcp_connect_all_ports`, as the sender does, because a route may name an `https` origin on any port and the module defines no booleans. The listener binds unreserved ports and `http_port_t`. The proxy domain gets no exec, no capability, no log file and no socket file, and it cannot read the other daemons' files under `/etc/lodeline`. `packaging/selinux/README.md` has the table and the reasoning.

Still unverified: that the module compiles, that the proxy runs in Enforcing with zero AVC records, and that the rules above are enough. `install-proxy.md`, the unit comment, `support-matrix.md` and the Cargo comment keep saying the proxy runs unconfined until a host run passes. Because the three other rpm packages load this one module, merging this before that run would confine the proxy on any rpm host that already loaded the module, so the merge waits for the run.

### Enforcing run on Rocky Linux 9.9 x86_64 (2026-12-08)

One VM (2 vCPU, 3.5 GiB), Rocky Linux 9.9, kernel 5.14.0-741.22.1.el9_9, selinux-policy 38.1.86-1.el9, system Enforcing, built from `641934d8`. A test script ran the server, the proxy, two fixtures (ports 18080 and 8080) and the client over loopback. A permissive round marked only `lodeline_proxy_t` and `lodeline_server_t` permissive with `dontaudit` rules disabled; it listed 44 denials, all `map` on `proxy-ledger.sqlite-shm` for `lodeline_server_t` (the server stopped at start in Enforcing). One rule fixed it: `allow lodeline_server_t lodeline_server_var_lib_t:file map;`. The second permissive round listed none. The Enforcing round, with `dontaudit` rules restored, passed: 0 AVC and USER_AVC records for either domain, the proxy ran as `lodeline_proxy_t` before and after a restart, 27 of 27 scenario checks on both routes, the unknown route answered 401, revision 2 was applied, the spool drained to 0 after a server outage and `forwarding: true` held after the restart. The proxy domain itself needed no change from the draft. The package unit stayed disabled; the module was loaded from the checkout.

Not covered: aarch64, other policy versions, a public HTTPS upstream, a port with a named label other than `http_port_t` for the listener, performance under this domain, and an upgrade over a host that already loads an older module.

## 2026-12-21 Correct the validation status line about vendor clients (`docs/proxy-validation-client-status`)

Line 5 of `validation.md` said real vendor clients and performance were not run. [support-matrix.md](support-matrix.md) section 3 records one run each of three vendor clients through the proxy against a fixture upstream (2026-11-30), and section 1a records their connect and list (2026-12-10) and a model-driven `tools/call` (2026-12-21). The 2026-12-06 entry above records one target-VM performance run. The line now says that and links the matrix. The production proxy and server/manager E2E stay not run on that line, because no dated entry here proves them. The results tables, the 판정 bullets and the dated history lines are unchanged. No code or behavior changed.

## 2026-12-31 Refuse keys that differ from a read key only by case (`fix/proxy-classify-key-case`)

The classifier reads exact key names and skips unknown keys, while the body goes upstream unchanged. A body with `"method":"ping","Method":"tools/call"` or `"name":"echo","Name":"other"` was recorded from the exact key. The proxy now refuses such a request as input validation, with the answer of a repeated key: 400 `-32600`, not forwarded, audit `protocol_error`/`not_sent` with no stored reason. The keys are the top-level `jsonrpc`, `method`, `id`, `params`, `result` and `error`, the params `name`, `cursor`, `task`, `_meta` and `requestId` (`uri` too on the modern path), and `io.modelcontextprotocol/protocolVersion` inside `_meta`. Letter case is ASCII case plus U+017F for `s` and U+212A for `k`, which some JSON readers fold. A request that carries only the other spelling of `params.name` now gets `-32600` instead of `-32602`. No contract or spec says how to treat such a body. The tests are `envelope_key_case_variants_are_refused`, `params_key_case_variants_are_refused`, `non_ascii_case_variants_are_refused`, `a_uri_case_variant_is_refused_where_uri_is_read`, `keys_the_classifier_does_not_read_pass_in_any_case` in `mcp/classify.rs` and `key_case_variants_never_reach_the_upstream` in `tests/mcp_relay.rs`.
