# P0 결정 기록

2026-09-27 · 갱신 2026-10-10 · 구현 계약 확정과 검증 완료는 서로 다르다.

| 항목 | 현재 결정 | 상태/남은 증거 |
|---|---|---|
| 구현 언어 | proxy backend는 Rust/Tokio; manager 기존 stack 유지 | 확정. dependency/MSRV 선택은 D-01에서 별도 검증 |
| D-01 | **2026-10-10 구조 결정:** relay-first. 원문 bytes를 그대로 중계하고 관찰·정책용으로만 사본을 parse한다. 전달 경로에 SDK typed message를 쓰지 않는다(rmcp 0.16.0 측정: unknown field 유실, version allowlist 없음, version header 미전송, cancel 지연). P1 지원 revision은 잠정 2025-11-25(legacy) 하나(2026-12-08: 2026-07-28 계획은 아래 "MCP 2026-07-28 소유자 결정"). proxy는 rmcp에 의존하지 않으므로 proxy 때문에 MSRV를 바꾸지 않는다 | 부분 결정. 근거: [T-01 probe](../../research/sigil-proxy-t01-probe-2026-10-10.md) + 독립 리뷰(T-01-review). 미결: 프록시 경유 B1 재측정(P1 검증), codex 인증 run. 나머지(B1·M2·M3·M4·m5)는 아래 "D-01 후속 결정"에서 확정. 기존 workspace MSRV 불일치는 별건 #240. **P0 종료(2026-10-11)**: 잔여는 아래 "P0 종료" 절 |
| D-02 | client/proxy/upstream/manager identity 분리. 기존 fleet read token으로 관리 불가. **2026-10-10 사용자 결정(추천안 전부 채택):** 아래 "D-02 결정" 절 | 계약 결정(control-plane.md). 구현·실기 검증은 P1. lodeline-manager 변경 요청은 issue로만 |
| D-03 | host event와 별도 proxy ledger; 원자적 수집·event-ID dedup. **2026-10-10: ingest 하위 계약 동결**(schema v0.3 envelope·payload, 전체 event dedup, epoch, 422/403/409/424 batch error items; 2026-10-10 개정: identity 불일치·미등록 proxy는 선검사 404 `proxy_unknown`, integrity gap 보고, startup 규칙). 계약 수준·fixture/model 증거만이며 ledger 구현 시험은 P1 | 부분 결정. 남은 항목: retention·dedup tombstone 기간(최대 offline 재시도 기간 대비), invocation projection/query DTO(out-of-order·start-only 규칙), cross-event semantic validation 규칙·시험, 인증 실패·unmatched cancel aggregate 계약, 관리·등록·config·heartbeat DTO. **P0 종료(2026-10-11)**: 잔여는 아래 "P0 종료" 절 |
| D-04 | **2026-10-10 사용자 결정:** 첫 production 검증 대상은 Rocky Linux 9(RHEL 계열, SELinux enforcing, rpm 배포). 아키텍처별 결과는 별도 baseline으로 기록한다(현재 실기 VM은 aarch64). macOS arm64는 개발 환경 | 대상 OS 확정. validation.md의 limits/benchmark 목표는 초기 시험 기준이며 성능 보장 아님. Ubuntu 24.04 x86_64 권고안은 대체됨 |
| D-05 | daemon HOME baseline 파일 공유 금지; proxy 소유 scope별 snapshot. **2026-10-10:** metadata_ref는 proxy가 per-proxy 키로 로컬 발급(HMAC, UUIDv8), scope key·fingerprint `sigil-tooldef-fp-v1`·offline 해석·sync 순서·retryable 424·registry 동일성(불변 필드)·local entry hash 검사 계약화 | 부분 결정. 남은 항목: registry entry DTO·schema, key rotation 운영과 이력 연결, re-baseline marker projection, inventory/drift event 계약. M2 사용자 결정(2025-06-18 추가 시 scope key의 protocol_version 값 증가). **P0 종료(2026-10-11)**: 잔여는 아래 "P0 종료" 절 |
| D-06/07 | 승인 흐름·step-up/OAuth | 계획대로 P3 이전 확정 |

## D-02 결정 (2026-10-10, 사용자 결정: 추천안 전부 채택)

근거: [control-plane.md](contracts/control-plane.md) §9, 독립 리뷰(r-w3-review) 승인. 계약 수준 결정이며 구현·실기 검증은 P1이다.

| # | 항목 | 결정 |
|---|---|---|
| 1 | proxy identity | A1a: proxy 전용 CA를 client bundle에 추가하고 server registry에 `proxy_id`를 SAN·DER blake3 fingerprint와 묶는다. 관리 caller cert class는 host CA + verifier 파일의 fingerprint 목록(최소안). proxy CA는 관리 cert에 쓰지 않는다. TLS terminator 뒤 loopback 구성은 proxy·관리 route를 제공하지 않는다 |
| 2 | 관리 자격증명 | B1′: server verifier 파일의 관리 bearer, scope `config`/`identity`, `requested_by`는 asserted로 기록(B4). 검사 순서: 관리 cert class(404) → bearer(401) → scope(403) |
| 3 | manager 범위 | M0: P1에서 manager는 proxy 기능 읽기 전용. 관리 조작은 operator CLI. viewer/operator mapping·CSRF R1–R13은 M1 채택 시에만 |
| 4 | downstream token 생성 | proxy-host CLI가 생성하고 server에는 verifier만 제출 |
| 5 | server 미도달 상태 재시작 | fail closed: 새 config fetch 전까지 forwarding하지 않는다 |
| 6 | disable→re-enable 후 event | 수용하고 제시한 cert fingerprint를 태그한다 |
| 7 | upstream 401/403 감사 | `unknown`/`sent`, reason 없음(schema 상수 추가 없음) |
| 8 | credential_ref origin 바인딩 | proxy 로컬 bootstrap의 `upstream_origins`에 묶는다. 원격 config는 넓힐 수 없고 불일치는 적용 전체 실패(`apply_failed`) |
| — | identity 불일치 응답 | 404 `proxy_unknown`을 채택한다(미등록과 구별 불가, 422>403>409>424보다 먼저 평가). D-03 ingest의 identity 403을 대체한다 |
| — | O-1 미전송 event 만료 | A: R 경과 후 미전송 event를 변경 없이 quarantine으로 옮기고 `spool_expired` gap을 보고한다. 조용한 삭제 없음 |
| — | D-04 한도 | validation.md "D-04 권고" 제안값을 P1 초기 기본값으로 채택한다. 성능 보장이 아니며 측정 후 조정한다 |

## D-01 후속 결정 (2026-10-10, 독립 리뷰 반영)

T-01 리뷰(B1, M2–M4, m5) 후속 결정. 독립 리뷰(review-lead, 2026-10-10) 결과를 반영했다.
상태: **확정** = 리뷰 승인, **잠정** = 사용자 판단 또는 추가 증거 필요.

| 항목 | 결정 | 상태·근거 |
|---|---|---|
| B1 modern 요청 | 인증을 먼저 검사한다(미인증은 401). `server/discover`, `io.modelcontextprotocol/protocolVersion` `_meta`, allowlist 밖 `MCP-Protocol-Version` 헤더는 upstream에 전달하지 않고 HTTP 400 + empty body로 답한다. legacy-only 동안 -32022/-32020/-32601을 내보내지 않는다(2026-12-08 개정: 이 행은 `era: legacy` route에는 계속 적용되고, `modern`/`dual` route를 만드는 슬라이스 S4 전까지는 모든 route에 적용된다. 아래 "MCP 2026-07-28 소유자 결정"). 감사: method·protocol_version `unknown` start + protocol_error/not_sent/`modern_request_unsupported` completion, 원문 method 미기록 | 확정. 2026-07-28 streamable-http Backward Compatibility, T-01 측정. 실제 proxy 경유 Claude 재측정은 P1 검증 |
| M2 upstream version | route 등록·health 확인에서 upstream initialize revision이 allowlist 밖이면 route를 unsupported로 표시한다. 런타임에는 initialize 응답(SSE 포함)을 한도 안에서 buffer해 판단하고, allowlist 밖이면 downstream에 전달하지 않고 upstream session을 DELETE하며 protocol_error/sent/`upstream_version_unsupported`로 기록한다. bytes는 재작성하지 않는다 | **확정(2026-10-10, 사용자 결정 A).** P1 allowlist는 2025-11-25 하나다. 알려진 제한: codex-cli 0.162.0은 initialize에서 2025-06-18을 제시하므로(측정), 2025-06-18도 지원하는 upstream은 2025-06-18로 답하고 proxy가 이를 거절한다. 이 조합은 P1에서 동작하지 않으며 P1 capability/support 표에 명시한다. 2025-06-18 추가는 버전별 fixture·계약 상수·scope key 값과 독립 리뷰를 갖춘 별도 작업이다 |
| M3 header 정책 | 요청 방향: downstream `Authorization`, `Cookie`, proxy 인증 헤더 제거, upstream 자격증명은 route에서 주입, `Origin`은 PX-014로 검사하고 미전달. 응답 방향: upstream `WWW-Authenticate`, `Set-Cookie` 제거, upstream 401/403은 고정 proxy 오류로 변환. `Forwarded`/`X-Forwarded-*`/`User-Agent` 정책 명시. proxy가 downstream session id를 발급해 (principal, route, upstream session)에 **1:1**로 묶고, `Last-Event-ID` 재개는 묶인 session 안에서만 허용. 항목별 거부 테스트 | 확정(D-02 계약에 포함). PX-008/009/014, AC-04/08 |
| M4 cancel 순서 | dispatch 전 관찰한 `notifications/cancelled`는 해당 요청을 **dispatch하지 않음**을 뜻한다. unknown/not_sent/`cancelled_before_dispatch`로 기록하고 client에 응답하지 않는다. 아직 도착하지 않은 id의 cancel 보류는 짧은 한도 후 폐기(PX-013). dispatch 후 cancel은 전달 + cancel_requested, 무응답이면 cancel_no_response | 확정. PX-006/013/015, 2025-11-25 cancellation |
| tasks capability | upstream initialize 결과에 `capabilities.tasks`가 있으면 route를 unsupported로 표시한다. 런타임에 나타나면 M2와 같이 종료하고 `upstream_capability_unsupported`로 기록한다. capability 제거(bytes 재작성)와 광고 그대로 중계는 하지 않는다. `params.task`가 붙은 tools/call은 2025-11-25 tasks 규칙(capability 미선언 수신자는 task metadata를 무시하고 정상 처리)에 따라 그대로 전달한다. `tasks/*`는 -32601. 지원 route에서 task handle이 오면 그대로 중계·기록하고 route를 degraded/unsupported로 표시 | 확정. PX-004(미지원 기능 광고 금지), D-01 relay-first. P1 capability 표에 표시. 실제 upstream의 tasks 채택 현황은 P1 전 조사 |
| 2025-06-18 downstream 입력 | (a) client `initialize`가 2025-06-18을 제시하면 그대로 upstream에 전달하고 upstream 응답 revision으로 판단한다(2025-11-25면 정상, 2025-06-18이면 M2 거절). (b) initialize 이후 `MCP-Protocol-Version` 헤더가 협상된 revision(2025-11-25)과 다르면 400으로 거절한다. 2025-06-18 같은 legacy 값은 modern 요청으로 분류하지 않는다. 감사는 `protocol_error`/`not_sent`이고 reason은 저장하지 않는다(2026-11-28 소유자 결정 Q10) | 확정(2026-10-10, M2·relay-first 적용). W4 리뷰 F1 |
| 런타임 route 거절 응답 | upstream_capability_unsupported·upstream_version_unsupported·upstream_initialize_unreadable 모두 initialize id에 고정 JSON-RPC 오류 하나로 답한다(HTTP 200 application/json, -32603, 고정 메시지, data 없음, echo 없음). 구체 reason은 감사·route health에만 둔다. `supported` data가 붙은 -32602는 쓰지 않는다 | 확정(T-02-fix-4 재확인 권고). contracts/README.md v0.4에 반영됨 |
| 취소 전 dispatch의 HTTP 종료 | 열린 POST에 200 text/event-stream을 이벤트 없이 닫는다(contract v0.3). P1에서 Claude·Codex가 이를 재시도하는지 측정하고, 재시도하면 HTTP 응답 없이 연결을 닫는 방식으로 바꾼다(PX-015) | 확정(P1 검증 항목) |
| m5 버전 헤더 누락 | initialize 이후 `MCP-Protocol-Version` 헤더가 없는 요청은 400으로 거절한다. 스펙 요구가 아니라 의도적 엄격성 선택이다(2025-11-25는 client에 헤더 전송을 요구하지만 서버는 initialize 협상 값으로 version을 알 수 있다). 결과: rmcp 0.16 client는 P1 미지원 | 확정. 측정한 Claude 2.1.296·codex 0.162.0은 initialize 이후 모든 요청에 헤더를 보냈다 |
| 이벤트 의미 검증 위치 (flag, not reject) | 한 이벤트와 registry·소유권 상태만으로 판정되는 검사(owner, ref 존재, ref scope; ledger-and-query L5 SV-1..SV-5)는 ingest에서 거절한다. 같은 invocation의 두 이벤트를 비교하는 검사(C-1..C-3, 중복)는 거절하지 않고 projection에서 flag한다(`completion_without_start`, `integrity_conflict`). flag된 invocation은 `outcome=null`이고 보고값은 `reported_*`로만 남으며 `outcome` 필터에 걸리지 않는다 | 확정(2026-10-10, W2 리뷰 F1·F11). 거절하면 결과가 도착 순서에 따라 달라진다. README R2/R3의 "제한"을 위치별로 나눈 것이다 |
| metadata_ref 키 | per-proxy 키 K는 state_dir 비밀 취급 규칙을 따르고 백업·지원 번들에서 제외한다. 새 K는 재사용하지 않는 새 key_id를 받는다. state_dir 손실 = 새 epoch + 새 K/key_id + 서버 감사 공백 | 확정. R1 유지(K 없이 이름·정의에서 ref 계산 불가) |

D-04의 수치는 [검증 계획](validation.md)을 단일 참조로 사용한다. 프로토콜별
세션/요청 차이에 따라 D-01 결정 시 적용 항목을 조정하고 변경 근거를 기록한다.
P0 종료와 잔여 항목은 아래 "P0 종료" 절을 따른다. 계약 종료는 구현·실기 검증 완료가 아니다.

## P1 기능 범위 (2026-10-10, W5 조사 + 사용자 결정)

근거: MCP 2025-11-25 transports·resources·prompts·client features·changelog(2026-10-10 조회), T-01 측정, W5 조사.
원칙: capability 필드는 제거하지 않는다(relay-first). proxy가 능동적으로 거절하는 capability를 upstream이 광고하면 route를 unsupported로 표시하고, 그 밖의 기능 저하는 문서로 밝힌다.

| 기능 | P1 처리 | 감사 | 상태 |
|---|---|---|---|
| GET SSE 스트림 | 인증 후 고정 405, upstream 미접속. POST 응답 스트림 재개 없음(결과 불명은 PX-015대로). GET으로만 오는 unsolicited 알림은 전달되지 않음 | invocation 아님(집계만) | 확정(사용자 결정) |
| `*.listChanged` capability | 광고를 그대로 두고 문서화된 기능 저하로 취급(요청 단위 POST 스트림으로 오는 알림만 전달) | — | 확정(추론 근거, P1 실측 필요) |
| resources/subscribe·unsubscribe | 전달하지 않고 고정 -32601. upstream이 `resources.subscribe=true`를 광고하면 route unsupported(`upstream_capability_unsupported`) | method `unknown`, protocol_error/not_sent | 확정(사용자 결정) |
| resources list·read·templates/list, prompts list·get | 그대로 중계 | method `unknown` start/completion, tool 없음, 원문 method 미기록 | 확정. 세분화 method 값은 P2(schema 변경·리뷰 필요) |
| 서버→client 요청(sampling, elicitation, roots) | POST 응답 스트림 안에서 bytes 그대로 중계. client→server JSON-RPC 응답(method 없음)을 malformed로 분류하지 않는다. M4 cancel 표는 client가 시작한 id만 다룬다 | 이벤트 없음. 관찰 사각지대로 문서화(P2 고려) | 확정 |
| 그 밖의 알림(progress, list_changed 등) | 그대로 중계. `notifications/cancelled`는 M4. progress가 최대 시간 제한(PX-013)을 연장하지 않는다 | 이벤트 없음 | 확정 |
| JSON-RPC batch 배열 | 2025-11-25에서 제거된 형식. parse 사본에서 최상위 배열을 감지해 전달하지 않고 malformed 경로로 거절 | method `unknown`, protocol_error/not_sent | 확정 |
| 세션 DELETE | 인증 후 같은 principal·route의 session만 처리(아니면 동일한 404). 묶인 upstream session에 DELETE를 1회 전달(재시도 없음). upstream 2xx/404면 proxy session 무효화 후 이후 요청 404, 405·오류면 상태를 그대로 전달하고 session 유지 | 이벤트 없음(집계만) | 확정 |

계약 반영(Traffic·오류 표의 405, -32601 subscribe, batch 거절, DELETE 규칙, method 없는 응답 처리)은 contracts/README.md v0.4에 반영됨.

## P0 종료 (2026-10-11, 사용자 결정)

plan.md P0 완료 조건(D-01–05와 P1 지원 표 문서화, fixture 재현)을 계약 수준에서 충족했다고 보고 P0를 종료한다.
근거: P0 종료 점검(spec-auditor, 2026-10-11), support-matrix undecided 0행, fixture 14 tests 재실행 통과(2026-10-11),
checker PASS(2026-10-10 orchestrator 재실행). 계약 종료는 구현·실기 검증 완료가 아니다.
남은 [OPEN]은 아래 담당 P1 작업 안에서 확정하고, 실측 항목은 P1 인수 증거로 남긴다.

| 잔여 항목 | 구분 | 담당 |
|---|---|---|
| 프록시 경유 B1 재측정, 400 뒤 Claude 대체 동작 | 실측 | T-12 / T-16 |
| codex 인증 run·cancel·tool call, Linux probe | 실측 | T-12 / T-16 |
| listChanged 기능 저하, cancel 후 HTTP 종료에 대한 client 재시도 | 실측 | T-12 |
| 헤더 누락·legacy 값 400의 감사 reason 상수, batch 거절 client 응답 형태, -32603 고정 메시지 (앞의 둘은 2026-11-28 소유자 결정 Q10으로 닫힘) | 세부 | T-12 |
| proxy SAN 정확한 형태, CA 키 위치, lifecycle 경로 이름, disabled/retired HTTP status, `proxy_unknown` 메시지 문구 | 세부 | T-11 (S1/S2) |
| 새 고정 오류 코드 확정(`invocation_owner_conflict`, `semantic_invalid`, `invalid_cursor`, `invalid_filter`), SV-1/SV-3/SV-5, gap 목록·status·inventory endpoint 이름 | 세부 | T-11 (S3–S5) |
| 비밀·origin 변경 적용 방식(reload/restart), rate limit, TTL 수치 | 세부 | T-10 / T-11 |
| registry O-2–O-6, R6 scoped content 조회와 `proxy.metadata` 권한 | 세부 | T-13 / T-15 |
| `POST /v1/proxy-events` 본문 형태: 후보 `{events:[…]}`(1–100개), 응답 `{accepted_event_ids, duplicate_event_ids}`. `lodeline-proxy-api`(#244)가 이 후보를 쓴다 | 세부 | T-11 (S4) |
| ledger SQLite 트랜잭션·재시작 내구성·성능 | 실측 | T-11 (S4) / T-16 |
| 성능 목표(validation.md), x86_64 baseline, SELinux enforcing 실행 | 실측 | T-16 |

추가 결정(2026-10-11):
- 운영자 CLI: 등록·비활성·재활성·폐기·config 변경·proxy 인증서 서명은 `lodeline-server proxy …` 하위 명령(T-11),
  downstream 토큰 생성과 verifier 출력은 `lodeline-proxy` CLI(T-10)가 맡는다.
- 패키징: rpm·systemd unit은 T-10(설치만, 자동 활성화 없음, 별도 state_dir). 전용 SELinux 도메인 `lodeline_proxy_t`는
  Rocky 9 enforcing 실기 검증 단계에서 작성하며 그 전에는 unconfined로 실행한다.
- 서버 측 관리·수신 API는 계약대로 lodeline-server 안 `proxy/` 모듈에 격리하고 설정이 없으면 비활성이다. proxy는 별도 프로세스다.
- downstream·관리 토큰 verifier 규칙(2026-10-11, T-10 리뷰): verifier = wire로 보내는 ASCII bearer 문자열("Bearer " 뒤 값)의
  SHA-256 소문자 hex. 상수 시간 비교. 구현은 `lodeline-proxy-api`의 단일 함수를 proxy·server가 함께 쓴다.
- `upstream_origins` 정규화: 기본 포트(http 80, https 443)는 제거해 비교한다. `http://`는 loopback host에만 허용한다.
- 인증서는 공개 자료로 취급한다(일반 파일·symlink 금지). 개인 키와 비밀 파일만 소유자 전용(0600 상당)이다. 파일은 O_NOFOLLOW로 열고 열린 fd로 검사한다.
- downstream 리스너의 client 인증: bootstrap에는 principal이 없으므로 리스너는 바인드하되, 적용된 config에 verifier가 1개 이상 생기기 전에는 모든 요청을
  전달하지 않고 401로 거절한다. "client 인증 없음 = 시작 실패"는 non-loopback인데 TLS가 없는 경우처럼 bootstrap만으로 판정되는 경우에 적용한다(T-12).
- state_dir의 `binding.json`이 손상되면 새 epoch로 덮지 않고 시작을 거부한다(손상 ≠ 손실). 운영자가 명시적으로 지운 뒤에만 새 epoch이며, 기존 spool은 삭제하지 않고 격리한다.
- bootstrap 후보 키 추가: `tls_cert_file`·`tls_key_file`(non-loopback 리스너 TLS, 함께 설정). 기본 listen은 `127.0.0.1:8480`(후보).
- host route 교차 거절 응답(2026-10-11, T-11 S1 리뷰): proxy 인증서·판정 불가 인증서·mTLS 신원 없는 요청이 host route에 오면
  `{"error":"host_unknown"}`(404)로 답하고 `host_id`를 되돌려주지 않는다. 본문을 parse하기 전에 거절하므로 기존 host route의
  미등록 응답(`host_id` 포함)과 본문이 다르다. 값 미echo를 우선한 의도적 차이다(control-plane §1.2 "미등록 principal과 같은 답"의 예외).
- 서버 proxy 등록 목록 파일: 중복 proxy_id·중복 fingerprint·group/world 쓰기 권한·symlink는 부팅 오류. 파일이 없으면 `registry_init: true`일 때만 빈 목록으로 시작한다.
  client CA 묶음에 proxy CA 외 CA가 없으면 부팅을 거부한다(host 전체 거절 방지).
- 관리 lifecycle 경로(2026-10-11, T-11 S2, orchestrator 결정·후보 이름): `POST /v1/proxies`(등록, identity),
  `POST /v1/proxies/{id}/fingerprints`(다음 fingerprint 등록, identity), `POST /v1/proxies/{id}/disable`(config),
  `POST /v1/proxies/{id}/enable`·`/retire`(identity), `POST /v1/proxies/{id}/csr`(인증서 서명, identity, S2b), `GET /v1/proxy-management-audit`(proxy.read).
  인증된 proxy 신원에 대한 `disabled`·`retired` 답의 HTTP status는 403으로 정한다(신원은 확인됐고 상태가 거절 사유이므로; 미등록·불일치는 계속 404).
- 관리 구현 세부(2026-10-11, #251 보안 리뷰): scope는 정확히 일치해야 한다(identity ⊉ config, 긴급 disable에는 config 토큰이 따로 필요).
  감사 조회 `GET /v1/proxy-management-audit`만 관리 caller cert를 받는다(CLI가 mTLS 전용이므로; 다른 host·read route는 계속 거절).
  fingerprint 승격은 감사가 기록될 때만 일어나며, 감사 장애 중에는 이전 fingerprint가 계속 유효하다(회전 지연, 안전 방향 예외).
  감사 파일 마지막 줄이 줄바꿈만 빠진 유효 기록이면 유지하고, 검증할 수 없는 조각만 `.torn.<epoch>`로 옮긴다. 다른 손상은 부팅 거부.
  verifier 파일 재적재가 실패하면 모든 관리 자격증명을 끈다(fail closed).
- 운영자 CLI(`lodeline-server proxy …`)는 실행 중인 서버의 관리 API를 mTLS(관리 caller cert)+bearer로 호출하는 client다. 등록 목록 파일을 직접 쓰지 않는다
  (감사 선기록·동시성 유지). bearer는 소유자 전용 파일에서 읽고 CLI 인자로 받지 않는다.
- proxy 패키징(2026-10-11, #253 리뷰): proxy는 전용 system 사용자·그룹 `lodeline-proxy`(전용 sysusers 파일)로 실행해 다른 lodeline 데몬이 upstream 자격증명을 읽지 못하게 한다.
  proxy 패키지는 빌드하되 relay(T-12)가 생기기 전까지 릴리스에 공개하지 않는다(`release.yml`의 `rm -f pkgs/lodeline-proxy*`).
- 착수 순서: PR0 `lodeline-proxy-api` DTO crate(#244) → T-10 `lodeline-proxy` 골격(#245)과 T-11 S1 신원·등록(#246) 병렬.
- T-11 S4 범위(2026-10-14, 사용자 결정·추천안 채택): S4는 `POST /v1/proxy-events` 수신과 ledger 저장(중복·tombstone·epoch/sequence gap·보존 정리·저장 한도),
  그리고 최소 metadata 업로드 저장소(`POST /v1/proxy-metadata`, SV-2–4 검증용)를 포함한다. projection과 조회 API는 S5.
  SV-5는 route 변경 중 직전 revision과 현재 revision의 credential scope id를 모두 받는다. ledger는 기존 상태 파일 옆 별도 SQLite 파일에 두고,
  기존 status·config 저장소의 DB 이전은 나중 단계로 미룬다. status 보고의 `last_assigned_sequence`로 만드는 tail gap은 S5 후속으로 미룬다.
  저장 한도 수치는 설정값이며 기본값은 보수적인 시험값이다(D-04 초기값). proxy 쪽 invocation 이벤트 생성은 T-13/T-14이며 S4의 proxy 갈래는 전송 client와 gap queue까지만 한다.
- 오류 code(2026-10-14, S4): 현재 고정 message 문구를 확정한다. 413은 `payload_too_large`, 429는 `rate_limited`, 503은 `storage_limit`(저장 한도)·`storage_unavailable`(일시 저장 실패).
  parse 오류 분류는 serde message 문자열 검사가 아니라 입력이 위조할 수 없는 typed 신호로 한다(#271).
- T-11 S5 범위(2026-10-17, 사용자 결정·추천안 채택): projection은 ledger 안의 저장 테이블로 두고 이벤트 저장과 같은 트랜잭션에서
  해당 invocation의 이벤트 집합으로 다시 계산한다(순수 함수, 도착 순서·재전송 무관). ledger 스키마는 v2로 올리고 v1에서 기존 이벤트로 projection을 다시 만든다.
  보존 정리는 invocation 단위로 지운다. 모순된 이벤트는 거절하지 않고 projection flag로 표시한다(L2).
  조회 API(`GET /v1/proxies`, `/v1/proxies/{id}`, `/v1/proxy-invocations`, `/v1/proxy-invocations/{id}`)는 기존 read API와 같은 read bearer + host mTLS를 쓴다.
  P1의 `proxy.read` 범위는 read bearer 하나가 모든 proxy를 보는 모델이며, 범위 검사는 handler의 한 함수로 모아 나중에 token별 범위로 바꿀 수 있게 한다.
  범위 밖과 없는 대상은 같은 404 `proxy_unknown`이다. gap 목록은 `/v1/proxies/{id}`의 `audit_gaps`(최대 50)와 총수만 두고 별도 endpoint는 두지 않는다.
  status 보고의 `last_assigned_sequence`가 ledger 최고 sequence보다 크면 보고 한 번으로 `tail=true` sequence_gap을 만들고, 이벤트가 도착하면 닫되 기록은 남긴다.
  수락된 ingest도 `last_seen`을 갱신한다. `spool.as_of`·`status_as_of` 이름과 message 문구는 기본안으로 구현하고 리뷰에서 확정한다.
  registry 409의 `metadata_ref`와 metadata 보존은 S5 밖이다(#279).
- T-13/T-14 범위(2026-10-20, 사용자 결정·추천안 채택): 호출 lifecycle과 inventory 수집은 MCP 해석이 필요하므로 T-12b를 둘로 나눠
  T-12b1(요청·응답 분류, `Observation` seam, cancel, protocol version·batch·`tasks/*` 거절)을 T-13보다 먼저 한다. session·DELETE·GET 405는 T-12b2.
  spool은 SQLite WAL(`synchronous=FULL`)이며 fsync 뒤에만 local ack한다. T-12b1 전에는 해석 없는 임시 이벤트를 만들지 않는다.
  (2026-11-06 변경: `invocation.started`만 이 규칙을 따른다. 아래 "spool 기록별 내구성" 참고.)
  spool이 차면 P1은 차단만 한다(`allow-with-gap`은 미룸). inventory는 status 보고와 분리된 `POST /v1/proxy-inventory`로 보낸다(O-4).
  도구 이름 조회(R6)는 P1에서 ref만 두고 T-15에서 다시 본다. test 전용 feature 이름은 crate별 기존 이름을 유지한다(proxy `test-util`, server `test-support`).
  기본값: 재시작 뒤 완료가 없는 호출은 start만 남는다. key 회전 시 이전 K는 즉시 폐기한다(O-2). scope를 넘는 link는 만들지 않는다(O-6).
- T-13a/T-13b 후속 결정(2026-10-21, 사용자 결정·추천안 채택):
  status 보고의 tail gap은 `last_assigned_sequence − spool.unsent_events`를 기준으로 판정한다. spool에 남아 아직 보내지 않은 이벤트는 gap이 아니다(spool은 epoch 하나에만 묶인다).
  inventory chain 순서는 proxy 시계(`observed_at`)로 정하고, server 수신 시각보다 300초 넘게 미래인 보고는 422 `semantic_invalid`로 거절한다.
  status `registry` 블록에 선택 필드 `quarantined_entries`·`poisoned_entries`·`discarded_reports`를 둔다. status DTO는 모르는 필드를 거절하므로 server를 proxy보다 먼저 올린다.
  2026-10-31(#302): status `spool` 블록에 선택 필드 `quarantined_bytes`를 둔다. 같은 이유로 server를 proxy보다 먼저 올린다. read API `spool`은 `quarantined_events`와 `quarantined_bytes`를 노출한다.
  2026-11-01(#339): status `central` 블록에 선택 필드 `ingest_stopped`를 둔다. 같은 이유로 server를 proxy보다 먼저 올린다. read API는 `central`을 그대로 노출하며, 목록 화면을 위해 proxy는 stopped 동안 `spool.state`를 `ok` 대신 `degraded`로 보고한다.
  canonical JSON은 2^53을 넘는 정수도 RFC 8785대로 double로 반올림한다.
  2026-11-03(#307): proxy 로컬 inventory report backlog의 크기는 계약에 없어 보수적으로 정한다. 대기 complete report는 256개(P1 시험값), incomplete는 기존대로 64개까지 두고,
  넘친 report는 버리되 status `registry.discarded_reports`에 센다. 새 필드가 아니므로 server 선배포는 필요 없다. complete report는 scope key의 최신 snapshot이 아닌 가장 오래된 것부터 버리고
  그 chain의 다음 report를 `initial_baseline`으로 바꾼다. 버린 구간의 drift는 서버에 남지 않고 `baseline_restated` marker와 counter로만 드러난다(조용한 손실 없음).
  로컬 registry entry는 README Retention 행대로, entry가 ACK되고 그 entry를 참조할 수 있는 spool 행(unsent, 보존 중인 acked, quarantine)이 모두 사라진 뒤에만 지운다.
  서버 보존 기간 E는 조건이 아니다. 그런 entry는 E를 받기 전에도 지우며, E를 받기 전에 남는 것은 quarantine 행(Q = E)이 부를 수 있는 entry뿐이다.
  orchestrator 결정: inventory body 한도는 4 MiB(P1 초기 시험값)이며 parse 전에 413 `payload_too_large`로 막는다. `pending_previous` 대기는 proxy당 256개이며 넘으면 503 `storage_limit`이다.

## T-13d/T-12b2 구현 세부 확정 (2026-10-24, orchestrator)

기존 결정의 실행 세부 선택은 [구현 계약](t13d-t12b2.md)에 기록한다.
공식 명세 대조와 독립 계약 리뷰를 거쳐 session 누락 400, initialize의 임의 session header 400
(조회 전 동일 응답), stateless upstream용 proxy session과 local DELETE 204, upstream POST404 무효화,
`Internal error` 고정 문구, unsupported binding의 신규 initialize 미전달을 고정했다.
2025-11-25 지원·B1 선처리·원문 보존·감사 vocabulary·제품 호환성 gate는 유지한다.
M2/m3 등록·health-check 판정은 여전히 미완료 P1 요구사항이며 이번 runtime 범위 완료로
전체 P1 종료나 실기 검증을 선언하지 않는다. 구현과 회귀 테스트·독립 코드 리뷰는 execution.md에서 추적한다.

## spool 기록별 내구성 (2026-11-06, 사용자 결정: 안 3)

2026-11-06 AWS 측정(gp3, t4g.small)에서 proxy 추가 지연의 대부분이 spool WAL fsync였다. 호출마다 fsync가 약 2번(start, completion) 일어나고,
연속 호출에서는 다음 start가 앞 호출의 completion fsync를 기다렸다. 사용자는 아래 안을 택했다.

- `invocation.started`는 그대로 `synchronous=FULL`로 commit하고 fsync 뒤에만 local ack한다. upstream 전달 전 durable 조건은 바뀌지 않는다.
- `invocation.completed`, `invocation.cancel_requested`, 수집 ACK 표시(`state = 1`)는 같은 writer 연결에서 그 transaction만 `synchronous=NORMAL`로 commit한다.
  자기 fsync가 없고 다음 FULL commit(다음 start)이나 checkpoint의 fsync에서 durable이 된다. WAL은 파일 하나라 그 fsync가 앞의 모든 frame을 덮는다.
  quarantine, gap, 만료, maintenance 삭제는 FULL 그대로다.
- process crash에서는 아무것도 잃지 않는다. 전원 손실이나 OS crash에서는 마지막 durable commit 뒤의 completion·cancel·ACK 표시를 잃을 수 있다.
  completion을 잃은 호출은 start만 남는다(재시작 뒤 completion이 없는 호출과 같은 기본값, 2026-10-20). 잃은 ACK 표시는 재전송되고 서버가 같은 digest로 중복 처리한다.
  DB는 깨지지 않는다(WAL frame checksum, SQLite 문서의 NORMAL 일관성 보장).
- 잃은 기록의 sequence는 재시작 뒤 다시 배정된다. 그래서 spool은 fsync로 덮인 행만 수집 client에 넘긴다. 이전 규칙 "sequence는 재사용하지 않는다"는
  "proxy 밖으로 나간 sequence는 재사용하지 않는다"가 된다. status의 `last_assigned_sequence`는 durable하지 않은 sequence를 보고할 수 있다. 서버는 tail gap을
  `last_assigned_sequence − spool.unsent_events`까지만 여는데(2026-10-21 결정), durable하지 않은 행은 수집 client에 넘기지 않으므로
  늘 `unsent_events`에도 들어 있다. 그래서 tail 끝은 전원 손실 뒤에도 남는 sequence만 가리키고, 사라질 수 있는 sequence로 tail gap이 열리지 않는다
  (2026-11-06 확인, 시험 `the_tail_a_status_names_survives_a_power_loss`). `last_assigned_sequence`만 `durable_seq`로 낮추면 이 차이가
  durable하지 않은 행 수만큼 작아져 실제 tail을 다음 fsync까지 덜 보고하므로 그렇게 하지 않는다.
- line 146과 다른 점: 이전에는 spool의 모든 기록이 fsync 뒤 local ack였다. 이제 start만 그렇고, completion·cancel·ACK 표시는 commit 뒤 응답한다.
- 함께 바꾼 것(계약 안): `wal_autocheckpoint=0`. checkpoint는 commit 안에서 돌지 않는다. maintenance pass마다, 수집 client가
  durable하지 않은 행만 찾았을 때 writer가 명령 사이에서 한다. 2026-11-08(`perf/proxy-bg-checkpoint`)부터 1,024 명령마다 하는 checkpoint는
  둘로 나뉜다(전에는 writer가 512 명령마다 혼자 했다). 자기 연결을 가진 checkpoint thread가 WAL page 대부분을 DB로 복사하고 DB를 fsync하는 동안 writer는 commit을 계속한다.
  그 thread가 끝나면 writer가 명령 사이에서 남은 frame만 복사하고, 그 checkpoint가 WAL 전체를 덮으면 다음 commit이 WAL을 처음부터 다시 쓴다.
  WAL 상한은 2,048 명령이다. 거기에 닿으면 writer는 복사가 끝날 때까지 다음 명령을 받지 않는다. `durable_seq`는 writer만 올린다.
  checkpoint thread가 시작하지 못하거나 멈추면 writer가 1,024 명령마다 전체를 직접 복사한다.
- 주기 1,024 명령과 상한 2,048 명령(2026-11-08 AWS t4g.small, gp3 쓰기 3,000 IOPS가 한계): 512 명령 주기의 checkpoint thread는 동시성 32
  p99를 260 ms에서 142 ms로 줄였지만 calls/s가 11%(1,195 → 1,063) 줄었다. 요청마다 pass 4번을 다 돌았고 pass 하나가 복사한 frame은 중앙값 약
  335로, 일찍 끝난 요청이 없었다. 임시 계측 build에서 주기 1,024는 동시성 32에서 1,179 calls/s, p99 84 ms(4 run), 동시성 64에서 1,270 calls/s, p99 227 ms(2 run,
  기준은 1,218 calls/s, p99 213–273 ms)였다. 같은 1,024 주기를 writer 혼자 하면 calls/s는 1,445였지만 p99가 227 ms(동시성 32)와 306 ms(동시성 64)였다.
  상한은 2,048로 둔다. 잰 짝이 1,024와 2,048이다. 동시성 64에서 상한 대기가 30초에 31–34번, 합 약 5초(p50 160 ms)였지만 calls/s는 기준보다 높고
  p99는 기준 범위 안이었다. 이 한계에서 calls/s는 호출당 디스크 쓰기 수로 정해진다(w/s 약 3,046 ÷ 호출당 2.40 = 1,269, 측정 1,270). 상한 대기는
  쓰기 예산을 쓰지 않고 호출이 줄 서는 곳만 writer 앞으로 옮긴다. 4,096으로 올리면 그 대기 대신 writer가 checkpoint thread의 마지막 pass 뒤에 남은 frame을
  직접 복사하고(동시성 64에서 pass 하나가 복사한 frame의 중앙값 약 740으로 추정) WAL이 커진다. 그 효과는 재지 않았다. 설정 항목은 두지 않는다.
- 2026-11-07 group commit(`perf/proxy-group-commit`, 위 계약 안의 구현), 2026-11-08 묶음 transaction 하나(`perf/proxy-group-tx`): writer는 이미
  queue에 있는 append를 최대 64개까지 한 transaction으로 commit한다. 기록마다 savepoint로 거절을 가둔다. 묶음에 start가 있으면 그 commit이
  FULL이고, 그 fsync 뒤에만 묶음의 응답이 나간다. start가 없으면 NORMAL이다. 혼자 온 append도 같은 길이다. 더 올 append를 기다리는 타이머는 없다.
  upstream 전달 전 durable 조건은 그대로다. commit이 실패하면 묶음의 기록은 모두 거절된다. completion·cancel도 거절하는 것은 2026-11-08 계약
  변경이다(사용자 승인, 전에는 start만). 이미 디스크에 닿은 frame은 재시작 뒤 commit으로 복구될 수 있다(전달 없음, 과다 기록 방향).

## spool fsync 실패 뒤 fail-stop (2026-11-07, orchestrator)

[execution.md](execution.md) `fix/spool-fsync-failure` 절의 재현에서, WAL이나 DB fsync가 한 번 실패한 뒤 writer가 계속 돌며 다음 fsync 성공을 믿었다.
Linux는 writeback 오류를 한 번만 보고하고 page를 clean으로 표시할 수 있어서([PostgreSQL wiki "Fsync Errors"](https://wiki.postgresql.org/wiki/Fsync_Errors)),
그 성공은 실패한 page가 디스크에 있다는 뜻이 아니다. 전원 손실 뒤 Ok를 받은 start가 사라지고 넘긴 sequence가 다시 배정될 수 있었다.

- fsync 실패(`SQLITE_IOERR_FSYNC`, `SQLITE_IOERR_DIR_FSYNC`)는 재시도하지 않는다. spool writer는 그 프로세스에서 영구히 멈춘다(fail-stop).
  뒤의 append, ACK, quarantine, checkpoint, `next_events` 전달은 모두 거절되거나 일어나지 않는다. 자기 checkpoint가 실패한 `next_events` 호출도
  `durable_seq` 이하 행, 곧 앞서 성공한 fsync가 덮은 행만 넘기고 그 너머는 넘기지 않는다. 실패한 묶음의 기록은 모두 `Storage`로
  거절되고(completion·cancel은 2026-11-08부터), 뒤의 호출은 `Unavailable`이다(relay는 둘 다 503). spool은 재시작까지 `degraded`로 보고한다. 실패 뒤에는 `degraded`를 지우지 않으므로
  writer가 멈추기 전에 나간 응답 사이에도 `degraded`다. 기존의 멈춘 writer와 같은 경로이며 새 상태나 reason은 없다.
- 닫을 때 SQLite가 하는 checkpoint를 끈다. 실패한 page를 DB로 복사하지 않고, 재시작이 checksum으로 WAL을 복구하게 둔다.
- 2026-11-08(`perf/proxy-bg-checkpoint`): checkpoint thread의 fsync 실패도 같다. 그 thread는 spool의 공유 표시(`sync_failed`)를 켜고
  멈추며, writer는 다음 명령 전에 그 표시를 보고 멈춘다. 두 thread 모두 표시가 켜진 뒤에는 checkpoint하지 않는다. checkpoint thread의
  연결은 닫을 때 checkpoint하지 않고, writer가 그 thread를 join한 뒤 자기 연결을 마지막으로 닫는다.
  checkpoint thread의 fsync 실패와 표시 저장 사이에 writer가 commit하고 응답할 수 있다. 그 틈은 OS가 같은 writeback 오류를 writer 자신의 fsync에도
  보고한다는 것에 기댄다(Linux 4.13 이상은 열린 파일마다 errseq로 보고, macOS와 Windows는 보장하지 않음). writer 혼자일 때도 fsync 전에 난 writeback 오류를
  OS가 그 fsync로 알려 준다고 믿으므로 같은 신뢰다.
- 근거: 같은 파일의 fsync 재시도는 Linux에서 성공을 보고하지만 아무것도 증명하지 않는다. PostgreSQL도 2018년 이후 fsync 실패에 PANIC하고
  재시작 때 WAL에서 복구한다. degraded로 계속 받는 안이나 재시도 안은 이 증명 공백을 남긴다.
- 실패한 묶음의 commit이 디스크에 남긴 frame은 재시작 뒤 commit으로 복구되어 서버로 갈 수 있다(start만 있는 기록, 거절된 completion의 행 포함.
  전달 없음, 과다 기록 방향). group commit 항목의 과다 기록과 같다.
- 남는 한계: 재시작의 WAL 복구와 첫 checkpoint는 WAL을 page cache로 읽는다. 실패한 page가 cache에 남아 있으면 디스크에 실제로 있었는지 모른 채
  DB로 복사된다. 재시작 전 전원 손실이나 OS crash는 그 구간을 잃는다. 그 구간의 start는 Ok를 받지 않았으므로 전달된 호출은 없다. 완전히 안전하지는
  않으며, 운영자는 재시작 전에 디스크를 확인해야 한다.

## 소유자 결정 (2026-11-28)

네 항목은 제안이 아니라 소유자가 정한 결정이다. 이 절은 결정만 기록한다. 구현 PR은 따로 낸다.

| # | 항목 | 결정 |
|---|---|---|
| Q1 | 사설망 upstream | route는 route별 boolean `allow_private_destination`(기본 false)이 명시적으로 true일 때만 사설망 upstream에 닿을 수 있다. 값은 proxy config PUT으로 정하고 감사에 기록한다. loopback, link-local, 클라우드 metadata 주소는 이 값이 true여도 계속 거절한다. 구현은 별도 PR에서 다른 담당자가 한다. 구현 전까지 원격 config의 이 값은 항상 false다([execution.md](execution.md) "현재 상태") |
| Q3 | observe 모드의 장애 처리 | observe 모드는 fail closed를 유지한다. audit spool이 가득 차면 503, config TTL이 지나면 전달하지 않고, 재시작 뒤에는 config를 새로 받기 전까지 아무것도 전달하지 않는다. 운영자 안내는 [install-proxy.md](../../install-proxy.md) "Observe mode still refuses sometimes"에 적었다 |
| Q10 | 프로토콜 거절 응답 | 지금의 동작이 계약이다. `initialize` 뒤 `MCP-Protocol-Version` 헤더 누락 또는 알려진 구버전 값은 HTTP 400과 빈 body이고 upstream 호출은 0회이며 감사는 `protocol_error`/`not_sent`에 저장되는 reason이 없다. JSON-RPC batch는 HTTP 400과 JSON-RPC `-32600` "Invalid Request", id null, `data` 없음이고 upstream 호출은 0회다. 새 reason kind는 만들지 않는다. 시험: `crates/lodeline-proxy/tests/mcp_relay.rs`의 `batch_refusal_is_a_fixed_invalid_request`, `missing_or_legacy_version_header_after_initialize_is_an_empty_400`, `crates/lodeline-proxy/src/invocation_sink.rs`의 `a_version_header_refusal_is_stored_as_protocol_error_not_sent_without_a_reason` |
| Q4 | 인증서 서명 (2026-12-02) | 운영자는 [install-proxy.md](../../install-proxy.md)가 보이는 대로 `openssl`로 proxy 인증서에 서명한다. CSR 경로 `POST /v1/proxies/{id}/csr`와 서명 명령은 만들지 않는다. |
| Q5 | 재실행과 성능 목표 (2026-12-02) | 기존 시험 구성(aarch64, AL2023)에서 다시 실행했다. Rocky 9 4 vCPU 호스트와 성능 목표는 4 vCPU Rocky 9 호스트를 확보할 때까지 보류한다. 그때까지 proxy의 성능은 측정하지 않은 것으로 적는다 |
| Q6 | 공개 HTTPS (2026-12-02) | 지금은 공개 HTTPS run(D2)을 하지 않는다. loopback HTTPS와 사설망 run만 했고, 문서는 공개 HTTPS가 시험되지 않았다고 적는다 |
| Q7 | SELinux 도메인 (2026-12-02) | proxy는 Rocky 9에서 SELinux 도메인 없이 unconfined로 낸다. 도메인은 4 vCPU Rocky 9 호스트가 생긴 뒤 다시 정한다 |
| 방향 | proxy의 단계 | 먼저 모두 관찰하고, 데이터를 믿을 수 있게 된 뒤 규칙 하나씩 enforce한다. 첫 proxy 릴리스는 observe 전용이다. P2의 enforce는 규칙마다 opt-in이고 기본은 꺼짐이며 운영자가 쓴 규칙만 쓴다. 어떤 규칙이든 enforce 전에 would-deny 기록을 먼저 남긴다(`lodeline-hook --enforce`와 같은 틀) |

방향의 계획 범위. 새 필드나 reason kind가 필요한 항목은 각각 소유자 승인을 따로 받는다.

1. 먼저 metadata만 쓰는 규칙: server·tool allow와 deny, require approval, tool 정의 hash 고정과 변경 시 재승인, URL 인자의 host·IP 검사, rate limit.
2. 다음으로 인자 안의 형식이 뚜렷한 비밀은 차단 대상이 될 수 있다. entropy만으로 맞는 것은 기록만 한다. 저장은 가린 값만 한다.
3. tool 결과 안의 주입된 지시처럼 보이는 문장과 의심스러운 tool 설명은 기록하고 표시만 한다. 문서는 이것을 차단한다고 약속하지 않는다.
4. observe 모드의 opt-in fail-open(Q3의 B 선택지)은 P2와 함께 계획하며 첫 릴리스에 없다.

Q9(뒤 항목의 순서)는 정하지 않았다. 순서를 기록하지 않는다.

릴리스 자산(2026-11-30, 소유자 결정 Q8 A): 위 "proxy 패키징"의 `rm -f pkgs/lodeline-proxy*` 규칙은 이 결정으로 바뀐다. 릴리스는 Linux x86_64·aarch64(musl)의 rpm, deb, tar.gz를 싣고, `install.sh` 프로필과 macOS·Windows 자산은 없으며, 릴리스 노트는 실험적·observe 전용이라고 적는다. 서명 manifest는 두 musl 대상의 `lodeline-proxy`를 포함한다. 첫 태그는 소유자가 정한다. Q2의 vendor client 측정은 2026-11-30에 끝났다.

## P2 슬라이스 1 결정 (2026-12-02)

소유자가 P2 정책 설계(would-deny 먼저)의 권고를 모두 받아들였다. 이 절은 결정만 기록한다. 코드는 이 절에 없고 구현 PR은 따로 낸다. **슬라이스 1은 어떤 호출도 거절하거나 바꾸지 않는다.** 규칙에 맞는 호출은 그대로 전달되고, proxy는 그 호출이 거절됐을 것이라는 기록(would-deny)만 start 이벤트에 남긴다. 계약 문구는 [control-plane.md 6.1a](contracts/control-plane.md), [contracts/README.md](contracts/README.md) "감사 이벤트 초안", [ledger-and-query.md](contracts/ledger-and-query.md) L2·L3에 있다.

| # | 항목 | 결정 |
|---|---|---|
| D1 | 규칙 위치 | A. route별 `policy`로 config 문서 안에 둔다. 같은 PUT, hash, revision, TTL, 원자 적용을 따른다. 별도 서명 묶음(C)과 proxy 전체 블록(B)은 쓰지 않는다 |
| D2 | 판단 기록 | A. `invocation.started`의 선택 필드 `decision`으로 같은 내구 기록에 남긴다. 새 이벤트 종류(B)와 completed에 싣기(C)는 쓰지 않는다 |
| D3 | 판단 값 | 닫힌 enum이고 값은 `would_deny` 하나다. 운영자가 정하는 `rule_id`는 route 안에서 유일하고 모든 viewer에게 보인다. 맞는 규칙이 여럿이면 config 순서의 첫 규칙을 기록한다 |
| D4 | match 어휘 | A. 정확한 tool 이름(`tools`), `tools_except`, `principals`와 method `tools/call`만. prefix glob(B)과 인자 매칭(C)은 쓰지 않는다(인자는 저장하지 않는 계약과 부딪친다) |
| D5 | enforce 단위 | A. 규칙별 `enforcement`만 둔다. `Mode`는 `observe`로 남는다. 슬라이스 1에서 `enforcement`의 유일한 값은 `would_deny`다 |
| D6 | ledger 저장 | A. 형식 있는 열 `decision_kind`, `decision_rule`과 색인, ledger schema version 3에서 4로 |
| D7 | 배포 순서 | A. 문서로만 정한다: 서버, proxy, 그 다음 규칙. 닫힌 config와 이벤트라서 순서가 어긋나면 옛 proxy는 config를 거절해 TTL 뒤 전달이 멈추고 옛 서버는 이벤트를 거절한다. status `capabilities`로 서버가 PUT을 막는 안(B)은 뒤따르는 항목이다 |
| D9 | PUT 감사 | A. config PUT 감사에 route별 `rule_id`와 `enforcement`를 기록한다. `match` 내용은 기록하지 않는다 |

새 wire와 schema 항목 W1 `routes[].policy`(없으면 생략해 기존 config hash는 그대로), W2 닫힌 `match`와 route당 규칙 상한, W3 start의 `decision`, W4 ledger 열, W5 조회 필드 `decision`과 필터 `decision_rule`, `has_decision`, W6 PUT 감사 기록, W7 콘솔 표시를 소유자가 승인했다. 그 밖의 필드, reason, enum 값, 열은 승인하지 않았다. route당 규칙 상한은 64를 제안하지만 아직 정하지 않았고 측정하지 않았다.

2026-12-03: 소유자가 "64보다 위로도 가능하게"라고 해서 route당 규칙 상한을 256으로 정했다(route 수 상한과 같은 수). 64에서 올린 것이고 다시 낮추지 않는다(contracts/control-plane.md 6.1a). 규칙 매칭 속도는 여전히 측정하지 않았다.

2026-12-07: 소유자가 D7 B의 새 wire 항목 하나를 승인했다: proxy status 본문의 선택 필드 `capabilities`(닫힌 토큰 `policy_v1`, 최대 16개, 중복 없음). 서버는 적용된 최신 status의 capabilities를 상태 파일의 proxy 항목에 보관하고(status 스냅샷 안에는 두지 않는다: 옛 서버가 스냅샷을 거절해 롤백 뒤 시작하지 못하기 때문), 규칙이 있는 config PUT은 `policy_v1`이 없으면 409 `invalid_state`로 거절한다. 규칙이 없는 config는 이 검사로 거절하지 않는다. 그 밖의 wire, 이벤트, ledger, 오류 코드는 바꾸지 않았다(contracts/control-plane.md 6.1a).

슬라이스 2(규칙별 enforce)는 지금 기록하고 나중에 적용한다. 슬라이스 1의 관찰 기간 뒤 소유자가 데이터를 보고 시작한다.

| # | 항목 | 결정 |
|---|---|---|
| E1 | `Mode::Enforce` | 만들지 않는다 |
| E2 | client에 보이는 거절 모양 | 실제 client(Claude Code, Codex, Cursor)로 거절 응답을 시험한 뒤에 정한다. 그 시험이 먼저다 |
| E3 | audit spool이 가득 찼을 때 | enforce 규칙에 맞는 호출은 거절하고 잃은 기록을 센다 |
| E4 | enforce 승급 조건 | 구조 조건: 같은 `rule_id`와 같은 `match`가 저장된 revision에서 would-deny였을 때만 enforce를 허용하고, match가 바뀌면 처음부터 다시 센다. 규칙별 근거 보고서(횟수, actor, 기간)는 참고용이다. 시간이나 횟수의 강제 기준은 지금 정하지 않는다 |
| E5 | 새 reason | `policy_denied` 하나 |
| E6 | `tools/list` | enforce가 있어도 `tools/list` 응답을 거르지 않는다 |

단계: 슬라이스 1은 S1 계약과 문서(이 변경), S2 proxy-api DTO·schema·golden·hash 안정성, S3 proxy의 규칙 compile·평가·기록과 차분 시험, S4 서버 ingest·ledger v4·조회·PUT 감사·e2e(S3와 병렬), S5 콘솔(W7), S6 안내 문서·배포 순서·우회 경계·loadgen 수치. 슬라이스 2는 관찰 기간, S7 실제 client 거절 시험(E2), S8 enforce 계약(E1·E2·E5), S9 proxy의 enforce와 장애 시험, S10 승급 조건과 근거 보고서(E4), S11 검토·검증·지원 표·릴리스 노트 순서다. 뒤 항목(인자 속 URL host·IP, tool 정의 hash 고정, rate limit, 형식 있는 비밀)은 각각 계약과 승인을 따로 받는다.

## MCP 2026-07-28 소유자 결정 (2026-12-08)

소유자가 "권장안으로 승인"했다(조사 보고서의 권고 여덟 항목 전부). 이 절은 결정만 기록한다. 코드, schema, golden, 시험은 바뀌지 않았고 구현 PR은 슬라이스별로 따로 낸다([execution.md](execution.md) "2026-12-08 MCP 2026-07-28 슬라이스 계획"). 계약 문구는 [contracts/README.md](contracts/README.md) "Modern-era routes (N4b)", [contracts/control-plane.md](contracts/control-plane.md) 5.3a·6.1b, [contracts/ledger-and-query.md](contracts/ledger-and-query.md) L2, [contracts/registry.md](contracts/registry.md) R1·R4, [support-matrix.md](support-matrix.md) 1a절에 있다. 명세는 2026-12-08에 2026-07-28 공식 쪽(changelog, Streamable HTTP, versioning, cancellation, schema)을 다시 읽고 적었고, 그 쪽에 없는 문장은 계약에 `[inferred]`로 표시했다.

| # | 항목 | 결정 |
|---|---|---|
| 1 | 방향 | A안, modern pass-through를 단계적으로. S1(계약)이 먼저이고, 실제 client 증명(S8)이 끝나기 전에는 modern 기능을 사용자에게 내지 않는다 |
| 2 | B1 | 인증 뒤 빈 HTTP 400(modern 표지는 upstream에 보내지 않음)은 S4가 나가기 전까지 모든 route에, `legacy` route에는 영원히 유지한다 |
| 3 | 번역 | B안(두 시대 사이 번역)은 하지 않는다. relay-first(D-01) 유지 |
| 4 | route `era` | config 문서의 route별 선택 필드 `era`: `legacy`(기본, 지금 동작), `modern`, `dual`. 새 config 필드를 승인했다. `legacy`는 직렬화하지 않아 기존 hash는 그대로다 |
| 5 | 헤더와 본문 불일치 | `Mcp-Method`, `Mcp-Name`, `MCP-Protocol-Version`이 본문·`_meta`와 어긋나면 HTTP 400으로 거절하고 기존 `protocol_error`로 기록한다. 새 reason kind는 없다(Q10이 버전 헤더에 한 것과 같다) |
| 6 | `subscriptions/listen` | 첫 modern 슬라이스에서는 고정 오류로 거절하고 unsupported로 기록한다 |
| 7 | tasks, MRTR | modern route에서도 tasks는 미지원. MRTR(`resultType: "input_required"`)은 중계하고 재시도마다 별도 invocation이다 |
| 8 | Cursor 조사 | S4 전에 Cursor가 무엇을 보내는지 작게 조사한다(소유자 로그인 필요, S1 범위 밖) |

함께 승인한 것: 이벤트 어휘와 registry 버전의 새 `ProtocolVersion` 값 `2026-07-28`. 서버와 콘솔이 먼저 받고, 그 뒤에 어떤 proxy가 내보낸다. 배포 순서는 서버·콘솔, proxy, 그 다음 route의 `era` 순이고 되돌리기는 `era: legacy`다(contracts/control-plane.md 6.1b).

Q11(지원 revision, 조사 보고서 G1)의 답: 지금 지원하는 revision은 2025-11-25(legacy) 하나다. 2026-07-28은 `modern`/`dual` route에서 S8 통과 뒤에 지원한다. 위 "소유자 결정 (2026-11-28)" 절 끝의 Q9(뒤 항목의 순서)는 이 문항과 관계없고 여전히 정하지 않았다.

### 이 결정이 닫지 못한 항목 (소유자에게 열림)

계약은 아래 각 항목에 기본값을 두고 S2 이후를 진행할 수 있게 했다. 기본값을 바꾸고 싶으면 소유자가 정한다.

1. 새 `era` 값을 아직 모르는 proxy가 config를 받아 멈추는 것을 서버가 미리 막을지. 권고: status `capabilities`에 닫힌 토큰 하나(예: `era_v1`)를 더하고, `era`가 `legacy`가 아닌 PUT은 그 토큰이 없으면 409 `invalid_state`로 막는다(D7 B와 같은 방식). 이것은 새 wire 항목이다. 계약의 기본값은 "S4 전의 proxy는 `legacy` 아닌 값을 잘못된 config로 거절한다"이다.
   - 2026-12-09 소유자가 권고대로 승인했다: 닫힌 status 토큰 `era_v1`. `legacy`가 아닌 `era`가 있는 PUT은 proxy의 최신 적용 status에 `era_v1`이 없으면 409 `invalid_state`다. proxy는 S4 전까지 이 토큰을 보내지 않는다.
2. `proxy.config_put` 감사 기록에 route별 `era`를 넣을지. 계약의 기본값은 넣지 않는다.
   - 2026-12-09 소유자가 넣기로 승인했다: 받아들인 config의 기록에 `era` 객체를 더하고, `legacy`가 아닌 route만 route ID에서 값(`modern` 또는 `dual`)으로 잇는다. 모든 route가 `legacy`이면 기록의 모양은 그대로다.
3. `modern` route에서 `upstream_protocol`이 계속 필수이고 `2025-11-25`만 허용되는 것이 어색한지(계약의 기본값은 그대로 필수). 바꾸면 필수 여부가 바뀐다.
4. `subscriptions/listen` 거절의 기록에 기존 reason `modern_request_unsupported`를 재사용하는 것(새 reason 없음, `tasks/*`는 `task_augmentation_unsupported`).
5. 호출의 재시도(MRTR)와 첫 호출을 잇는 필드는 만들지 않는다고 계약에 적었다. 잇고 싶으면 새 필드 승인이 필요하다.
6. 2026-07-28 tasks 확장이 요청 없이 돌려주는 task handle의 모양을 proxy가 어떻게 알아볼지는 정하지 않았다. 계약은 중계만 정하고 인식은 S7 조사로 넘겼다.
7. `Method` 어휘에 `server/discover` 값을 더할지(새 enum 값). 계약은 더하지 않고 method `unknown`으로 기록한다.

## MCP 2026-07-28 구현 선택 18가지 확인 (2026-12-11)

2026-12-11 소유자가 S4, S5·S6, S7 PR이 계약이 말하지 않는 곳에서 고른 18가지를 만들어진 그대로 확인했다. 코드, schema, 시험은 바뀌지 않았다. 선택은 [execution.md](execution.md)의 세 절에 있다: "2026-12-10 modern 경로의 스트림"(S7), "2026-12-10 modern route의 정책 확인과 route health"(S5, S6), "2026-12-10 proxy의 modern 요청 경로"(S4).
