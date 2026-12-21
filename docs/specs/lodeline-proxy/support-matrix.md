# Lodeline Proxy P1 capability / 지원 표

2026-10-10 · PX-004 산출물 · AC-15의 시험 기준 · 2026-11-26 관찰 주석 추가(origin/main 60b194dc) · 2026-11-28 헤더·batch 거절 계약 확정(소유자 결정 Q10).
이 표는 "광고하거나 조용히 버리지 않는다"는 PX-004의 공개 표이며, 의도한 동작(decided)과 이 구현에서 관찰한 동작(`관찰` 주석, 시험 이름 포함)을 함께 적는다. **decided는 계약·결정 수준이며 vendor client로 측정한 것이 아니다.** vendor client를 proxy 경유로 측정한 기록은 3절의 세 행과, 2026-12-10에 connect와 list를 측정하고 2026-12-21에 모델이 도는 `tools/call`을 측정한 1a절의 client 세 행뿐이다. 결정되지 않은 항목은 undecided나 [OPEN]으로 남기며 추정하지 않는다.
undecided 행이 남아 있으면 AC-15와 P1 완료 정의를 통과할 수 없다([spec.md](spec.md) AC-15). 이 표에는 undecided 행도 [OPEN] 항목도 없다(2026-11-28 소유자 결정 Q10으로 마지막 [OPEN] 네 곳을 닫았다).
AC-15는 행별 증명이 끝나지 않았으므로 부분 충족으로 본다(소유자 판단이며 spec 변경이 아니다). 남은 이유는 [validation.md](validation.md)의 AC-15 행에 있다.

## 라벨

| 라벨 | 의미 |
|---|---|
| measured | 실제 client 또는 fixture로 측정한 사실. 측정 대상(fixture/proxy)을 함께 적는다. 이 표의 client 측정은 fixture 대상이고, vendor client를 proxy 경유로 측정한 기록은 3절의 Claude Code 2.1.332, Codex 0.172.0, Cursor agent 2026.11.22 행(fixture upstream, macOS arm64, 각 1회 실행)과 1a절의 client 행(2026-12-10 connect and list, 2026-12-21 모델이 도는 `tools/call`)뿐이다 |
| documented | 공식 문서·명세 열람. 측정하지 않았다 |
| decided | [decisions.md](decisions.md)·[contracts](contracts/README.md)에서 확정한 P1 동작. 라벨의 뜻은 구현 전과 같다. 이 구현에서 관찰한 결과는 행의 `관찰` 주석에 따로 적는다 |
| unverified | 시험하지 않았다 |
| undecided | 문서가 결정하지 않았다. P1 완료 전 결정 필요 |

근거: [T-01 probe](../../research/sigil-proxy-t01-probe-2026-10-10.md) (§4, §4b),
[decisions.md](decisions.md) D-01 후속 결정, [contracts/README.md](contracts/README.md) "Protocol revision, tasks and cancellation".

## 1. 프로토콜 revision 허용 목록

| Revision / 입력 | P1 처리 | 라벨 | 근거 |
|---|---|---|---|
| 2025-11-25 (Streamable HTTP) | **지원(유일)** | decided | D-01, M2 |
| 2025-06-18 — (a) client `initialize`가 제시 | 그대로 upstream에 전달하고 upstream 응답 revision으로 판단한다. 2025-11-25면 정상, 2025-06-18이면 (c) | decided | decisions.md "2025-06-18 downstream 입력" (a). codex-cli의 제시는 measured |
| 2025-06-18 - (b) initialize 이후 `MCP-Protocol-Version`이 협상된 2025-11-25와 다름 | 400 거절. modern 요청으로 분류하지 않는다. HTTP 400과 빈 body, upstream 호출 0회, 감사는 `protocol_error`/`not_sent`이며 저장되는 reason은 없다(새 reason kind 없음) | decided | 같은 행 (b). contracts/README.md "P1 method 범위와 route 거절 응답"에 반영. 2026-11-28 소유자 결정 Q10으로 확정된 계약이다. 시험: `crates/lodeline-proxy/tests/mcp_relay.rs`의 `missing_or_legacy_version_header_after_initialize_is_an_empty_400`(응답, upstream 호출 수), `crates/lodeline-proxy/src/invocation_sink.rs`의 `a_version_header_refusal_is_stored_as_protocol_error_not_sent_without_a_reason`(저장된 기록). 같은 응답은 `crates/lodeline-proxy/tests/sessions_http.rs`의 `proxy_session_is_private_bound_and_protocol_is_checked_after_auth`도 본다 |
| 2025-06-18 — (c) upstream이 2025-06-18로 응답 | 미지원. route unsupported, 런타임이면 M2 거절(아래 마지막 행). 2025-06-18 추가는 fixture·계약 상수·scope key·독립 리뷰를 갖춘 별도 작업 | decided | D-01 M2, D-05 |
| 2026-07-28 modern 요청 (`server/discover`, `_meta`의 `io.modelcontextprotocol/protocolVersion`, 허용 목록 밖 `MCP-Protocol-Version`) | 인증 후 upstream에 전달하지 않고 HTTP 400 + empty body. `-32022`/`-32020`/`-32601`을 내보내지 않는다. 2026-12-08 갱신: 이 행은 `era: legacy` route에는 계속 적용된다. `modern`/`dual` route는 슬라이스 S4부터 이 요청을 modern 경로로 처리한다(아래 1a절) | decided | D-01 B1. Claude Code가 empty-body 400 뒤 `initialize` 2025-11-25로 대체함은 measured(2026-12-10, proxy 경유). Codex 0.173.0은 `mcp_2026_07_28` 기능을 켜면 대체하지 않았다(measured 2026-12-10). Codex 0.179.0은 기능을 켜고도 빈 400 뒤 `initialize`로 대체한다(measured 2026-12-21, `legacy` route에서 `tools/call` 두 건 성공). 그래서 이 대체는 client와 버전에 따라 다르며 모든 dual-era client에 해당하지 않는다 |
| initialize 이후 `MCP-Protocol-Version` 누락 | 400 거절(의도적 엄격성). rmcp 0.16 client는 P1 미지원. HTTP 400과 빈 body, upstream 호출 0회, 감사는 `protocol_error`/`not_sent`이며 저장되는 reason은 없다(새 reason kind 없음) | decided | m5. Claude·codex는 이후 모든 요청에 헤더 전송(measured). 2026-11-28 소유자 결정 Q10으로 확정된 계약이다. 시험은 위 (b) 행과 같다 |
| upstream initialize 응답 revision이 허용 목록 밖 | route unsupported 표시. 런타임이면 downstream에 전달하지 않고 upstream session DELETE, initialize id에 고정 `-32603` (contracts/README.md "P1 method 범위와 route 거절 응답"에 반영, decisions.md "런타임 route 거절 응답") | decided | M2, "런타임 route 거절 응답" |

## 1a. MCP 2026-07-28 계획 행 (2026-12-08, 구현은 event·registry 값 행만)

이 절의 행은 **planned**이며 라벨은 `decided`다(event·registry 값 행만 슬라이스 S2·S3에서 구현되어 서버 시험이 있다). 소유자가 2026-12-08에 정했고([decisions.md](decisions.md) "MCP 2026-07-28 소유자 결정 (2026-12-08)"), 나머지 행의 구현·시험은 아직 없다. client 3종의 connect와 list는 2026-12-10에 proxy 경유로 측정했고, 모델이 도는 `tools/call`은 2026-12-21에 같은 방식으로 측정했다(아래 client 행, 슬라이스 S8). 두 측정 모두 fixture upstream, 셀마다 1회 실행이다. `measured`로 올릴 수 있는 것은 실제 client와 proxy로 확인한 뒤뿐이다. 명세 문구는 2026-12-08에 읽은 2026-07-28 changelog, Streamable HTTP, versioning, cancellation, schema 쪽이 근거이며 `documented`다. 위 1절의 행은 바뀌지 않는다: 아무 route도 `era`를 정하지 않으면 지금과 같다. 계약은 [contracts/README.md](contracts/README.md) "Modern-era routes (N4b)", [contracts/control-plane.md](contracts/control-plane.md) 5.3a·6.1b다.

| 항목 | 계획된 처리 | 라벨 | 근거 / 비고 |
|---|---|---|---|
| 지원 revision | legacy 2025-11-25는 지금처럼. 2026-07-28은 `era`가 `modern`/`dual`인 route에서만, 실제 client 증명(S8) 뒤 | decided (planned) | Q11(지원 revision). client 3종의 connect와 list는 2026-12-10에, 모델이 도는 `tools/call`은 2026-12-21에 이 proxy로 측정했다(아래 client 행) |
| route `era` | `legacy`(기본, 지금 동작), `modern`, `dual`. route의 선택 필드, 되돌리기는 `legacy` | decided (planned) | control-plane.md 6.1b. 새 wire 항목 |
| 세션 | modern 경로에 세션 표 없음. `Mcp-Session-Id`는 무시하고 만들지 않으며 전달하지 않는다 | decided (planned) | 5.3a. 명세: modern 서버는 무시한다(documented) |
| GET, DELETE | `modern` route는 인증 후 405(`Allow: POST`). `dual` route의 DELETE는 legacy 세션 종료 | decided (planned) | 5.3a. 명세의 405는 documented |
| `Last-Event-ID` | 무시하고 전달하지 않는다 | decided (planned) | 명세: 재개 없음(documented) |
| `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` | 본문과 대조해 어긋나면 HTTP 400 `-32020`. 정책(`would_deny`)보다 먼저 본다. Base64 sentinel은 풀어서 비교 | decided (planned) | N4b 2·3. 기록은 `protocol_error`/`not_sent`, 새 reason 없음 |
| 지원하지 않는 버전 | 헤더와 `_meta`가 같고 날짜 모양이면 HTTP 400 `-32022`(`supported`, `requested`) | decided (planned) | N4b 4. `-32021`은 proxy가 보내지 않는다 |
| `server/discover` | 그대로 중계, `cacheScope`·`ttlMs` 불변 | decided (planned) | N4b 5. Method vocabulary에 새 값 없음(method `unknown`) |
| `subscriptions/listen` | 고정 오류(HTTP 404 `-32601`)로 거절, unsupported로 기록 | decided (planned) | 소유자 결정 6. N4b 7 |
| tasks | modern route에서도 미지원(`tasks/*` 거절) | decided (planned) | 소유자 결정 7. N4b 7 |
| MRTR `input_required` | 중계. completion은 `unknown`/`sent`, 재시도는 별도 invocation | implemented (tests only, no real client) | 소유자 결정 7. N4b 8 |
| 연결 끊김 | 취소로 본다. upstream 요청을 닫고 `unknown`/`sent`(cause client gone)로 기록. `cancel_requested`는 없다 | implemented (tests only, no real client) | N4b 6. 명세: 스트림을 닫는 것이 취소(documented) |
| SSE 응답 헤더 | `X-Accel-Buffering: no` | implemented (tests only, no real client); 2026-12-21 Claude Code 2.1.346이 fixture의 단일 SSE 이벤트 응답을 `modern`과 `dual` route에서 받아 호출이 성공했고 헤더가 붙었다(측정, 1회, 실제로 스트리밍하는 upstream은 아님) | 5.3a. 명세의 SHOULD(documented), proxy가 직접 설정하는 것은 추론 |
| route health | `modern` route는 relay한 `server/discover` 응답으로 판정(S6). `dual`은 `initialize` 판정을 유지하고 discover 판정을 더한다 | implemented (tests only, no real client) | N4b 9. proxy가 직접 보내는 probe는 없다 |
| event·registry 값 | `protocol_version`에 `2026-07-28` 추가. 서버·콘솔이 먼저 받는다. 옛 서버는 그 start를 422로 거절한다 | decided; the server accepts it (tests in `crates/lodeline-server/tests/proxy_ingest_e2e.rs`, S2 and S3); a proxy emits it for a call on the modern path of a `modern` or `dual` route (slice S4, tests in `crates/lodeline-proxy/src/invocation_sink.rs` and `crates/lodeline-proxy-e2e/tests/server_proxy_modern_e2e.rs`) | N4b 10 |
| Claude Code 2.1.335 (macOS arm64) | 2026-07-28을 먼저 시도하고(`server/discover`) 빈 400 뒤 `initialize` 2025-11-25로 대체한다. `modern`과 `dual` route에서는 discover와 `tools/list`가 `success`/`sent`/`2026-07-28`로 끝났고 initialize와 세션 id는 없었다. `legacy` route에서는 빈 400이 `protocol_error`/`not_sent`/`modern_request_unsupported`로 기록된 뒤 legacy로 연결했다. `MCP_PROTOCOL_NEGOTIATION=legacy`이면 `legacy`와 `dual`에는 연결하고 `modern`에는 `-32020`에서 멈춘다 | measured (proxy 경유, fixture upstream, 2026-12-10 Claude Code 2.1.335 connect and list: `claude mcp list`·`claude mcp get`; 2026-12-21 Claude Code 2.1.346 `tools/call`: 모델 한 턴, 1회) | 로그인 없이 실행했다. **2026-12-21 모델이 도는 `tools/call`(Claude Code 2.1.346, 로그인함, fixture upstream, 셀마다 1회):** 기본 설정에서 `modern`, `dual`, `legacy` route 모두 `echo`와 `blocked_echo` 두 호출이 성공했다. modern 경로의 호출은 `Mcp-Method: tools/call`, `Mcp-Name`이 있고 세션이 없으며, `legacy`에서는 빈 400 뒤 `initialize` 2025-11-25로 대체했다. `MCP_PROTOCOL_NEGOTIATION=legacy`이면 `dual`은 호출이 성공했고 `modern`은 `initialize`가 400이라 호출이 없었다. `modern`과 `dual`에서 fixture가 `text/event-stream`으로 답한 경우도 두 호출이 성공했다. 측정하지 않은 것: `Mcp-Name` Base64 형태(도구 이름이 ASCII), 실제로 스트리밍하는 upstream, Windows·Linux client, 셀마다 2회 이상 |
| Codex 0.173.0 (macOS arm64) | 기본은 legacy: `initialize`에 2025-06-18을 제시하고 `legacy`와 `dual` route에서 `tools/list`가 답했으며 `modern` route에는 연결하지 못했다(`-32020`). 개발 중 기능 `--enable mcp_2026_07_28`을 켜면 modern 요청만 보낸다: `modern`과 `dual`에서 discover와 `tools/list`가 `success`/`sent`/`2026-07-28`로 끝났고, `legacy`에서는 빈 400 뒤 `initialize`로 대체하지 않아 route가 없는 것으로 나왔다 | measured (proxy 경유, fixture upstream, 2026-12-10 Codex 0.173.0 connect and list: `codex debug prompt-input`; 2026-12-21 Codex 0.179.0 `tools/call`: `codex exec` 한 턴, 1회) | 로그인 없이 실행했다. 0.173.0에서 이 기능이 켜진 Codex는 `legacy` route에 닿지 못했다. **2026-12-21 모델이 도는 `tools/call`(Codex 0.179.0, 로그인함, fixture upstream, 셀마다 1회):** 기본(legacy)은 `legacy`와 `dual` route에서 두 호출이 성공했고(`codex exec`는 서버를 미리 승인해야 한다, 아래), `modern` route에서는 `initialize`만 보내 `-32020`을 받고 서버 시작이 실패해 호출이 없었다. `features.mcp_2026_07_28=true`이면 `modern`과 `dual`에서 두 호출이 성공했고(`Mcp-Method`, `Mcp-Name` 있음), `legacy`에서는 `server/discover`의 빈 400 뒤 `initialize`로 대체해 두 호출이 성공했다. 0.173.0은 대체하지 않았으므로 버전에 따라 다르다. 측정하지 않은 것은 Claude Code 행과 같다 |
| Cursor CLI 2026.11.22 (macOS arm64) | `initialize` 2025-11-25만 보낸다. `legacy`와 `dual` route에서는 tools가 나열됐고 `modern` route에서는 `-32020`으로 실패했다 | measured (proxy 경유, fixture upstream, 2026-12-10 connect and list: `cursor-agent mcp enable`·`mcp list-tools`; 2026-12-21 `tools/call`: 모델 한 턴, 1회) | 로그인 없이 실행했다. **2026-12-21 모델이 도는 `tools/call`(Cursor CLI 2026.11.22, 로그인함, fixture upstream, 셀마다 1회):** `legacy`와 `dual` route에서 두 호출이 성공했고 `initialize`만 보냈다. `modern` route에서는 `initialize`가 400이라 연결하지 못했는데, 모델이 같은 이름의 도구를 `dual` route의 서버에서 호출해 그 결과로 답했다(false pass). 이 실행의 기록 행은 `dual` route에 있다. route 증거는 client의 답이 아니라 호출 기록에서 가져와야 한다. Cursor 데스크톱 앱은 측정하지 않았다(unverified) |

## 2. 기능별 처리

| 기능 | P1 처리 | 라벨 | 근거 / 비고 |
|---|---|---|---|
| `initialize`, `notifications/initialized` | 중계(initialize 응답만 한도 안에서 buffer 후 판단, 재작성 없음) | decided | D-01, N12. 두 client의 handshake는 fixture에서 measured |
| `tools/list` (pagination) | 중계·관찰, 완전한 snapshot만 baseline | decided | PX-005. fixture 2페이지는 measured(proxy 아님) |
| `tools/call` | 중계·관찰·자동 재실행 없음 | decided | PX-006/015. Claude의 재시도 없음은 measured(fixture) |
| `tools/call`의 `params.task` | 그대로 전달, 일반 결과로 감사 | decided | N10, 2025-11-25 tasks 규칙(documented) |
| `tasks/*` 요청 | 전달하지 않고 `-32601 Method not found`, protocol_error/not_sent | decided | N10 |
| upstream `capabilities.tasks` | capability를 제거·중계하지 않고 route unsupported(런타임이면 `upstream_capability_unsupported`) | decided | decisions.md "tasks capability". 실제 upstream의 tasks 채택 현황은 unverified |
| upstream이 보낸 task handle | 그대로 중계, protocol_error/sent로 기록, route degraded/unsupported 표시 | decided | N10 (ii) |
| 취소 (`notifications/cancelled`) | dispatch 전이면 미전달·`cancelled_before_dispatch`; dispatch 후면 전달 + cancel_requested, 무응답은 `cancel_no_response` | decided | M4. Claude가 타임아웃 시 전송함은 measured(fixture), codex는 unverified |
| POST 응답의 SSE 스트림 | 원문 byte 보존 중계 | decided | D-01 relay-first. JSON/SSE 왕복은 fixture에서 measured |
| GET SSE 스트림(서버 → client 알림 채널) | 인증 후 고정 405, upstream 미접속. POST 응답 스트림 재개 없음. GET으로만 오는 unsolicited 알림은 전달되지 않는다. contracts/README.md "P1 method 범위와 route 거절 응답"에 반영 | decided (사용자 결정) | [decisions.md "P1 기능 범위"](decisions.md). 두 client가 405를 허용함은 measured(fixture). 장기 스트림·재개는 해당 없음 |
| `*.listChanged` capability | 광고를 그대로 두고 문서화된 기능 저하로 취급한다. 요청 단위 POST 스트림으로 오는 알림만 전달된다 | decided (추론 근거; P1 실측 필요) | [decisions.md "P1 기능 범위"](decisions.md) |
| resources/subscribe, unsubscribe | 전달하지 않고 고정 `-32601`, protocol_error/not_sent(method `unknown`). upstream이 `resources.subscribe=true`를 광고하면 route unsupported(`upstream_capability_unsupported`). contracts/README.md "P1 method 범위와 route 거절 응답"에 반영 | decided (사용자 결정) | [decisions.md "P1 기능 범위"](decisions.md) |
| resources list/read/templates/list, prompts list/get | 그대로 중계. 감사는 method `unknown`, tool 없음, 원문 method 미기록. 세분화 method 값은 P2 | decided | [decisions.md "P1 기능 범위"](decisions.md) |
| 서버 → client 요청 (sampling, elicitation, roots) | POST 응답 스트림 안에서 bytes 그대로 중계. client의 JSON-RPC 응답(method 없음)을 malformed로 분류하지 않는다. 이벤트 없음, **관찰 사각지대**. contracts/README.md "P1 method 범위와 route 거절 응답"에 반영 | decided | [decisions.md "P1 기능 범위"](decisions.md). 두 client의 `elicitation` 선언은 measured. client 응답(method 없음): `crates/lodeline-proxy/tests/mcp_relay.rs`의 `notifications_and_client_responses_are_relayed_without_events`가 result·error 응답이 upstream에 바이트 그대로 전달되고(202) 이벤트가 없음을, `crates/lodeline-proxy/src/mcp/classify.rs`의 `other_notifications_and_client_responses`가 malformed가 아닌 `ClientResponse`로 분류됨을 stub upstream으로 measured. 서버 → client 요청: `mcp_relay.rs`의 `sse_outcomes`는 POST 응답 스트림에 `sampling/createMessage` 요청이 섞여도 호출 결과 분류가 맞음을 stub upstream으로 measured하지만, 그 요청의 바이트가 같은지는 단언하지 않는다(`notifications/progress` 포함 여부만 확인). SSE 바이트·chunk 경계 보존은 `crates/lodeline-proxy/tests/relay_bytes.rs`의 `sse_is_flushed_incrementally_and_boundaries_survive`가 임의 이벤트로 measured. not_run: 서버 요청(sampling, elicitation, roots) 자체의 바이트 동일 중계 단언, elicitation·roots 요청 fixture, 실제 서버·client 조합 |
| 그 밖의 알림(progress, list_changed 등) | 그대로 중계, 이벤트 없음. progress는 최대 시간 제한(PX-013)을 연장하지 않는다 | decided | [decisions.md "P1 기능 범위"](decisions.md). `notifications/cancelled`는 위 취소 행 |
| JSON-RPC batch 배열 | 최상위 배열을 감지해 전달하지 않고 malformed 경로로 거절(2025-11-25 단일 메시지 규칙). method `unknown`, protocol_error/not_sent. contracts/README.md "P1 method 범위와 route 거절 응답"에 반영 | decided | [decisions.md "P1 기능 범위"](decisions.md). rmcp typed path의 415는 measured이며 proxy 응답과 무관 |
| 세션 종료 DELETE | 인증 후 같은 principal·route의 session만 처리(아니면 동일한 404). 묶인 upstream session에 DELETE 1회 전달(재시도 없음). upstream 2xx/404면 proxy session 무효화 후 이후 요청 404, 405·오류면 상태 그대로 전달하고 session 유지. 이벤트 없음. contracts/README.md "P1 method 범위와 route 거절 응답"에 반영 | decided | [decisions.md "P1 기능 범위"](decisions.md), M3. codex는 종료 시 DELETE, Claude는 관찰되지 않음(measured) |
| 인증: 정적 bearer | 지원. 모든 listener에서 필수, 요청마다 검사 | decided | N3, M3. Claude `headers`·codex `bearer_token_env_var`가 모든 요청에 전송함은 measured |
| 인증: 사용자별 OAuth, `WWW-Authenticate` discovery | P1 범위 밖. 상세 설계는 미결 | decided (범위만: spec PX-024) | 근거는 spec PX-024(P3)와 D-06/07(P3 전 확정 예정, 미결). 두 client의 동작은 documented, not measured |
| 요청 크기·응답·동시성 한도 | [validation.md](validation.md) "D-04 권고" 제안값을 P1 초기 기본값으로 사용 | decided (2026-10-10 사용자 결정) | 성능 보장 아님. 측정 후 조정한다(unverified) |

## 3. 클라이언트별 상태

| Client | 상태 | 라벨 | 제한 |
|---|---|---|---|
| Claude Code 2.1.296 (macOS arm64) | initialize·tools/list(페이지)·tools/call·타임아웃 취소를 fixture 대상으로 측정. static bearer 전송, 재시도 없음 | measured | proxy 경유 아님; 1회 실행; OAuth·headless 권한 기본값(`--allowedTools` 없이)은 unverified; modern 요청 400 뒤 fallback은 2.1.332에서 proxy 경유로 확인했다(아래 행) |
| codex-cli 0.162.0 (macOS arm64) | handshake와 `tools/list`만 관찰. initialize에서 **2025-06-18**을 제시하고 fixture의 2025-11-25 응답을 허용 | measured (handshake only) | **P1 제한(M2, 사용자 결정):** 2025-06-18도 지원하는 upstream은 2025-06-18로 답하고 proxy가 이를 거절하므로 이 조합은 P1에서 동작하지 않는다. 취소·tool call·재시도는 인증 run이 없어 unverified |
| rmcp 0.16 client | 이후 요청에 `MCP-Protocol-Version`을 보내지 않으므로 P1 미지원 | decided (m5) | 헤더 미전송은 measured |
| Claude Code 2.1.332 (macOS arm64) | proxy 경유, fixture upstream, 1회 실행. modern 요청에 대한 빈 400은 `protocol_error`/`not_sent`/`modern_request_unsupported`로 기록됐고, client가 대체한 뒤 initialize, tools/list, tools/call이 모두 completed/success로 끝났다(2025-11-25) | measured (proxy 경유, fixture upstream, macOS arm64, 1회 실행) | 다른 버전·OS는 측정하지 않았다. 허용 도구를 echo 하나로 제한한 run이다 |
| Codex 0.172.0 (macOS arm64) | proxy 경유, fixture upstream, 1회 실행. initialize, tools/list, tools/call 세 요청이 completed/success로 끝났다 | measured (proxy 경유, fixture upstream, macOS arm64, 1회 실행) | client가 2025-06-18을 먼저 제시했는지는 관찰할 수 없었다(감사 기록은 tools/list와 tools/call에서 2025-11-25). 다른 버전·OS는 측정하지 않았다 |
| Cursor agent 2026.11.22 (macOS arm64) | proxy 경유, fixture upstream, 1회 실행. `mcp enable`, `mcp list-tools`, `-p`가 각각 session을 열었고 tools/call 1건이 completed/success로 끝났다. `/.well-known`과 `/register` 요청은 없었다 | measured (proxy 경유, fixture upstream, macOS arm64, 1회 실행) | scratch home에서는 browser login이 Keychain에 쓸 수 없어 API key로 실행했다. 다른 버전·OS는 측정하지 않았다 |
| 그 외 client | 호환 주장 없음 | unverified | |

## 4. OS별 상태

| OS | 상태 | 라벨 | 제한 |
|---|---|---|---|
| Rocky Linux 9 (SELinux enforcing, rpm) | **production 첫 검증 대상** | decided (D-04, 2026-10-10 사용자 결정) | proxy 시험 전. 아키텍처별(aarch64 실기 VM, x86_64) baseline을 분리해 기록한다. T-01 probe는 Linux에서 실행하지 않았다(unverified). 2026-12-02 소유자 결정(Q5 A, Q7 A): 4 vCPU Rocky 9 호스트와 성능 목표는 4 vCPU Rocky 9 호스트를 확보할 때까지 보류하고 그때까지 성능은 측정하지 않은 것으로 적는다. proxy는 SELinux 도메인 없이 unconfined로 낸다. 2026-12-08 `lodeline_proxy_t` 도메인을 Rocky Linux 9.9 x86_64(selinux-policy 38.1.86-1.el9, Enforcing)에서 한 번 시험해 proxy·server AVC 0건, 시나리오 27/27 두 route, 거부 route 401, 재시작 전후 `lodeline_proxy_t`를 확인했다. 모듈을 불러온 호스트에서만 적용되며 aarch64와 업그레이드는 시험하지 않았다 |
| macOS arm64 | 개발·probe 환경. production 대상 아님 | measured (probe·fixture) | 지원 보장 아님 |
| Windows 서비스 | 별도 검증 전 미지원 표시 | decided (contract 후보 문구 + D-04) | [contracts/README.md](contracts/README.md) "Bootstrap 구성 후보". D-04의 첫 대상은 Rocky 9이며 Windows 시험 기록은 없다(unverified) |
| 그 밖의 OS | P1 미지원 | decided (D-04: P1 production 대상은 Rocky Linux 9, macOS는 개발 환경) | 시험 기록 없음. 추가하려면 별도 호환성·실기 검증 |

## 5. AC-15 시험 기준 (행별 oracle)

"upstream 호출 수"는 시험 fixture의 호출 카운터(oracle)이며 제품 감사 API가 아니다.

| 입력 | 기대 결과 |
|---|---|
| modern 요청, 인증됨 | HTTP 400, 빈 body, upstream 호출 수 0. 감사: method·protocol_version `unknown`인 start + protocol_error/not_sent/`modern_request_unsupported`. 원문 method·`_meta`·헤더 값 미기록 |
| modern 요청, 미인증 | 401. B1 처리·invocation 이벤트 없음. upstream 호출 수 0 |
| Claude Code가 400 뒤 `initialize` 2025-11-25로 대체 | 기대 결과이며 정상 세션이 수립된다(Claude Code 2.1.332로 proxy 경유 1회 확인, 3절) |
| client `initialize` 2025-06-18 제시, upstream이 2025-11-25로 응답 | initialize가 upstream에 그대로 전달(호출 수 1), 응답 bytes 재작성 없이 중계, 세션 수립 |
| client `initialize` 2025-06-18 제시, upstream이 2025-06-18로 응답 | downstream에 전달하지 않음, initialize id에 고정 `-32603`(HTTP 200), upstream session DELETE, protocol_error/sent/`upstream_version_unsupported` |
| initialize 이후 헤더가 누락이거나 알려진 구버전 값 | HTTP 400과 빈 body, upstream 호출 수 0. 감사는 `protocol_error`/`not_sent`이고 저장되는 reason은 없다(2026-11-28 소유자 결정 Q10). 시험: `crates/lodeline-proxy/tests/mcp_relay.rs`의 `missing_or_legacy_version_header_after_initialize_is_an_empty_400`, `crates/lodeline-proxy/src/invocation_sink.rs`의 `a_version_header_refusal_is_stored_as_protocol_error_not_sent_without_a_reason`. 협상값도 알려진 구버전 목록도 아닌 값이나 중복 헤더는 modern 경로로 분류되어(`crates/lodeline-proxy/src/mcp/classify.rs`의 `HeaderVersion::from_headers`) 위 modern 행의 응답과 감사(`modern_request_unsupported`)를 따른다 |
| upstream `capabilities.tasks` (등록·health) | route unsupported 표시, 신규 세션 거절 |
| upstream `capabilities.tasks` (런타임) | downstream 세션 미수립, initialize id에 고정 `-32603`, upstream DELETE, protocol_error/sent/`upstream_capability_unsupported` |
| `tasks/*` 요청 | `-32601 Method not found`, upstream 호출 수 0, protocol_error/not_sent/`task_augmentation_unsupported` |
| `tools/call`의 `params.task` | byte 보존 전달, 일반 outcome으로 감사 |
| GET SSE (인증됨) | 405, upstream 호출 수 0. 미인증은 401 |
| `resources/subscribe`·`unsubscribe` | `-32601`, upstream 호출 수 0, protocol_error/not_sent. upstream이 `resources.subscribe=true` 광고 시 route unsupported |
| resources list/read, prompts list/get | upstream 호출 수 1, 응답 중계, method `unknown`으로 감사 |
| JSON-RPC batch 배열 | 미전달(upstream 호출 수 0), malformed 경로 거절, `protocol_error`/`not_sent`. client 응답은 HTTP 400 `application/json`, JSON-RPC `-32600` "Invalid Request", id null, `data` 없음(2026-11-28 소유자 결정 Q10). 시험: `crates/lodeline-proxy/tests/mcp_relay.rs`의 `batch_refusal_is_a_fixed_invalid_request`, 같은 파일의 `refusals_do_not_reach_upstream` |
| 서버 → client 요청과 client 응답 | bytes 그대로 중계, client 응답이 malformed로 거절되지 않음. 이벤트 없음 |
| 세션 DELETE | 같은 principal·route면 upstream DELETE 1회. 다른 principal·존재하지 않는 session은 동일한 404 |
| undecided 행 | 시험 불가. 결정 후 행을 갱신해야 AC-15를 통과한다 |

### 5a. AC-15 계획 행 (MCP 2026-07-28, 모두 planned, 시험 없음)

| 입력 | 기대 결과 |
|---|---|
| `legacy` route, modern 요청, 인증됨 | 위 5절 첫 행과 같다: HTTP 400, 빈 body, upstream 호출 0 |
| `modern` route, 헤더와 본문이 일치하는 `tools/call` | upstream 호출 1, 응답 중계, start의 `protocol_version`은 `2026-07-28` |
| `modern` route, `Mcp-Name`이 본문의 `params.name`과 다름 | HTTP 400 `-32020`, upstream 호출 0, `would_deny` 평가 없음, `protocol_error`/`not_sent`(reason 없음) |
| `modern` route, 인증 없음 | 401, 다른 검사 없음 |
| `modern` route, `initialize` | HTTP 400 `-32020`, 메시지에 지원 버전 이름, upstream 호출 0 |
| `modern` route, GET 또는 DELETE | 405 `Allow: POST`, upstream 호출 0 |
| `modern` route, `Mcp-Session-Id` 포함 | 세션 조회 없이 처리, 응답에 `Mcp-Session-Id` 없음 |
| `dual` route, `initialize` | legacy 세션 수립(지금과 같음) |
| `subscriptions/listen`, `tasks/*` | HTTP 404 `-32601`, upstream 호출 0 |

