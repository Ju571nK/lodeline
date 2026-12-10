//! Modern-era request checks (contracts/README.md "Modern-era routes (N4b)",
//! steps 7 to 9 of the check order, the `Mcp-Name` sentinel and the item 4
//! error bodies). Pure functions over a request's headers and the facts
//! `classify_modern` read from a COPY of its body; nothing here keeps a header
//! or body value.

use http::HeaderMap;
use lodeline_proxy_api::config::Era;

use super::classify::RequestId;

/// The one revision a route serves on the modern path.
pub const MODERN_VERSION: &str = "2026-07-28";

/// `params._meta["io.modelcontextprotocol/protocolVersion"]` of a body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum MetaVersion {
    #[default]
    Absent,
    Str(String),
    /// Present and not a string.
    Other,
}

/// A body value that a header must equal (`params.name`, `params.uri`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum BodyValue {
    #[default]
    Absent,
    Str(String),
    /// Present and not a string.
    Other,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MessageKind {
    #[default]
    Request,
    Notification,
    /// A JSON-RPC response of the client.
    Response,
}

/// What the header checks need from the body. Untrusted client content: never
/// logged and dropped after the checks.
#[derive(Debug, Clone, Default)]
pub struct ModernFacts {
    pub kind: MessageKind,
    /// The body `method` as written.
    pub method: Option<String>,
    pub meta_version: MetaVersion,
    pub name: BodyValue,
    pub uri: BodyValue,
}

/// The header check that failed. Kept for tests and logs: the client sees
/// `-32020` for each of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Version,
    Method,
    Name,
}

/// Why a modern-path request is refused by the header checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// `-32020`.
    Header(Step),
    /// `-32022`, with the requested value (ten ASCII bytes, `YYYY-MM-DD`).
    Version(String),
}

/// The one value of header `name`, trimmed of spaces and tabs. `None` when the
/// header is absent, repeated or not visible ASCII.
fn single<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut it = h.get_all(name).iter();
    let v = it.next()?;
    if it.next().is_some() {
        return None;
    }
    v.to_str().ok().map(trim_ws)
}

fn trim_ws(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

/// `YYYY-MM-DD`: ten ASCII bytes.
fn is_date_shaped(v: &str) -> bool {
    let b = v.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        })
}

/// Steps 7 to 9 of the check order: `MCP-Protocol-Version`, `Mcp-Method`,
/// `Mcp-Name`. `max_name_bytes` bounds a decoded `Mcp-Name`.
pub fn check(headers: &HeaderMap, f: &ModernFacts, max_name_bytes: usize) -> Result<(), Failure> {
    let version_failed = Failure::Header(Step::Version);
    let version = single(headers, "mcp-protocol-version").ok_or(version_failed.clone())?;
    match (&f.meta_version, f.kind) {
        (MetaVersion::Str(m), _) if m == version => {}
        // A notification or a client response need not carry `_meta`: the
        // header alone is its marker, and it must be the served revision.
        (MetaVersion::Absent, MessageKind::Notification | MessageKind::Response)
            if version == MODERN_VERSION => {}
        _ => return Err(version_failed),
    }
    if version != MODERN_VERSION {
        return Err(if is_date_shaped(version) {
            Failure::Version(version.to_string())
        } else {
            version_failed
        });
    }

    let method_failed = Failure::Header(Step::Method);
    match f.kind {
        MessageKind::Request => {
            let m = single(headers, "mcp-method").ok_or(method_failed.clone())?;
            if f.method.as_deref() != Some(m) {
                return Err(method_failed);
            }
        }
        MessageKind::Notification if headers.contains_key("mcp-method") => {
            let m = single(headers, "mcp-method").ok_or(method_failed.clone())?;
            if f.method.as_deref() != Some(m) {
                return Err(method_failed);
            }
        }
        MessageKind::Notification | MessageKind::Response => {}
    }

    if f.kind != MessageKind::Request {
        return Ok(());
    }
    let want = match f.method.as_deref() {
        Some("tools/call" | "prompts/get") => &f.name,
        Some("resources/read") => &f.uri,
        _ => return Ok(()),
    };
    let name_failed = Failure::Header(Step::Name);
    let BodyValue::Str(want) = want else {
        return Err(name_failed);
    };
    let mut values = headers.get_all("mcp-name").iter();
    let (Some(v), None) = (values.next(), values.next()) else {
        return Err(name_failed);
    };
    match decode_name(v.as_bytes(), max_name_bytes) {
        Some(got) if got == *want => Ok(()),
        _ => Err(name_failed),
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn sextet(c: u8) -> Option<u8> {
    ALPHABET.iter().position(|a| *a == c).map(|i| i as u8)
}

/// Standard Base64 with padding. A value the encoder would not produce (wrong
/// length, padding inside, set bits after the data) is `None`.
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() & 3 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    let chunks = b.len() / 4;
    for (i, chunk) in b.chunks(4).enumerate() {
        let pad = chunk.iter().rev().take_while(|c| **c == b'=').count();
        if pad > 2 || (pad > 0 && i + 1 != chunks) {
            return None;
        }
        let mut v = [0u8; 4];
        for (j, c) in chunk[..4 - pad].iter().enumerate() {
            v[j] = sextet(*c)?;
        }
        out.push(v[0] << 2 | v[1] >> 4);
        match pad {
            0 => {
                out.push(v[1] << 4 | v[2] >> 2);
                out.push(v[2] << 6 | v[3]);
            }
            1 => {
                if v[2] & 0b11 != 0 {
                    return None;
                }
                out.push(v[1] << 4 | v[2] >> 2);
            }
            _ => {
                if v[1] & 0b1111 != 0 {
                    return None;
                }
            }
        }
    }
    Some(out)
}

const SENTINEL_OPEN: &[u8] = b"=?base64?";
const SENTINEL_CLOSE: &[u8] = b"?=";

/// The value of an `Mcp-Name` header: the sentinel decoded, anything else as
/// it is. `None` is a mismatch.
pub fn decode_name(value: &[u8], max_bytes: usize) -> Option<String> {
    let value = value.trim_ascii_matches();
    let sentinel = value.len() >= SENTINEL_OPEN.len() + SENTINEL_CLOSE.len()
        && value.starts_with(SENTINEL_OPEN)
        && value.ends_with(SENTINEL_CLOSE);
    if sentinel {
        let inner = &value[SENTINEL_OPEN.len()..value.len() - SENTINEL_CLOSE.len()];
        let decoded = base64_decode(std::str::from_utf8(inner).ok()?)?;
        if decoded.len() > max_bytes {
            return None;
        }
        return String::from_utf8(decoded).ok();
    }
    value
        .iter()
        .all(|c| matches!(c, 0x20 | 0x09 | 0x21..=0x7e))
        .then(|| String::from_utf8_lossy(value).into_owned())
}

trait TrimWs {
    fn trim_ascii_matches(&self) -> &[u8];
}

impl TrimWs for [u8] {
    fn trim_ascii_matches(&self) -> &[u8] {
        let is_ws = |c: &u8| *c == b' ' || *c == b'\t';
        let start = self.iter().position(|c| !is_ws(c)).unwrap_or(self.len());
        let end = self
            .iter()
            .rposition(|c| !is_ws(c))
            .map_or(start, |i| i + 1);
        &self[start..end]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    HeaderMismatch,
    UnsupportedVersion,
    MethodNotFound,
}

/// The fixed JSON-RPC error body of item 4. `requested` is read only by
/// [`ErrorKind::UnsupportedVersion`].
pub fn error_body(
    kind: ErrorKind,
    id: Option<&RequestId>,
    era: Era,
    requested: Option<&str>,
) -> String {
    let id = id.map_or("null", RequestId::raw);
    let dual = era == Era::Dual;
    match kind {
        ErrorKind::HeaderMismatch => {
            let served = if dual {
                "versions 2026-07-28 and 2025-11-25"
            } else {
                "version 2026-07-28"
            };
            format!(
                r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32020,"message":"Header mismatch (this endpoint serves MCP protocol {served})"}}}}"#
            )
        }
        ErrorKind::UnsupportedVersion => {
            let supported = if dual {
                r#"["2026-07-28","2025-11-25"]"#
            } else {
                r#"["2026-07-28"]"#
            };
            let requested =
                serde_json::to_string(requested.unwrap_or_default()).expect("a str serializes");
            format!(
                r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32022,"message":"Unsupported protocol version","data":{{"supported":{supported},"requested":{requested}}}}}}}"#
            )
        }
        ErrorKind::MethodNotFound => format!(
            r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32601,"message":"Method not found"}}}}"#
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderName, HeaderValue};

    const V: &str = "2026-07-28";

    fn hm(pairs: &[(&str, &[u8])]) -> HeaderMap {
        let mut m = HeaderMap::new();
        for (k, v) in pairs {
            m.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_bytes(v).unwrap(),
            );
        }
        m
    }

    fn facts(method: &str) -> ModernFacts {
        ModernFacts {
            kind: MessageKind::Request,
            method: Some(method.into()),
            meta_version: MetaVersion::Str(V.into()),
            name: BodyValue::Absent,
            uri: BodyValue::Absent,
        }
    }

    fn call(name: &str) -> ModernFacts {
        ModernFacts {
            name: BodyValue::Str(name.into()),
            ..facts("tools/call")
        }
    }

    fn good(method: &str) -> HeaderMap {
        hm(&[
            ("mcp-protocol-version", V.as_bytes()),
            ("mcp-method", method.as_bytes()),
        ])
    }

    fn with(mut h: HeaderMap, k: &str, v: &[u8]) -> HeaderMap {
        h.insert(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_bytes(v).unwrap(),
        );
        h
    }

    fn run(h: &HeaderMap, f: &ModernFacts) -> Result<(), Failure> {
        check(h, f, 32 * 1024)
    }

    #[test]
    fn a_request_whose_headers_equal_its_body_passes() {
        assert_eq!(run(&good("ping"), &facts("ping")), Ok(()));
        assert_eq!(
            run(&good("server/discover"), &facts("server/discover")),
            Ok(())
        );
        let h = with(good("tools/call"), "mcp-name", b"echo");
        assert_eq!(run(&h, &call("echo")), Ok(()));
    }

    #[test]
    fn the_steps_run_in_order_and_a_failing_step_hides_the_later_ones() {
        // Version fails, method and name are wrong too: the version step answers.
        let h = hm(&[("mcp-method", b"nope"), ("mcp-name", b"nope")]);
        assert_eq!(run(&h, &call("echo")), Err(Failure::Header(Step::Version)));
        // Version passes, method fails, name is wrong too: the method step answers.
        let h = with(good("nope"), "mcp-name", b"nope");
        assert_eq!(run(&h, &call("echo")), Err(Failure::Header(Step::Method)));
        // Version and method pass, name fails.
        let h = with(good("tools/call"), "mcp-name", b"nope");
        assert_eq!(run(&h, &call("echo")), Err(Failure::Header(Step::Name)));
        // A version that agrees and is not served beats a wrong method.
        let mut f = facts("ping");
        f.meta_version = MetaVersion::Str("2025-11-25".into());
        let h = hm(&[
            ("mcp-protocol-version", b"2025-11-25"),
            ("mcp-method", b"nope"),
        ]);
        assert_eq!(run(&h, &f), Err(Failure::Version("2025-11-25".into())));
    }

    #[test]
    fn version_header_must_be_one_ascii_value_equal_to_the_body() {
        let f = facts("ping");
        let missing = hm(&[("mcp-method", b"ping")]);
        assert_eq!(run(&missing, &f), Err(Failure::Header(Step::Version)));
        let twice = hm(&[
            ("mcp-protocol-version", V.as_bytes()),
            ("mcp-protocol-version", V.as_bytes()),
            ("mcp-method", b"ping"),
        ]);
        assert_eq!(run(&twice, &f), Err(Failure::Header(Step::Version)));
        let non_ascii = hm(&[
            ("mcp-protocol-version", b"2026-07-2\xe9"),
            ("mcp-method", b"ping"),
        ]);
        assert_eq!(run(&non_ascii, &f), Err(Failure::Header(Step::Version)));
        // The header agrees with itself, not with the body.
        let other = hm(&[
            ("mcp-protocol-version", b"2025-11-25"),
            ("mcp-method", b"ping"),
        ]);
        assert_eq!(run(&other, &f), Err(Failure::Header(Step::Version)));
        // A missing or non-string `_meta` value is a mismatch.
        for meta in [MetaVersion::Absent, MetaVersion::Other] {
            let mut f = facts("ping");
            f.meta_version = meta;
            assert_eq!(run(&good("ping"), &f), Err(Failure::Header(Step::Version)));
        }
        // Exact: a trailing space in the body is not the header value.
        let mut f = facts("ping");
        f.meta_version = MetaVersion::Str("2026-07-28 ".into());
        assert_eq!(run(&good("ping"), &f), Err(Failure::Header(Step::Version)));
    }

    #[test]
    fn an_unserved_version_is_32022_only_for_the_date_shape_and_only_when_it_equals_the_body() {
        let f = |v: &str| ModernFacts {
            meta_version: MetaVersion::Str(v.into()),
            ..facts("ping")
        };
        let h = |v: &str| {
            hm(&[
                ("mcp-protocol-version", v.as_bytes()),
                ("mcp-method", b"ping"),
            ])
        };
        for v in ["2025-11-25", "1999-01-01", "9999-99-99"] {
            assert_eq!(
                run(&h(v), &f(v)),
                Err(Failure::Version(v.to_string())),
                "{v}"
            );
        }
        // Free text, a wrong shape and a ten byte value that is not a date.
        for v in [
            "hello",
            "2025-11-2",
            "2025/11/25",
            "abcd-ef-gh",
            "2025-11-255",
            "２０２５-11-25",
            "",
        ] {
            assert_eq!(
                run(&h(v), &f(v)),
                Err(Failure::Header(Step::Version)),
                "{v:?}"
            );
        }
        // Equal shape on both sides is needed: header and body disagree.
        assert_eq!(
            run(&h("2025-11-25"), &f("2026-07-28")),
            Err(Failure::Header(Step::Version))
        );
    }

    #[test]
    fn method_header_is_required_once_and_equal_to_the_body_method() {
        let f = facts("tools/list");
        let base = hm(&[("mcp-protocol-version", V.as_bytes())]);
        assert_eq!(run(&base, &f), Err(Failure::Header(Step::Method)));
        let twice = with(base.clone(), "mcp-method", b"tools/list");
        let mut twice = twice;
        twice.append(
            HeaderName::from_static("mcp-method"),
            HeaderValue::from_static("tools/list"),
        );
        assert_eq!(run(&twice, &f), Err(Failure::Header(Step::Method)));
        for bad in [&b"tools/call"[..], b"Tools/List", b"tools/list\xff"] {
            let h = with(base.clone(), "mcp-method", bad);
            assert_eq!(run(&h, &f), Err(Failure::Header(Step::Method)), "{bad:?}");
        }
        assert_eq!(run(&with(base, "mcp-method", b"tools/list"), &f), Ok(()));
    }

    #[test]
    fn name_header_is_read_for_three_methods_and_ignored_for_the_rest() {
        let ver = hm(&[("mcp-protocol-version", V.as_bytes())]);
        let tools = |n: Option<&[u8]>| {
            let h = with(ver.clone(), "mcp-method", b"tools/call");
            n.map_or(h.clone(), |n| with(h, "mcp-name", n))
        };
        assert_eq!(
            run(&tools(None), &call("echo")),
            Err(Failure::Header(Step::Name))
        );
        assert_eq!(run(&tools(Some(b"echo")), &call("echo")), Ok(()));
        // prompts/get reads params.name, resources/read reads params.uri.
        let prompts = ModernFacts {
            name: BodyValue::Str("p1".into()),
            ..facts("prompts/get")
        };
        let h = with(ver.clone(), "mcp-method", b"prompts/get");
        assert_eq!(run(&h, &prompts), Err(Failure::Header(Step::Name)));
        assert_eq!(run(&with(h, "mcp-name", b"p1"), &prompts), Ok(()));
        let res = ModernFacts {
            uri: BodyValue::Str("file:///a b".into()),
            name: BodyValue::Str("ignored".into()),
            ..facts("resources/read")
        };
        let h = with(ver.clone(), "mcp-method", b"resources/read");
        assert_eq!(
            run(&with(h.clone(), "mcp-name", b"ignored"), &res),
            Err(Failure::Header(Step::Name))
        );
        assert_eq!(run(&with(h, "mcp-name", b"file:///a b"), &res), Ok(()));
        // Other methods: a missing or wrong Mcp-Name is not read.
        let mut h = with(ver, "mcp-method", b"tools/list");
        assert_eq!(run(&h, &facts("tools/list")), Ok(()));
        h.insert("mcp-name", HeaderValue::from_bytes(b"junk\xff").unwrap());
        assert_eq!(run(&h, &facts("tools/list")), Ok(()));
    }

    #[test]
    fn name_header_must_be_one_value_and_the_body_value_a_string() {
        let h = with(good("tools/call"), "mcp-name", b"echo");
        let mut twice = h.clone();
        twice.append(
            HeaderName::from_static("mcp-name"),
            HeaderValue::from_static("echo"),
        );
        assert_eq!(run(&twice, &call("echo")), Err(Failure::Header(Step::Name)));
        for body in [BodyValue::Absent, BodyValue::Other] {
            let f = ModernFacts {
                name: body,
                ..facts("tools/call")
            };
            assert_eq!(run(&h, &f), Err(Failure::Header(Step::Name)));
        }
        let raw = with(good("tools/call"), "mcp-name", b"ech\xc3\xb6");
        assert_eq!(run(&raw, &call("echö")), Err(Failure::Header(Step::Name)));
    }

    #[test]
    fn a_notification_needs_the_version_header_and_checks_method_only_when_present() {
        let n = ModernFacts {
            kind: MessageKind::Notification,
            method: Some("notifications/initialized".into()),
            meta_version: MetaVersion::Absent,
            ..Default::default()
        };
        let ver = hm(&[("mcp-protocol-version", V.as_bytes())]);
        // The version header alone is the marker; no `_meta` is needed.
        assert_eq!(run(&ver, &n), Ok(()));
        // No header, or a header that names a legacy revision without `_meta`.
        assert_eq!(
            run(&HeaderMap::new(), &n),
            Err(Failure::Header(Step::Version))
        );
        let legacy = hm(&[("mcp-protocol-version", b"2025-11-25")]);
        assert_eq!(run(&legacy, &n), Err(Failure::Header(Step::Version)));
        // `Mcp-Method` is read only when it is there.
        let ok = with(ver.clone(), "mcp-method", b"notifications/initialized");
        assert_eq!(run(&ok, &n), Ok(()));
        let bad = with(ver.clone(), "mcp-method", b"other");
        assert_eq!(run(&bad, &n), Err(Failure::Header(Step::Method)));
        // A `_meta` version that is there must equal the header.
        let with_meta = ModernFacts {
            meta_version: MetaVersion::Str("2025-11-25".into()),
            ..n.clone()
        };
        assert_eq!(run(&ver, &with_meta), Err(Failure::Header(Step::Version)));
        // A client response has no method.
        let resp = ModernFacts {
            kind: MessageKind::Response,
            ..Default::default()
        };
        assert_eq!(run(&ver, &resp), Ok(()));
    }

    #[test]
    fn base64_is_standard_alphabet_with_canonical_padding() {
        for (enc, dec) in [
            ("", &b""[..]),
            ("Zg==", b"f"),
            ("Zm8=", b"fo"),
            ("Zm9v", b"foo"),
            ("Zm9vYg==", b"foob"),
            ("+/+/", &[0xfb, 0xff, 0xbf]),
        ] {
            assert_eq!(base64_decode(enc).as_deref(), Some(dec), "{enc}");
        }
        for bad in [
            "Zg", "Zg=", "Z", "Zm9v=", "=Zg=", "Zh==", "Zm9=", "-_-_", "Zm9v\n", "Zm 9v",
            "Zg==Zg==",
        ] {
            assert_eq!(base64_decode(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn name_sentinel_decodes_once_and_other_values_are_compared_as_they_are() {
        let d = |v: &[u8]| decode_name(v, 1024);
        assert_eq!(d(b"echo").as_deref(), Some("echo"));
        assert_eq!(d(b"a b\tc").as_deref(), Some("a b\tc"));
        assert_eq!(d(b"  padded \t").as_deref(), Some("padded"));
        // `echö` and `ツール` arrive encoded.
        assert_eq!(d(b"=?base64?ZWNobw==?=").as_deref(), Some("echo"));
        assert_eq!(
            d("=?base64?44OE44O844Or?=".as_bytes()).as_deref(),
            Some("ツール")
        );
        assert_eq!(d(b"=?base64??=").as_deref(), Some(""));
        // Case-sensitive markers, both ends needed.
        assert_eq!(
            d(b"=?BASE64?ZWNobw==?=").as_deref(),
            Some("=?BASE64?ZWNobw==?=")
        );
        assert_eq!(
            d(b"=?base64?ZWNobw==").as_deref(),
            Some("=?base64?ZWNobw==")
        );
        // Invalid Base64, invalid UTF-8, a decoded value over the bound.
        assert_eq!(d(b"=?base64?!!!?="), None);
        assert_eq!(d(b"=?base64?/w==?="), None);
        assert_eq!(decode_name(b"=?base64?ZWNobw==?=", 3), None);
        // Raw bytes outside visible ASCII, space and tab are a mismatch.
        assert_eq!(d(b"ech\xc3\xb6"), None);
        assert_eq!(d(b"a\x01b"), None);
        assert_eq!(d(b"a\x7fb"), None);
        // Decoding is never applied twice: the sentinel of an encoded sentinel
        // gives the literal, not `echo`.
        assert_eq!(
            d(b"=?base64?PT9iYXNlNjQ/WldOb2J3PT0/PQ==?=").as_deref(),
            Some("=?base64?ZWNobw==?=")
        );
    }

    #[test]
    fn a_body_value_that_looks_like_the_sentinel_must_arrive_encoded() {
        // The body name is the literal `=?base64?ZWNobw==?=`. A client that
        // sends it as it is gets it decoded to `echo`, which differs.
        let literal = "=?base64?ZWNobw==?=";
        let h = with(good("tools/call"), "mcp-name", literal.as_bytes());
        assert_eq!(run(&h, &call(literal)), Err(Failure::Header(Step::Name)));
        let encoded = "=?base64?PT9iYXNlNjQ/WldOb2J3PT0/PQ==?=";
        let h = with(good("tools/call"), "mcp-name", encoded.as_bytes());
        assert_eq!(run(&h, &call(literal)), Ok(()));
    }

    #[test]
    fn error_bodies_are_fixed_and_echo_only_the_id() {
        let id = |s| RequestId::from_raw(s).unwrap();
        assert_eq!(
            error_body(ErrorKind::HeaderMismatch, Some(&id("7")), Era::Modern, None),
            r#"{"jsonrpc":"2.0","id":7,"error":{"code":-32020,"message":"Header mismatch (this endpoint serves MCP protocol version 2026-07-28)"}}"#
        );
        assert_eq!(
            error_body(
                ErrorKind::HeaderMismatch,
                Some(&id("\"a\"")),
                Era::Dual,
                None
            ),
            r#"{"jsonrpc":"2.0","id":"a","error":{"code":-32020,"message":"Header mismatch (this endpoint serves MCP protocol versions 2026-07-28 and 2025-11-25)"}}"#
        );
        assert_eq!(
            error_body(
                ErrorKind::HeaderMismatch,
                None,
                Era::Modern,
                Some("ignored")
            ),
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32020,"message":"Header mismatch (this endpoint serves MCP protocol version 2026-07-28)"}}"#
        );
        assert_eq!(
            error_body(
                ErrorKind::UnsupportedVersion,
                Some(&id("1")),
                Era::Modern,
                Some("2025-11-25")
            ),
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"Unsupported protocol version","data":{"supported":["2026-07-28"],"requested":"2025-11-25"}}}"#
        );
        assert_eq!(
            error_body(
                ErrorKind::UnsupportedVersion,
                None,
                Era::Dual,
                Some("2024-11-05")
            ),
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32022,"message":"Unsupported protocol version","data":{"supported":["2026-07-28","2025-11-25"],"requested":"2024-11-05"}}}"#
        );
        assert_eq!(
            error_body(
                ErrorKind::MethodNotFound,
                Some(&id("\"t\"")),
                Era::Dual,
                None
            ),
            r#"{"jsonrpc":"2.0","id":"t","error":{"code":-32601,"message":"Method not found"}}"#
        );
    }
}
