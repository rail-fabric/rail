// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

// SPEC-006 §3.6 rail-sdk tests: Go reference vectors, canonical JSON, URL
// validation, tool envelopes, secret redaction, and Unix IPC roundtrips.

use rail_sdk::egress::{
    EgressHeader, EgressResponse, decode_request, decode_response, encode_request, encode_response,
};
use rail_sdk::json::{JsonValue, canonical_json, parse_json};
use rail_sdk::{
    FetchOptions, RAIL_EXEC_SECRET_ID, SdkError, ToolOptions, build_tool_call, parse_https_url,
    prepare_fetch, reason_name,
};

fn from_hex(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    assert!(bytes.len().is_multiple_of(2));
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).expect("hex") as u8;
        let lo = (pair[1] as char).to_digit(16).expect("hex") as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        s.push_str(&format!("{byte:02x}"));
    }
    s
}

const REQ_VECTOR: &str = "5241494c4a49543101010000d900000002010f00bb011100020000000a000000111111111111111111111111111111112222222222222222222222222222222233333333333333333333333333333333b1bd8b76b3e6446faf3d992a00dea1f8c1f878fa992f29a83ec92d8961f86e39000000000000000000000000000000006170692e6578616d706c652e636f6d2f76312f6974656d733f6c696d69743d320a000700782d74726163652d69646162632d3132330c000a00636f6e74656e742d74797065746578742f706c61696e68656c6c6f207261696c";
const RSP_VECTOR: &str = "5241494c52535031010100004b000000c90001000b00000000000000000000000c001000636f6e74656e742d747970656170706c69636174696f6e2f6a736f6e7b226f6b223a747275657d";
const TOOL_ENV_VECTOR: &str = "5241494c4143543101010000c100000001010000310000000100000000000000000000000000000001000000000000000000000000000000111111111111111111111111111111110700000000000000333333333333333333333333333333336880c4cfcf0869cd463a977811677acf091fd4ef6574e464764aa832860d6e0e000000000000000000000000000000007b22746f6f6c223a22726561645f66696c65222c22617267756d656e7473223a7b2270617468223a22612e747874227d7d";
const TOOL_DIGEST_VECTOR: &str = "37f7293c53c0b6d0c011741f5af937f4dc45b336015c0f824ce2fc16e83be4e5";

#[test]
fn egress_request_matches_go_vector() {
    let body = b"hello rail".to_vec();
    let digest = from_hex("b1bd8b76b3e6446faf3d992a00dea1f8c1f878fa992f29a83ec92d8961f86e39");
    let mut request_digest = [0u8; 32];
    request_digest.copy_from_slice(&digest);
    let req = rail_sdk::egress::EgressRequest {
        method: rail_sdk::egress::METHOD_POST,
        scheme: 1,
        host: "api.example.com".to_string(),
        port: 443,
        path: "/v1/items?limit=2".to_string(),
        headers: vec![
            EgressHeader {
                name: "x-trace-id".to_string(),
                value: "abc-123".to_string(),
            },
            EgressHeader {
                name: "content-type".to_string(),
                value: "text/plain".to_string(),
            },
        ],
        body,
        workload_id: [0x11; 16],
        secret_id: [0x22; 16],
        idempotency_key: [0x33; 16],
        request_digest,
    };
    let encoded = encode_request(&req).expect("encode");
    assert_eq!(to_hex(&encoded), REQ_VECTOR);
    let decoded = decode_request(&encoded).expect("decode");
    assert_eq!(decoded, req);
}

#[test]
fn egress_response_matches_go_vector() {
    let resp = EgressResponse {
        status: 201,
        headers: vec![EgressHeader {
            name: "content-type".to_string(),
            value: "application/json".to_string(),
        }],
        body: b"{\"ok\":true}".to_vec(),
    };
    let encoded = encode_response(&resp).expect("encode");
    assert_eq!(to_hex(&encoded), RSP_VECTOR);
    let decoded = decode_response(&encoded).expect("decode");
    assert_eq!(decoded, resp);
}

#[test]
fn egress_validation_fails_closed() {
    let base = rail_sdk::egress::EgressRequest {
        method: rail_sdk::egress::METHOD_GET,
        scheme: 1,
        host: "api.example.com".to_string(),
        port: 443,
        path: "/x".to_string(),
        headers: Vec::new(),
        body: Vec::new(),
        workload_id: [0x11; 16],
        secret_id: [0x22; 16],
        idempotency_key: [0x33; 16],
        request_digest: [0x44; 32],
    };
    let code_of = |r: Result<Vec<u8>, SdkError>| r.expect_err("must fail").code;
    assert_eq!(
        code_of(encode_request(&rail_sdk::egress::EgressRequest {
            host: "API.example.com".to_string(),
            ..base.clone()
        })),
        "EGRESS_REQUEST_INVALID"
    );
    for host in [
        "127.0.0.1",
        "localhost",
        "a.localhost",
        "metadata.google.internal",
        "::1",
        "evil.123",
    ] {
        assert_eq!(
            code_of(encode_request(&rail_sdk::egress::EgressRequest {
                host: host.to_string(),
                ..base.clone()
            })),
            "EGRESS_HOST_DENIED",
            "host {host}"
        );
    }
    for path in ["relative", "/a/../b", "/a#b", "/a%2fb", "/a b"] {
        assert_eq!(
            code_of(encode_request(&rail_sdk::egress::EgressRequest {
                path: path.to_string(),
                ..base.clone()
            })),
            "EGRESS_REQUEST_INVALID",
            "path {path}"
        );
    }
    for (name, value) in [
        ("authorization", "x"),
        ("host", "x"),
        ("X-Bad", "x"),
        ("x-a", "bad\nvalue"),
    ] {
        assert_eq!(
            code_of(encode_request(&rail_sdk::egress::EgressRequest {
                headers: vec![EgressHeader {
                    name: name.to_string(),
                    value: value.to_string(),
                }],
                ..base.clone()
            })),
            "EGRESS_REQUEST_INVALID",
            "header {name}"
        );
    }
    assert_eq!(
        code_of(encode_request(&rail_sdk::egress::EgressRequest {
            headers: vec![
                EgressHeader {
                    name: "x-a".to_string(),
                    value: "1".to_string()
                },
                EgressHeader {
                    name: "x-a".to_string(),
                    value: "2".to_string()
                },
            ],
            ..base.clone()
        })),
        "EGRESS_REQUEST_INVALID"
    );
    assert_eq!(
        code_of(encode_request(&rail_sdk::egress::EgressRequest {
            workload_id: [0u8; 16],
            ..base.clone()
        })),
        "EGRESS_REQUEST_INVALID"
    );
    assert_eq!(
        code_of(encode_response(&EgressResponse {
            status: 302,
            headers: Vec::new(),
            body: Vec::new(),
        })),
        "EGRESS_REDIRECT_BLOCKED"
    );
    assert_eq!(
        code_of(encode_response(&EgressResponse {
            status: 200,
            headers: vec![EgressHeader {
                name: "set-cookie".to_string(),
                value: "x".to_string()
            }],
            body: Vec::new(),
        })),
        "EGRESS_REQUEST_INVALID"
    );
    let mut tampered = from_hex(REQ_VECTOR);
    tampered[0] = 0;
    assert_eq!(
        decode_request(&tampered).expect_err("tampered").code,
        "EGRESS_REQUEST_INVALID"
    );
    let mut bad_status = from_hex(RSP_VECTOR);
    bad_status[16..18].copy_from_slice(&302u16.to_le_bytes());
    assert_eq!(
        decode_response(&bad_status).expect_err("redirect").code,
        "EGRESS_REDIRECT_BLOCKED"
    );
    let mut bad_reserved = from_hex(RSP_VECTOR);
    bad_reserved[24] = 1;
    assert_eq!(
        decode_response(&bad_reserved).expect_err("reserved").code,
        "EGRESS_REQUEST_INVALID"
    );
}

#[test]
fn canonical_json_matches_js_vectors() {
    assert_eq!(canonical_json(&JsonValue::Null).expect("null"), "null");
    assert_eq!(
        canonical_json(&JsonValue::Bool(true)).expect("bool"),
        "true"
    );
    assert_eq!(canonical_json(&JsonValue::Int(-7)).expect("int"), "-7");
    assert_eq!(
        canonical_json(&JsonValue::Str("a\"b\\c\n".to_string())).expect("str"),
        "\"a\\\"b\\\\c\\n\""
    );
    let parsed = parse_json(r#"{ "b": { "d": 1, "c": 2 }, "a": [true, null] }"#).expect("parse");
    assert_eq!(
        canonical_json(&parsed).expect("canonical"),
        r#"{"a":[true,null],"b":{"c":2,"d":1}}"#
    );
    let utf16 = parse_json(r#"{"a":1,"B":2}"#).expect("parse");
    assert_eq!(
        canonical_json(&utf16).expect("canonical"),
        r#"{"B":2,"a":1}"#
    );
    let esc = parse_json(r#""\u001f\u4e2d\ud83d\ude00\/""#).expect("escapes");
    assert_eq!(canonical_json(&esc).expect("canonical"), "\"\\u001f中😀/\"");
    assert_eq!(
        parse_json("18446744073709551615").expect("u64"),
        JsonValue::UInt(u64::MAX)
    );
    assert_eq!(
        parse_json("-9223372036854775808").expect("i64 min"),
        JsonValue::Int(i64::MIN)
    );
}

#[test]
fn json_parser_rejects_malformed_input() {
    for bad in [
        "",
        "1.5",
        "1e3",
        "01",
        "-0",
        "NaN",
        "{\"a\":1,\"a\":2}",
        "[1,]",
        "{\"a\":1,}",
        "{\"a\" 1}",
        "\"unterminated",
        "\"raw\ncontrol\"",
        "\"\\ud800\"",
        "\"\\udc00\"",
        "\"\\ud800\\u0041\"",
        "true false",
        "{\"a\":undefined}",
    ] {
        assert!(parse_json(bad).is_err(), "should reject {bad:?}");
    }
    let mut deep = String::new();
    for _ in 0..17 {
        deep.push('[');
    }
    deep.push('1');
    for _ in 0..17 {
        deep.push(']');
    }
    assert_eq!(
        parse_json(&deep).expect_err("depth").code,
        "INVALID_ARGUMENT"
    );
    let mut ok = String::new();
    for _ in 0..16 {
        ok.push('[');
    }
    ok.push('1');
    for _ in 0..16 {
        ok.push(']');
    }
    assert!(parse_json(&ok).is_ok());
    let value = parse_json(&ok).expect("depth 16");
    assert_eq!(canonical_json(&value).expect("canonical"), ok);
}

#[test]
fn tool_call_matches_go_vector() {
    let mut opts = ToolOptions::new(7);
    opts.sequence = Some(1);
    opts.idempotency_key = Some([0x33; 16]);
    let call =
        build_tool_call("read_file", r#"{"path":"a.txt"}"#, [0x11; 16], &opts).expect("tool call");
    assert_eq!(to_hex(&call.envelope), TOOL_ENV_VECTOR);
    assert_eq!(to_hex(&call.action_digest), TOOL_DIGEST_VECTOR);
    let env = rail_sdk::envelope::parse_envelope(&call.envelope).expect("parse envelope");
    assert_eq!(
        env.payload,
        br#"{"tool":"read_file","arguments":{"path":"a.txt"}}"#
    );
}

#[test]
fn tool_call_defaults_are_deterministic_and_strict() {
    let opts = ToolOptions::new(7);
    let a = build_tool_call("read_file", r#"{ "b": 2, "a": 1 }"#, [0x11; 16], &opts).expect("a");
    let b = build_tool_call("read_file", r#"{"a":1,"b":2}"#, [0x11; 16], &opts).expect("b");
    assert_eq!(a.envelope, b.envelope);
    assert_eq!(a.action_digest, b.action_digest);
    let env = rail_sdk::envelope::parse_envelope(&a.envelope).expect("parse");
    assert_eq!(
        env.payload,
        br#"{"tool":"read_file","arguments":{"a":1,"b":2}}"#
    );
    assert_eq!(env.sequence, 1);
    assert_ne!(env.idempotency_key, [0u8; 16]);
    // Default key is the first 16 bytes of the provisional zero-key digest.
    let provisional = rail_sdk::envelope::build_envelope(
        1,
        0,
        1,
        0,
        1,
        0,
        [0x11; 16],
        7,
        [0u8; 16],
        &env.payload,
    )
    .expect("provisional");
    let mut want = [0u8; 16];
    want.copy_from_slice(&rail_sdk::envelope::action_digest(&provisional)[0..16]);
    if want.iter().all(|&x| x == 0) {
        want[0] = 1;
    }
    assert_eq!(env.idempotency_key, want);
    assert_eq!(
        build_tool_call("x", "{}", [0x11; 16], &ToolOptions::new(0))
            .expect_err("resource")
            .code,
        "INVALID_ARGUMENT"
    );
    assert_eq!(
        build_tool_call("", "{}", [0x11; 16], &opts)
            .expect_err("name")
            .code,
        "INVALID_ARGUMENT"
    );
    assert_eq!(
        build_tool_call("x", "not json", [0x11; 16], &opts)
            .expect_err("args")
            .code,
        "INVALID_ARGUMENT"
    );
    assert_eq!(
        build_tool_call("x", "{}", [0u8; 16], &opts)
            .expect_err("workload")
            .code,
        "INVALID_ARGUMENT"
    );
    let mut zero_key = ToolOptions::new(7);
    zero_key.idempotency_key = Some([0u8; 16]);
    assert_eq!(
        build_tool_call("x", "{}", [0x11; 16], &zero_key)
            .expect_err("zero key")
            .code,
        "INVALID_ARGUMENT"
    );
}

#[test]
fn url_parsing_and_fetch_payload() {
    assert_eq!(
        parse_https_url("https://api.example.com/v1/items?limit=2").expect("url"),
        (
            "api.example.com".to_string(),
            443,
            "/v1/items?limit=2".to_string()
        )
    );
    assert_eq!(
        parse_https_url("https://api.example.com").expect("url"),
        ("api.example.com".to_string(), 443, "/".to_string())
    );
    assert_eq!(
        parse_https_url("https://API.Example.com:8443/x").expect("url"),
        ("api.example.com".to_string(), 8443, "/x".to_string())
    );
    assert_eq!(
        parse_https_url("https://api.example.com?x=1").expect("url"),
        ("api.example.com".to_string(), 443, "/?x=1".to_string())
    );
    for (url, code) in [
        ("http://api.example.com/x", "EGRESS_REQUEST_INVALID"),
        (
            "https://user:pass@api.example.com/x",
            "EGRESS_REQUEST_INVALID",
        ),
        ("https://api.example.com/x#frag", "EGRESS_REQUEST_INVALID"),
        ("https://api.example.com:0/x", "EGRESS_REQUEST_INVALID"),
        ("https://api.example.com:99999/x", "EGRESS_REQUEST_INVALID"),
        ("https://127.0.0.1/x", "EGRESS_HOST_DENIED"),
        ("https://localhost/x", "EGRESS_HOST_DENIED"),
        ("https://metadata.google.internal/x", "EGRESS_HOST_DENIED"),
    ] {
        assert_eq!(parse_https_url(url).expect_err(url).code, code, "url {url}");
    }

    let token = [0x5a; 192];
    let mut opts = FetchOptions::new(token);
    opts.method = Some(rail_sdk::egress::METHOD_POST);
    opts.headers = vec![EgressHeader {
        name: "content-type".to_string(),
        value: "text/plain".to_string(),
    }];
    opts.body = b"body-sentinel-7f3a".to_vec();
    opts.idempotency_key = Some([0x33; 16]);
    let (payload, req_id) = prepare_fetch(
        "https://api.example.com/v1/items?limit=2",
        &opts,
        [0x11; 16],
        1,
    )
    .expect("prepare");
    assert_eq!(req_id, 1);
    assert_eq!(payload.len(), 192 + 204);
    assert_eq!(&payload[..192], &token);
    let req = decode_request(&payload[192..]).expect("decode egress");
    assert_eq!(req.method, rail_sdk::egress::METHOD_POST);
    assert_eq!(req.host, "api.example.com");
    assert_eq!(req.port, 443);
    assert_eq!(req.path, "/v1/items?limit=2");
    assert_eq!(req.body, b"body-sentinel-7f3a");
    assert_eq!(req.workload_id, [0x11; 16]);
    assert_eq!(req.secret_id, RAIL_EXEC_SECRET_ID);
    assert_eq!(req.idempotency_key, [0x33; 16]);
    assert_eq!(
        req.request_digest,
        rail_sdk::sha256::sha256(b"body-sentinel-7f3a")
    );

    // Defaults: GET, empty body, sha256("") digest, distinct idempotency keys.
    let d1 = prepare_fetch(
        "https://api.example.com/",
        &FetchOptions::new(token),
        [0x11; 16],
        1,
    )
    .expect("d1");
    let d2 = prepare_fetch(
        "https://api.example.com/",
        &FetchOptions::new(token),
        [0x11; 16],
        2,
    )
    .expect("d2");
    assert_eq!(d2.1, 2);
    let r1 = decode_request(&d1.0[192..]).expect("r1");
    assert_eq!(r1.method, rail_sdk::egress::METHOD_GET);
    assert_eq!(r1.body, Vec::<u8>::new());
    assert_eq!(r1.request_digest, rail_sdk::sha256::sha256(b""));
    let r2 = decode_request(&d2.0[192..]).expect("r2");
    assert_ne!(r1.idempotency_key, r2.idempotency_key);
}

#[test]
fn errors_never_contain_secret_material() {
    let token = [0x5a; 192];
    let opts = FetchOptions::new(token);
    let err = prepare_fetch("https://127.0.0.1/x", &opts, [0x11; 16], 1).expect_err("denied");
    let rendered = format!("{err} {err:?} {}", err.code);
    assert_eq!(err.code, "EGRESS_HOST_DENIED");
    assert!(!rendered.contains("5a5a"));
    assert!(!rendered.contains("ZZZZ"));
    let e = SdkError::new("CUSTODIAN_DENIED", "custodian denied request");
    assert_eq!(e.to_string(), "CUSTODIAN_DENIED: custodian denied request");
    assert_eq!(
        format!("{e:?}"),
        "SdkError { code: \"CUSTODIAN_DENIED\", detail: \"custodian denied request\" }"
    );
}

#[test]
fn reason_names_and_secret_id_match_go() {
    assert_eq!(reason_name(0), "OK");
    assert_eq!(reason_name(1), "ESCROW_REQUIRED");
    assert_eq!(reason_name(113), "RESOURCE_NOT_ALLOWED");
    assert_eq!(reason_name(134), "CUSTODIAN_DENIED");
    assert_eq!(reason_name(143), "EGRESS_REDIRECT_BLOCKED");
    assert_eq!(reason_name(152), "SECRET_LEAK_DETECTED");
    assert_eq!(reason_name(99), "UNKNOWN_REASON");
    assert_eq!(reason_name(153), "INDETERMINATE_HALT");
    assert_eq!(reason_name(154), "ATTESTATION_REQUIRED");
    assert_eq!(reason_name(155), "CAPABILITY_DENIED");
    assert_eq!(reason_name(156), "HYBRID_REQUIRED");
    assert_eq!(reason_name(157), "UNKNOWN_REASON");
    assert_eq!(reason_name(65535), "UNKNOWN_REASON");
    let want = rail_sdk::sha256::sha256(b"rail-exec-secret-v1");
    assert_eq!(RAIL_EXEC_SECRET_ID, want[0..16]);
    assert_eq!(
        to_hex(&RAIL_EXEC_SECRET_ID),
        "2b468d5c0d60fb205957d30d795a5e74"
    );
}

#[cfg(not(unix))]
#[test]
fn connect_is_unsupported_on_non_unix() {
    let err = rail_sdk::RailClient::connect("/tmp/c.sock", [0x11; 16]).expect_err("unsupported");
    assert_eq!(err.code, "SDK_UNSUPPORTED");
}

#[cfg(unix)]
#[test]
fn unix_ipc_health_and_fetch_roundtrip() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::thread;

    use rail_sdk::RailClient;
    use rail_sdk::ipc::{
        CustodianFrame, FRAME_KIND_REQUEST, FRAME_KIND_RESPONSE, OP_HEALTH, OP_JIT_CALL,
        STATUS_DENIED, STATUS_OK, decode_frame, encode_frame,
    };

    let dir = std::env::temp_dir();
    let path = dir.join(format!("rail-sdk-test-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).expect("bind");
    let socket = path.to_string_lossy().to_string();
    let server = thread::spawn(move || {
        for _ in 0..3 {
            let (mut conn, _) = listener.accept().expect("accept");
            let mut len_buf = [0u8; 4];
            conn.read_exact(&mut len_buf).expect("len");
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut frame = vec![0u8; len];
            conn.read_exact(&mut frame).expect("frame");
            let req = decode_frame(&frame).expect("decode request");
            assert_eq!(req.kind, FRAME_KIND_REQUEST);
            let resp = if req.op == OP_HEALTH {
                let mut payload = vec![0u8; 8];
                payload[0] = 1;
                payload[1] = 1;
                payload[2..4].copy_from_slice(&2u16.to_le_bytes());
                payload[4..6].copy_from_slice(&3u16.to_le_bytes());
                CustodianFrame {
                    kind: FRAME_KIND_RESPONSE,
                    op: OP_HEALTH,
                    request_id: req.request_id,
                    reason: 0,
                    status: STATUS_OK,
                    workload_id: [0u8; 16],
                    payload,
                }
            } else if req.request_id == 2 {
                CustodianFrame {
                    kind: FRAME_KIND_RESPONSE,
                    op: OP_JIT_CALL,
                    request_id: req.request_id,
                    reason: 143,
                    status: STATUS_DENIED,
                    workload_id: req.workload_id,
                    payload: Vec::new(),
                }
            } else {
                let egress = decode_request(&req.payload[192..]).expect("egress");
                let rsp = encode_response(&EgressResponse {
                    status: 200,
                    headers: vec![EgressHeader {
                        name: "content-type".to_string(),
                        value: "application/json".to_string(),
                    }],
                    body: b"{\"echo\":true}".to_vec(),
                })
                .expect("encode response");
                let _ = egress;
                CustodianFrame {
                    kind: FRAME_KIND_RESPONSE,
                    op: OP_JIT_CALL,
                    request_id: req.request_id,
                    reason: 0,
                    status: STATUS_OK,
                    workload_id: req.workload_id,
                    payload: rsp,
                }
            };
            let out = encode_frame(&resp).expect("encode response frame");
            let mut prefixed = Vec::with_capacity(4 + out.len());
            prefixed.extend_from_slice(&(out.len() as u32).to_be_bytes());
            prefixed.extend_from_slice(&out);
            conn.write_all(&prefixed).expect("write");
        }
    });

    let mut client = RailClient::connect(&socket, [0x11; 16]).expect("connect");
    let h = client.health(1).expect("health");
    assert_eq!(
        h,
        rail_sdk::Health {
            version: 1,
            memory_locked: true,
            secrets: 2,
            leases: 3
        }
    );
    let opts = FetchOptions::new([0x5a; 192]);
    let resp = client
        .fetch("https://api.example.com/v1/items", &opts)
        .expect("fetch");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"{\"echo\":true}");
    let mut deny_opts = FetchOptions::new([0x5a; 192]);
    deny_opts.request_id = Some(2);
    let err = client
        .fetch("https://api.example.com/v1/items", &deny_opts)
        .expect_err("denied");
    assert_eq!(err.code, "EGRESS_REDIRECT_BLOCKED");
    assert!(!format!("{err:?}").contains("5a5a"));
    server.join().expect("server thread");
    let _ = std::fs::remove_file(&path);
}
