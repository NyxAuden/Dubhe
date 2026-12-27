use super::*;

fn value(json: &str) -> Xhttp {
    serde_json::from_str(json).unwrap()
}

fn error(json: &str) -> String {
    serde_json::from_str::<Xhttp>(json).unwrap_err().to_string()
}

#[test]
fn h3_requires_real_tls() {
    let x = value(r#"{"path":"/x","h3":true}"#);
    assert!(x.h3);
    assert!(!value(r#"{"path":"/x"}"#).h3);
    let plain = r#"{"version":2,"inbounds":[{"type":"vless","tag":"in","listen":"127.0.0.1:0","users":[{"name":"a","uuid":"00112233-4455-6677-8899-aabbccddeeff"}],"allow_insecure_transport":true,"transport":{"type":"xhttp","path":"/x","h3":true}}],"outbounds":[{"tag":"direct","type":"direct"}],"route":{"default":"direct"}}"#;
    assert!(crate::Config::from_json(plain).is_err());
    let with_tls = r#"{"version":2,"inbounds":[{"type":"vless","tag":"in","listen":"127.0.0.1:0","users":[{"name":"a","uuid":"00112233-4455-6677-8899-aabbccddeeff"}],"transport":{"type":"xhttp","path":"/x","h3":true},"security":{"type":"tls","certificate":"/tmp/cert.pem","private_key":"/tmp/key.pem"}}],"outbounds":[{"tag":"direct","type":"direct"}],"route":{"default":"direct"}}"#;
    assert!(crate::Config::from_json(with_tls).is_ok());
}

#[test]
fn defaults_and_bounds() {
    let x = value(r#"{"path":"/x"}"#);
    assert_eq!(x.mode, Mode::Auto);
    assert_eq!(x.sc_max_each_post_bytes, 1_000_000);
    assert_eq!(x.sc_max_buffered_posts, 30);
    assert_eq!(x.session_ttl_ms, 30_000);
    assert_eq!(x.padding().from, 100);
    x.validate(0).unwrap();
    assert!(
        value(r#"{"path":"/x","sc_max_each_post_bytes":63}"#)
            .validate(0)
            .is_err()
    );
    assert!(value(r#"{"path":"x"}"#).validate(0).is_err());
    assert!(serde_json::from_str::<Xhttp>(r#"{"path":"/x","mode":"weird"}"#).is_err());
}

#[test]
fn extra_maps_supported_fields() {
    let x = value(
        r#"{"path":"/x","extra":{
            "xPaddingBytes":"128-512",
            "scMaxEachPostBytes":"2048-4096",
            "scMaxBufferedPosts":7,
            "noSSEHeader":true
        }}"#,
    );
    assert_eq!(x.x_padding, Some(Padding { from: 128, to: 512 }));
    assert_eq!(x.sc_max_each_post_bytes, 4096);
    assert_eq!(x.sc_max_buffered_posts, 7);
    assert!(x.no_sse_header);
    x.validate(0).unwrap();

    let x = value(
        r#"{"path":"/x","extra":{
            "xPaddingBytes":256,
            "scMaxEachPostBytes":900000,
            "scMaxBufferedPosts":0
        }}"#,
    );
    assert_eq!(x.x_padding, Some(Padding { from: 256, to: 256 }));
    assert_eq!(x.sc_max_each_post_bytes, 900_000);
    assert_eq!(x.sc_max_buffered_posts, 30);

    // 零值按上游归一化为默认范围。
    let x = value(r#"{"path":"/x","extra":{"xPaddingBytes":0}}"#);
    assert_eq!(x.x_padding, Some(Padding::DEFAULT));
}

#[test]
fn extra_rejects_top_level_conflicts() {
    for (field, top, extra) in [
        (
            "xPaddingBytes",
            r#""x_padding":{"from":100,"to":200}"#,
            r#""xPaddingBytes":"64-64""#,
        ),
        (
            "scMaxEachPostBytes",
            r#""sc_max_each_post_bytes":1024"#,
            r#""scMaxEachPostBytes":2048"#,
        ),
        (
            "scMaxBufferedPosts",
            r#""sc_max_buffered_posts":8"#,
            r#""scMaxBufferedPosts":9"#,
        ),
        (
            "noSSEHeader",
            r#""no_sse_header":false"#,
            r#""noSSEHeader":true"#,
        ),
    ] {
        let message = error(&format!(r#"{{"path":"/x",{top},"extra":{{{extra}}}}}"#));
        assert!(message.contains(field), "{message}");
        assert!(message.contains("冲突"), "{message}");
    }
}

#[test]
fn extra_rejects_unsupported_fields() {
    for field in [
        "downloadSettings",
        "host",
        "path",
        "mode",
        "headers",
        "uplinkHTTPMethod",
        "sessionIDTable",
        "sessionIDLength",
        "uplinkChunkSize",
        "noGRPCHeader",
        "scMinPostsIntervalMs",
        "xmux",
        "h2Params",
        "extra",
    ] {
        let message = error(&format!(r#"{{"path":"/x","extra":{{"{field}":true}}}}"#));
        assert!(message.contains(field), "{message}");
        assert!(message.contains("不受支持"), "{message}");
    }
}

#[test]
fn extra_maps_padding_obfs_and_placement_fields() {
    let x = value(
        r#"{"path":"/x","extra":{
            "xPaddingObfsMode":true,
            "xPaddingKey":"pad",
            "xPaddingHeader":"X-Pad",
            "xPaddingPlacement":"cookie",
            "xPaddingMethod":"repeat-x",
            "sessionIDPlacement":"header",
            "sessionIDKey":"X-Sid",
            "seqPlacement":"query",
            "seqKey":"seq",
            "uplinkDataPlacement":"header",
            "uplinkDataKey":"X-Data-Bin",
            "serverMaxHeaderBytes":16384
        }}"#,
    );
    assert!(x.x_padding_obfs_mode);
    assert_eq!(x.x_padding_key, "pad");
    assert_eq!(x.x_padding_header, "X-Pad");
    assert_eq!(x.x_padding_placement, "cookie");
    assert_eq!(x.x_padding_method, "repeat-x");
    assert_eq!(x.session_id_placement, "header");
    assert_eq!(x.session_id_key.as_deref(), Some("X-Sid"));
    assert_eq!(x.seq_placement, "query");
    assert_eq!(x.seq_key.as_deref(), Some("seq"));
    assert_eq!(x.uplink_data_placement, "header");
    assert_eq!(x.uplink_data_key.as_deref(), Some("X-Data-Bin"));
    assert_eq!(x.server_max_header_bytes, 16384);
    x.validate(0).unwrap();

    // 默认 key/放置位置由放置类型推导。
    let x =
        value(r#"{"path":"/x","extra":{"sessionIDPlacement":"cookie","seqPlacement":"header"}}"#);
    assert_eq!(x.session_key(), Some("x_session"));
    assert_eq!(x.seq_key(), Some("X-Seq"));

    // 上游零值/缺省归一化。
    let x = value(r#"{"path":"/x","extra":{"serverMaxHeaderBytes":0}}"#);
    assert_eq!(x.server_max_header_bytes(), 8192);
}

#[test]
fn extra_invalid_obfs_and_placement_values_fail_closed() {
    for json in [
        r#"{"path":"/x","extra":{"xPaddingPlacement":"body"}}"#,
        r#"{"path":"/x","extra":{"sessionIDPlacement":"path2"}}"#,
        r#"{"path":"/x","extra":{"uplinkDataPlacement":"query"}}"#,
    ] {
        assert!(value(json).validate(0).is_err(), "{json}");
    }
    let x = value(r#"{"path":"/x","extra":{"xPaddingMethod":"unknown"}}"#);
    assert!(x.validate(0).is_err());
    assert!(error(r#"{"path":"/x","extra":{"serverMaxHeaderBytes":-1}}"#).contains("负数"));
    let x = value(r#"{"path":"/x","x_padding_method":"tokenish"}"#);
    assert!(x.validate(0).is_err());
    // 顶层也会被统一 validate 拒绝。
    let x = value(r#"{"path":"/x","x_padding_key":""}"#);
    assert!(x.validate(0).is_err());
    let x = value(r#"{"path":"/x","x_padding_header":"content-length"}"#);
    assert!(x.validate(0).is_err());
    let x = value(r#"{"path":"/x","session_id_placement":"header","session_id_key":"bad key"}"#);
    assert!(x.validate(0).is_err());
    let x = value(r#"{"path":"/x","server_max_header_bytes":64}"#);
    assert!(x.validate(0).is_err());
}

#[test]
fn extra_unknown_fields_stay_rejected() {
    let message = error(r#"{"path":"/x","extra":{"madeUp":1}}"#);
    assert!(message.contains("unknown field"), "{message}");
}

#[test]
fn extra_range_errors_and_bounds_fail_closed() {
    assert!(error(r#"{"path":"/x","extra":{"xPaddingBytes":-1}}"#).contains("不能禁用"));
    assert!(error(r#"{"path":"/x","extra":{"xPaddingBytes":"0-100"}}"#).contains("不能禁用"));
    assert!(error(r#"{"path":"/x","extra":{"xPaddingBytes":"100-0"}}"#).contains("不能禁用"));
    assert!(error(r#"{"path":"/x","extra":{"scMaxEachPostBytes":-5}}"#).contains("正整数"));
    assert!(error(r#"{"path":"/x","extra":{"scMaxBufferedPosts":-1}}"#).contains("非负整数"));
    assert!(error(r#"{"path":"/x","extra":{"xPaddingBytes":"abc"}}"#).contains("范围字符串"));

    // 与上游一致：from > to 时交换，而不是拒绝。
    let x = value(r#"{"path":"/x","extra":{"xPaddingBytes":"1000-100"}}"#);
    assert_eq!(
        x.x_padding,
        Some(Padding {
            from: 100,
            to: 1_000
        })
    );

    // 资源上限仍由统一 validate 执行。
    let x = value(r#"{"path":"/x","extra":{"xPaddingBytes":"1-20000"}}"#);
    assert!(x.validate(0).is_err());
    let x = value(r#"{"path":"/x","extra":{"scMaxEachPostBytes":32}}"#);
    assert!(x.validate(0).is_err());
    let x = value(r#"{"path":"/x","extra":{"scMaxBufferedPosts":2048}}"#);
    assert!(x.validate(0).is_err());
}

#[test]
fn extra_null_and_empty_are_noops() {
    assert!(value(r#"{"path":"/x","extra":null}"#).x_padding.is_none());
    assert_eq!(value(r#"{"path":"/x","extra":{}}"#).path, "/x");
    let x = value(r#"{"path":"/x","extra":{"xPaddingBytes":null}}"#);
    assert!(x.x_padding.is_none());
}

#[test]
fn sc_stream_up_server_secs_parsing_validation_and_conflicts() {
    // 缺省为 None；0 / "0-0" 显式禁用并归一化为 None。
    assert_eq!(value(r#"{"path":"/x"}"#).sc_stream_up_server_secs, None);
    assert_eq!(
        value(r#"{"path":"/x","sc_stream_up_server_secs":0}"#).sc_stream_up_server_secs,
        None
    );
    assert_eq!(
        value(r#"{"path":"/x","extra":{"scStreamUpServerSecs":"0-0"}}"#).sc_stream_up_server_secs,
        None
    );

    // 合法整数与范围（顶层与 extra 均支持，from > to 按上游交换）。
    let top_single = value(r#"{"path":"/x","sc_stream_up_server_secs":5}"#);
    assert_eq!(
        top_single.sc_stream_up_server_secs,
        Some(Range { from: 5, to: 5 })
    );
    top_single.validate(0).unwrap();

    let extra_range = value(r#"{"path":"/x","extra":{"scStreamUpServerSecs":"20-10"}}"#);
    assert_eq!(
        extra_range.sc_stream_up_server_secs,
        Some(Range { from: 10, to: 20 })
    );
    extra_range.validate(0).unwrap();

    // 序列化往返保持一致。
    let serialized = serde_json::to_string(&extra_range).unwrap();
    let reparsed: Xhttp = serde_json::from_str(&serialized).unwrap();
    assert_eq!(
        reparsed.sc_stream_up_server_secs,
        Some(Range { from: 10, to: 20 })
    );

    // 非法值：负数、from==0 且 to>0、超过 3600 秒。
    assert!(error(r#"{"path":"/x","sc_stream_up_server_secs":-1}"#).contains("负数"));
    assert!(error(r#"{"path":"/x","extra":{"scStreamUpServerSecs":"0-10"}}"#).contains("from"));
    assert!(error(r#"{"path":"/x","extra":{"scStreamUpServerSecs":"1-3601"}}"#).contains("3600"));

    // 顶层与 extra 同时指定（包括顶层显式 0）拒绝冲突。
    let conflict =
        error(r#"{"path":"/x","sc_stream_up_server_secs":0,"extra":{"scStreamUpServerSecs":5}}"#);
    assert!(conflict.contains("scStreamUpServerSecs"), "{conflict}");
    assert!(conflict.contains("冲突"), "{conflict}");
}
