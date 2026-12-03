//! REALITY 配置类型由 `dubhe-tls` 定义，此处重导出并保留完整 `Config` 级校验测试。
pub use dubhe_tls::config::{PreparedReality, Reality, RealityTarget};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Secret};
    use anyhow::Result;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::{Value, json};

    fn reality() -> Value {
        json!({"target":{"host":"127.0.0.1","port":443},
            "private_key":URL_SAFE_NO_PAD.encode([7;32]),
            "server_names":["example.test"], "short_ids":["1234", ""]})
    }
    fn config(mut r: Value) -> Value {
        if let Some(object) = r.as_object_mut() {
            object.insert("type".to_owned(), json!("reality"));
        }
        json!({"version":2,"inbounds":[{"type":"vless","tag":"reality","listen":"127.0.0.1:0",
            "users":[{"name":"alice","uuid":"00112233-4455-6677-8899-aabbccddeeff","flow":"xtls-rprx-vision"}],"security":r}],
            "outbounds":[{"tag":"direct","type":"direct"}],"route":{"default":"direct"}})
    }
    fn parse(v: &Value) -> Result<Config> {
        Config::from_json(&v.to_string())
    }

    #[test]
    fn defaults_local_import_and_roundtrip() {
        let cfg = parse(&config(reality())).unwrap();
        assert_eq!(cfg.limits.max_reality_replay_entries, 65536);
        let crate::config::InboundSpec::Vless(vless) = &cfg.inbounds[0].spec else {
            panic!()
        };
        let reality = cfg.inbounds[0].reality().unwrap();
        assert!(vless.xudp);
        assert_eq!(
            (
                reality.max_time_diff_ms,
                reality.fallback_idle_timeout_ms,
                reality.fallback_max_duration_ms
            ),
            (120000, 10000, 60000)
        );
        assert_eq!(reality.min_client_version, None);
        let prepared = reality.prepare().unwrap();
        assert_ne!(prepared.public_key, [0; 32]);
        assert_eq!(
            prepared.short_ids,
            vec![[0x12, 0x34, 0, 0, 0, 0, 0, 0], [0; 8]]
        );
        assert!(prepared.mldsa65_seed.is_none());
        let roundtrip = serde_json::to_value(&cfg).unwrap();
        assert_eq!(roundtrip["inbounds"][0]["type"], "vless");
        assert_eq!(roundtrip["inbounds"][0]["security"]["type"], "reality");
        assert!(parse(&roundtrip).is_ok());
        let debug = format!("{cfg:?}");
        for secret in [&reality.private_key.0, &reality.short_ids[0].0] {
            assert!(!debug.contains(secret));
        }
        assert!(!debug.contains("00112233-4455-6677-8899-aabbccddeeff"));
    }

    #[test]
    fn strict_fields_null_types_and_secret_diagnostics() {
        let good = reality();
        let invalid = [
            ("target", Value::Null),
            ("target", json!({"host":"localhost","port":0})),
            (
                "target",
                json!({"host":"https://secret.test/path","port":443}),
            ),
            ("target", json!({"host":"localhost","port":443,"extra":1})),
            ("private_key", json!(URL_SAFE_NO_PAD.encode([0; 32]))),
            (
                "private_key",
                json!(format!("{}=", URL_SAFE_NO_PAD.encode([7; 32]))),
            ),
            ("private_key", json!("sensitive-key")),
            ("private_key", json!(URL_SAFE_NO_PAD.encode([1; 31]))),
            ("server_names", json!([])),
            ("server_names", json!(["*.test"])),
            ("server_names", json!(["a.test", "a.test"])),
            ("server_names", json!(["127.0.0.1"])),
            ("short_ids", json!([])),
            ("short_ids", json!(["a"])),
            ("short_ids", json!(["gg"])),
            ("short_ids", json!(["12", "1200"])),
            ("short_ids", json!(["aa", "AA"])),
            ("short_ids", json!(["", "00"])),
            ("short_ids", json!(["001122334455667788"])),
            ("max_time_diff_ms", json!(0)),
            ("max_time_diff_ms", json!(600001)),
            ("min_client_version", json!([1, 2])),
            ("min_client_version", json!([1, 2, 256])),
            ("max_client_version", json!("1.2.3")),
            ("mldsa65_seed", json!("")),
            ("fallback_idle_timeout_ms", json!(60001)),
            ("fallback_idle_timeout_ms", json!(0)),
            ("fallback_max_duration_ms", json!(9999)),
            ("fallback_max_duration_ms", json!(300001)),
            ("extra", json!("sensitive-value")),
        ];
        for (field, value) in invalid {
            let mut r = good.clone();
            r[field] = value;
            let e = parse(&config(r)).unwrap_err();
            assert!(!format!("{e:?}").contains("sensitive"), "{field}");
        }
        for field in [
            "target",
            "private_key",
            "server_names",
            "short_ids",
            "max_time_diff_ms",
            "min_client_version",
            "max_client_version",
            "mldsa65_seed",
            "fallback_idle_timeout_ms",
            "fallback_max_duration_ms",
        ] {
            let mut r = good.clone();
            r[field] = Value::Null;
            assert!(parse(&config(r)).is_err(), "{field}");
        }
        for field in ["certificate", "private_key"] {
            let mut c = config(good.clone());
            c["inbounds"][0][field] = json!("secret");
            assert!(parse(&c).is_err());
        }
    }

    #[test]
    fn bounds_versions_names_and_limits() {
        let mut r = reality();
        r["max_time_diff_ms"] = json!(1);
        r["fallback_idle_timeout_ms"] = json!(1);
        r["fallback_max_duration_ms"] = json!(1);
        r["min_client_version"] = json!([0, 0, 0]);
        r["max_client_version"] = json!([255, 255, 255]);
        r["mldsa65_seed"] = json!(URL_SAFE_NO_PAD.encode([0; 32]));
        assert!(parse(&config(r.clone())).is_ok());
        r["max_time_diff_ms"] = json!(600000);
        r["fallback_idle_timeout_ms"] = json!(60000);
        r["fallback_max_duration_ms"] = json!(300000);
        r["server_names"] = json!(["Example.test", "example.test"]);
        assert!(parse(&config(r.clone())).is_ok());
        r["min_client_version"] = json!([2, 0, 0]);
        r["max_client_version"] = json!([1, 255, 255]);
        assert!(parse(&config(r)).is_err());
        for (field, max) in [("server_names", 64), ("short_ids", 256)] {
            let mut r = reality();
            r[field] = Value::Array(
                (0..max)
                    .map(|n| {
                        if field == "server_names" {
                            json!(format!("n{n}.test"))
                        } else {
                            json!(format!("{n:016x}"))
                        }
                    })
                    .collect(),
            );
            assert!(parse(&config(r.clone())).is_ok());
            r[field].as_array_mut().unwrap().push(json!("extra"));
            assert!(parse(&config(r)).is_err());
        }
        for value in [json!(0), json!(1048577), Value::Null, json!("secret")] {
            let mut c = config(reality());
            c["limits"] = json!({"max_reality_replay_entries":value});
            assert!(parse(&c).is_err());
        }
        for value in [1, 1048576] {
            let mut c = config(reality());
            c["limits"] = json!({"max_reality_replay_entries":value});
            assert!(parse(&c).is_ok());
        }
    }

    #[test]
    fn users_boundaries_duplicates_and_old_vless_remains_required() {
        let mut c = config(reality());
        for count in [0, 1, 1024, 1025] {
            c["inbounds"][0]["users"]=Value::Array((0..count).map(|n| json!({"name":format!("u{n}"),"uuid":format!("{n:08x}-4455-6677-8899-aabbccddeeff")})).collect());
            assert_eq!(parse(&c).is_ok(), (1..=1024).contains(&count));
        }
        let mut c = config(reality());
        let user = c["inbounds"][0]["users"][0].clone();
        c["inbounds"][0]["users"].as_array_mut().unwrap().push(user);
        assert!(parse(&c).is_err());
        c = config(reality());
        c["inbounds"][0].as_object_mut().unwrap().remove("security");
        assert!(parse(&c).is_err());
        c["inbounds"][0]["security"] = json!({"type":"tls","certificate":"cert.pem"});
        assert!(parse(&c).is_err());
        c["inbounds"][0]["security"] =
            json!({"type":"tls","certificate":"cert.pem","private_key":"key.pem"});
        assert!(parse(&c).is_ok());
    }

    #[test]
    fn dns_name_exact_length_trailing_dot_and_labels() {
        let longest = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(longest.len(), 253);
        for name in [
            "example.test".to_owned(),
            "example.test.".to_owned(),
            longest.clone(),
        ] {
            let mut r = reality();
            r["server_names"] = json!([name]);
            assert!(parse(&config(r)).is_ok());
        }
        for name in [
            "example.test..".to_owned(),
            ".".to_owned(),
            "".to_owned(),
            "-x.test".to_owned(),
            "x-.test".to_owned(),
            "a_b.test".to_owned(),
            "é.test".to_owned(),
            format!("{}.test", "a".repeat(64)),
            format!("{longest}x"),
        ] {
            let mut r = reality();
            r["server_names"] = json!([name]);
            assert!(parse(&config(r.clone())).is_err());
            r["server_names"] = json!(["example.test"]);
            r["target"]["host"] = json!(name);
            assert!(parse(&config(r)).is_err());
        }
        for host in ["localhost", "::1", "127.0.0.1"] {
            let mut r = reality();
            r["target"]["host"] = json!(host);
            assert!(parse(&config(r)).is_ok());
        }
    }

    #[test]
    fn equivalent_x25519_private_representations_share_public_identity() {
        let r: Reality = serde_json::from_value(reality()).unwrap();
        let a = r.prepare().unwrap();
        let mut other = r.clone();
        let mut private = [7; 32];
        private[0] ^= 7;
        private[31] ^= 0x80;
        other.private_key = Secret(URL_SAFE_NO_PAD.encode(private));
        assert_eq!(a.public_key, other.prepare().unwrap().public_key);
    }
}
