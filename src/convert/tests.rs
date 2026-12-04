#[allow(unused_imports)]
use super::*;

#[cfg(test)]
mod core_tests {
    use super::*;

    fn xray_config() -> serde_json::Value {
        serde_json::json!({
            "inbounds": [
                {
                    "tag": "vless-reality",
                    "listen": "0.0.0.0",
                    "port": 443,
                    "protocol": "vless",
                    "settings": {
                        "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "email": "alice", "flow": "xtls-rprx-vision"}],
                        "decryption": "none"
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "dest": "www.example.com:443",
                            "serverNames": ["www.example.com"],
                            "privateKey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                            "shortIds": ["ab"]
                        }
                    }
                },
                {
                    "tag": "trojan-tls",
                    "port": 8443,
                    "protocol": "trojan",
                    "settings": {"clients": [{"password": "pw", "email": "bob"}]},
                    "streamSettings": {
                        "network": "tcp",
                        "security": "tls",
                        "tlsSettings": {"certificates": [{"certificateFile": "/c.pem", "keyFile": "/k.pem"}]}
                    }
                },
                {
                    "tag": "ss",
                    "port": 8388,
                    "protocol": "shadowsocks",
                    "settings": {"method": "aes-256-gcm", "password": "sspw"}
                }
            ],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"}
            ],
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    {"type": "field", "domain": ["domain:example.org", "keyword:ads", "full:exact.example"], "outboundTag": "direct"},
                    {"type": "field", "ip": ["10.0.0.0/8"], "port": "53,80-90", "outboundTag": "block"},
                    // geosite 单独一条：与 domain:/keyword: 混写无法等价转换。
                    {"type": "field", "domain": ["geosite:google"], "outboundTag": "block"}
                ]
            }
        })
    }

    #[test]
    fn converts_reality_trojan_and_shadowsocks_inbounds() {
        let text = xray_config().to_string();
        let converted = from_xray(&text, None).expect("应可转换");
        let (config, report) = (converted.config, converted.report);
        let rendered = serde_json::to_value(&config).unwrap();
        let inbounds = rendered["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 3);
        assert_eq!(inbounds[0]["type"], "vless");
        assert_eq!(inbounds[0]["security"]["type"], "reality");
        assert_eq!(inbounds[0]["listen"], "0.0.0.0:443");
        assert_eq!(inbounds[0]["users"][0]["flow"], "xtls-rprx-vision");
        assert_eq!(inbounds[1]["type"], "trojan");
        assert_eq!(inbounds[1]["security"]["type"], "tls");
        assert_eq!(inbounds[1]["security"]["certificate"], "/c.pem");
        assert_eq!(inbounds[2]["type"], "shadowsocks");
        assert_eq!(inbounds[2]["method"], "aes-256-gcm");
        // geosite 已保留，必须在报告里提示需要配置 geo.geosite。
        assert!(report.notes.iter().any(|note| note.contains("geo.geosite")));
    }

    #[test]
    fn converts_static_routing() {
        let text = xray_config().to_string();
        let converted = from_xray(&text, None).expect("应可转换");
        let config = converted.config;
        let rendered = serde_json::to_value(&config).unwrap();
        let route = &rendered["route"];
        assert_eq!(route["default"], "direct");
        assert_eq!(route["domain_strategy"], "ip-if-non-match");
        let rules = route["rules"].as_array().unwrap();
        // Xray 的 domain 数组是并集，dubhe 的不同字段是交集：转换器必须按种类
        // 拆成多条同 outbound 的规则，否则 domain:/keyword: 从 OR 变成 AND。
        assert!(
            rules
                .iter()
                .any(|rule| rule["outbound"] == "direct"
                    && rule["domain_suffix"][0] == "example.org"),
            "{rules:?}"
        );
        assert!(
            rules
                .iter()
                .any(|rule| rule["outbound"] == "direct" && rule["domain_keyword"][0] == "ads"),
            "{rules:?}"
        );
        // `full:` 必须进 domains（此前会被 geosite 分支覆盖掉）。
        assert!(
            rules.iter().any(|rule| {
                rule["domains"]
                    .as_array()
                    .is_some_and(|items| items.iter().any(|item| item == "exact.example"))
            }),
            "domains 应保留 full:exact.example：{rules:?}"
        );
        // geosite 引用必须保留在 domains 里（此前被后续 insert 覆盖）。
        assert!(
            rules.iter().any(|rule| {
                rule["domains"]
                    .as_array()
                    .is_some_and(|items| items.iter().any(|item| item == "geosite:google"))
            }),
            "domains 应保留 geosite:google：{rules:?}"
        );
        let ports = rules
            .iter()
            .find(|rule| rule["outbound"] == "block" && rule.get("ports").is_some())
            .expect("端口规则应存在");
        assert_eq!(ports["ports"][0]["start"], 53);
        assert_eq!(ports["ports"][1]["start"], 80);
        assert_eq!(ports["ports"][1]["end"], 90);
    }

    /// `geoip:<code>` 必须保留到 `ip_cidrs`，而不是「提示后跳过」——
    /// 跳过会让整条规则退化成无条件匹配。
    #[test]
    fn keeps_geoip_reference_in_ip_cidrs() {
        let value = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [
                {"type": "field", "ip": ["geoip:cn", "10.0.0.0/8"], "outboundTag": "direct"}
            ]}
        });
        let converted = from_xray(&value.to_string(), None).expect("应可转换");
        let rendered = serde_json::to_value(&converted.config).unwrap();
        let cidrs = rendered["route"]["rules"][0]["ip_cidrs"]
            .as_array()
            .expect("ip_cidrs 应存在");
        let values: Vec<&str> = cidrs.iter().filter_map(|item| item.as_str()).collect();
        assert!(values.contains(&"geoip:cn"), "应保留 geoip:cn：{values:?}");
        assert!(
            converted
                .report
                .notes
                .iter()
                .any(|note| note.contains("geo.geoip"))
        );
    }

    #[test]
    fn outbound_tls_requires_explicit_ca_file() {
        let value = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "example.com", "port": 443, "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}]}]},
                "streamSettings": {"network": "tcp", "security": "tls"}
            }]
        });
        let error = from_xray(&value.to_string(), None).unwrap_err();
        assert!(error.to_string().contains("--ca-file"));
        let converted = from_xray(&value.to_string(), Some("/etc/ssl/certs/ca.pem"))
            .expect("给出信任锚后应可转换");
        let config = converted.config;
        let rendered = serde_json::to_value(&config).unwrap();
        assert_eq!(
            rendered["outbounds"][0]["security"]["ca_file"],
            "/etc/ssl/certs/ca.pem"
        );
    }

    #[test]
    fn unsupported_network_is_an_error_not_a_silent_drop() {
        let value = serde_json::json!({
            "inbounds": [{
                "port": 443,
                "protocol": "vless",
                "settings": {"clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}]},
                "streamSettings": {"network": "quic", "security": "none"}
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        let error = from_xray(&value.to_string(), None).unwrap_err();
        assert!(error.to_string().contains("quic"), "{error}");
    }

    /// Xray 对 socks/http/shadowsocks 出站同样套用 `streamSettings`。此前转换器
    /// 只在这些协议之外处理 TLS，带 TLS 的上游被静默降成明文，退出码仍是 0。
    #[test]
    fn proxy_outbound_tls_is_not_dropped() {
        let value = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [
                {
                    "tag": "socks-tls",
                    "protocol": "socks",
                    "settings": {"servers": [{
                        "address": "127.0.0.2", "port": 1080,
                        "users": [{"user": "u", "pass": "p"}]
                    }]},
                    "streamSettings": {
                        "network": "tcp", "security": "tls",
                        "tlsSettings": {"serverName": "proxy.example"}
                    }
                },
                {
                    "tag": "http-tls",
                    "protocol": "http",
                    "settings": {"servers": [{"address": "127.0.0.3", "port": 3128}]},
                    "streamSettings": {"network": "tcp", "security": "tls"}
                }
            ]
        });
        // 必须要求信任锚，而不是生成一份明文上游。
        let error = from_xray(&value.to_string(), None).unwrap_err();
        assert!(error.to_string().contains("--ca-file"), "{error}");

        let converted = from_xray(&value.to_string(), Some("/etc/ssl/certs/ca.pem"))
            .expect("给出信任锚后应可转换");
        let rendered = serde_json::to_value(&converted.config).unwrap();
        let outbounds = rendered["outbounds"].as_array().unwrap();
        assert_eq!(outbounds[0]["security"]["ca_file"], "/etc/ssl/certs/ca.pem");
        assert_eq!(outbounds[0]["security"]["server_name"], "proxy.example");
        assert_eq!(outbounds[1]["security"]["ca_file"], "/etc/ssl/certs/ca.pem");
        assert_eq!(outbounds[1]["username"], serde_json::Value::Null);
    }

    /// Xray v26 的证书固定（pinnedPeerCertSha256）：合法 SHA-256 指纹可无损迁移到
    /// dubhe 的 `security.certificate_sha256`；非法格式必须 fail-closed。
    #[test]
    fn tls_pinned_certificate_migrates_valid_and_rejects_malformed() {
        let pin1 = "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef";
        let pin1_norm = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pin2 = "ff".repeat(32);
        let value = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{
                "tag": "pin",
                "protocol": "http",
                "settings": {"servers": [{"address": "proxy.example.com", "port": 8080}]},
                "streamSettings": {
                    "network": "tcp", "security": "tls",
                    "tlsSettings": {
                        "serverName": "proxy.example.com",
                        "pinnedPeerCertSha256": format!("{pin1},{pin2}")
                    }
                }
            }]
        });
        let report = from_xray(&value.to_string(), None).unwrap();
        let pin_outbound = report.json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "pin")
            .unwrap();
        let security = &pin_outbound["security"];
        assert_eq!(security["type"], "tls");
        assert!(security.get("ca_file").is_none());
        assert_eq!(
            security["certificate_sha256"],
            serde_json::json!([pin1_norm, pin2])
        );
        // 转换产物必须能通过 dubhe 配置校验
        let config: crate::config::Config = serde_json::from_value(report.json).unwrap();
        config.validate().unwrap();

        let bad = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{
                "tag": "pin",
                "protocol": "http",
                "settings": {"servers": [{"address": "proxy.example.com", "port": 8080}]},
                "streamSettings": {
                    "network": "tcp", "security": "tls",
                    "tlsSettings": {
                        "serverName": "proxy.example.com",
                        "pinnedPeerCertSha256": "aa:bb:cc"
                    }
                }
            }]
        });
        let error = from_xray(&bad.to_string(), Some("/etc/ssl/cert.pem")).unwrap_err();
        assert!(
            error.to_string().contains("pinnedPeerCertSha256"),
            "{error}"
        );
    }

    #[test]
    fn tls_client_certificates_fail_closed() {
        let value = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{
                "tag": "mtls",
                "protocol": "http",
                "settings": {"servers": [{"address": "proxy.example.com", "port": 8080}]},
                "streamSettings": {
                    "network": "tcp", "security": "tls",
                    "tlsSettings": {"certificates": [{
                        "certificateFile": "/c.pem", "keyFile": "/k.pem"
                    }]}
                }
            }]
        });
        let error = from_xray(&value.to_string(), Some("/etc/ssl/cert.pem")).unwrap_err();
        assert!(error.to_string().contains("客户端证书"), "{error}");
    }

    /// usage=verify 的证书是信任锚，转换后由 --ca-file 承担，只需提示。
    #[test]
    fn tls_verify_certificate_only_notes_the_trust_anchor() {
        let value = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{
                "tag": "upstream",
                "protocol": "http",
                "settings": {"servers": [{"address": "proxy.example.com", "port": 8080}]},
                "streamSettings": {
                    "network": "tcp", "security": "tls",
                    "tlsSettings": {"certificates": [{
                        "usage": "verify", "certificateFile": "/ca.pem"
                    }]}
                }
            }]
        });
        let converted =
            from_xray(&value.to_string(), Some("/etc/ssl/cert.pem")).expect("信任锚不应阻止转换");
        assert!(
            converted
                .report
                .notes
                .iter()
                .any(|note| note.contains("--ca-file")),
            "{:?}",
            converted.report.notes
        );
    }

    /// dubhe 的 shadowsocks 出站不支持 TLS；不能静默丢掉。
    #[test]
    fn shadowsocks_outbound_tls_fails_closed() {
        let value = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{
                "tag": "ss-tls",
                "protocol": "shadowsocks",
                "settings": {"servers": [{
                    "address": "127.0.0.3", "port": 8388,
                    "method": "aes-256-gcm", "password": "pw"
                }]},
                "streamSettings": {"network": "tcp", "security": "tls"}
            }]
        });
        let error = from_xray(&value.to_string(), Some("/etc/ssl/certs/ca.pem")).unwrap_err();
        assert!(error.to_string().contains("不支持 TLS"), "{error}");
    }

    /// dubhe 的 socks/http/shadowsocks 出站只支持原始 TCP，承载无法等价表达时
    /// 必须报错——否则同样是「成功生成一份明文配置」。
    #[test]
    fn proxy_outbound_with_transport_fails_instead_of_becoming_plain() {
        let value = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{
                "tag": "socks-ws",
                "protocol": "socks",
                "settings": {"servers": [{"address": "127.0.0.2", "port": 1080}]},
                "streamSettings": {"network": "ws", "security": "tls"}
            }]
        });
        let error = from_xray(&value.to_string(), Some("/etc/ssl/certs/ca.pem")).unwrap_err();
        assert!(error.to_string().contains("network=ws"), "{error}");
    }

    #[test]
    fn dialer_proxy_chain_fails_closed() {
        let value = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{
                "tag": "chained",
                "protocol": "socks",
                "settings": {"servers": [{"address": "127.0.0.2", "port": 1080}]},
                "streamSettings": {"sockopt": {"dialerProxy": "hop"}}
            }]
        });
        let error = from_xray(&value.to_string(), None).unwrap_err();
        assert!(error.to_string().contains("dialerProxy"), "{error}");
    }

    /// Xray 的默认出站是**配置里第一个出站**；按 tag 名猜会改变流量路径。
    #[test]
    fn default_outbound_is_the_first_one_like_xray() {
        let value = serde_json::json!({
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [
                {
                    "tag": "node",
                    "protocol": "socks",
                    "settings": {"servers": [{"address": "127.0.0.2", "port": 1080}]}
                },
                {"tag": "direct", "protocol": "freedom"}
            ]
        });
        let converted = from_xray(&value.to_string(), None).expect("应可转换");
        let rendered = serde_json::to_value(&converted.config).unwrap();
        assert_eq!(
            rendered["route"]["default"], "node",
            "默认出口必须跟随 Xray 的首个出站"
        );
    }

    /// Xray 的 `domain` 数组内部是并集；转成 dubhe 的不同字段后必须仍然是并集。
    #[test]
    fn mixed_domain_kinds_stay_a_union() {
        use crate::session::{Host, Network, Target};

        let value = serde_json::json!({
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [
                {
                    "tag": "node",
                    "protocol": "socks",
                    "settings": {"servers": [{"address": "127.0.0.2", "port": 1080}]}
                },
                {"tag": "direct", "protocol": "freedom"}
            ],
            "routing": {"rules": [{
                "type": "field",
                "domain": ["domain:ads.example", "keyword:tracker"],
                "outboundTag": "direct"
            }]}
        });
        let converted = from_xray(&value.to_string(), None).expect("应可转换");
        let router = crate::route::Router::new(&converted.config).expect("路由应可编译");
        let select = |host: &str| {
            router.select(
                "in",
                Network::Tcp,
                &Target {
                    host: Host::Domain(host.into()),
                    port: 443,
                },
            )
        };
        // 两种写法都必须命中 direct；未命中的域名回落到首个出站（node）。
        assert_eq!(select("x.ads.example"), crate::config::OutboundKind::Direct);
        assert_eq!(
            select("cdn.tracker.example"),
            crate::config::OutboundKind::Direct
        );
        assert_ne!(select("other.example"), crate::config::OutboundKind::Direct);
    }

    #[test]
    fn routing_rule_without_outbound_tag_fails_closed() {
        let value = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [{"type": "field", "domain": ["example.com"]}]}
        });
        let error = from_xray(&value.to_string(), None).unwrap_err();
        assert!(error.to_string().contains("outboundTag"));
    }
}

#[cfg(test)]
mod transport_tests {
    use super::*;

    fn config_with(stream: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "inbounds": [{
                "tag": "in",
                "listen": "0.0.0.0",
                "port": 443,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "email": "alice"}],
                    "decryption": "none"
                },
                "streamSettings": stream
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        })
    }

    fn certs() -> serde_json::Value {
        serde_json::json!({
            "security": "tls",
            "tlsSettings": {"certificates": [{"certificateFile": "/c.pem", "keyFile": "/k.pem"}]}
        })
    }

    fn convert_inbound(stream: serde_json::Value) -> serde_json::Value {
        let text = config_with(stream).to_string();
        let converted = from_xray(&text, None).expect("应可转换");
        serde_json::to_value(&converted.json).unwrap()["inbounds"][0].clone()
    }

    /// Xray 的 serviceName 是服务名，客户端请求 `/<service>/Tun`；本仓库存完整
    /// 路径。此前只拼了 `/<service>`，转换出的入口会 404。
    #[test]
    fn grpc_inbound_appends_the_stream_name() {
        let mut stream = certs();
        stream["network"] = json!("grpc");
        stream["grpcSettings"] = json!({"serviceName": "GunService"});
        let inbound = convert_inbound(stream);
        assert_eq!(inbound["type"], "vless");
        assert_eq!(inbound["transport"]["type"], "grpc");
        assert_eq!(inbound["transport"]["path"], "/GunService/Tun");
        assert!(inbound["transport"].get("multi_path").is_none());

        let mut stream = certs();
        stream["network"] = json!("grpc");
        stream["grpcSettings"] = json!({"serviceName": "GunService", "multiMode": true});
        let inbound = convert_inbound(stream);
        assert_eq!(inbound["transport"]["path"], "/GunService/Tun");
        assert_eq!(inbound["transport"]["multi_path"], "/GunService/TunMulti");
    }

    /// 新式写法：Xray 把以 `/` 开头的 serviceName 当完整路径，`单|多` 分隔。
    #[test]
    fn grpc_inbound_accepts_full_path_service_name() {
        // Xray 在最后一个 `/` 处切服务前缀，只对最后一段解析 `单|多`。
        let mut stream = certs();
        stream["network"] = json!("grpc");
        stream["grpcSettings"] = json!({"serviceName": "/svc/a|b", "multiMode": true});
        let inbound = convert_inbound(stream);
        assert_eq!(inbound["transport"]["path"], "/svc/a");
        assert_eq!(inbound["transport"]["multi_path"], "/svc/b");

        // 没有 `|` 时 Xray 把两种流注册在同一路径；dubhe 无法区分，必须报错。
        let mut stream = certs();
        stream["network"] = json!("grpc");
        stream["grpcSettings"] = json!({"serviceName": "/svc/batch", "multiMode": true});
        let error = from_xray(&config_with(stream).to_string(), None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("同一路径"), "{error}");

        // 空 serviceName：Xray 生成 `//Tun`。
        let mut stream = certs();
        stream["network"] = json!("grpc");
        stream["grpcSettings"] = json!({"serviceName": ""});
        let inbound = convert_inbound(stream);
        assert_eq!(inbound["transport"]["path"], "//Tun");
    }

    /// `raw` 是 `tcp` 的别名；此前会被当成未知承载直接拒绝。
    #[test]
    fn raw_alias_is_treated_as_tcp() {
        let mut stream = certs();
        stream["network"] = json!("raw");
        let inbound = convert_inbound(stream);
        assert_eq!(inbound["type"], "vless");

        let value = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{
                "tag": "up",
                "protocol": "socks",
                "settings": {"servers": [{"address": "127.0.0.2", "port": 1080}]},
                "streamSettings": {"network": "raw", "security": "none"}
            }]
        });
        let converted = from_xray(&value.to_string(), None).expect("raw 应可转换");
        let rendered = serde_json::to_value(&converted.json).unwrap();
        assert_eq!(rendered["outbounds"][0]["type"], "socks5");
        assert!(rendered["outbounds"][0].get("transport").is_none());
    }

    /// TCP header 伪装无法表达，必须报错而不是当作裸 TCP。
    #[test]
    fn tcp_header_disguise_fails_closed() {
        let mut stream = certs();
        stream["network"] = json!("tcp");
        stream["tcpSettings"] = json!({"header": {"type": "http"}});
        let error = from_xray(&config_with(stream).to_string(), None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("TCP header"), "{error}");

        let value = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{
                "tag": "up",
                "protocol": "socks",
                "settings": {"servers": [{"address": "127.0.0.2", "port": 1080}]},
                "streamSettings": {
                    "network": "tcp", "security": "none",
                    "tcpSettings": {"header": {"type": "http"}}
                }
            }]
        });
        let error = from_xray(&value.to_string(), None).unwrap_err().to_string();
        assert!(error.contains("TCP header"), "{error}");
    }

    #[test]
    fn xhttp_inbound_converts_path_and_host() {
        let mut stream = certs();
        stream["network"] = json!("xhttp");
        stream["xhttpSettings"] = json!({"path": "/x", "host": "cdn.example", "mode": "packet-up"});
        let inbound = convert_inbound(stream);
        assert_eq!(inbound["type"], "vless");
        assert_eq!(inbound["transport"]["type"], "xhttp");
        assert_eq!(inbound["transport"]["path"], "/x");
        assert_eq!(inbound["transport"]["host"], "cdn.example");
        assert_eq!(inbound["transport"]["mode"], "packet-up");
    }

    #[test]
    fn xhttp_download_settings_are_rejected() {
        let mut stream = certs();
        stream["network"] = json!("xhttp");
        stream["xhttpSettings"] = json!({
            "path": "/x",
            "extra": {"downloadSettings": {"path": "/down"}}
        });
        let text = config_with(stream).to_string();
        let error = from_xray(&text, None).unwrap_err();
        assert!(error.to_string().contains("downloadSettings"), "{error}");
    }

    #[test]
    fn xhttp_outbound_download_settings_converts_to_schema_v2() {
        let input = json!({
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{
                "tag": "up",
                "protocol": "vless",
                "settings": {"vnext": [{
                    "address": "up.example.com",
                    "port": 443,
                    "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}]
                }]},
                "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": {"serverName": "up.example.com"},
                    "xhttpSettings": {
                        "path": "/up",
                        "host": "up.example.com",
                        "mode": "packet-up",
                        "extra": {
                            "downloadSettings": {
                                "address": "down.example.com",
                                "port": 8443,
                                "network": "xhttp",
                                "security": "tls",
                                "tlsSettings": {"serverName": "down.example.com", "alpn": ["h3"]},
                                "xhttpSettings": {"path": "/down", "host": "down.example.com"}
                            }
                        }
                    }
                }
            }]
        });
        let converted = from_xray(&input.to_string(), Some("/etc/ssl/ca.pem")).unwrap();
        let dl = &converted.json["outbounds"][0]["transport"]["download_settings"];
        assert_eq!(dl["endpoint"], "down.example.com:8443");
        assert_eq!(dl["path"], "/down");
        assert_eq!(dl["host"], "down.example.com");
        assert_eq!(dl["http_version"], "3");
        assert_eq!(dl["security"]["type"], "tls");
        assert_eq!(dl["security"]["server_name"], "down.example.com");
    }

    #[test]
    fn vmess_outbound_converts_string_security_and_packet_encoding() {
        let input = json!({
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{
                "tag": "vm",
                "protocol": "vmess",
                "settings": {"vnext": [{
                    "address": "vm.example.com",
                    "port": 443,
                    "users": [{
                        "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                        "security": "chacha20-poly1305",
                        "packetEncoding": "xudp"
                    }]
                }]},
                "streamSettings": {"network": "tcp", "security": "tls"}
            }]
        });
        let converted = from_xray(&input.to_string(), Some("/etc/ssl/ca.pem")).unwrap();
        let ob = &converted.json["outbounds"][0];
        assert_eq!(ob["cipher"], 4);
        assert_eq!(ob["packet_encoding"], "xudp");

        // 不安全 security="none" 必须显式报错。
        let mut bad = input;
        bad["outbounds"][0]["settings"]["vnext"][0]["users"][0]["security"] = json!("none");
        assert!(from_xray(&bad.to_string(), Some("/etc/ssl/ca.pem")).is_err());
    }

    #[test]
    fn httpupgrade_inbound_converts_path_and_host() {
        let mut stream = certs();
        stream["network"] = json!("httpupgrade");
        stream["httpupgradeSettings"] = json!({"path": "/up", "host": "h.example"});
        let inbound = convert_inbound(stream);
        assert_eq!(inbound["type"], "vless");
        assert_eq!(inbound["transport"]["type"], "httpupgrade");
        assert_eq!(inbound["transport"]["path"], "/up");
        assert_eq!(inbound["transport"]["host"], "h.example");
    }

    #[test]
    fn kcp_inbound_converts_without_tls() {
        let mut stream = serde_json::json!({"network": "kcp", "security": "none"});
        // mKCP 自带加密层，不与 TLS 组合；转换器应为无 TLS 的 kcp 生成 transport=kcp。
        stream["security"] = json!("none");
        let inbound = convert_inbound(stream);
        assert_eq!(inbound["type"], "vless");
        assert_eq!(inbound["transport"]["type"], "kcp");
        assert!(inbound.get("security").is_none(), "{inbound}");
    }

    #[test]
    fn kcp_with_tls_is_rejected() {
        let mut stream = certs();
        stream["network"] = json!("kcp");
        let text = config_with(stream).to_string();
        let error = from_xray(&text, None).unwrap_err();
        assert!(error.to_string().contains("kcp"), "{error}");
    }

    #[test]
    fn kcp_inbound_does_not_require_allow_insecure() {
        // mKCP 自带认证层；转换结果不应因缺少 allow_insecure_transport 而被拒。
        let stream = serde_json::json!({"network": "kcp", "security": "none"});
        let inbound = convert_inbound(stream);
        assert_eq!(inbound["type"], "vless");
        assert_eq!(inbound["transport"]["type"], "kcp");
    }

    #[test]
    fn outbound_grpc_transport_converts() {
        let value = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {"vnext": [{
                    "address": "example.com",
                    "port": 443,
                    "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}]
                }]},
                "streamSettings": {
                    "network": "grpc",
                    "security": "tls",
                    "grpcSettings": {"serviceName": "Tun", "multiMode": true}
                }
            }]
        });
        let converted = from_xray(&value.to_string(), Some("/ca.pem")).expect("应可转换");
        let json = serde_json::to_value(&converted.json).unwrap();
        let outbound = &json["outbounds"][0];
        assert_eq!(outbound["transport"]["type"], "grpc");
        // multiMode 时 Xray 客户端请求 `/<service>/TunMulti`。
        assert_eq!(outbound["transport"]["path"], "/Tun/TunMulti");
        assert_eq!(outbound["transport"]["multi"], true);
        assert_eq!(outbound["security"]["ca_file"], "/ca.pem");
    }
}

#[cfg(test)]
mod routing_field_alignment_tests {
    use super::from_xray;

    fn convert(rules: serde_json::Value) -> (serde_json::Value, String) {
        let text = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"}
            ],
            "routing": {"rules": rules}
        })
        .to_string();
        let converted = from_xray(&text, None).expect("应可转换");
        let report = converted.report.notes.join("\n");
        (converted.json, report)
    }

    #[test]
    fn geoip_private_becomes_ip_is_private_with_a_review_note() {
        // 近似映射：Xray 的 geoip:private 实际集合未核实，必须提示复核。
        let (value, report) = convert(serde_json::json!([
            {"type": "field", "ip": ["geoip:private"], "outboundTag": "direct"}
        ]));
        assert_eq!(value["route"]["rules"][0]["ip_is_private"], true);
        assert!(report.contains("复核"), "应提示复核地址集合: {report}");
    }

    #[test]
    fn regexp_prefix_becomes_domain_regex() {
        let (value, _) = convert(serde_json::json!([
            {"type": "field", "domain": ["regexp:^stun\\..+"], "outboundTag": "direct"}
        ]));
        assert_eq!(value["route"]["rules"][0]["domain_regex"][0], "^stun\\..+");
    }

    #[test]
    fn full_prefix_becomes_exact_domain() {
        let (value, _) = convert(serde_json::json!([
            {"type": "field", "domain": ["full:xray.com"], "outboundTag": "direct"}
        ]));
        assert_eq!(value["route"]["rules"][0]["domains"][0], "xray.com");
    }

    /// Xray 的 `!` 只否定 IP 条件，整条规则 invert 会改变语义。
    ///
    /// 以前是「提示后丢掉 IP、保留 port」——规则从「非 cn 的 443」变成
    /// 「所有 443」，静默改变流量路径。现在必须失败关闭。
    #[test]
    fn negated_ip_is_rejected_instead_of_lossy_invert() {
        let text = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [
                {"type": "field", "ip": ["!geoip:cn"], "port": "443", "outboundTag": "direct"}
            ]}
        })
        .to_string();
        let error = from_xray(&text, None).unwrap_err().to_string();
        assert!(error.contains("!geoip:cn"), "{error}");
        assert!(error.contains("无法等价转换"), "{error}");
    }

    /// 规则的所有条件都被跳过时必须报错：只剩 `{outbound}` 会变成
    /// 无条件规则，把所有流量导向该出站。
    #[test]
    fn rule_with_only_dropped_references_is_rejected() {
        let text = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [
                {"type": "field", "domain": ["ext:my.dat:google"], "outboundTag": "direct"}
            ]}
        })
        .to_string();
        let error = from_xray(&text, None).unwrap_err().to_string();
        assert!(
            error.contains("无法等价转换") || error.contains("没有任何匹配条件"),
            "应拒绝被丢弃的条件：{error}"
        );
    }

    /// 同一 domain 数组混用 geosite 与 domain:/keyword:/regexp: 时，按种类拆成
    /// 多条同 outbound 的规则——Xray 是并集，直接塞进同一条会变成交集。
    #[test]
    fn mixed_geosite_and_suffix_in_one_array_is_split() {
        let text = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [
                {"type": "field", "domain": ["domain:a.test", "geosite:google"],
                 "outboundTag": "direct"}
            ]}
        })
        .to_string();
        let converted = from_xray(&text, None).expect("应拆成两条规则");
        let rendered = serde_json::to_value(&converted.config).unwrap();
        let rules = rendered["route"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2, "{rules:?}");
        assert_eq!(rules[0]["domains"][0], "geosite:google");
        assert_eq!(rules[1]["domain_suffix"][0], "a.test");
    }

    /// 裸域名在 Xray 里是**子串**匹配（`Domain_Substr`），不是精确域名。
    ///
    /// 此前写进 `domains`（精确），子域名反而漏掉，`notexample.com` 又匹配不上。
    #[test]
    fn bare_domain_is_a_substring_match_like_xray() {
        use crate::config::OutboundKind;
        use crate::session::{Host, Network, Target};

        let text = serde_json::json!({
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [
                {"tag": "node", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.2", "port": 1080}]}},
                {"tag": "block", "protocol": "blackhole"}
            ],
            "routing": {"rules": [
                {"type": "field", "domain": ["example.com"], "outboundTag": "block"}
            ]}
        })
        .to_string();
        let converted = from_xray(&text, None).expect("应可转换");
        let rendered = serde_json::to_value(&converted.json).unwrap();
        assert_eq!(
            rendered["route"]["rules"][0]["domain_keyword"][0], "example.com",
            "裸域名必须落到子串条件：{rendered}"
        );
        let router = crate::route::Router::new(&converted.config).expect("路由应可编译");
        let select = |host: &str| {
            router.select(
                "in",
                Network::Tcp,
                &Target {
                    host: Host::Domain(host.into()),
                    port: 443,
                },
            )
        };
        // 与真 Xray 实测一致：自身、子域名、以及含该子串的域名都命中。
        assert_eq!(select("example.com"), OutboundKind::Reject);
        assert_eq!(select("www.example.com"), OutboundKind::Reject);
        assert_eq!(select("notexample.com"), OutboundKind::Reject);
        assert_ne!(select("other.test"), OutboundKind::Reject);
    }

    /// `dotless:` 在 Xray 里编译成固定正则，可以精确翻译。
    #[test]
    fn dotless_becomes_the_same_regex() {
        use crate::config::OutboundKind;
        use crate::session::{Host, Network, Target};

        let text = serde_json::json!({
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [
                {"tag": "node", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.2", "port": 1080}]}},
                {"tag": "block", "protocol": "blackhole"}
            ],
            "routing": {"rules": [
                {"type": "field", "domain": ["dotless:"], "outboundTag": "block"}
            ]}
        })
        .to_string();
        let converted = from_xray(&text, None).expect("应可转换");
        let rendered = serde_json::to_value(&converted.json).unwrap();
        assert_eq!(
            rendered["route"]["rules"][0]["domain_regex"][0], "^[^.]*$",
            "{rendered}"
        );
        let router = crate::route::Router::new(&converted.config).expect("路由应可编译");
        let select = |host: &str| {
            router.select(
                "in",
                Network::Tcp,
                &Target {
                    host: Host::Domain(host.into()),
                    port: 443,
                },
            )
        };
        assert_eq!(select("localhost"), OutboundKind::Reject);
        assert_ne!(select("a.b"), OutboundKind::Reject);
    }

    /// 条件被丢弃时必须失败：以前会保留 port，规则从「该域名的 443」
    /// 扩大成「所有 443」，后面的规则再也匹配不到。
    #[test]
    fn dropped_domain_reference_does_not_widen_the_rule() {
        let text = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [
                {"type": "field", "domain": ["domain:a.test", "ext:my.dat:x"],
                 "port": "443", "outboundTag": "direct"}
            ]}
        })
        .to_string();
        let error = from_xray(&text, None).unwrap_err().to_string();
        assert!(error.contains("ext:my.dat:x"), "{error}");
    }

    /// geoip:private 与其它 IP 项混写同样无法等价转换。
    #[test]
    fn mixed_private_and_geoip_is_rejected() {
        let text = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [
                {"type": "field", "ip": ["geoip:private", "geoip:cn"], "outboundTag": "direct"}
            ]}
        })
        .to_string();
        let error = from_xray(&text, None).unwrap_err().to_string();
        assert!(error.contains("geoip:private"), "{error}");
    }

    #[test]
    fn negated_ip_mixed_with_positive_is_also_rejected() {
        let text = serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [
                {"type": "field", "ip": ["!geoip:cn", "geoip:telegram"], "outboundTag": "direct"}
            ]}
        })
        .to_string();
        let error = from_xray(&text, None).unwrap_err().to_string();
        assert!(error.contains("!geoip:cn"), "{error}");
    }
}
