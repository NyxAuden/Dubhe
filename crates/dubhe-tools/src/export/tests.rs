#[allow(unused_imports)]
use super::*;

#[cfg(test)]
mod core_tests {
    use super::*;
    use dubhe_config::Config;

    fn config() -> Config {
        let value = json!({
            "version": 2,
            "inbounds": [
                {
                    "type": "vless", "tag": "reality", "listen": "0.0.0.0:8443",
                    "users": [{"name": "alice",
                        "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
                        "flow": "xtls-rprx-vision"}],
                    "security": {
                        "type": "reality",
                        "target": {"host": "www.example.com", "port": 443},
                        "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                        "server_names": ["www.example.com"],
                        "short_ids": ["ab"]
                    }
                },
                {
                    "type": "shadowsocks", "tag": "ss", "listen": "0.0.0.0:8388",
                    "method": "aes-256-gcm", "password": "ss-password"
                },
                {
                    "type": "nw3", "tag": "nw3", "listen": "0.0.0.0:10451",
                    "key": "0123456789abcdef0123456789abcdef"
                }
            ],
            "outbounds": [{"tag": "direct", "type": "direct"}],
            "route": {"default": "direct"}
        });
        Config::from_json(&value.to_string()).expect("配置应合法")
    }

    fn collect() -> (Config, Vec<Node>) {
        let config = config();
        let mut report = ExportReport::default();
        let nodes = nodes(&config, "example.com", &mut report);
        (config, nodes)
    }

    #[test]
    fn nodes_derive_reality_public_key_from_private_key() {
        let (_, nodes) = collect();
        let reality = nodes
            .iter()
            .find(|node| node.tag == "reality")
            .expect("应有 REALITY 节点");
        assert_eq!(reality.port, 8443);
        assert_eq!(reality.host, "example.com");
        match &reality.security {
            Security::Reality {
                public_key,
                short_id,
                ..
            } => {
                // 由固定私钥派生出的稳定公钥；换实现会立刻失败。
                assert_eq!(public_key, "pOCSkrZRwni5dyxWn1-puxPZBrRqtoyd-dwrRAn4ogk");
                assert_eq!(short_id, "ab");
            }
            other => panic!("应为 REALITY：{other:?}"),
        }
    }

    #[test]
    fn xray_export_skips_unsupported_and_keeps_reality() {
        let (_, nodes) = collect();
        let mut report = ExportReport::default();
        let value = export(Target::Xray, &nodes, &mut report).unwrap();
        let outbounds = value["outbounds"].as_array().unwrap();
        let reality = outbounds
            .iter()
            .find(|item| item["tag"] == "reality")
            .expect("应导出 REALITY 出站");
        assert_eq!(reality["streamSettings"]["security"], "reality");
        assert_eq!(reality["streamSettings"]["network"], "tcp");
        // Xray v26 起 settings 是扁平结构，没有 vnext 数组。
        assert_eq!(reality["settings"]["address"], "example.com");
        assert_eq!(reality["settings"]["port"], 8443);
        assert_eq!(reality["settings"]["flow"], "xtls-rprx-vision");
        assert_eq!(reality["settings"]["encryption"], "none");
        assert!(reality["settings"].get("vnext").is_none());
        assert_eq!(
            reality["streamSettings"]["realitySettings"]["password"],
            "pOCSkrZRwni5dyxWn1-puxPZBrRqtoyd-dwrRAn4ogk"
        );
        assert_eq!(
            reality["streamSettings"]["realitySettings"]["shortId"],
            "ab"
        );
        // NW3 不是 Xray 出站协议，必须进报告而不是静默丢弃。
        assert!(report.notes.iter().any(|note| note.contains("nw3")));
    }

    #[test]
    fn sing_box_export_maps_reality_and_skips_nw3() {
        let (_, nodes) = collect();
        let mut report = ExportReport::default();
        let value = export(Target::SingBox, &nodes, &mut report).unwrap();
        let outbounds = value["outbounds"].as_array().unwrap();
        let reality = outbounds
            .iter()
            .find(|item| item["tag"] == "reality")
            .expect("应导出 REALITY 出站");
        assert_eq!(reality["type"], "vless");
        assert_eq!(reality["tls"]["reality"]["enabled"], true);
        assert_eq!(reality["tls"]["utls"]["fingerprint"], "chrome");
        assert!(report.notes.iter().any(|note| note.contains("nw3")));
    }

    #[test]
    fn mihomo_export_fills_proxy_group() {
        let (_, nodes) = collect();
        let mut report = ExportReport::default();
        let value = export(Target::Mihomo, &nodes, &mut report).unwrap();
        let proxies = value["proxies"].as_array().unwrap();
        assert_eq!(proxies.len(), 2, "REALITY 与 SS 都应导出");
        let group = &value["proxy-groups"][0]["proxies"];
        assert_eq!(group.as_array().unwrap().len(), 2);
        assert_eq!(value["rules"][0], "MATCH,PROXY");
    }

    #[test]
    fn anywhere_export_uses_ajson_with_stable_ids() {
        let (_, nodes) = collect();
        let mut report = ExportReport::default();
        let value = export(Target::Anywhere, &nodes, &mut report).unwrap();
        assert_eq!(value["anywhere"], 1);
        let proxies = value["proxies"].as_array().unwrap();
        // REALITY / SS / NW3 都应导出，三者在 Anywhere 里分别是 vless / shadowsocks / nowhere。
        assert_eq!(proxies.len(), 3);
        for (index, proxy) in proxies.iter().enumerate() {
            assert_eq!(proxy["id"], format!("n{index}"));
            assert!(proxy["name"].is_string());
        }
        let reality = proxies
            .iter()
            .find(|proxy| proxy["name"] == "reality")
            .expect("应有 REALITY");
        assert_eq!(reality["protocol"], "vless");
        assert_eq!(reality["security"]["type"], "reality");
        assert_eq!(
            reality["security"]["publicKey"],
            "pOCSkrZRwni5dyxWn1-puxPZBrRqtoyd-dwrRAn4ogk"
        );
        let nw3 = proxies
            .iter()
            .find(|proxy| proxy["name"] == "nw3")
            .expect("应有 NW3");
        assert_eq!(nw3["protocol"], "nowhere");
        assert_eq!(nw3["morph"], true);
        assert!(report.notes.is_empty(), "{}", report.notes.join("; "));
    }

    #[test]
    fn anywhere_export_skips_unsupported_protocols() {
        // Snell 与 TUIC 不在 Anywhere 的协议表里，必须进报告。
        let value = json!({
            "version": 2,
            "inbounds": [
                {"type": "snell", "tag": "snell", "listen": "0.0.0.0:6160",
                 "psk": "psk", "version": 5},
                {"type": "tuic", "tag": "tuic", "listen": "0.0.0.0:443",
                 "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
                            "password": "pw"}],
                 "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}}
            ],
            "outbounds": [{"tag": "direct", "type": "direct"}],
            "route": {"default": "direct"}
        });
        let config = Config::from_json(&value.to_string()).unwrap();
        let mut report = ExportReport::default();
        let nodes = nodes(&config, "example.com", &mut report);
        let mut report = ExportReport::default();
        let error = export(Target::Anywhere, &nodes, &mut report)
            .unwrap_err()
            .to_string();
        assert!(error.contains("没有可用节点"), "{error}");
        assert_eq!(report.notes.len(), 2);
    }

    fn rename_test_node(tag: &str) -> Node {
        let value = json!({
            "version": 2,
            "inbounds": [{
                "type": "shadowsocks", "tag": tag, "listen": "0.0.0.0:8388",
                "method": "aes-128-gcm", "password": "rename-password"
            }],
            "outbounds": [{"tag": "direct", "type": "direct"}],
            "route": {"default": "direct"}
        });
        let config = Config::from_json(&value.to_string()).expect("配置应合法");
        let mut report = ExportReport::default();
        nodes(&config, "example.com", &mut report)
            .into_iter()
            .next()
            .expect("应生成一个节点")
    }

    /// 用户节点叫 `direct` / `PROXY` 时，辅助出站与代理组必须改名。
    #[test]
    fn reserved_names_do_not_collide_with_node_tags() {
        let node = rename_test_node("direct");
        let mut report = ExportReport::default();
        let xray = export(Target::Xray, std::slice::from_ref(&node), &mut report).unwrap();
        let tags: Vec<&str> = xray["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["tag"].as_str())
            .collect();
        assert!(tags.contains(&"direct"), "节点名应保留：{tags:?}");
        assert!(
            tags.iter().filter(|tag| **tag == "direct").count() == 1,
            "辅助出站不能与节点同名：{tags:?}"
        );

        let sing = export(Target::SingBox, std::slice::from_ref(&node), &mut report).unwrap();
        let tags: Vec<&str> = sing["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["tag"].as_str())
            .collect();
        assert_eq!(
            tags.iter().filter(|tag| **tag == "direct").count(),
            1,
            "{tags:?}"
        );
        assert_eq!(sing["route"]["final"], "direct");

        let proxy_named = rename_test_node("PROXY");
        let mut report = ExportReport::default();
        let mihomo = export(
            Target::Mihomo,
            std::slice::from_ref(&proxy_named),
            &mut report,
        )
        .unwrap();
        let group = mihomo["proxy-groups"][0]["name"].as_str().unwrap();
        assert_ne!(group, "PROXY", "代理组不能与代理同名");
        assert_eq!(mihomo["rules"][0], format!("MATCH,{group}"));
        assert_eq!(mihomo["proxies"][0]["name"], "PROXY");
    }

    /// 第一个节点不可导出、第二个可用时，默认出口必须指向第二个。
    ///
    /// 只验证「全空」不够：`primary` 取的是**首个成功转换**的节点，
    /// 取错会让客户端默认用一个被跳过的 tag。
    #[test]
    fn first_skipped_node_does_not_become_the_default() {
        let value = json!({
            "version": 2,
            "inbounds": [
                // Xray 拒绝无 TLS 且指向公网地址的 VLESS 出站。
                {"type": "vless", "tag": "plaintext", "listen": "0.0.0.0:443",
                 "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}]},
                {"type": "shadowsocks", "tag": "usable", "listen": "0.0.0.0:8388",
                 "method": "aes-128-gcm", "password": "usable-password"}
            ],
            "outbounds": [{"tag": "direct", "type": "direct"}],
            "route": {"default": "direct"}
        });
        let config = Config::from_json(&value.to_string()).expect("配置应合法");
        let mut report = ExportReport::default();
        let nodes = nodes(&config, "example.com", &mut report);
        assert_eq!(nodes.len(), 2);

        let xray = export(Target::Xray, &nodes, &mut report).expect("应有一个可用节点");
        let outbounds = xray["outbounds"].as_array().unwrap();
        assert_eq!(
            outbounds[0]["tag"], "usable",
            "默认出口必须是可用的那个：{xray}"
        );
        assert!(
            outbounds.iter().all(|item| item["tag"] != "plaintext"),
            "不可用节点不应出现：{xray}"
        );
        assert!(
            report
                .notes
                .iter()
                .any(|note| note.contains("跳过 plaintext")),
            "{:?}",
            report.notes
        );
    }

    #[test]
    fn unknown_target_is_an_error() {
        let error = Target::parse("clash").unwrap_err();
        assert!(error.to_string().contains("clash"), "{error}");
    }
}

#[cfg(test)]
mod transport_matrix_tests {
    use super::*;
    use dubhe_config::Config;

    /// 按承载构造最小合法的 VLESS 入站。
    fn node_for(kind: &str) -> Node {
        const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let value = match kind {
            "ws" => json!({
                "type": "vless", "tag": "n", "listen": "0.0.0.0:443",
                "users": [{"name": "a", "uuid": UUID}],
                "transport": {"type": "ws", "path": "/ws"},
                "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
            }),
            "grpc" => json!({
                "type": "vless", "tag": "n", "listen": "0.0.0.0:443",
                "users": [{"name": "a", "uuid": UUID}],
                "transport": {"type": "grpc", "path": "/TunService/Tun"},
                "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
            }),
            "httpupgrade" => json!({
                "type": "vless", "tag": "n", "listen": "0.0.0.0:443",
                "users": [{"name": "a", "uuid": UUID}],
                "transport": {"type": "httpupgrade", "path": "/up"},
                "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
            }),
            "xhttp" => json!({
                "type": "vless", "tag": "n", "listen": "0.0.0.0:443",
                "users": [{"name": "a", "uuid": UUID}],
                "transport": {"type": "xhttp", "path": "/x", "mode": "packet-up"},
                "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
            }),
            // 只有裸 KCP 能导出；默认是 legacy，必须显式写 security: none。
            "kcp" => json!({
                "type": "vless", "tag": "n", "listen": "0.0.0.0:443",
                "users": [{"name": "a", "uuid": UUID}],
                "transport": {"type": "kcp", "security": "none"}
            }),
            "kcp-legacy" => json!({
                "type": "vless", "tag": "n", "listen": "0.0.0.0:443",
                "users": [{"name": "a", "uuid": UUID}],
                "transport": {"type": "kcp"}
            }),
            "kcp-seed" => json!({
                "type": "vless", "tag": "n", "listen": "0.0.0.0:443",
                "users": [{"name": "a", "uuid": UUID}],
                "transport": {"type": "kcp", "security": "legacy", "seed": "s3cret-seed"}
            }),
            "kcp-header" => json!({
                "type": "vless", "tag": "n", "listen": "0.0.0.0:443",
                "users": [{"name": "a", "uuid": UUID}],
                "transport": {"type": "kcp", "security": "none", "header": {"type": "srtp"}}
            }),
            other => panic!("未覆盖的承载 {other}"),
        };
        node_from(value)
    }

    fn node_from(value: serde_json::Value) -> Node {
        let config = Config::from_json(
            &json!({
                "version": 2,
                "inbounds": [value],
                "outbounds": [{"tag": "direct", "type": "direct"}],
                "route": {"default": "direct"}
            })
            .to_string(),
        )
        .expect("配置应合法");
        let mut report = ExportReport::default();
        nodes(&config, "example.com", &mut report)
            .into_iter()
            .next()
            .expect("应有节点")
    }

    fn get(target: Target, node: &Node) -> (Value, ExportReport) {
        let mut report = ExportReport::default();
        let value = export(target, std::slice::from_ref(node), &mut report).unwrap();
        (value, report)
    }

    /// 该目标把所有节点都跳过时，`export` 必须拒绝生成纯直连配置。
    fn rejected(target: Target, node: &Node) -> ExportReport {
        let mut report = ExportReport::default();
        let error = export(target, std::slice::from_ref(node), &mut report).unwrap_err();
        assert!(
            error.to_string().contains("没有可用节点"),
            "{target:?} 应拒绝导出：{error}"
        );
        report
    }

    #[test]
    fn mihomo_supports_xhttp() {
        let (value, _) = get(Target::Mihomo, &node_for("xhttp"));
        let proxy = &value["proxies"][0];
        assert_eq!(proxy["network"], "xhttp");
        assert_eq!(proxy["xhttp-opts"]["path"], "/x");
        assert_eq!(proxy["xhttp-opts"]["mode"], "packet-up");
    }

    #[test]
    fn mihomo_expresses_httpupgrade_as_ws_option() {
        let (value, _) = get(Target::Mihomo, &node_for("httpupgrade"));
        let proxy = &value["proxies"][0];
        assert_eq!(proxy["network"], "ws");
        assert_eq!(proxy["ws-opts"]["v2ray-http-upgrade"], true);
        assert_eq!(proxy["ws-opts"]["path"], "/up");
    }

    #[test]
    fn anywhere_supports_httpupgrade_and_xhttp() {
        for kind in ["httpupgrade", "xhttp"] {
            let (value, _) = get(Target::Anywhere, &node_for(kind));
            assert_eq!(value["proxies"][0]["transport"]["type"], kind);
        }
    }

    #[test]
    fn grpc_and_ws_convert_to_all_three_text_formats() {
        for kind in ["ws", "grpc"] {
            let node = node_for(kind);
            let (xray, _) = get(Target::Xray, &node);
            assert_eq!(xray["outbounds"][0]["streamSettings"]["network"], kind);
            let (sing, _) = get(Target::SingBox, &node);
            assert_eq!(sing["outbounds"][0]["transport"]["type"], kind);
            let (mihomo, _) = get(Target::Mihomo, &node);
            assert_eq!(mihomo["proxies"][0]["network"], kind);
            let (anywhere, _) = get(Target::Anywhere, &node);
            assert_eq!(anywhere["proxies"][0]["transport"]["type"], kind);
        }
    }

    /// 本仓库的 `grpc.path` 是完整 HTTP/2 路径（`/TunService/Tun`）：
    /// Xray/Mihomo 原样写完整路径（已用真客户端验证可连通），sing-box 只能写
    /// `/<service>/Tun` 里的服务名。此前导出 `TunService/Tun`，三家都会请求
    /// 一个不存在的路径。
    #[test]
    fn grpc_service_name_is_written_the_way_each_client_needs() {
        let node = node_for("grpc");
        let (xray, _) = get(Target::Xray, &node);
        assert_eq!(
            xray["outbounds"][0]["streamSettings"]["grpcSettings"]["serviceName"],
            "/TunService/Tun"
        );
        let (sing, _) = get(Target::SingBox, &node);
        assert_eq!(
            sing["outbounds"][0]["transport"]["service_name"],
            "TunService"
        );
        let (mihomo, _) = get(Target::Mihomo, &node);
        assert_eq!(
            mihomo["proxies"][0]["grpc-opts"]["grpc-service-name"],
            "/TunService/Tun"
        );
        let (anywhere, _) = get(Target::Anywhere, &node);
        assert_eq!(
            anywhere["proxies"][0]["transport"]["serviceName"],
            "/TunService/Tun"
        );
    }

    /// 只有裸 KCP 与 Xray 互通；legacy / seed / header 都会改变线格式，
    /// 必须明确拒绝而不是生成一份能加载但业务不通的配置。
    #[test]
    fn only_bare_kcp_is_exported() {
        // mKCP 没有 TLS；Xray 只允许明文出站指向私有地址。
        let mut bare = node_for("kcp");
        bare.host = "192.168.1.10".to_owned();
        let (xray, _) = get(Target::Xray, &bare);
        assert_eq!(xray["outbounds"][0]["streamSettings"]["network"], "kcp");

        for kind in ["kcp-legacy", "kcp-seed", "kcp-header"] {
            let mut node = node_for(kind);
            node.host = "192.168.1.10".to_owned();
            let report = rejected(Target::Xray, &node);
            assert!(
                report
                    .notes
                    .iter()
                    .any(|note| note.contains("mKCP") && note.contains("无法等价表达")),
                "{kind}: {:?}",
                report.notes
            );
        }
    }

    /// 双路径服务：单流客户端仍然可用，三家都应导出单流配置。
    #[test]
    fn dual_path_grpc_still_exports_as_a_single_stream_client() {
        let node = node_from(json!({
            "type": "vless", "tag": "n", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
            "transport": {"type": "grpc", "path": "/TunService/Tun", "multi_path": "/TunService/TunMulti"},
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
        }));
        let (xray, _) = get(Target::Xray, &node);
        let grpc = &xray["outbounds"][0]["streamSettings"]["grpcSettings"];
        assert_eq!(grpc["serviceName"], "/TunService/Tun");
        assert!(
            grpc.get("multiMode").is_none(),
            "单流客户端不启用 multiMode"
        );
        let (sing, _) = get(Target::SingBox, &node);
        assert_eq!(
            sing["outbounds"][0]["transport"]["service_name"],
            "TunService"
        );
        let (mihomo, _) = get(Target::Mihomo, &node);
        assert_eq!(
            mihomo["proxies"][0]["grpc-opts"]["grpc-service-name"],
            "/TunService/Tun"
        );
    }

    /// 自定义路径：Xray/Mihomo 写完整路径，sing-box 只能拼 `/Tun` 必须报错。
    #[test]
    fn custom_grpc_path_is_rejected_only_where_it_cannot_be_expressed() {
        let node = node_from(json!({
            "type": "vless", "tag": "n", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
            "transport": {"type": "grpc", "path": "/svc/custom"},
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
        }));
        let (xray, _) = get(Target::Xray, &node);
        assert_eq!(
            xray["outbounds"][0]["streamSettings"]["grpcSettings"]["serviceName"],
            "/svc/custom"
        );
        let (mihomo, _) = get(Target::Mihomo, &node);
        assert_eq!(
            mihomo["proxies"][0]["grpc-opts"]["grpc-service-name"],
            "/svc/custom"
        );
        let report = rejected(Target::SingBox, &node);
        assert!(
            report.notes.iter().any(|note| note.contains("gRPC")),
            "{:?}",
            report.notes
        );
    }

    /// 单段路径（没有流名）无法用 Xray 的 `/<service>/<stream>` 表达。
    #[test]
    fn single_segment_grpc_path_is_rejected_for_xray() {
        let node = node_from(json!({
            "type": "vless", "tag": "n", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
            "transport": {"type": "grpc", "path": "/T"},
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
        }));
        let report = rejected(Target::Xray, &node);
        assert!(
            report.notes.iter().any(|note| note.contains("两段")),
            "{:?}",
            report.notes
        );
    }

    #[test]
    fn kcp_only_exports_to_xray_and_mihomo() {
        let mut node = node_for("kcp");
        // mKCP 无 TLS；Xray 只允许明文出站指向私有地址。
        node.host = "192.168.1.10".to_owned();

        let (xray, _) = get(Target::Xray, &node);
        assert_eq!(xray["outbounds"][0]["streamSettings"]["network"], "kcp");

        let (mihomo, _) = get(Target::Mihomo, &node);
        assert_eq!(mihomo["proxies"][0]["network"], "mkcp");

        for target in [Target::SingBox, Target::Anywhere] {
            let report = rejected(target, &node);
            assert!(
                report.notes.iter().any(|note| note.contains("mKCP")),
                "{target:?} 应报告不支持 mKCP：{:?}",
                report.notes
            );
        }
    }
}

#[cfg(test)]
mod xray_shape_tests {
    use super::*;
    use dubhe_config::Config;

    fn node(json_inbound: Value) -> Node {
        let config = Config::from_json(
            &json!({
                "version": 2,
                "inbounds": [json_inbound],
                "outbounds": [{"tag": "direct", "type": "direct"}],
                "route": {"default": "direct"}
            })
            .to_string(),
        )
        .expect("配置应合法");
        let mut report = ExportReport::default();
        nodes(&config, "example.com", &mut report)
            .into_iter()
            .next()
            .expect("应有节点")
    }

    #[test]
    fn xray_vless_uses_flat_settings_without_vnext() {
        // Vision 只在有 TLS/REALITY 时合法；用 REALITY 承载。
        let node = node(json!({
            "type": "vless", "tag": "v", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
                       "flow": "xtls-rprx-vision"}],
            "security": {
                "type": "reality",
                "target": {"host": "www.example.com", "port": 443},
                "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                "server_names": ["www.example.com"],
                "short_ids": ["ab"]
            }
        }));
        let mut report = ExportReport::default();
        let value = export(Target::Xray, std::slice::from_ref(&node), &mut report).unwrap();
        let outbound = &value["outbounds"][0];
        let settings = &outbound["settings"];
        assert_eq!(settings["address"], "example.com");
        assert_eq!(settings["port"], 443);
        assert_eq!(settings["id"], "b831381d-6324-4d53-ad4f-8cda48b30811");
        assert_eq!(settings["encryption"], "none");
        assert_eq!(settings["flow"], "xtls-rprx-vision");
        // v26 起不再有 vnext 数组。
        assert!(settings.get("vnext").is_none());
    }

    #[test]
    fn xray_trojan_and_shadowsocks_use_flat_settings() {
        let trojan = node(json!({
            "type": "trojan", "tag": "t", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "password": "pw"}],
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
        }));
        let ss = node(json!({
            "type": "shadowsocks", "tag": "s", "listen": "0.0.0.0:8388",
            "method": "aes-256-gcm", "password": "ss"
        }));
        let mut report = ExportReport::default();
        let value = export(Target::Xray, &[trojan, ss], &mut report).unwrap();
        let outbounds = value["outbounds"].as_array().unwrap();
        // 两个节点依次在 [0]、[1]；`direct` 在最后。
        assert!(outbounds[0]["settings"].get("servers").is_none());
        assert_eq!(outbounds[0]["settings"]["password"], "pw");
        assert!(outbounds[1]["settings"].get("servers").is_none());
        assert_eq!(outbounds[1]["settings"]["method"], "aes-256-gcm");
    }

    #[test]
    fn xray_ws_uses_host_field_not_headers() {
        let node = node(json!({
            "type": "vless", "tag": "w", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
            "transport": {"type": "ws", "path": "/ws", "host": "cdn.example"},
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
        }));
        let mut report = ExportReport::default();
        let value = export(Target::Xray, std::slice::from_ref(&node), &mut report).unwrap();
        let ws = &value["outbounds"][0]["streamSettings"]["wsSettings"];
        assert_eq!(ws["path"], "/ws");
        assert_eq!(ws["host"], "cdn.example");
        assert!(ws.get("headers").is_none(), "{ws}");
    }

    #[test]
    fn xray_reality_uses_password_field_name() {
        let node = node(json!({
            "type": "vless", "tag": "r", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
            "security": {
                "type": "reality",
                "target": {"host": "www.example.com", "port": 443},
                "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                "server_names": ["www.example.com"],
                "short_ids": ["ab"]
            }
        }));
        let mut report = ExportReport::default();
        let value = export(Target::Xray, std::slice::from_ref(&node), &mut report).unwrap();
        let reality = &value["outbounds"][0]["streamSettings"]["realitySettings"];
        // 新版字段名是 password；publicKey 是旧名别名。
        assert!(reality.get("password").is_some(), "{reality}");
        assert_eq!(reality["fingerprint"], "chrome");
    }

    #[test]
    fn xray_reality_with_ws_is_reported_not_emitted() {
        // 构造一个 REALITY + WS 的节点（服务端允许，但 Xray 客户端不支持该组合）。
        let node = Node {
            tag: "bad".into(),
            host: "example.com".into(),
            port: 443,
            protocol: Protocol::Vless,
            security: Security::Reality {
                public_key: "k".into(),
                short_id: "ab".into(),
                server_name: "s".into(),
            },
            transport: Transport::Ws {
                path: "/ws".into(),
                host: None,
            },
            credential: Credential::Uuid {
                uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
                flow: None,
                packet_encoding: None,
            },
            vless_encryption: None,
        };
        let mut report = ExportReport::default();
        let error = export(Target::Xray, std::slice::from_ref(&node), &mut report)
            .unwrap_err()
            .to_string();
        assert!(error.contains("没有可用节点"), "{error}");
        assert!(
            report.notes.iter().any(|note| note.contains("REALITY")),
            "{:?}",
            report.notes
        );
    }
}

#[cfg(test)]
mod tls_detection_tests {
    use super::*;
    use dubhe_config::Config;

    fn single(json_inbound: Value) -> Node {
        let config = Config::from_json(
            &json!({
                "version": 2,
                "inbounds": [json_inbound],
                "outbounds": [{"tag": "direct", "type": "direct"}],
                "route": {"default": "direct"}
            })
            .to_string(),
        )
        .expect("配置应合法");
        let mut report = ExportReport::default();
        nodes(&config, "example.com", &mut report)
            .into_iter()
            .next()
            .expect("应有节点")
    }

    #[test]
    fn vless_with_certificate_is_tls_not_plaintext() {
        let node = single(json!({
            "type": "vless", "tag": "v", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
        }));
        assert!(
            matches!(node.security, Security::Tls { .. }),
            "带证书的 VLESS 必须识别为 TLS，实际是 {:?}",
            node.security
        );
    }

    #[test]
    fn vless_without_certificate_is_plaintext_and_skipped_for_xray_public_host() {
        let node = single(json!({
            "type": "vless", "tag": "v", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}]
        }));
        assert_eq!(node.security, Security::None);
        let mut report = ExportReport::default();
        let error = export(Target::Xray, std::slice::from_ref(&node), &mut report)
            .unwrap_err()
            .to_string();
        assert!(error.contains("没有可用节点"), "{error}");
        assert!(
            report.notes.iter().any(|note| note.contains("禁止无 TLS")),
            "{:?}",
            report.notes
        );
    }

    #[test]
    fn private_host_allows_plaintext_vless_export() {
        assert!(is_private_host("192.168.1.10"));
        assert!(is_private_host("10.0.0.5"));
        assert!(is_private_host("127.0.0.1"));
        assert!(is_private_host("localhost"));
        assert!(is_private_host("router.lan"));
        assert!(!is_private_host("example.com"));
        assert!(!is_private_host("8.8.8.8"));
    }

    #[test]
    fn tls_ech_exports_to_all_four_clients() {
        let kp = dubhe_tls::ech::generate_keypair("cloudflare-ech.com", Some(5), Some(64)).unwrap();
        let node = single(json!({
            "type": "vless",
            "tag": "vless-ech",
            "listen": "0.0.0.0:443",
            "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
            "security": {
                "type": "tls",
                "certificate": "/tmp/c.pem",
                "private_key": "/tmp/k.pem",
                "ech": {
                    "config": kp.config_base64,
                    "private_key": kp.private_key_base64
                }
            }
        }));

        let mut report = ExportReport::default();
        let mihomo = export(Target::Mihomo, std::slice::from_ref(&node), &mut report).unwrap();
        assert_eq!(mihomo["proxies"][0]["ech-opts"]["enable"], true);
        assert_eq!(mihomo["proxies"][0]["ech-opts"]["config"], kp.config_base64);

        let sb = export(Target::SingBox, std::slice::from_ref(&node), &mut report).unwrap();
        assert_eq!(sb["outbounds"][0]["tls"]["ech"]["enabled"], true);
        assert_eq!(
            sb["outbounds"][0]["tls"]["ech"]["config"][0],
            "-----BEGIN ECH CONFIGS-----"
        );
        assert_eq!(
            sb["outbounds"][0]["tls"]["ech"]["config"][1],
            kp.config_base64
        );

        let xr = export(Target::Xray, std::slice::from_ref(&node), &mut report).unwrap();
        assert_eq!(
            xr["outbounds"][0]["streamSettings"]["tlsSettings"]["echConfigList"],
            kp.config_base64
        );

        let aw = export(Target::Anywhere, std::slice::from_ref(&node), &mut report).unwrap();
        assert_eq!(aw["proxies"][0]["security"]["ech"], kp.config_base64);
    }
}

#[cfg(test)]
mod data_loss_tests {
    use super::*;
    use dubhe_config::Config;

    fn nodes_for(json_inbounds: Value) -> (Vec<Node>, ExportReport) {
        let config = Config::from_json(
            &json!({
                "version": 2,
                "inbounds": json_inbounds,
                "outbounds": [{"tag": "direct", "type": "direct"}],
                "route": {"default": "direct"}
            })
            .to_string(),
        )
        .expect("配置应合法");
        let mut report = ExportReport::default();
        let nodes = nodes(&config, "example.com", &mut report);
        (nodes, report)
    }

    #[test]
    fn hysteria2_obfs_is_preserved_for_sing_box() {
        let (nodes, _) = nodes_for(json!([{
            "type": "hysteria2", "tag": "hy2", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "password": "pw"}],
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"},
            "obfs": {"type": "salamander", "password": "obfs-pw"}
        }]));
        assert_eq!(nodes.len(), 1);
        let mut report = ExportReport::default();
        let value = export(Target::SingBox, &nodes, &mut report).unwrap();
        let outbound = &value["outbounds"][0];
        assert_eq!(outbound["obfs"]["type"], "salamander");
        assert_eq!(outbound["obfs"]["password"], "obfs-pw");
    }

    #[test]
    fn hysteria2_obfs_uses_flat_fields_for_mihomo() {
        let (nodes, _) = nodes_for(json!([{
            "type": "hysteria2", "tag": "hy2", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "password": "pw"}],
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"},
            "obfs": {"type": "gecko", "password": "g", "min_packet_size": 512,
                     "max_packet_size": 1200}
        }]));
        let mut report = ExportReport::default();
        let value = export(Target::Mihomo, &nodes, &mut report).unwrap();
        let proxy = &value["proxies"][0];
        assert_eq!(proxy["obfs"], "gecko");
        assert_eq!(proxy["obfs-password"], "g");
        assert_eq!(proxy["obfs-min-packet-size"], 512);
        assert_eq!(proxy["obfs-max-packet-size"], 1200);
    }

    #[test]
    fn hysteria2_obfs_uses_nested_object_for_anywhere() {
        let (nodes, _) = nodes_for(json!([{
            "type": "hysteria2", "tag": "hy2", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "password": "pw"}],
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"},
            "obfs": {"type": "salamander", "password": "obfs-pw"}
        }]));
        let mut report = ExportReport::default();
        let value = export(Target::Anywhere, &nodes, &mut report).unwrap();
        let proxy = &value["proxies"][0];
        assert_eq!(proxy["obfs"]["type"], "salamander");
        assert_eq!(proxy["obfs"]["password"], "obfs-pw");
    }

    #[test]
    fn tuic_congestion_control_is_exported_with_each_clients_spelling() {
        let (nodes, _) = nodes_for(json!([{
            "type": "tuic", "tag": "tuic", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
                       "password": "pw"}],
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"},
            "congestion_control": "bbr"
        }]));
        let mut report = ExportReport::default();
        let sing = export(Target::SingBox, &nodes, &mut report).unwrap();
        assert_eq!(sing["outbounds"][0]["congestion_control"], "bbr");
        let mut report = ExportReport::default();
        let mihomo = export(Target::Mihomo, &nodes, &mut report).unwrap();
        assert_eq!(mihomo["proxies"][0]["congestion-controller"], "bbr");
    }

    #[test]
    fn multiple_users_are_reported_not_silently_dropped() {
        let (nodes, report) = nodes_for(json!([{
            "type": "trojan", "tag": "tr", "listen": "0.0.0.0:443",
            "users": [
                {"name": "a", "password": "pw1"},
                {"name": "b", "password": "pw2"},
                {"name": "c", "password": "pw3"}
            ],
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
        }]));
        assert_eq!(nodes.len(), 1, "只导出一个节点");
        assert!(
            report
                .notes
                .iter()
                .any(|note| note.contains("3 个用户") && note.contains("只导出第一个")),
            "{:?}",
            report.notes
        );
    }

    #[test]
    fn single_user_does_not_emit_a_multi_user_note() {
        let (_, report) = nodes_for(json!([{
            "type": "trojan", "tag": "tr", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "password": "pw"}],
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
        }]));
        assert!(report.notes.is_empty(), "{:?}", report.notes);
    }
}

#[cfg(test)]
mod remaining_fields_tests {
    use super::*;
    use dubhe_config::Config;

    fn one(json_inbound: Value) -> Node {
        let config = Config::from_json(
            &json!({
                "version": 2,
                "inbounds": [json_inbound],
                "outbounds": [{"tag": "direct", "type": "direct"}],
                "route": {"default": "direct"}
            })
            .to_string(),
        )
        .expect("配置应合法");
        let mut report = ExportReport::default();
        nodes(&config, "example.com", &mut report)
            .into_iter()
            .next()
            .expect("应有节点")
    }

    fn get(target: Target, node: &Node) -> Value {
        let mut report = ExportReport::default();
        export(target, std::slice::from_ref(node), &mut report).unwrap()
    }

    #[test]
    fn hysteria2_bandwidth_is_exported_per_client_syntax() {
        let node = one(json!({
            "type": "hysteria2", "tag": "hy2", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "password": "pw"}],
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"},
            "up_mbps": 50, "down_mbps": 200
        }));
        let sing = get(Target::SingBox, &node);
        assert_eq!(sing["outbounds"][0]["up_mbps"], 50);
        assert_eq!(sing["outbounds"][0]["down_mbps"], 200);

        let mihomo = get(Target::Mihomo, &node);
        assert_eq!(mihomo["proxies"][0]["up"], "50 Mbps");
        assert_eq!(mihomo["proxies"][0]["down"], "200 Mbps");

        let anywhere = get(Target::Anywhere, &node);
        assert_eq!(anywhere["proxies"][0]["upMbps"], 50);
        assert_eq!(anywhere["proxies"][0]["downMbps"], 200);
    }

    #[test]
    fn snell_userkey_mode_and_obfs_are_exported() {
        let node = one(json!({
            "type": "snell", "tag": "snell", "listen": "0.0.0.0:6160",
            "psk": "snell-psk-v6-long-enough-key-01", "version": 6,
            "mode": "unshaped",
            "users": [{"name": "a", "userkey": "client-id-1"}]
        }));
        let mihomo = get(Target::Mihomo, &node);
        let proxy = &mihomo["proxies"][0];
        assert_eq!(proxy["psk"], "snell-psk-v6-long-enough-key-01");
        assert_eq!(proxy["version"], 6);
        assert_eq!(proxy["mode"], "unshaped");
        assert_eq!(proxy["userkey"], "client-id-1");
    }

    #[test]
    fn snell_v4_obfs_mode_becomes_obfs_opts() {
        let node = one(json!({
            "type": "snell", "tag": "snell", "listen": "0.0.0.0:6160",
            "psk": "psk", "version": 4, "obfs_mode": "http"
        }));
        let mihomo = get(Target::Mihomo, &node);
        assert_eq!(mihomo["proxies"][0]["obfs-opts"]["mode"], "http");
    }
}

#[cfg(test)]
mod version_limit_tests {
    use super::*;
    use dubhe_config::Config;

    #[test]
    fn mihomo_exports_snell_v6_and_rejects_v5_userkey() {
        // Mihomo v1.19.35 正式支持 Snell v6（含 mode 与 userkey），但 v4/v5 不支持 userkey。
        let config = Config::from_json(
            &json!({
                "version": 2,
                "inbounds": [{
                    "type": "snell", "tag": "snell", "listen": "0.0.0.0:6160",
                    "psk": "snell-psk-v6-long-enough", "version": 6,
                    "mode": "default",
                    "users": [{"name": "a", "userkey": "alice-key"}]
                }],
                "outbounds": [{"tag": "direct", "type": "direct"}],
                "route": {"default": "direct"}
            })
            .to_string(),
        )
        .unwrap();
        let mut report = ExportReport::default();
        let v6_nodes = nodes(&config, "example.com", &mut report);
        let mut report = ExportReport::default();
        let parsed = export(Target::Mihomo, &v6_nodes, &mut report).unwrap();
        assert_eq!(parsed["proxies"][0]["type"], "snell");
        assert_eq!(parsed["proxies"][0]["version"], 6);
        assert_eq!(parsed["proxies"][0]["mode"], "default");
        assert_eq!(parsed["proxies"][0]["userkey"], "alice-key");

        let v5_with_user = Config::from_json(
            &json!({
                "version": 2,
                "inbounds": [{
                    "type": "snell", "tag": "snell-v5", "listen": "0.0.0.0:6161",
                    "psk": "snell-psk-v5", "version": 5,
                    "users": [{"name": "a", "userkey": "alice-key"}]
                }],
                "outbounds": [{"tag": "direct", "type": "direct"}],
                "route": {"default": "direct"}
            })
            .to_string(),
        )
        .unwrap();
        let mut report = ExportReport::default();
        let v5_nodes = nodes(&v5_with_user, "example.com", &mut report);
        let mut report = ExportReport::default();
        let error = export(Target::Mihomo, &v5_nodes, &mut report)
            .unwrap_err()
            .to_string();
        assert!(error.contains("没有可用节点"), "{error}");
        assert!(
            report.notes.iter().any(|note| note.contains("userkey")),
            "{:?}",
            report.notes
        );
    }
}

#[cfg(test)]
mod coverage_gap_tests {
    use super::*;
    use dubhe_config::Config;

    fn one(json_inbound: Value) -> Node {
        let config = Config::from_json(
            &json!({
                "version": 2,
                "inbounds": [json_inbound],
                "outbounds": [{"tag": "direct", "type": "direct"}],
                "route": {"default": "direct"}
            })
            .to_string(),
        )
        .expect("配置应合法");
        let mut report = ExportReport::default();
        nodes(&config, "example.com", &mut report)
            .into_iter()
            .next()
            .expect("应有节点")
    }

    fn get(target: Target, node: &Node) -> (Value, ExportReport) {
        let mut report = ExportReport::default();
        let value = export(target, std::slice::from_ref(node), &mut report).unwrap();
        (value, report)
    }

    /// 该目标把所有节点都跳过时，`export` 必须拒绝生成纯直连配置。
    fn rejected(target: Target, node: &Node) -> ExportReport {
        let mut report = ExportReport::default();
        let error = export(target, std::slice::from_ref(node), &mut report).unwrap_err();
        assert!(
            error.to_string().contains("没有可用节点"),
            "{target:?} 应拒绝导出：{error}"
        );
        report
    }

    #[test]
    fn naive_exports_to_sing_box_only() {
        let node = one(json!({
            "type": "naive", "tag": "naive", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "password": "pw"}],
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
        }));
        let (sing, _) = get(Target::SingBox, &node);
        assert_eq!(sing["outbounds"][0]["type"], "naive");
        assert_eq!(sing["outbounds"][0]["password"], "pw");
        // 服务端按 `用户名:密码` 校验；空用户名会被自己的 407 拒绝。
        assert_eq!(sing["outbounds"][0]["username"], "a");
        // Mihomo v1.19.33 没有 naive 代理类型，必须报告并拒绝生成。
        let report = rejected(Target::Mihomo, &node);
        assert!(report.notes.iter().any(|note| note.contains("Naive")));
    }

    #[test]
    fn v2ray_http_transport_maps_to_each_client() {
        let node = one(json!({
            "type": "vless", "tag": "vh", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
            "transport": {"type": "http", "path": "/h", "host": ["cdn.example.com"]},
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
        }));
        // Xray v26 已移除 HTTP transport（文档仍列，实机拒绝）。
        let report = rejected(Target::Xray, &node);
        assert!(
            report
                .notes
                .iter()
                .any(|note| note.contains("HTTP transport"))
        );

        let (sing, _) = get(Target::SingBox, &node);
        assert_eq!(sing["outbounds"][0]["transport"]["type"], "http");

        let (mihomo, _) = get(Target::Mihomo, &node);
        assert_eq!(mihomo["proxies"][0]["network"], "http");
        assert_eq!(mihomo["proxies"][0]["http-opts"]["path"][0], "/h");
    }

    #[test]
    fn quic_transport_is_reported_for_xray_and_mihomo() {
        let node = one(json!({
            "type": "vless", "tag": "vq", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
            "transport": {"type": "quic"},
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
        }));
        // sing-box 有这个形状。
        let (sing, _) = get(Target::SingBox, &node);
        assert_eq!(sing["outbounds"][0]["transport"]["type"], "quic");

        // Xray v26 已移除旧 QUIC；Mihomo 也没有。两者都必须拒绝生成。
        for target in [Target::Xray, Target::Mihomo] {
            let report = rejected(target, &node);
            assert!(
                report.notes.iter().any(|note| note.contains("QUIC")),
                "{target:?} 应报告：{:?}",
                report.notes
            );
        }
    }

    #[test]
    fn snell_v5_exports_as_wire_v4_to_sing_box() {
        let node = one(json!({
            "type": "snell", "tag": "sn", "listen": "0.0.0.0:6160",
            "psk": "snell-psk-v5", "version": 5,
            "users": [{"name": "a", "userkey": "userkey-1"}]
        }));
        let (sing, _) = get(Target::SingBox, &node);
        // sing-box 没有 v5 客户端；官方文档称 v5 线格式与 v4 相同。
        assert_eq!(sing["outbounds"][0]["type"], "snell");
        assert_eq!(sing["outbounds"][0]["version"], 4);
        assert_eq!(sing["outbounds"][0]["userkey"], "userkey-1");
    }

    #[test]
    fn hysteria2_exports_to_xray_with_finalmask_obfs() {
        let node = one(json!({
            "type": "hysteria2", "tag": "hy", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "password": "pw"}],
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"},
            "up_mbps": 50, "down_mbps": 200,
            "obfs": {"type": "salamander", "password": "obfs-pw"}
        }));
        let (xray, _) = get(Target::Xray, &node);
        let outbound = &xray["outbounds"][0];
        assert_eq!(outbound["protocol"], "hysteria");
        assert_eq!(outbound["streamSettings"]["network"], "hysteria");
        assert_eq!(outbound["streamSettings"]["hysteriaSettings"]["auth"], "pw");
        assert_eq!(
            outbound["streamSettings"]["hysteriaSettings"]["up_mbps"],
            50
        );
        assert_eq!(
            outbound["streamSettings"]["finalmask"]["udp"][0]["type"],
            "salamander"
        );
        assert_eq!(
            outbound["streamSettings"]["finalmask"]["udp"][0]["settings"]["password"],
            "obfs-pw"
        );
    }

    #[test]
    fn mihomo_rejects_a_config_with_no_usable_proxies() {
        // 唯一的入口是 Mihomo 不支持的协议：不能退化成 `MATCH,DIRECT`
        // 的纯直连配置，必须拒绝。
        let node = one(json!({
            "type": "naive", "tag": "naive", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "password": "pw"}],
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
        }));
        let report = rejected(Target::Mihomo, &node);
        assert!(report.notes.iter().any(|note| note.contains("Naive")));
    }
}

#[cfg(test)]
mod exhaustive_audit_tests {
    use super::*;
    use dubhe_config::Config;

    fn build(inbounds: Value) -> Config {
        Config::from_json(
            &json!({
                "version": 2,
                "inbounds": inbounds,
                "outbounds": [{"tag": "direct", "type": "direct"}],
                "route": {"default": "direct"}
            })
            .to_string(),
        )
        .expect("配置应合法")
    }

    #[test]
    fn vmess_reality_and_trojan_stream_variants_are_exported() {
        // 这四个变体在 2026-11 的字段核对里被 grep 漏掉过，之前是静默丢弃。
        let config = build(json!([
            {"type": "vmess", "tag": "vm-reality", "listen": "0.0.0.0:443",
             "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
             "security": {"type": "reality", "target": {"host": "www.example.com", "port": 443},
                         "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                         "server_names": ["www.example.com"], "short_ids": ["ab"]}},
            // 每个入口独占一个端口：同 (地址, 端口, TCP) 会被 check 拒绝。
            {"type": "trojan", "tag": "tr-grpc", "listen": "0.0.0.0:8443",
             "users": [{"name": "a", "password": "pw"}], "transport": {"type": "grpc", "path": "/TunService/Tun"},
             "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}},
            {"type": "trojan", "tag": "tr-hu", "listen": "0.0.0.0:8444",
             "users": [{"name": "a", "password": "pw"}], "transport": {"type": "httpupgrade", "path": "/u"},
             "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}},
            {"type": "trojan", "tag": "tr-xhttp", "listen": "0.0.0.0:8445",
             "users": [{"name": "a", "password": "pw"}], "transport": {"type": "xhttp", "path": "/x"},
             "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}}
        ]));
        let mut report = ExportReport::default();
        let nodes = nodes(&config, "example.com", &mut report);
        let tags: Vec<&str> = nodes.iter().map(|node| node.tag.as_str()).collect();
        assert_eq!(tags, ["vm-reality", "tr-grpc", "tr-hu", "tr-xhttp"]);

        let xray = export(Target::Xray, &nodes, &mut report).unwrap();
        let outbounds = xray["outbounds"].as_array().unwrap();
        assert!(outbounds.iter().any(|outbound| {
            outbound["tag"] == "vm-reality" && outbound["streamSettings"]["security"] == "reality"
        }));
        for tag in ["tr-grpc", "tr-hu", "tr-xhttp"] {
            assert!(
                outbounds.iter().any(|outbound| outbound["tag"] == tag),
                "{tag} 未导出：{xray}"
            );
        }
    }

    #[test]
    fn entries_without_a_client_protocol_are_reported_by_name() {
        let config = build(json!([
            {"type": "socks5", "tag": "local-socks", "listen": "127.0.0.1:1080"},
            {"type": "dokodemo-door", "tag": "tproxy", "listen": "127.0.0.1:1081",
             "address": "1.1.1.1", "port": 53},
            {"type": "wireguard", "tag": "wg", "listen": "0.0.0.0:51820",
             "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
             "address": ["10.88.0.1/24"],
             "peers": [{"public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                        "allowed_ips": ["10.88.0.2/32"]}]},
            {"type": "shadowtls", "tag": "stls", "listen": "0.0.0.0:8443",
             "users": [{"name": "u", "password": "stls-password-1"}],
             "handshake": {"server": "www.apple.com", "server_port": 443},
             "detour": "inner"},
            {"type": "socks5", "tag": "inner", "listen": "127.0.0.1:1082"}
        ]));
        let mut report = ExportReport::default();
        assert!(nodes(&config, "example.com", &mut report).is_empty());
        for tag in ["local-socks", "tproxy", "wg", "stls", "inner"] {
            assert!(
                report.notes.iter().any(|note| note.contains(tag)),
                "{tag} 没有报告原因：{:?}",
                report.notes
            );
        }
    }
}

#[cfg(test)]
mod unrepresentable_field_tests {
    use super::*;
    use dubhe_config::Config;

    fn build(inbounds: Value) -> Config {
        Config::from_json(
            &json!({
                "version": 2,
                "inbounds": inbounds,
                "outbounds": [{"tag": "direct", "type": "direct"}],
                "route": {"default": "direct"}
            })
            .to_string(),
        )
        .expect("配置应合法")
    }

    #[test]
    fn vless_encryption_is_derived_into_all_targets() {
        let config = build(json!([
            {"type": "vless", "tag": "enc", "listen": "0.0.0.0:443",
             "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
             "decryption": "mlkem768x25519plus.native.600s.AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
             "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}},
            // 显式 none 是明文，必须照常导出。端口与上面区分，避免 check 拒绝。
            {"type": "vless", "tag": "plain", "listen": "0.0.0.0:8443",
             "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
             "decryption": "none",
             "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}}
        ]));
        let mut report = ExportReport::default();
        let nodes = nodes(&config, "example.com", &mut report);
        let tags: Vec<&str> = nodes.iter().map(|node| node.tag.as_str()).collect();
        // 两个节点都必须导出：服务端 decryption 可以推导出客户端 encryption。
        assert_eq!(tags, ["enc", "plain"], "{:?}", report.notes);

        let enc = nodes.iter().find(|node| node.tag == "enc").unwrap();
        let encryption = enc
            .vless_encryption
            .as_deref()
            .expect("必须推导出 encryption");
        // time 语义不同：服务端 600s（有票据）→ 客户端 0rtt。
        assert!(
            encryption.starts_with("mlkem768x25519plus.native.0rtt."),
            "{encryption}"
        );
        // 推导出的公钥不能与私钥相同（那不是公钥）。
        assert!(!encryption.contains("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"));

        // 明文节点的 encryption 必须保持 None（导出时写 "none"）。
        let plain = nodes.iter().find(|node| node.tag == "plain").unwrap();
        assert!(plain.vless_encryption.is_none());

        // 三个能表达该字段的目标都要写进去。
        let xray = export(
            Target::Xray,
            std::slice::from_ref(enc),
            &mut ExportReport::default(),
        )
        .unwrap();
        // 节点在 outbounds[0]（作为默认出站），direct 在最后。
        assert_eq!(xray["outbounds"][0]["settings"]["encryption"], encryption);
        let sing = export(
            Target::SingBox,
            std::slice::from_ref(enc),
            &mut ExportReport::default(),
        )
        .unwrap();
        assert_eq!(sing["outbounds"][0]["encryption"], encryption);
        let mihomo = export(
            Target::Mihomo,
            std::slice::from_ref(enc),
            &mut ExportReport::default(),
        )
        .unwrap();
        assert_eq!(mihomo["proxies"][0]["encryption"], encryption);
        let anywhere = export(
            Target::Anywhere,
            std::slice::from_ref(enc),
            &mut ExportReport::default(),
        )
        .unwrap();
        assert_eq!(anywhere["proxies"][0]["encryption"], encryption);
    }

    #[test]
    fn tuic_alpn_is_exported_because_clients_must_match_it() {
        let config = build(json!([
            {"type": "tuic", "tag": "tuic", "listen": "0.0.0.0:443",
             "users": [{"name": "a",
                        "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
                        "password": "pw"}],
             "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"},
             "alpn": ["custom", "h3"]}
        ]));
        let mut report = ExportReport::default();
        let nodes = nodes(&config, "example.com", &mut report);

        let sing = export(Target::SingBox, &nodes, &mut report).unwrap();
        assert_eq!(sing["outbounds"][0]["tls"]["alpn"], json!(["custom", "h3"]));

        let mihomo = export(Target::Mihomo, &nodes, &mut report).unwrap();
        assert_eq!(mihomo["proxies"][0]["alpn"], json!(["custom", "h3"]));
    }
}

#[cfg(test)]
mod shadowsocks_multiuser_tests {
    use super::*;
    use dubhe_config::Config;

    #[test]
    fn multiuser_shadowsocks_says_the_exported_key_is_the_identity_key() {
        let config = Config::from_json(
            &json!({
                "version": 2,
                "inbounds": [{
                    "type": "shadowsocks", "tag": "ss", "listen": "0.0.0.0:8388",
                    "method": "2022-blake3-aes-128-gcm",
                    "password": "EREREREREREREREREREREQ==",
                    "users": [{"name": "u", "password": "IiIiIiIiIiIiIiIiIiIiIg=="}]
                }],
                "outbounds": [{"tag": "direct", "type": "direct"}],
                "route": {"default": "direct"}
            })
            .to_string(),
        )
        .expect("配置应合法");
        let mut report = ExportReport::default();
        let nodes = nodes(&config, "example.com", &mut report);
        assert_eq!(nodes.len(), 1);
        // 客户端必须拿到 `身份密钥:用户密钥`：只给身份密钥能通过身份校验，
        // 却解不开任何用户（实测 sing-box 业务 EOF）。
        let Credential::Shadowsocks { password, .. } = &nodes[0].credential else {
            panic!("应为 Shadowsocks 凭据");
        };
        assert_eq!(
            password, "EREREREREREREREREREREQ==:IiIiIiIiIiIiIiIiIiIiIg==",
            "{password}"
        );
        assert!(
            report.notes.iter().any(|note| note.contains("用户 u")),
            "应说明选了哪个用户：{:?}",
            report.notes
        );

        let sing = export(
            Target::SingBox,
            std::slice::from_ref(&nodes[0]),
            &mut report,
        )
        .unwrap();
        assert_eq!(
            sing["outbounds"][0]["password"],
            "EREREREREREREREREREREQ==:IiIiIiIiIiIiIiIiIiIiIg=="
        );
    }
}

#[cfg(test)]
mod default_route_tests {
    use super::*;

    fn one(value: serde_json::Value) -> Node {
        let config = dubhe_config::Config::from_json(
            &serde_json::json!({
                "version": 2,
                "inbounds": [value],
                "outbounds": [{"type": "direct", "tag": "direct"}],
                "route": {"default": "direct"}
            })
            .to_string(),
        )
        .unwrap();
        nodes(&config, "example.com", &mut ExportReport::default())
            .into_iter()
            .next()
            .expect("应生成一个节点")
    }

    /// 导出的客户端配置必须**默认走节点**。
    ///
    /// 此前的实现把 `freedom`/`direct` 放在首位（Xray 用第一个出站当默认），
    /// sing-box 则写死 `route.final = "direct"`。实测结果是：节点离线时，
    /// 用导出的配置仍能访问目标——因为客户端在直连，用户看不出区别。
    #[test]
    fn xray_defaults_to_the_node_not_direct() {
        let node = one(serde_json::json!({
            "type": "vless", "tag": "n", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
        }));
        let value = export(
            Target::Xray,
            std::slice::from_ref(&node),
            &mut ExportReport::default(),
        )
        .unwrap();
        let outbounds = value["outbounds"].as_array().unwrap();
        // Xray 的默认出站是第一个。
        assert_eq!(outbounds[0]["tag"], "n", "首个出站必须是节点");
        assert!(
            outbounds.iter().any(|item| item["protocol"] == "freedom"),
            "仍需保留 freedom 供显式规则使用"
        );
    }

    #[test]
    fn sing_box_final_targets_the_node_not_direct() {
        let node = one(serde_json::json!({
            "type": "vless", "tag": "n", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
        }));
        let value = export(
            Target::SingBox,
            std::slice::from_ref(&node),
            &mut ExportReport::default(),
        )
        .unwrap();
        assert_eq!(value["route"]["final"], "n", "route.final 必须指向节点");
    }

    /// 没有可用节点时必须显式提示：生成的客户端会直连。
    /// 没有可用节点时必须**拒绝导出**，而不是生成一份能直连的配置。
    #[test]
    fn no_nodes_is_rejected_instead_of_producing_a_direct_client() {
        let mut report = ExportReport::default();
        let error = export(Target::Xray, &[], &mut report)
            .unwrap_err()
            .to_string();
        assert!(error.contains("没有可用节点"), "{error}");
    }

    #[test]
    fn xhttp_h3_and_custom_placements_export_or_report_explicitly() {
        let h3_node = one(serde_json::json!({
            "type": "vless", "tag": "xhttp-h3", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
            "transport": {
                "type": "xhttp", "path": "/h3", "h3": true,
                "headers": {"X-Test": "1"},
                "x_padding_obfs_mode": true,
                "sc_stream_up_server_secs": "10-20",
                "session_id_placement": "header",
                "session_id_key": "X-Session"
            },
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
        }));
        let mut report = ExportReport::default();
        let xray = export(Target::Xray, std::slice::from_ref(&h3_node), &mut report).unwrap();
        let out = &xray["outbounds"][0];
        assert_eq!(out["streamSettings"]["tlsSettings"]["alpn"], json!(["h3"]));
        assert_eq!(
            out["streamSettings"]["xhttpSettings"]["extra"]["headers"]["X-Test"],
            "1"
        );
        assert_eq!(
            out["streamSettings"]["xhttpSettings"]["extra"]["xPaddingObfsMode"],
            true
        );
        assert_eq!(
            out["streamSettings"]["xhttpSettings"]["extra"]["scStreamUpServerSecs"],
            "10-20"
        );
        assert_eq!(
            out["streamSettings"]["xhttpSettings"]["extra"]["sessionIDPlacement"],
            "header"
        );
        assert_eq!(
            out["streamSettings"]["xhttpSettings"]["extra"]["sessionIDKey"],
            "X-Session"
        );

        // Mihomo 和 Anywhere 不支持 XHTTP/3，必须进入报告而不是生成静默失效配置。
        let mut mihomo_report = ExportReport::default();
        assert!(
            export(
                Target::Mihomo,
                std::slice::from_ref(&h3_node),
                &mut mihomo_report
            )
            .is_err()
        );
        assert!(mihomo_report.notes.iter().any(|n| n.contains("XHTTP/3")));

        let mut any_report = ExportReport::default();
        assert!(
            export(
                Target::Anywhere,
                std::slice::from_ref(&h3_node),
                &mut any_report
            )
            .is_err()
        );
        assert!(any_report.notes.iter().any(|n| n.contains("XHTTP/3")));
    }

    #[test]
    fn vmess_export_preserves_packet_encoding_for_singbox_and_mihomo() {
        let node = one(serde_json::json!({
            "type": "vmess", "tag": "vm-pa", "listen": "0.0.0.0:443",
            "users": [{"name": "a", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
            "xudp": false,
            "packetaddr": true,
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
        }));
        let sb = export(
            Target::SingBox,
            std::slice::from_ref(&node),
            &mut ExportReport::default(),
        )
        .unwrap();
        assert_eq!(sb["outbounds"][0]["packet_encoding"], "packetaddr");

        let mh = export(
            Target::Mihomo,
            std::slice::from_ref(&node),
            &mut ExportReport::default(),
        )
        .unwrap();
        assert_eq!(mh["proxies"][0]["packet-encoding"], "packetaddr");
    }

    #[test]
    fn trusttunnel_export_mihomo_and_skips_others() {
        let node = one(serde_json::json!({
            "type": "trusttunnel", "tag": "tt-h3", "listen": "0.0.0.0:443",
            "users": [{"name": "alice", "password": "secret"}],
            "h3": true,
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
        }));
        let mh = export(
            Target::Mihomo,
            std::slice::from_ref(&node),
            &mut ExportReport::default(),
        )
        .unwrap();
        let proxy = &mh["proxies"][0];
        assert_eq!(proxy["type"], "trusttunnel");
        assert_eq!(proxy["username"], "alice");
        assert_eq!(proxy["password"], "secret");
        assert_eq!(proxy["udp"], true);
        assert_eq!(proxy["health-check"], true);
        assert_eq!(proxy["quic"], true);
        assert_eq!(proxy["alpn"], serde_json::json!(["h3"]));

        let mut sb_report = ExportReport::default();
        assert!(export(Target::SingBox, std::slice::from_ref(&node), &mut sb_report).is_err());
        assert!(sb_report.notes.iter().any(|n| n.contains("TrustTunnel")));

        let mut any_report = ExportReport::default();
        assert!(
            export(
                Target::Anywhere,
                std::slice::from_ref(&node),
                &mut any_report
            )
            .is_err()
        );
        assert!(any_report.notes.iter().any(|n| n.contains("TrustTunnel")));
    }

    #[test]
    fn sudoku_export_mihomo_and_skips_others() {
        let node = one(serde_json::json!({
            "type": "sudoku", "tag": "sdk-ws", "listen": "0.0.0.0:443",
            "key": "efd0a1bc7ddd6cebfc50a536c66fa6df73eeaef958bb0fd64be2ad803f1055f6",
            "aead_method": "aes-128-gcm",
            "padding_min": 5,
            "padding_max": 20,
            "table_type": "prefer_entropy",
            "custom_table": "xpxvvpvv",
            "enable_pure_downlink": false,
            "httpmask": {
                "disable": false,
                "mode": "ws",
                "path_root": "cdn3",
                "tls": true,
                "host": "example.com"
            },
            "security": {"type": "tls", "certificate": "/tmp/c.pem", "private_key": "/tmp/k.pem"}
        }));
        let mh = export(
            Target::Mihomo,
            std::slice::from_ref(&node),
            &mut ExportReport::default(),
        )
        .unwrap();
        let proxy = &mh["proxies"][0];
        assert_eq!(proxy["type"], "sudoku");
        assert_eq!(proxy["aead-method"], "aes-128-gcm");
        assert_eq!(proxy["padding-min"], 5);
        assert_eq!(proxy["padding-max"], 20);
        assert_eq!(proxy["table-type"], "prefer_entropy");
        assert_eq!(proxy["custom-table"], "xpxvvpvv");
        assert_eq!(proxy["enable-pure-downlink"], false);
        assert_eq!(proxy["httpmask"]["mode"], "ws");
        assert_eq!(proxy["httpmask"]["path-root"], "cdn3");
        assert_eq!(proxy["httpmask"]["tls"], true);
        assert_eq!(proxy["httpmask"]["host"], "example.com");

        for target in [Target::SingBox, Target::Xray, Target::Anywhere] {
            let mut rep = ExportReport::default();
            assert!(export(target, std::slice::from_ref(&node), &mut rep).is_err());
            assert!(rep.notes.iter().any(|n| n.contains("Sudoku")));
        }
    }

    #[test]
    fn trusttunnel_deeplink_tlv_roundtrip() {
        let link = encode_trusttunnel_deeplink(&TrustTunnelDeepLink {
            hostname: "vpn.example.com",
            addresses: &["1.2.3.4:443", "5.6.7.8:443"],
            username: "premium",
            password: "s3cretPass",
            custom_sni: Some("example.org"),
            has_ipv6: true,
            skip_verification: false,
            certificate_der: Some(&[0x30, 0x82, 0x01, 0x02]),
            http3: true,
            anti_dpi: true,
            name: Some("Tokyo"),
            dns_upstreams: &["1.1.1.1"],
        });
        let encoded = link.strip_prefix("tt://?").expect("tt://? prefix");
        let raw =
            base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, encoded)
                .expect("base64url decode");
        // 解码 TLV 并核对关键字段
        fn read_varint(buf: &[u8], pos: &mut usize) -> u64 {
            let first = buf[*pos];
            let len = 1usize << (first >> 6);
            let mut val = u64::from(first & 0x3f);
            for b in &buf[*pos + 1..*pos + len] {
                val = (val << 8) | u64::from(*b);
            }
            *pos += len;
            val
        }
        let mut pos = 0;
        let mut tags = Vec::new();
        let mut addrs = Vec::new();
        while pos < raw.len() {
            let tag = read_varint(&raw, &mut pos);
            let len = read_varint(&raw, &mut pos) as usize;
            let val = &raw[pos..pos + len];
            pos += len;
            tags.push(tag);
            match tag {
                0x00 => assert_eq!(val, &[1]),
                0x01 => assert_eq!(val, b"vpn.example.com"),
                0x02 => addrs.push(std::str::from_utf8(val).unwrap().to_owned()),
                0x03 => assert_eq!(val, b"example.org"),
                0x05 => assert_eq!(val, b"premium"),
                0x06 => assert_eq!(val, b"s3cretPass"),
                0x08 => assert_eq!(val, &[0x30, 0x82, 0x01, 0x02]),
                0x09 => assert_eq!(val, &[0x02]),
                0x0A => assert_eq!(val, &[0x01]),
                0x0C => assert_eq!(val, b"Tokyo"),
                0x0D => assert_eq!(val, b"\x071.1.1.1"),
                other => panic!("unexpected tag {other}"),
            }
        }
        assert_eq!(addrs, vec!["1.2.3.4:443", "5.6.7.8:443"]);
        assert!(!tags.contains(&0x04)); // default true omitted
        assert!(!tags.contains(&0x07)); // default false omitted
    }
}
