#[allow(unused_imports)]
use super::*;

#[cfg(test)]
mod invert_ip_tests {
    use super::*;

    fn router(rules: serde_json::Value) -> Router {
        let value = serde_json::json!({
            "version": 2,
            "inbounds": [{"type": "socks5", "tag": "s", "listen": "127.0.0.1:0"}],
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "reject", "tag": "reject"},
                {"type": "direct", "tag": "proxy"}
            ],
            "route": {"default": "direct", "rules": rules}
        });
        let config = crate::config::Config::from_json(&value.to_string()).unwrap();
        Router::new(&config).unwrap()
    }

    fn domain(name: &str) -> Target {
        Target {
            host: Host::Domain(name.to_owned()),
            port: 443,
        }
    }

    /// 反向 IP 规则在域名未解析时不得命中；解析到集合内则仍不命中，
    /// 解析到集合外才命中。
    #[test]
    fn inverted_ip_rule_waits_for_address() {
        let router = router(serde_json::json!([
            {"ip_cidrs": ["10.0.0.0/8"], "invert": true, "outbound": "reject"}
        ]));
        let target = domain("a.test");
        // 首轮（未解析）：跳过，回落默认。
        assert_eq!(
            router.select_outbound("s", Network::Tcp, &target).kind,
            OutboundKind::Direct
        );
        // 解析到集合内 → 反向规则不命中。
        let inside = ["10.1.2.3".parse::<IpAddr>().unwrap()];
        assert_eq!(
            router
                .select_with("s", Network::Tcp, &target, Some(&inside))
                .kind,
            OutboundKind::Direct
        );
        // 解析到集合外 → 命中。
        let outside = ["192.0.2.1".parse::<IpAddr>().unwrap()];
        assert_eq!(
            router
                .select_with("s", Network::Tcp, &target, Some(&outside))
                .kind,
            OutboundKind::Reject
        );
    }

    /// 反向 IP 规则不能遮蔽后面的明确域名规则。
    #[test]
    fn deferred_ip_does_not_shadow_domain_rule() {
        let router = router(serde_json::json!([
            {"ip_cidrs": ["10.0.0.0/8"], "invert": true, "outbound": "reject"},
            {"domains": ["a.test"], "outbound": "reject"}
        ]));
        let target = domain("a.test");
        assert_eq!(
            router.select_outbound("s", Network::Tcp, &target).kind,
            OutboundKind::Reject
        );
        // 第二条是明确域名规则命中；`matched` 为真意味着不会再解析。
        assert!(router.select_outbound("s", Network::Tcp, &target).matched);
    }

    /// 端口已不符时取反已确定为真，不需要解析。
    #[test]
    fn inverted_base_miss_is_decisive() {
        let router = router(serde_json::json!([
            {"ports": [{"start": 443, "end": 443}], "ip_cidrs": ["10.0.0.0/8"],
             "invert": true, "outbound": "reject"}
        ]));
        let target = Target {
            host: Host::Domain("a.test".into()),
            port: 80,
        };
        // base（端口）不成立 → 取反后直接命中，无需地址。
        assert_eq!(
            router.select_outbound("s", Network::Tcp, &target).kind,
            OutboundKind::Reject
        );
        assert!(!router.has_ip_candidates("s", Network::Tcp, &target, target.port));
    }

    /// 「尚不知道」不能当成「不属于集合」。
    #[test]
    fn unknown_is_not_non_member() {
        let router = router(serde_json::json!([
            {"ip_cidrs": ["10.0.0.0/8"], "invert": true, "outbound": "reject"}
        ]));
        let target = domain("a.test");
        // as-is：不解析，直接回落默认。
        assert_eq!(
            router.select_outbound("s", Network::Tcp, &target).kind,
            OutboundKind::Direct
        );
        // 空解析结果同样视为未知。
        assert_eq!(
            router
                .select_with("s", Network::Tcp, &target, Some(&[]))
                .kind,
            OutboundKind::Direct
        );
    }

    /// 允许列表：只有**满足 CIDR 的地址**才能用于拨号。
    ///
    /// 规则命中用 `any`，但拨号若尝试整组，允许列表
    /// （`ip_cidrs: ["geoip:cn"]` + direct）会把同一域名的其他地址也放出去。
    #[test]
    fn permitted_addresses_filter_out_unlisted_ips() {
        let router = router(serde_json::json!([
            {"ip_cidrs": ["192.0.2.0/24"], "outbound": "direct"}
        ]));
        let target = domain("mixed.test");
        let allowed = "192.0.2.7".parse::<IpAddr>().unwrap();
        let other = "198.51.100.9".parse::<IpAddr>().unwrap();
        // 一个命中一个不命中：规则命中（any），但只允许拨第一个。
        let mut selected = router.select_with("s", Network::Tcp, &target, Some(&[allowed, other]));
        assert_eq!(selected.kind, OutboundKind::Direct);
        assert_eq!(
            selected.permitted.as_deref(),
            Some(&[allowed][..]),
            "只有满足 ip_cidrs 的地址才应被允许拨号"
        );
        // 手动注入解析结果，验证 dial_addresses 的过滤。
        use std::net::SocketAddr;
        selected.resolved = Some(vec![
            SocketAddr::new(allowed, 443),
            SocketAddr::new(other, 443),
        ]);
        let dial = selected.dial_addresses().expect("应至少有一个可拨地址");
        assert_eq!(dial, vec![SocketAddr::new(allowed, 443)]);

        // 全部不满足时规则不命中（any 为 false），回落到默认出站，
        // `permitted` 为 None——默认出站没有 IP 条件，不筛选。
        let only_other = router.select_with("s", Network::Tcp, &target, Some(&[other]));
        assert!(!only_other.matched, "全部地址不满足时规则不应命中");
        assert!(only_other.permitted.is_none());
    }

    #[test]
    fn inverted_rule_keeps_whole_answer_selection_and_checks_each_peer() {
        let router = router(serde_json::json!([
            {"ip_cidrs": ["192.0.2.0/24"], "invert": true, "outbound": "reject"}
        ]));
        let target = domain("mixed.test");
        let listed = "192.0.2.7".parse::<IpAddr>().unwrap();
        let unlisted = "198.51.100.9".parse::<IpAddr>().unwrap();
        let selected = router.select_with("s", Network::Tcp, &target, Some(&[listed, unlisted]));
        assert!(!selected.matched, "整组包含匹配项，取反规则不能命中");
        assert_eq!(selected.kind, OutboundKind::Direct);
        assert_eq!(selected.permitted.as_deref(), Some(&[listed][..]));
    }

    #[test]
    fn mapped_addresses_honor_ipv4_and_explicit_mapped_prefixes() {
        for (condition, expected) in [
            (
                serde_json::json!({"ip_is_private": true}),
                OutboundKind::Reject,
            ),
            (
                serde_json::json!({"ip_cidrs": ["127.0.0.0/8"]}),
                OutboundKind::Reject,
            ),
            (
                serde_json::json!({"ip_cidrs": ["::ffff:127.0.0.0/104"]}),
                OutboundKind::Reject,
            ),
            (
                serde_json::json!({"ip_cidrs": ["::/0"]}),
                OutboundKind::Direct,
            ),
        ] {
            let mut rule = condition;
            rule["outbound"] = serde_json::json!("reject");
            let router = router(serde_json::json!([rule]));
            for addr in ["127.0.0.1:80", "[::ffff:127.0.0.1]:80"] {
                let target = Target::from(addr.parse::<std::net::SocketAddr>().unwrap());
                assert_eq!(
                    router.select("s", Network::Tcp, &target),
                    expected,
                    "{addr}"
                );
            }
        }
    }

    /// 同一候选地址必须同时满足私网与 CIDR，不能各自由不同地址满足。
    #[test]
    fn resolved_ip_conditions_require_same_address() {
        let mismatched = router(serde_json::json!([
            {"ip_is_private": true, "ip_cidrs": ["192.0.2.0/24"], "outbound": "reject"}
        ]));
        let target = domain("a.test");
        let private = "127.0.0.1".parse::<IpAddr>().unwrap();
        let in_cidr = "192.0.2.5".parse::<IpAddr>().unwrap();
        // 两个地址分别满足一个条件 → 不命中。
        assert_eq!(
            mismatched
                .select_with("s", Network::Tcp, &target, Some(&[private, in_cidr]))
                .kind,
            OutboundKind::Direct
        );
        // 单个地址同时满足 → 命中。
        assert_eq!(
            mismatched
                .select_with("s", Network::Tcp, &target, Some(&[private]))
                .kind,
            OutboundKind::Direct,
            "私网但不落在 CIDR 内"
        );
        let matched = router(serde_json::json!([
            {"ip_is_private": true, "ip_cidrs": ["127.0.0.0/8"], "outbound": "reject"}
        ]));
        let both = "127.0.0.1".parse::<IpAddr>().unwrap();
        assert_eq!(
            matched
                .select_with("s", Network::Tcp, &target, Some(&[both]))
                .kind,
            OutboundKind::Reject
        );
    }
}

#[cfg(all(test, feature = "geo"))]
mod geo_expand_tests {
    use super::*;

    /// 真实数据经过 Router 编译后，`google.com` 必须真的选中 reject 出站。
    ///
    /// 这条比「展开结果里有 Suffix」更强：它验证展开结果真的进了编译后的
    /// 规则，并参与了选择。
    #[test]
    fn real_geosite_router_selects_reject_for_google() {
        let dir =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".test-artifacts/geodata");
        if !dir.join("geosite.dat").is_file() {
            eprintln!("跳过：未下载真实数据集");
            return;
        }
        let value = serde_json::json!({
            "version": 2,
            "geo": {"geosite": dir.join("geosite.dat")},
            "inbounds": [{"type": "socks5", "tag": "s", "listen": "127.0.0.1:0"}],
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "reject", "tag": "reject"}
            ],
            "route": {
                "default": "direct",
                "rules": [{"domains": ["geosite:google"], "outbound": "reject"}]
            }
        });
        let config = crate::config::Config::from_json(&value.to_string()).unwrap();
        eprintln!("config.geo.is_some() = {}", config.geo.is_some());
        let router = Router::new(&config).unwrap();
        eprintln!("编译后规则数 = {}", router.rules.len());
        if let Some(rule) = router.rules.first() {
            eprintln!(
                "rule0: domains={} suffix={} keyword={} regex={} inbounds={:?} networks={:?}",
                rule.domain_group.exact.len(),
                rule.domain_suffix.len(),
                rule.domain_keyword.len(),
                rule.domain_regex.as_ref().map_or(0, regex::RegexSet::len),
                rule.inbounds,
                rule.networks
            );
            eprintln!(
                "rule0 含 google.com 后缀: {}",
                rule.domain_suffix.matches("google.com")
            );
            eprintln!("rule0 destination kind = {:?}", rule.destination);
        }
        let target = Target {
            host: Host::Domain("google.com".into()),
            port: 443,
        };
        let selected = router.select_outbound("s", Network::Tcp, &target);
        assert_eq!(
            selected.kind,
            OutboundKind::Reject,
            "google.com 应命中 geosite:google 规则"
        );
    }

    /// 空分类必须「永不匹配」，不能退化成「没有条件」。
    #[test]
    fn empty_geo_category_never_matches() {
        let dir = tempfile::tempdir().unwrap();
        // 手写一个含空分类的 GeoSiteList：只写 code，不写 domain。
        let mut site = Vec::new();
        site.extend_from_slice(&[0x0a, 0x05]); // field 1 (code), len 5
        site.extend_from_slice(b"empty");
        let mut list = Vec::new();
        list.extend_from_slice(&[0x0a, site.len() as u8]); // field 1 (entry)
        list.extend_from_slice(&site);
        let path = dir.path().join("geosite.dat");
        std::fs::write(&path, &list).unwrap();

        let value = serde_json::json!({
            "version": 2,
            "geo": {"geosite": path},
            "inbounds": [{"type": "socks5", "tag": "s", "listen": "127.0.0.1:0"}],
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "reject", "tag": "reject"}
            ],
            "route": {
                "default": "direct",
                "rules": [{"domains": ["geosite:empty"], "outbound": "reject"}]
            }
        });
        let config = crate::config::Config::from_json(&value.to_string()).unwrap();
        let router = Router::new(&config).unwrap();
        for host in [
            Host::Domain("anything.test".into()),
            Host::Ip("127.0.0.1".parse().unwrap()),
        ] {
            let target = Target { host, port: 443 };
            let selected = router.select_outbound("s", Network::Tcp, &target);
            assert_eq!(
                selected.kind,
                OutboundKind::Direct,
                "空分类不应匹配任何目标"
            );
        }
    }

    /// 真实数据展开后，规则里必须真的出现 `google.com` 的后缀项。
    #[test]
    fn real_geosite_expands_into_rule() {
        let dir =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".test-artifacts/geodata");
        if !dir.join("geosite.dat").is_file() {
            eprintln!("跳过：未下载真实数据集");
            return;
        }
        let geo = crate::config::GeoConfig {
            geosite: Some(dir.join("geosite.dat")),
            ..Default::default()
        };
        let data = crate::geo::load(&geo).unwrap();
        let rule: Rule = serde_json::from_value(serde_json::json!({
            "domains": ["geosite:google"],
            "outbound": "direct"
        }))
        .unwrap();
        let expanded = expand_geo(
            Some(&data),
            &rule,
            0,
            &mut crate::geo::ExpansionBudget::default(),
        )
        .unwrap();
        let suffix = expanded
            .domains
            .iter()
            .filter(
                |item| matches!(item, crate::geo::DomainMatcher::Suffix(v) if v == "google.com"),
            )
            .count();
        assert!(suffix > 0, "google.com 应作为后缀项出现在展开结果里");
        assert!(expanded.domain_used);
    }
}

#[cfg(test)]
mod core_tests {
    use super::*;
    #[cfg(feature = "wireguard")]
    use base64::Engine as _;
    use serde_json::{Value, json};

    fn config_with(rules: Value, default: &str) -> Config {
        Config::from_json(&json!({
            "version": 2,
            "inbounds": [
                {"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"},
                {"type": "socks5", "tag": "other", "listen": "[::1]:0"}
            ],
            "outbounds": [{"tag": "allow", "type": "direct"}, {"tag": "deny", "type": "reject"}],
            "route": {"default": default, "rules": rules}
        }).to_string()).unwrap()
    }

    fn domain(name: &str, port: u16) -> Target {
        Target {
            host: Host::Domain(name.to_owned()),
            port,
        }
    }

    fn ip(address: &str, port: u16) -> Target {
        Target {
            host: Host::Ip(address.parse().unwrap()),
            port,
        }
    }

    #[cfg(feature = "wireguard")]
    #[test]
    fn tunnel_outbounds_resolve_to_their_proxy_kind() {
        let key = base64::engine::general_purpose::STANDARD.encode([3u8; 32]);
        let config = Config::from_json(
            &json!({
                "version": 2,
                "inbounds": [{"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}],
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "wireguard", "tag": "wg", "endpoint": "127.0.0.1:51820",
                     "private_key": key, "peer_public_key": key,
                     "address": ["10.66.0.2/32"]}
                ],
                "route": {"default": "direct", "rules": [
                    {"ports": [{"start": 1, "end": 1}], "outbound": "wg"}
                ]}
            })
            .to_string(),
        )
        .unwrap();
        let router = Router::new(&config).unwrap();
        let wireguard = router.select_outbound("socks", Network::Tcp, &ip("10.0.0.1", 1));
        assert_eq!(wireguard.kind, OutboundKind::Wireguard);
        assert!(wireguard.proxy.as_ref().is_some_and(|proxy| {
            proxy
                .driver::<crate::outbound::drivers::WireguardDriver>()
                .is_some()
        }));
    }

    #[test]
    fn explicit_default_and_first_match_define_precedence() {
        let cases = [
            (json!([]), "allow", OutboundKind::Direct),
            (json!([]), "deny", OutboundKind::Reject),
            (
                json!([{"outbound": "deny"}, {"outbound": "allow"}]),
                "allow",
                OutboundKind::Reject,
            ),
            (
                json!([{"outbound": "allow"}, {"outbound": "deny"}]),
                "deny",
                OutboundKind::Direct,
            ),
            (
                json!([
                    {"ports": [{"start": 443, "end": 443}], "outbound": "deny"},
                    {"outbound": "allow"}
                ]),
                "allow",
                OutboundKind::Reject,
            ),
            (
                json!([
                    {"ports": [{"start": 80, "end": 80}], "outbound": "deny"},
                    {"outbound": "allow"}
                ]),
                "deny",
                OutboundKind::Direct,
            ),
        ];
        for (rules, default, expected) in cases {
            let router = Router::new(&config_with(rules, default)).unwrap();
            assert_eq!(
                router.select("socks", Network::Tcp, &domain("example.test", 443)),
                expected
            );
        }
    }

    #[test]
    fn each_field_matches_any_value_and_port_endpoints_are_inclusive() {
        let cases = [
            (
                json!({"inbounds": ["other", "socks"], "outbound": "deny"}),
                "socks",
                Network::Tcp,
                domain("example.test", 443),
                true,
            ),
            (
                json!({"inbounds": ["other", "socks"], "outbound": "deny"}),
                "other",
                Network::Tcp,
                domain("example.test", 443),
                true,
            ),
            (
                json!({"inbounds": ["other"], "outbound": "deny"}),
                "socks",
                Network::Tcp,
                domain("example.test", 443),
                false,
            ),
            (
                json!({"networks": ["tcp", "udp"], "outbound": "deny"}),
                "socks",
                Network::Udp,
                domain("example.test", 443),
                true,
            ),
            (
                json!({"networks": ["udp"], "outbound": "deny"}),
                "socks",
                Network::Tcp,
                domain("example.test", 443),
                false,
            ),
            (
                json!({"domains": ["other.test", "EXAMPLE.Test."], "outbound": "deny"}),
                "socks",
                Network::Tcp,
                domain("example.TEST", 443),
                true,
            ),
            (
                json!({"domains": ["other.test", "example.test"], "outbound": "deny"}),
                "socks",
                Network::Tcp,
                domain("OTHER.Test.", 443),
                true,
            ),
            (
                json!({"domains": ["example.test"], "outbound": "deny"}),
                "socks",
                Network::Tcp,
                domain("sub.example.test", 443),
                false,
            ),
            (
                json!({"domains": ["example.test"], "outbound": "deny"}),
                "socks",
                Network::Tcp,
                domain("notexample.test", 443),
                false,
            ),
            (
                json!({"ip_cidrs": ["192.0.2.0/24", "2001:db8::/32"], "outbound": "deny"}),
                "socks",
                Network::Tcp,
                ip("192.0.2.1", 443),
                true,
            ),
            (
                json!({"ip_cidrs": ["192.0.2.0/24", "2001:db8::/32"], "outbound": "deny"}),
                "socks",
                Network::Udp,
                ip("2001:db8::1", 443),
                true,
            ),
            (
                json!({"ip_cidrs": ["192.0.2.0/24", "2001:db8::/32"], "outbound": "deny"}),
                "socks",
                Network::Udp,
                ip("198.51.100.1", 443),
                false,
            ),
            (
                json!({"ports": [{"start": 80, "end": 80}, {"start": 440, "end": 443}], "outbound": "deny"}),
                "socks",
                Network::Tcp,
                domain("example.test", 80),
                true,
            ),
            (
                json!({"ports": [{"start": 80, "end": 80}, {"start": 440, "end": 443}], "outbound": "deny"}),
                "socks",
                Network::Tcp,
                domain("example.test", 440),
                true,
            ),
            (
                json!({"ports": [{"start": 80, "end": 80}, {"start": 440, "end": 443}], "outbound": "deny"}),
                "socks",
                Network::Tcp,
                domain("example.test", 443),
                true,
            ),
            (
                json!({"ports": [{"start": 80, "end": 80}, {"start": 440, "end": 443}], "outbound": "deny"}),
                "socks",
                Network::Tcp,
                domain("example.test", 439),
                false,
            ),
            (
                json!({"ports": [{"start": 80, "end": 80}, {"start": 440, "end": 443}], "outbound": "deny"}),
                "socks",
                Network::Tcp,
                domain("example.test", 444),
                false,
            ),
        ];
        for (rule, inbound, network, target, matches) in cases {
            let description = rule.to_string();
            let router = Router::new(&config_with(json!([rule]), "allow")).unwrap();
            let expected = if matches {
                OutboundKind::Reject
            } else {
                OutboundKind::Direct
            };
            assert_eq!(
                router.select(inbound, network, &target),
                expected,
                "{description} {target:?}"
            );
        }
    }

    #[test]
    fn conditions_are_anded_across_every_combination() {
        let domain_router = Router::new(&config_with(
            json!([{
                "inbounds": ["socks"], "networks": ["udp"], "domains": ["EXAMPLE.test."],
                "ports": [{"start": 53, "end": 53}], "outbound": "deny"
            }]),
            "allow",
        ))
        .unwrap();
        let ip_router = Router::new(&config_with(
            json!([{
                "inbounds": ["socks"], "networks": ["udp"], "ip_cidrs": ["192.0.2.0/24"],
                "ports": [{"start": 53, "end": 53}], "outbound": "deny"
            }]),
            "allow",
        ))
        .unwrap();
        for mask in 0..16 {
            let inbound = if mask & 1 != 0 { "socks" } else { "other" };
            let network = if mask & 2 != 0 {
                Network::Udp
            } else {
                Network::Tcp
            };
            let name = if mask & 4 != 0 {
                "example.TEST."
            } else {
                "other.test"
            };
            let address = if mask & 4 != 0 {
                "192.0.2.7"
            } else {
                "198.51.100.7"
            };
            let port = if mask & 8 != 0 { 53 } else { 54 };
            let expected = if mask == 15 {
                OutboundKind::Reject
            } else {
                OutboundKind::Direct
            };
            assert_eq!(
                domain_router.select(inbound, network, &domain(name, port)),
                expected,
                "域名条件 {mask}"
            );
            assert_eq!(
                ip_router.select(inbound, network, &ip(address, port)),
                expected,
                "IP 条件 {mask}"
            );
        }
    }

    #[test]
    fn cidrs_only_see_original_ip_and_domains_never_match_ip_literals() {
        let router = Router::new(&config_with(
            json!([{
                "ip_cidrs": ["0.0.0.0/0", "::/0"], "outbound": "deny"
            }]),
            "allow",
        ))
        .unwrap();
        for target in [
            domain("localhost", 80),
            domain("192.0.2.1", 80),
            domain("::1", 80),
        ] {
            assert_eq!(
                router.select("socks", Network::Tcp, &target),
                OutboundKind::Direct
            );
        }
        for target in [ip("127.0.0.1", 80), ip("::1", 80)] {
            assert_eq!(
                router.select("socks", Network::Tcp, &target),
                OutboundKind::Reject
            );
        }
        let router = Router::new(&config_with(
            json!([{
                "domains": ["192.0.2.1"], "outbound": "deny"
            }]),
            "allow",
        ))
        .unwrap();
        assert_eq!(
            router.select("socks", Network::Tcp, &ip("192.0.2.1", 80)),
            OutboundKind::Direct
        );
        assert_eq!(
            router.select("socks", Network::Tcp, &domain("192.0.2.1", 80)),
            OutboundKind::Reject
        );
    }

    #[test]
    fn simultaneous_domain_and_ip_conditions_do_not_become_or() {
        let router = Router::new(&config_with(
            json!([{
                "domains": ["localhost"], "ip_cidrs": ["127.0.0.0/8"], "outbound": "deny"
            }]),
            "allow",
        ))
        .unwrap();
        for target in [domain("localhost", 80), ip("127.0.0.1", 80)] {
            assert_eq!(
                router.select("socks", Network::Tcp, &target),
                OutboundKind::Direct
            );
        }
    }

    #[test]
    fn address_and_port_boundaries_are_matched_without_io() {
        let router = Router::new(&config_with(
            json!([{
                "ip_cidrs": ["192.0.2.0/24", "2001:db8::/126"],
                "ports": [{"start": 0, "end": 65535}], "outbound": "deny"
            }]),
            "allow",
        ))
        .unwrap();
        for (address, expected) in [
            ("192.0.1.255", OutboundKind::Direct),
            ("192.0.2.0", OutboundKind::Reject),
            ("192.0.2.255", OutboundKind::Reject),
            ("192.0.3.0", OutboundKind::Direct),
            ("2001:db8::", OutboundKind::Reject),
            ("2001:db8::3", OutboundKind::Reject),
            ("2001:db8::4", OutboundKind::Direct),
        ] {
            for port in [0, 65535] {
                assert_eq!(
                    router.select("socks", Network::Udp, &ip(address, port)),
                    expected
                );
            }
        }
    }

    #[test]
    fn router_owns_a_validated_snapshot() {
        let mut config = config_with(
            json!([{"domains": ["example.test"], "outbound": "deny"}]),
            "allow",
        );
        let router = Router::new(&config).unwrap().clone();
        config.route.rules.clear();
        config.route.default = "missing".to_owned();
        config.outbounds.clear();
        assert_eq!(
            router.select("socks", Network::Tcp, &domain("EXAMPLE.TEST.", 80)),
            OutboundKind::Reject
        );
        assert_eq!(
            router.select("socks", Network::Tcp, &domain("other.test", 80)),
            OutboundKind::Direct
        );
        assert!(Router::new(&config).is_err());
    }

    #[test]
    fn constructor_rejects_invalid_programmatically_modified_config() {
        let base = config_with(json!([{"outbound": "deny"}]), "allow");
        let mut cases = Vec::new();
        let mut config = base.clone();
        config.route.default = "missing".to_owned();
        cases.push(config);
        let mut config = base.clone();
        config.route.rules[0].outbound = "missing".to_owned();
        cases.push(config);
        let mut config = base.clone();
        config.route.rules[0].inbounds.push("missing".to_owned());
        cases.push(config);
        let mut config = base;
        config.limits.max_handshakes = 0;
        cases.push(config);
        for config in cases {
            assert!(Router::new(&config).is_err());
        }
    }

    #[test]
    fn proxy_outbound_is_selected_with_parsed_endpoint() {
        let config = Config::from_json(
            &json!({
                "version": 2,
                "inbounds": [{"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}],
                "outbounds": [
                    {"type": "direct", "tag": "allow"},
                    {
                        "type": "socks5", "tag": "up",
                        "endpoint": "[2001:db8::1]:1080",
                        "username": "alice", "password": "s3cret"
                    }
                ],
                "route": {"default": "allow", "rules": [{"outbound": "up", "networks": ["tcp"]}]}
            })
            .to_string(),
        )
        .unwrap();
        let router = Router::new(&config).unwrap();
        let selected = router.select_outbound("socks", Network::Tcp, &domain("example.com", 443));
        assert_eq!(selected.kind, OutboundKind::Socks5);
        let proxy = selected.proxy.expect("应带上游代理");
        assert_eq!(proxy.endpoint.port, 1080);
        assert_eq!(
            proxy.endpoint.host,
            Host::Ip("2001:db8::1".parse().unwrap())
        );
        let debug = format!("{proxy:?}");
        assert!(
            !debug.contains("alice") && !debug.contains("s3cret"),
            "{debug}"
        );
        // UDP 规则未匹配时回落到 default，不沿用 TCP 的代理选择。
        let udp = router.select_outbound("socks", Network::Udp, &domain("example.com", 443));
        assert_eq!(udp.kind, OutboundKind::Direct);
        assert!(udp.proxy.is_none());
    }

    #[test]
    fn domain_suffix_and_keyword_rules_match() {
        let router = Router::new(&config_with(
            json!([
                {"outbound": "deny", "domain_suffix": [".example.com"]},
                {"outbound": "deny", "domain_keyword": ["tracker"]}
            ]),
            "allow",
        ))
        .unwrap();
        for (name, expected) in [
            ("a.example.com", OutboundKind::Reject),
            ("EXAMPLE.COM.", OutboundKind::Reject),
            ("stats.tracker.test", OutboundKind::Reject),
            ("example.net", OutboundKind::Direct),
            ("stats.example.net", OutboundKind::Direct),
        ] {
            assert_eq!(
                router.select("socks", Network::Tcp, &domain(name, 443)),
                expected,
                "{name}"
            );
            assert_eq!(
                router.select("socks", Network::Udp, &domain(name, 53)),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn selector_groups_resolve_to_their_default_or_first_member() {
        let config = Config::from_json(
            &json!({
                "version": 2,
                "inbounds": [{"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}],
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "reject", "tag": "reject"},
                    {"type": "socks5", "tag": "proxy", "endpoint": "127.0.0.1:1081"},
                    {"type": "selector", "tag": "manual", "outbounds": ["reject", "proxy"], "default": "proxy"},
                    {"type": "selector", "tag": "first", "outbounds": ["reject", "proxy"]},
                    {"type": "selector", "tag": "nested", "outbounds": ["manual"]}
                ],
                "route": {
                    "default": "nested",
                    "rules": [{"domains": ["first.test"], "outbound": "first"}]
                }
            })
            .to_string(),
        )
        .unwrap();
        let router = Router::new(&config).unwrap();
        // nested → manual → default proxy
        let selected = router.select_outbound("socks", Network::Tcp, &domain("a.test", 80));
        assert_eq!(selected.kind, OutboundKind::Socks5);
        assert!(selected.proxy.is_some());
        // first → 第一项 reject
        assert_eq!(
            router.select("socks", Network::Tcp, &domain("first.test", 80)),
            OutboundKind::Reject
        );
    }

    #[test]
    fn selector_configuration_is_validated() {
        let parse = |outbounds: Value, default: &str| {
            Config::from_json(
                &json!({
                    "version": 2,
                    "inbounds": [{"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}],
                    "outbounds": outbounds,
                    "route": {"default": default}
                })
                .to_string(),
            )
        };
        assert!(
            parse(
                json!([
                    {"type": "direct", "tag": "a"},
                    {"type": "selector", "tag": "g", "outbounds": []}
                ]),
                "g"
            )
            .is_err()
        );
        assert!(
            parse(
                json!([
                    {"type": "direct", "tag": "a"},
                    {"type": "selector", "tag": "g", "outbounds": ["missing"]}
                ]),
                "g"
            )
            .is_err()
        );
        assert!(
            parse(
                json!([
                    {"type": "direct", "tag": "a"},
                    {"type": "selector", "tag": "g", "outbounds": ["a"], "default": "missing"}
                ]),
                "g"
            )
            .is_err()
        );
        assert!(
            parse(
                json!([
                    {"type": "direct", "tag": "a"},
                    {"type": "selector", "tag": "g", "outbounds": ["a", "a"]}
                ]),
                "g"
            )
            .is_err()
        );
        assert!(
            parse(
                json!([
                    {"type": "direct", "tag": "a"},
                    {"type": "selector", "tag": "g", "outbounds": ["g"]}
                ]),
                "g"
            )
            .is_err()
        );
        assert!(
            parse(
                json!([
                    {"type": "direct", "tag": "a"},
                    {"type": "selector", "tag": "g", "outbounds": ["h"]},
                    {"type": "selector", "tag": "h", "outbounds": ["g"]}
                ]),
                "g"
            )
            .is_err()
        );
        assert!(
            parse(
                json!([
                    {"type": "direct", "tag": "a", "outbounds": ["a"]},
                    {"type": "selector", "tag": "g", "outbounds": ["a"]}
                ]),
                "g"
            )
            .is_err()
        );
        assert!(
            parse(
                json!([
                    {"type": "direct", "tag": "a"},
                    {"type": "selector", "tag": "g", "outbounds": ["a"]}
                ]),
                "g"
            )
            .is_ok()
        );
    }

    #[test]
    fn urltest_groups_start_on_their_first_member() {
        let config = Config::from_json(
            &json!({
                "version": 2,
                "inbounds": [{"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}],
                "outbounds": [
                    {"type": "direct", "tag": "a"},
                    {"type": "socks5", "tag": "b", "endpoint": "127.0.0.1:1081"},
                    {
                        "type": "urltest",
                        "tag": "auto",
                        "outbounds": ["a", "b"],
                        "probe": "127.0.0.1:9",
                        "interval_ms": 1000,
                        "tolerance_ms": 10,
                        "probe_timeout_ms": 500
                    }
                ],
                "route": {"default": "auto"}
            })
            .to_string(),
        )
        .unwrap();
        let router = Router::new(&config).unwrap();
        assert_eq!(router.urltest_groups().len(), 1);
        assert_eq!(router.urltest_groups()[0].members().len(), 2);
        let selected = router.select_outbound("socks", Network::Tcp, &domain("a.test", 80));
        assert_eq!(selected.kind, OutboundKind::Direct);
        assert!(selected.proxy.is_none());
    }

    #[test]
    fn urltest_configuration_is_validated() {
        let parse = |outbounds: Value, default: &str| {
            Config::from_json(
                &json!({
                    "version": 2,
                    "inbounds": [{"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}],
                    "outbounds": outbounds,
                    "route": {"default": default}
                })
                .to_string(),
            )
        };
        let base = |extra: Value| {
            let mut outbound = json!({"type": "urltest", "tag": "g", "outbounds": ["a"]});
            if let (Some(object), Some(extra)) = (outbound.as_object_mut(), extra.as_object()) {
                for (key, value) in extra {
                    object.insert(key.clone(), value.clone());
                }
            }
            json!([{"type": "direct", "tag": "a"}, outbound])
        };
        // 缺少 probe
        assert!(parse(base(json!({})), "g").is_err());
        // probe 不是 HOST:PORT
        assert!(parse(base(json!({"probe": "127.0.0.1"})), "g").is_err());
        // 空成员
        assert!(
            parse(
                json!([
                    {"type": "direct", "tag": "a"},
                    {"type": "urltest", "tag": "g", "outbounds": [], "probe": "127.0.0.1:9"}
                ]),
                "g"
            )
            .is_err()
        );
        // default 仅适用于 selector
        assert!(parse(base(json!({"probe": "127.0.0.1:9", "default": "a"})), "g").is_err());
        // 探测参数越界
        assert!(
            parse(
                base(json!({"probe": "127.0.0.1:9", "interval_ms": 999})),
                "g"
            )
            .is_err()
        );
        assert!(
            parse(
                base(json!({"probe": "127.0.0.1:9", "tolerance_ms": 60001})),
                "g"
            )
            .is_err()
        );
        assert!(
            parse(
                base(json!({"probe": "127.0.0.1:9", "probe_timeout_ms": 99})),
                "g"
            )
            .is_err()
        );
        // 直接嵌套 urltest
        assert!(
            parse(
                json!([
                    {"type": "direct", "tag": "a"},
                    {"type": "urltest", "tag": "inner", "outbounds": ["a"], "probe": "127.0.0.1:9"},
                    {"type": "urltest", "tag": "g", "outbounds": ["inner"], "probe": "127.0.0.1:9"}
                ]),
                "g"
            )
            .is_err()
        );
        // selector 与 urltest 之间的循环
        assert!(
            parse(
                json!([
                    {"type": "direct", "tag": "a"},
                    {"type": "urltest", "tag": "g", "outbounds": ["s"], "probe": "127.0.0.1:9"},
                    {"type": "selector", "tag": "s", "outbounds": ["g"]}
                ]),
                "g"
            )
            .is_err()
        );
        // 非组出站配置 probe
        assert!(
            parse(
                json!([
                    {"type": "direct", "tag": "a", "probe": "127.0.0.1:9"},
                    {"type": "urltest", "tag": "g", "outbounds": ["a"], "probe": "127.0.0.1:9"}
                ]),
                "g"
            )
            .is_err()
        );
        assert!(parse(base(json!({"probe": "127.0.0.1:9"})), "g").is_ok());
    }

    #[test]
    fn resolved_addresses_only_affect_the_second_pass() {
        let config = Config::from_json(
            &json!({
                "version": 2,
                "inbounds": [{"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}],
                "outbounds": [{"type": "direct", "tag": "allow"}, {"type": "reject", "tag": "deny"}],
                "route": {
                    "default": "allow",
                    "domain_strategy": "ip-if-non-match",
                    "rules": [{
                        "inbounds": ["socks"],
                        "ip_cidrs": ["192.0.2.0/24"],
                        "outbound": "deny"
                    }]
                }
            })
            .to_string(),
        )
        .unwrap();
        let router = Router::new(&config).unwrap();
        let target = domain("example.test", 443);
        assert_eq!(router.domain_strategy(), DomainStrategy::IpIfNonMatch);
        // 首轮不解析域名，IP 规则不命中。
        let first = router.select_outbound("socks", Network::Tcp, &target);
        assert!(!first.matched);
        assert_eq!(first.kind, OutboundKind::Direct);
        assert!(router.has_ip_candidates("socks", Network::Tcp, &target, target.port));
        assert!(!router.has_ip_candidates("other", Network::Tcp, &target, target.port));
        // 第二轮使用解析结果；没有解析结果时仍不命中。
        let resolved: Vec<IpAddr> = vec!["192.0.2.7".parse().unwrap()];
        let second = router.select_with("socks", Network::Tcp, &target, Some(&resolved));
        assert!(second.matched);
        assert_eq!(second.kind, OutboundKind::Reject);
        assert_eq!(
            router
                .select_with("socks", Network::Tcp, &target, None)
                .kind,
            OutboundKind::Direct
        );
    }

    #[test]
    fn via_chain_is_compiled_and_cycles_are_rejected() {
        let config = Config::from_json(
            &json!({
                "version": 2,
                "inbounds": [{"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}],
                "outbounds": [
                    {"type": "socks5", "tag": "last", "endpoint": "127.0.0.1:1083"},
                    {"type": "socks5", "tag": "middle", "endpoint": "127.0.0.1:1082", "via": "last"},
                    {"type": "http", "tag": "first", "endpoint": "127.0.0.1:1081", "via": "middle"}
                ],
                "route": {"default": "first"}
            })
            .to_string(),
        )
        .unwrap();
        let router = Router::new(&config).unwrap();
        let selected = router.select_outbound("socks", Network::Tcp, &domain("example.com", 443));
        let first = selected.proxy.expect("链式出站");
        assert_eq!(first.endpoint.port, 1081);
        let middle = first.via.as_deref().expect("上一跳");
        assert_eq!(middle.endpoint.port, 1082);
        let last = middle.via.as_deref().expect("最近一跳");
        assert_eq!(last.endpoint.port, 1083);
        assert!(last.via.is_none());
        check_outbounds(&config).unwrap();

        let cyclic: Config = serde_json::from_value(json!({
            "version": 2,
            "inbounds": [{"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}],
            "outbounds": [
                {"type": "socks5", "tag": "a", "endpoint": "127.0.0.1:1081", "via": "b"},
                {"type": "socks5", "tag": "b", "endpoint": "127.0.0.1:1082", "via": "a"}
            ],
            "route": {"default": "a"}
        }))
        .unwrap();
        assert!(cyclic.validate().is_err());
        assert!(Router::new(&cyclic).is_err());
    }

    #[test]
    fn outbound_tls_trust_anchor_is_loaded() {
        let directory = tempfile::tempdir().unwrap();
        let key = rcgen::generate_simple_self_signed(vec!["proxy.example".to_owned()]).unwrap();
        let ca = directory.path().join("ca.pem");
        std::fs::write(&ca, key.cert.pem()).unwrap();
        let config = Config::from_json(
            &json!({
                "version": 2,
                "inbounds": [{"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}],
                "outbounds": [{
                    "type": "socks5", "tag": "up", "endpoint": "127.0.0.1:1080",
                    "security": {"type": "tls", "ca_file": ca.to_str().unwrap(), "server_name": "proxy.example"}
                }],
                "route": {"default": "up"}
            })
            .to_string(),
        )
        .unwrap();
        let router = Router::new(&config).unwrap();
        let selected = router.select_outbound("socks", Network::Tcp, &domain("example.com", 443));
        let proxy = selected.proxy.expect("应带上游代理");
        assert!(proxy.tls.is_some(), "TLS 配置应加载成功");
        check_outbounds(&config).unwrap();
    }
}

#[cfg(test)]
mod private_and_invert_tests {
    use super::*;
    use crate::config::Config;

    fn router(rules: serde_json::Value) -> Router {
        let config = Config::from_json(
            &serde_json::json!({
                "version": 2,
                "inbounds": [{"type": "socks5", "tag": "in", "listen": "127.0.0.1:1080"}],
                "outbounds": [
                    {"tag": "direct", "type": "direct"},
                    {"tag": "proxy", "type": "direct"}
                ],
                "route": {"rules": rules, "default": "direct"}
            })
            .to_string(),
        )
        .expect("配置应合法");
        Router::new(&config).expect("路由应可编译")
    }

    /// 返回命中的出站 tag；两个出站都是 direct，只能靠 `matched` 与位置区分，
    /// 因此这里直接比对 `matched` 与规则序号。
    fn select(router: &Router, host: &str) -> bool {
        let target = Target {
            host: Host::parse(host).expect("目标合法"),
            port: 443,
        };
        router.select_outbound("in", Network::Tcp, &target).matched
    }

    #[test]
    fn ip_is_private_matches_upstream_is_public_addr_negation() {
        // 对照 sing-box v1.14.4 `!N.IsPublicAddr`：IsPrivate || IsLoopback ||
        // IsMulticast || IsLinkLocalUnicast || IsInterfaceLocalMulticast ||
        // IsUnspecified。Go `netip.IsPrivate` 只含 RFC1918 与 fc00::/7。
        let router = router(serde_json::json!([
            {"ip_is_private": true, "outbound": "proxy"}
        ]));
        for host in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "224.0.0.1",
            "239.1.2.3",
            "169.254.1.1",
            "0.0.0.0",
        ] {
            assert!(select(&router, host), "{host} 应视为非公网");
        }
        // CGNAT 不在 Go `IsPrivate` 内：上游把 100.64.0.0/10 当公网。
        for host in ["8.8.8.8", "1.1.1.1", "100.64.0.1", "100.127.255.254"] {
            assert!(!select(&router, host), "{host} 应视为公网");
        }
    }

    #[test]
    fn ip_is_private_covers_ipv6_ula_link_local_and_multicast() {
        let router = router(serde_json::json!([
            {"ip_is_private": true, "outbound": "proxy"}
        ]));
        for host in [
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "ff01::1",
        ] {
            assert!(select(&router, host), "{host} 应视为非公网");
        }
        assert!(
            !select(&router, "2001:4860:4860::8888"),
            "公网 IPv6 不应命中"
        );
    }

    #[test]
    fn invert_flips_only_that_rule() {
        let router = router(serde_json::json!([
            {"domain_suffix": ["internal.example"], "invert": true, "outbound": "proxy"},
            {"domain_suffix": ["corp.example"], "outbound": "direct"}
        ]));
        // 不匹配 internal.example 的域名命中 invert 后的规则。
        assert!(select(&router, "public.example.com"));
        // 匹配 internal.example 时不命中第一条，继续走第二条。
        assert!(!select(&router, "a.internal.example"));
        // 后缀规则的普通语义不受影响：命中第二条，但第一条 invert 已先命中。
        assert!(select(&router, "b.corp.example"));
    }

    #[test]
    fn invert_without_conditions_is_rejected() {
        let error = Config::from_json(
            &serde_json::json!({
                "version": 2,
                "inbounds": [{"type": "socks5", "tag": "in", "listen": "127.0.0.1:1080"}],
                "outbounds": [{"tag": "direct", "type": "direct"}],
                "route": {"rules": [{"invert": true, "outbound": "direct"}], "default": "direct"}
            })
            .to_string(),
        )
        .expect_err("必须拒绝");
        assert!(format!("{error}").contains("invert"), "{error}");
    }
}

#[cfg(test)]
mod domain_regex_tests {
    use super::*;
    use crate::config::Config;

    fn config_with_rule(rule: serde_json::Value) -> String {
        serde_json::json!({
            "version": 2,
            "inbounds": [{"type": "socks5", "tag": "in", "listen": "127.0.0.1:1080"}],
            "outbounds": [{"tag": "direct", "type": "direct"}],
            "route": {"rules": [rule], "default": "direct"}
        })
        .to_string()
    }

    fn hits(rule: serde_json::Value, host: &str) -> bool {
        let config = Config::from_json(&config_with_rule(rule)).expect("配置应合法");
        let router = Router::new(&config).expect("路由应可编译");
        let target = Target {
            host: Host::parse(host).expect("目标合法"),
            port: 443,
        };
        router.select_outbound("in", Network::Tcp, &target).matched
    }

    #[test]
    fn domain_regex_matches_like_upstream_re2() {
        let rule = serde_json::json!({"domain_regex": ["^stun\\..+", "\\.example\\.org$"], "outbound": "direct"});
        assert!(hits(rule.clone(), "stun.l.google.com"));
        assert!(hits(rule.clone(), "api.example.org"));
        assert!(!hits(rule, "example.org"));
    }

    #[test]
    fn domain_regex_is_case_insensitive_because_domains_are_lowercased() {
        let rule =
            serde_json::json!({"domain_regex": ["^API\\.example\\.com$"], "outbound": "direct"});
        // 域名在匹配前统一小写，因此大写正则不会命中；这与 sing-box 的行为一致。
        assert!(!hits(rule, "api.example.com"));
    }

    #[test]
    fn invalid_domain_regex_is_rejected_at_load_time() {
        let error = Config::from_json(&config_with_rule(
            serde_json::json!({"domain_regex": ["(unclosed"], "outbound": "direct"}),
        ))
        .expect_err("非法正则必须拒绝");
        assert!(format!("{error}").contains("domain_regex"), "{error}");
    }
}

#[cfg(test)]
mod udp_reverse_tests {
    use super::*;
    use serde_json::json;

    /// `reverse` 出站的 `proxy` 为空，但它是独立上游，不是直连。
    ///
    /// 此前 dokodemo / TUIC / Hysteria2 / Snell / Shadowsocks 的 UDP 快路径
    /// 都用 `proxy.is_some()` 判断是否走代理，把 reverse 当成本地直连，
    /// 结果是反向目标被当普通目标发出去。
    #[test]
    fn reverse_is_not_direct_in_udp_fast_paths() {
        let config = Config::from_json(
            &json!({
                "version": 2,
                "inbounds": [{"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}],
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "reverse", "tag": "portal", "domain": "v1.rvs.cool"}
                ],
                "route": {"default": "direct", "rules": [
                    {"domains": ["portal.test"], "outbound": "portal"}
                ]}
            })
            .to_string(),
        )
        .unwrap();
        let router = Router::new(&config).unwrap();
        let target = Target {
            host: Host::Domain("portal.test".to_owned()),
            port: 1234,
        };
        let selected = router.select_outbound("socks", Network::Udp, &target);
        assert!(selected.proxy.is_none());
        assert_eq!(
            selected.udp_proxied().unwrap_err().kind(),
            std::io::ErrorKind::Unsupported,
            "UDP 快路径必须对 reverse 失败关闭，不能静默直连"
        );

        let direct = router.select_outbound(
            "socks",
            Network::Udp,
            &Target {
                host: Host::Ip("127.0.0.1".parse().unwrap()),
                port: 1234,
            },
        );
        assert!(!direct.udp_proxied().unwrap());
    }
}

#[cfg(test)]
mod mux_udp_reverse_tests {
    use super::*;
    use serde_json::json;

    /// Mux 的 UDP 快路径同样不能把 `reverse` 当直连。
    ///
    /// 这正是 dokodemo / TUIC / Hysteria2 / Snell / SS 已修过、但 Mux 漏掉的
    /// 同一类问题：`reverse` 的 `proxy` 为空，只看 `.proxy` 就会静默直连。
    #[test]
    fn mux_udp_rejects_reverse_instead_of_dialing_direct() {
        let config = Config::from_json(
            &json!({
                "version": 2,
                "inbounds": [{"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}],
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "reverse", "tag": "portal", "domain": "v1.rvs.cool"}
                ],
                "route": {"default": "direct", "rules": [
                    {"domains": ["portal.test"], "outbound": "portal"}
                ]}
            })
            .to_string(),
        )
        .unwrap();
        let router = Router::new(&config).unwrap();
        let selected = router.select_outbound(
            "socks",
            Network::Udp,
            &Target {
                host: Host::Domain("portal.test".to_owned()),
                port: 443,
            },
        );
        assert!(
            selected.proxy.is_none(),
            "reverse 出站不应带 proxy，这正是它会被误判为直连的原因"
        );
        assert!(
            selected.udp_proxied().is_err(),
            "Mux UDP 必须对 reverse 失败关闭"
        );
    }

    #[cfg(feature = "tools")]
    #[test]
    fn convert_mixed_domain_kinds_stay_a_union() {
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
        let converted = crate::convert::from_xray(&value.to_string(), None).expect("应可转换");
        let router = Router::new(&converted.config).expect("路由应可编译");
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
        assert_eq!(select("x.ads.example"), OutboundKind::Direct);
        assert_eq!(select("cdn.tracker.example"), OutboundKind::Direct);
        assert_ne!(select("other.example"), OutboundKind::Direct);
    }

    #[cfg(feature = "tools")]
    #[test]
    fn convert_bare_domain_is_a_substring_match_like_xray() {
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
        let converted = crate::convert::from_xray(&text, None).expect("应可转换");
        let rendered = serde_json::to_value(&converted.json).unwrap();
        assert_eq!(
            rendered["route"]["rules"][0]["domain_keyword"][0], "example.com",
            "裸域名必须落到子串条件：{rendered}"
        );
        let router = Router::new(&converted.config).expect("路由应可编译");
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
        assert_eq!(select("example.com"), OutboundKind::Reject);
        assert_eq!(select("www.example.com"), OutboundKind::Reject);
        assert_eq!(select("notexample.com"), OutboundKind::Reject);
        assert_ne!(select("other.test"), OutboundKind::Reject);
    }

    #[cfg(feature = "tools")]
    #[test]
    fn convert_dotless_becomes_the_same_regex() {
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
        let converted = crate::convert::from_xray(&text, None).expect("应可转换");
        let rendered = serde_json::to_value(&converted.json).unwrap();
        assert_eq!(
            rendered["route"]["rules"][0]["domain_regex"][0], "^[^.]*$",
            "{rendered}"
        );
        let router = Router::new(&converted.config).expect("路由应可编译");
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
}
