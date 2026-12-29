use super::*;
use prost::Message as _;

type SiteEntries<'a> = &'a [(&'a str, &'a [(DomainType, &'a str)])];

fn encode_geosite(entries: SiteEntries<'_>) -> Vec<u8> {
    let list = GeoSiteList {
        entry: entries
            .iter()
            .map(|(code, domains)| GeoSite {
                code: (*code).to_owned(),
                domain: domains
                    .iter()
                    .map(|(kind, value)| GeoDomain {
                        r#type: *kind as i32,
                        value: (*value).to_owned(),
                    })
                    .collect(),
            })
            .collect(),
    };
    list.encode_to_vec()
}

type IpEntries<'a> = &'a [(&'a str, &'a [(&'a [u8], u32)])];

fn encode_geoip(entries: IpEntries<'_>) -> Vec<u8> {
    let list = GeoIpList {
        entry: entries
            .iter()
            .map(|(code, cidrs)| GeoIpEntry {
                code: (*code).to_owned(),
                cidr: cidrs
                    .iter()
                    .map(|(ip, prefix)| GeoCidr {
                        ip: ip.to_vec(),
                        prefix: *prefix,
                    })
                    .collect(),
                reverse_match: false,
            })
            .collect(),
    };
    list.encode_to_vec()
}

/// 读取上限是**包含**的：恰好等于上限通过，多一字节失败。
#[test]
fn geo_read_limit_is_inclusive() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data.bin");
    std::fs::write(&path, b"12345").unwrap();
    let mut exact = Budget {
        remaining_bytes: 5,
        remaining_entries: 10,
    };
    assert_eq!(exact.read(&path).unwrap(), b"12345");
    let mut over = Budget {
        remaining_bytes: 4,
        remaining_entries: 10,
    };
    let error = over.read(&path).unwrap_err().to_string();
    assert!(error.contains("数据文件超出预算"), "{error}");
}

/// 累计读取预算跨文件生效：两份各自合法的文件合计仍可能超限。
#[test]
fn geo_total_budget_spans_files() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a.bin");
    let b = dir.path().join("b.bin");
    std::fs::write(&a, b"0123456789").unwrap();
    std::fs::write(&b, b"0123456789").unwrap();
    let mut budget = Budget {
        remaining_bytes: 15,
        remaining_entries: 10,
    };
    assert!(budget.read(&a).is_ok());
    let error = budget.read(&b).unwrap_err().to_string();
    assert!(error.contains("数据文件超出预算"), "{error}");
}

/// 展开预算跨引用累计；超限要报出规则序号。
#[test]
fn expansion_budget_spans_references() {
    let mut budget = ExpansionBudget {
        remaining_items: 5,
        remaining_bytes: 100,
    };
    budget.reserve(3, 10, 0).unwrap();
    let error = budget.reserve(3, 10, 1).unwrap_err().to_string();
    assert!(error.contains("route.rules[1]"), "{error}");
    // 扣减后不会因为失败而被部分消耗：3 + 2 仍可放行。
    budget.reserve(2, 10, 1).unwrap();
    assert_eq!(budget.remaining_items, 0);
}

/// `expand` 使用调用方传入的同一份预算，不是每次调用重置。
#[test]
fn expansion_budget_is_shared_across_expand_calls() {
    let mut sites = std::collections::HashMap::new();
    sites.insert(
        "test".to_owned(),
        vec![DomainMatcher::Full("a.test".into())],
    );
    let data = GeoData {
        sites,
        ..GeoData::default()
    };
    let mut budget = ExpansionBudget {
        remaining_items: 1,
        remaining_bytes: 1000,
    };
    expand(&data, &["geosite:test".into()], &[], 0, &mut budget).unwrap();
    let error = expand(&data, &["geosite:test".into()], &[], 1, &mut budget)
        .unwrap_err()
        .to_string();
    assert!(error.contains("route.rules[1]"), "{error}");
}

#[test]
fn parses_xray_geosite_types() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("geosite.dat");
    std::fs::write(
        &path,
        encode_geosite(&[(
            "TEST",
            &[
                (DomainType::Full, "Exact.Example"),
                (DomainType::Domain, "suffix.example"),
                (DomainType::Substr, "keyword"),
                (DomainType::Regex, "^regex\\.example$"),
            ],
        )]),
    )
    .unwrap();
    let sites = parse_geosite(&path, &mut Budget::default()).unwrap();
    let items = sites.get("test").expect("code 应统一小写");
    assert_eq!(
        items,
        &[
            // type 3 = Full
            DomainMatcher::Full("exact.example".into()),
            // type 2 = Domain（后缀）
            DomainMatcher::Suffix("suffix.example".into()),
            // type 0 = Substr（子串），早期错映射为 Suffix
            DomainMatcher::Keyword("keyword".into()),
            // type 1 = Regex；保留原文大小写
            DomainMatcher::Regex("^regex\\.example$".into()),
        ]
    );
}

#[test]
fn parses_xray_geoip_cidrs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("geoip.dat");
    std::fs::write(
        &path,
        encode_geoip(&[("CN", &[(&[10, 0, 0, 0], 8)]), ("V6", &[(&[0u8; 16], 16)])]),
    )
    .unwrap();
    let ips = parse_geoip(&path, &mut Budget::default()).unwrap();
    assert_eq!(
        ips.get("cn").unwrap(),
        &[Cidr {
            addr: "10.0.0.0".parse().unwrap(),
            prefix: 8
        }]
    );
    assert_eq!(ips.get("v6").unwrap()[0].prefix, 16);
}

/// `reverse_match`（Xray 的反向集合）必须显式拒绝，不能当正向集合用。
#[test]
fn rejects_reverse_match_geoip() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("geoip.dat");
    let list = GeoIpList {
        entry: vec![GeoIpEntry {
            code: "rev".into(),
            cidr: vec![GeoCidr {
                ip: vec![10, 0, 0, 0],
                prefix: 8,
            }],
            reverse_match: true,
        }],
    };
    std::fs::write(&path, list.encode_to_vec()).unwrap();
    let error = parse_geoip(&path, &mut Budget::default())
        .unwrap_err()
        .to_string();
    assert!(error.contains("reverse_match"), "{error}");
}

#[test]
fn rejects_bad_protobuf_and_empty_data() {
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("bad.dat");
    std::fs::write(&bad, b"not protobuf at all").unwrap();
    assert!(parse_geosite(&bad, &mut Budget::default()).is_err());
    let empty = dir.path().join("empty.dat");
    std::fs::write(&empty, GeoSiteList { entry: vec![] }.encode_to_vec()).unwrap();
    assert!(parse_geosite(&empty, &mut Budget::default()).is_err());
}

#[test]
fn parses_rule_set_source_json() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.json");
    std::fs::write(
        &path,
        serde_json::json!({
            "version": 3,
            "rules": [{
                "domain_suffix": ["Example.COM"],
                "domain_keyword": ["ads"],
                "ip_cidr": ["192.0.2.0/24", "2001:db8::/32"]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let parsed = parse_rule_set(&path, &mut Budget::default()).unwrap();
    assert_eq!(
        parsed.domains,
        vec![
            DomainMatcher::Suffix("example.com".into()),
            DomainMatcher::Keyword("ads".into())
        ]
    );
    assert_eq!(parsed.ips.len(), 2);
    assert_eq!(parsed.ips[0].prefix, 24);
}

/// sing-box 允许 `ip_cidr` 写成单个字符串；此前只认数组，规则集被判为空。
#[test]
fn accepts_scalar_ip_cidr_and_rejects_wrong_types() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("scalar.json");
    std::fs::write(
        &path,
        serde_json::json!({
            "version": 3,
            "rules": [{"ip_cidr": "192.0.2.0/24"}]
        })
        .to_string(),
    )
    .unwrap();
    let parsed = parse_rule_set(&path, &mut Budget::default()).unwrap();
    assert_eq!(parsed.ips.len(), 1);
    assert_eq!(parsed.ips[0].prefix, 24);

    std::fs::write(
        &path,
        serde_json::json!({
            "version": 3,
            "rules": [{"ip_cidr": 42}, {"domain": "ok.test"}]
        })
        .to_string(),
    )
    .unwrap();
    let error = parse_rule_set(&path, &mut Budget::default())
        .unwrap_err()
        .to_string();
    assert!(error.contains("ip_cidr"), "{error}");
}

#[test]
fn rejects_srs_binary_with_actionable_message() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.srs");
    std::fs::write(&path, b"SRS\x01\x00\x00\x00").unwrap();
    let error = parse_rule_set(&path, &mut Budget::default())
        .unwrap_err()
        .to_string();
    assert!(error.contains("source JSON"), "{error}");
}

#[test]
fn geo_code_rejects_wrong_field_placement() {
    let data = GeoData::default();
    let error = expand(
        &data,
        &["geoip:cn".into()],
        &[],
        0,
        &mut ExpansionBudget::default(),
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("ip_cidrs"), "{error}");
    let error = expand(
        &data,
        &[],
        &["geosite:cn".into()],
        0,
        &mut ExpansionBudget::default(),
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("domains"), "{error}");
}

#[test]
fn missing_code_is_reported_not_ignored() {
    let data = GeoData::default();
    let error = expand(
        &data,
        &["geosite:absent".into()],
        &[],
        0,
        &mut ExpansionBudget::default(),
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("geosite:absent"), "{error}");
}

/// 真实数据集冒烟：确认解析层能读出预期项。
///
/// 数据集缺失时跳过（不静默通过）：CI 不下载数据，本地跑才有意义。
#[test]
fn real_geosite_parses_google_entry() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".test-artifacts/geodata/geosite.dat");
    if !path.is_file() {
        eprintln!("跳过：未下载真实数据集");
        return;
    }
    let sites = parse_geosite(&path, &mut Budget::default()).unwrap();
    let google = sites.get("google").expect("应有 GOOGLE 分类");
    // 实测该版本：GOOGLE 共 1080 项，`google.com` 是 Domain（后缀）而非 Full。
    // 这个事实决定 `www.google.com` 会命中而 `google.com` 的整域匹配来自
    // 后缀语义——两者都要在路由用例里体现。
    assert!(google.len() > 100, "GOOGLE 分类项数异常: {}", google.len());
    let suffix = google
        .iter()
        .filter(|item| matches!(item, DomainMatcher::Suffix(value) if value == "google.com"))
        .count();
    assert_eq!(suffix, 1, "google.com 应作为唯一的 Suffix 项存在");
}

/// 真实数据里 `geoip:cn` 必须包含集成用例依赖的地址。
///
/// 这条断言把「测试假设」变成显式的：如果数据更新后不再包含
/// 223.5.5.5，这里先失败，而不是让集成用例以「连接失败」的假象通过。
#[test]
fn real_geoip_contains_the_cn_sample_address() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".test-artifacts/geodata/geoip.dat");
    if !path.is_file() {
        eprintln!("跳过：未下载真实数据集");
        return;
    }
    let ips = parse_geoip(&path, &mut Budget::default()).unwrap();
    let cn = ips.get("cn").expect("应有 cn 分类");
    let sample: IpAddr = "223.5.5.5".parse().unwrap();
    assert!(
        cn.iter().any(|cidr| cidr.contains(sample)),
        "geoip:cn 未包含 223.5.5.5，集成用例的样本已失效，需重新挑选"
    );
    assert!(
        !cn.iter()
            .any(|cidr| cidr.contains("8.8.8.8".parse().unwrap()))
    );
}

/// IPv6 `/0` 必须匹配任意 IPv6 地址，且不能右移溢出。
#[test]
fn cidr_v6_zero_prefix_matches_any_v6() {
    let any: Cidr = Cidr {
        addr: "::".parse().unwrap(),
        prefix: 0,
    };
    assert!(any.contains("2001:db8::1".parse().unwrap()));
    assert!(!any.contains("127.0.0.1".parse().unwrap()));
}

#[test]
fn plain_values_are_left_alone() {
    let data = GeoData::default();
    let expanded = expand(
        &data,
        &["example.org".into(), "domain:example.net".into()],
        &[],
        0,
        &mut ExpansionBudget::default(),
    )
    .unwrap();
    assert!(expanded.domains.is_empty());
    assert!(expanded.ips.is_empty());
    assert!(expanded.mmdb_codes.is_empty());
    assert!(!expanded.domain_used && !expanded.ip_used);
}

#[test]
fn trailing_dots_are_normalized_in_geosite_and_rule_set() {
    let dir = tempfile::tempdir().unwrap();
    let geosite_path = dir.path().join("geosite.dat");
    std::fs::write(
        &geosite_path,
        encode_geosite(&[(
            "TEST",
            &[
                (DomainType::Full, "Exact.Example."),
                (DomainType::Domain, "Suffix.Example.."),
                (DomainType::Full, "."),
            ],
        )]),
    )
    .unwrap();
    let sites = parse_geosite(&geosite_path, &mut Budget::default()).unwrap();
    let items = sites.get("test").unwrap();
    assert_eq!(
        items,
        &[
            DomainMatcher::Full("exact.example".into()),
            DomainMatcher::Suffix("suffix.example".into()),
        ]
    );
    assert!(items[0].matches("exact.example"));
    assert!(items[1].matches("sub.suffix.example"));

    let rule_set_path = dir.path().join("rules.json");
    std::fs::write(
        &rule_set_path,
        serde_json::json!({
            "version": 3,
            "rules": [{
                "domain": ["Exact.Example."],
                "domain_suffix": ["Suffix.Example.", ".Sub.Example."]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let parsed = parse_rule_set(&rule_set_path, &mut Budget::default()).unwrap();
    assert_eq!(
        parsed.domains,
        vec![
            DomainMatcher::Full("exact.example".into()),
            DomainMatcher::Suffix("suffix.example".into()),
            DomainMatcher::Subdomain("sub.example".into()),
        ]
    );
    assert!(parsed.domains[0].matches("exact.example"));
    assert!(parsed.domains[1].matches("suffix.example"));
    assert!(parsed.domains[2].matches("a.sub.example"));
    assert!(!parsed.domains[2].matches("sub.example"));

    let empty_dot_path = dir.path().join("empty_dot.json");
    std::fs::write(
        &empty_dot_path,
        serde_json::json!({
            "version": 3,
            "rules": [{"domain": ["."]}]
        })
        .to_string(),
    )
    .unwrap();
    assert!(parse_rule_set(&empty_dot_path, &mut Budget::default()).is_err());
}
