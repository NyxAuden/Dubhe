use super::*;

pub(super) fn convert_routing(
    value: Option<&Value>,
    outbounds: &[Value],
    report: &mut Report,
) -> Result<Value> {
    // Xray 的默认出站就是**配置里第一个出站**（proxyman 用首个注册的出站做
    // defaultHandler）。按 tag 名猜 proxy/direct 会改变流量路径：一个
    // `[{tag:"node"},{tag:"direct"}]` 的上游配置会被转成默认直连。
    let default = outbounds
        .first()
        .and_then(|item| item.get("tag"))
        .and_then(Value::as_str)
        .unwrap_or("direct");
    report.note(format!(
        "route.default 取 Xray 第一个出站 {default}（Xray 以首个出站为默认出口）"
    ));

    let mut route = Map::new();
    route.insert("default".into(), json!(default));
    let Some(routing) = value else {
        return Ok(Value::Object(route));
    };

    let strategy = routing
        .get("domainStrategy")
        .and_then(Value::as_str)
        .unwrap_or("AsIs");
    let strategy = match strategy {
        "AsIs" => "as-is",
        "IPIfNonMatch" => "ip-if-non-match",
        other => {
            report.note(format!("routing.domainStrategy={other} 按 as-is 处理"));
            "as-is"
        }
    };
    route.insert("domain_strategy".into(), json!(strategy));

    let mut rules = Vec::new();
    if let Some(items) = routing.get("rules").and_then(Value::as_array) {
        for (index, item) in items.iter().enumerate() {
            let Some(outbound) = string(item, "outboundTag") else {
                bail!("routing.rules[{index}] 缺少 outboundTag，转换会改变流量路径");
            };
            if item.get("balancerTag").is_some() {
                bail!("routing.rules[{index}] 使用 balancerTag，暂不支持转换");
            }
            let mut base = Map::new();
            base.insert("outbound".into(), json!(outbound));
            let (domain_groups, dropped_domains) =
                convert_domains(item.get("domain"), index, report)?;
            let mut dropped = dropped_domains;
            if let Some(ips) = item.get("ip").and_then(Value::as_array) {
                let mut cidrs = Vec::new();
                let mut has_private = false;
                let mut has_other_ip = false;
                for ip in ips.iter().filter_map(Value::as_str) {
                    if ip == "geoip:private" {
                        has_private = true;
                        // Xray 的 geoip:private 来自 geoip.dat 预定义标签，其实际地址
                        // 集合未核实；与 sing-box ip_is_private（!IsPublicAddr）可能
                        // 不完全相同，这里做近似映射并提示人工复核。
                        report.note(format!(
                            "routing.rules[{index}] 的 geoip:private 近似映射为 ip_is_private，请复核地址集合差异"
                        ));
                        base.insert("ip_is_private".into(), json!(true));
                    } else if let Some(code) = ip.strip_prefix("geoip:") {
                        has_other_ip = true;
                        // dubhe 的 ip_cidrs 支持 geoip:<code>，同样要求
                        // geo.geoip 指向数据文件。
                        cidrs.push(json!(format!("geoip:{code}")));
                        report.note(format!(
                            "routing.rules[{index}] 的 {ip} 已保留；在 dubhe 配置里设置 geo.geoip 指向 geoip.dat 才会生效"
                        ));
                    } else if ip.starts_with("ext:") {
                        has_other_ip = true;
                        dropped.push(ip.to_owned());
                    } else if ip.starts_with('!') {
                        has_other_ip = true;
                        // Xray 的 `!` 只否定 IP 条件，而 dubhe 的 invert 翻转整条规则；
                        // 两者只在「规则没有其它条件」时才等价，不做有损转换。
                        dropped.push(ip.to_owned());
                    } else {
                        has_other_ip = true;
                        cidrs.push(json!(ip));
                    }
                }
                anyhow::ensure!(
                    !(has_private && has_other_ip),
                    "routing.rules[{index}] 在同一 ip 数组里混用了 geoip:private 与其它项；\
                     Xray 里它们是并集，而 dubhe 的 ip_is_private 与 ip_cidrs 之间是交集，\
                     无法等价转换。请拆成多条规则"
                );
                if !cidrs.is_empty() {
                    base.insert("ip_cidrs".into(), Value::Array(cidrs));
                }
            }
            if let Some(ports) = item.get("port") {
                base.insert("ports".into(), convert_ports(ports)?);
            }
            if let Some(inbound) = item.get("inboundTag").and_then(Value::as_array) {
                let tags: Vec<Value> = inbound
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|v| json!(v))
                    .collect();
                if !tags.is_empty() {
                    base.insert("inbounds".into(), Value::Array(tags));
                }
            }
            if let Some(network) = item.get("network").and_then(Value::as_str) {
                let mut networks = Vec::new();
                for part in network.split(',') {
                    match part.trim() {
                        "tcp" => networks.push(json!("tcp")),
                        "udp" => networks.push(json!("udp")),
                        other => bail!(
                            "routing.rules[{index}] 的 network={other} 不是 tcp/udp，无法转换"
                        ),
                    }
                }
                if !networks.is_empty() {
                    base.insert("networks".into(), Value::Array(networks));
                }
            }
            // 任何一个条件被丢弃都会改变匹配范围：规则会少命中（流量改走
            // 默认出口）或多命中（无条件/只剩端口）。两种情况都是静默改变
            // 流量路径，必须失败关闭。
            anyhow::ensure!(
                dropped.is_empty(),
                "routing.rules[{index}] 的 {} 无法等价转换，继续输出会改变这条规则的\
                 匹配范围并让流量走默认出口；请先展开这些引用（第三方 dat 可改用 \
                 geo.rule_sets 引用 sing-box source JSON）",
                dropped.join("、")
            );
            // 只允许把**有匹配条件**的规则写出去。若条件全都被跳过
            // （例如只有 `ext:` 引用），剩下的 `{outbound}` 会变成
            // 无条件规则——把所有流量导向该出站。
            for group in domain_groups {
                let mut rule = base.clone();
                rule.extend(group);
                let has_condition = [
                    "domains",
                    "domain_suffix",
                    "domain_keyword",
                    "domain_regex",
                    "ip_cidrs",
                    "ip_is_private",
                    "ports",
                    "inbounds",
                    "networks",
                ]
                .iter()
                .any(|key| rule.contains_key(*key));
                anyhow::ensure!(
                    has_condition,
                    "routing.rules[{index}] 转换后没有任何匹配条件（引用均被跳过），\
                     继续输出会变成无条件规则；请在 Xray 侧展开或补充具体值"
                );
                rules.push(Value::Object(rule));
            }
        }
    }
    route.insert("rules".into(), Value::Array(rules));
    Ok(Value::Object(route))
}

/// 把 Xray 的 `domain` 数组按种类拆成多组条件，并返回无法表达的项。
///
/// Xray 的 `domain` 数组内部是**并集**（`domain:a.com` 或 `keyword:b` 任一命中），
/// 而 dubhe 的 `domains`/`domain_suffix`/`domain_keyword`/`domain_regex` 是不同
/// 字段、彼此取**交集**。直接塞进同一条规则会从 OR 变成 AND：本该走代理的流量
/// 落到默认出口。按种类拆成多条同 outbound 的相邻规则，才保持并集语义。
///
/// **裸域名在 Xray 里是子串匹配**（`ParseDomainRules(..., Domain_Substr)`，
/// 实测 `example.com` 会命中 `notexample.com`），不是精确域名，因此写入
/// `domain_keyword`。丢掉的项会让规则范围变化，调用方必须失败关闭。
/// 同一 `domain` 数组拆出的条件组，以及无法表达的引用。
pub(super) type DomainGroups = (Vec<Map<String, Value>>, Vec<String>);

pub(super) fn convert_domains(
    value: Option<&Value>,
    index: usize,
    report: &mut Report,
) -> Result<DomainGroups> {
    let Some(value) = value else {
        return Ok((vec![Map::new()], Vec::new()));
    };
    let domains = value
        .as_array()
        .ok_or_else(|| anyhow!("routing.rules[{index}].domain 必须是数组"))?;
    let mut exact = Vec::new();
    let mut suffix = Vec::new();
    let mut keyword = Vec::new();
    let mut regex = Vec::new();
    let mut dropped = Vec::new();
    for domain in domains.iter().filter_map(Value::as_str) {
        if domain.starts_with("geosite:") {
            exact.push(json!(domain));
            report.note(format!(
                "routing.rules[{index}] 的 {domain} 已保留；在 dubhe 配置里设置 geo.geosite 指向 geosite.dat 才会生效"
            ));
        } else if domain.starts_with("ext:") {
            // 外部规则集（ext:xxx.dat:tag）没有等价字段；丢掉会让这条规则
            // 少匹配一批域名，流量改走默认出口。
            dropped.push(domain.to_owned());
        } else if let Some(item) = domain.strip_prefix("domain:") {
            suffix.push(json!(item));
        } else if let Some(item) = domain.strip_prefix("keyword:") {
            keyword.push(json!(item));
        } else if let Some(item) = domain.strip_prefix("regexp:") {
            regex.push(json!(item));
        } else if let Some(item) = domain.strip_prefix("full:") {
            exact.push(json!(item));
        } else if let Some(item) = domain.strip_prefix("dotless:") {
            // Xray 把 dotless: 编译成同一个正则：`^[^.]*$` 或
            // `^[^.]*<substr>[^.]*$`（common/geodata/rule_parser.go）。
            if item.contains('.') {
                bail!("routing.rules[{index}] 的 {domain} 含有 '.'，Xray 自身也会拒绝该写法");
            }
            regex.push(json!(if item.is_empty() {
                "^[^.]*$".to_owned()
            } else {
                format!("^[^.]*{item}[^.]*$")
            }));
        } else {
            // 没有前缀：Xray 的默认类型是 Domain_Substr（子串匹配）。
            keyword.push(json!(domain));
        }
    }
    let mut groups = Vec::new();
    for (key, values) in [
        ("domains", exact),
        ("domain_suffix", suffix),
        ("domain_keyword", keyword),
        ("domain_regex", regex),
    ] {
        if values.is_empty() {
            continue;
        }
        let mut group = Map::new();
        group.insert(key.into(), Value::Array(values));
        groups.push(group);
    }
    if groups.is_empty() {
        // 数组里只有被丢弃的引用：让调用方的「没有匹配条件」检查处理。
        groups.push(Map::new());
    }
    Ok((groups, dropped))
}

pub(super) fn convert_ports(value: &Value) -> Result<Value> {
    let text = match value {
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.clone(),
        _ => bail!("port 字段必须是数字或字符串"),
    };
    let mut ranges = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start, end)) = part.split_once('-') {
            let start: u16 = start
                .parse()
                .map_err(|_| anyhow!("port 范围无效: {part}"))?;
            let end: u16 = end.parse().map_err(|_| anyhow!("port 范围无效: {part}"))?;
            ranges.push(json!({"start": start, "end": end}));
        } else {
            let port: u16 = part.parse().map_err(|_| anyhow!("port 无效: {part}"))?;
            ranges.push(json!({"start": port, "end": port}));
        }
    }
    Ok(Value::Array(ranges))
}
