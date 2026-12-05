//! DNS、嗅探、路由规则与通用服务的静态校验。

use super::*;

impl Config {
    pub(super) fn validate_dns(&self) -> Result<()> {
        if let Some(dns) = &self.dns {
            ensure!(dns.servers.len() <= 8, "dns.servers 最多 8 个");
            let endpoints = dns.server_endpoints()?;
            let mut encrypted = endpoints
                .iter()
                .any(|endpoint| !matches!(endpoint, DnsServer::Udp(_)));
            ensure!(dns.rules.len() <= 32, "dns.rules 最多 32 条");
            for (index, rule) in dns.rules.iter().enumerate() {
                ensure!(
                    !rule.servers.is_empty(),
                    "dns.rules[{index}].servers 不得为空"
                );
                ensure!(
                    rule.servers.len() <= 8,
                    "dns.rules[{index}].servers 最多 8 个"
                );
                let endpoints =
                    parse_dns_servers(&rule.servers, &format!("dns.rules[{index}].servers"))?;
                encrypted |= endpoints
                    .iter()
                    .any(|endpoint| !matches!(endpoint, DnsServer::Udp(_)));
                ensure!(
                    !(rule.domains.is_empty()
                        && rule.domain_suffix.is_empty()
                        && rule.domain_keyword.is_empty()),
                    "dns.rules[{index}] 至少需要一个域名匹配字段"
                );
                ensure!(
                    rule.domains.iter().all(|domain| valid_domain(domain)),
                    "dns.rules[{index}].domains 必须是非空的 ASCII 精确域名"
                );
                ensure!(
                    rule.domain_suffix
                        .iter()
                        .all(|suffix| valid_domain_fragment(suffix)),
                    "dns.rules[{index}].domain_suffix 必须是非空 ASCII 域名后缀"
                );
                ensure!(
                    rule.domain_keyword.iter().all(|keyword| !keyword.is_empty()
                        && keyword.is_ascii()
                        && !keyword.chars().any(char::is_whitespace)),
                    "dns.rules[{index}].domain_keyword 必须是非空 ASCII 关键字"
                );
            }
            ensure!(
                !encrypted || dns.ca_file.is_some(),
                "dns.ca_file 在配置 tls:// 或 https:// 服务器时必填"
            );
            ensure!(
                encrypted || dns.ca_file.is_none(),
                "dns.ca_file 仅适用于 tls:// 或 https:// 服务器"
            );
            ensure!(
                encrypted || dns.server_name.is_none(),
                "dns.server_name 仅适用于 tls:// 或 https:// 服务器"
            );
            if let Some(name) = &dns.server_name {
                ensure!(
                    !name.is_empty()
                        && name.len() <= 255
                        && name.is_ascii()
                        && !name.bytes().any(|byte| byte.is_ascii_whitespace()),
                    "dns.server_name 必须是合法的主机名或 IP 字面量"
                );
            }
            if let Some(timeout) = dns.optimistic_timeout_secs {
                ensure!(
                    dns.optimistic,
                    "dns.optimistic_timeout_secs 仅在 dns.optimistic=true 时生效"
                );
                ensure!(
                    (1..=86_400).contains(&timeout),
                    "dns.optimistic_timeout_secs 必须在 1..=86400 秒之间"
                );
            }
            ensure!(dns.hosts.len() <= 4096, "dns.hosts 条目过多");
            for (domain, values) in &dns.hosts {
                let parsed = dubhe_core::session::Host::parse(domain);
                ensure!(
                    matches!(parsed, Some(dubhe_core::session::Host::Domain(_))),
                    "dns.hosts 的键必须是域名"
                );
                ensure!(
                    !values.is_empty() && values.len() <= 16,
                    "dns.hosts 值数量无效"
                );
                for value in values {
                    ensure!(
                        value.parse::<std::net::IpAddr>().is_ok(),
                        "dns.hosts 的值必须是 IP 地址"
                    );
                }
            }
        }
        Ok(())
    }

    pub(super) fn validate_sniffing(&self, inbound_tags: &HashSet<&str>) -> Result<()> {
        if let Some(sniffing) = &self.sniffing {
            ensure!(
                (10..=10_000).contains(&sniffing.timeout_ms),
                "sniffing.timeout_ms 必须在 10-10000 之间"
            );
            let mut seen = HashSet::new();
            for kind in &sniffing.dest_override {
                ensure!(seen.insert(*kind), "sniffing.dest_override 不得重复");
            }
            for tag in &sniffing.inbounds {
                ensure!(
                    inbound_tags.contains(tag.as_str()),
                    "sniffing.inbounds 引用了不存在的入口"
                );
            }
            if !sniffing.enabled {
                ensure!(
                    sniffing.dest_override.is_empty()
                        && sniffing.inbounds.is_empty()
                        && !sniffing.route_only,
                    "sniffing 禁用时不得配置 inbounds/dest_override/route_only"
                );
            }
        }
        Ok(())
    }

    pub(super) fn validate_route_and_services(
        &self,
        inbound_tags: &HashSet<&str>,
        outbound_tags: &HashSet<&str>,
        outbound_by_tag: &HashMap<&str, &Outbound>,
    ) -> Result<()> {
        ensure!(
            outbound_tags.contains(self.route.default.as_str()),
            "route.default 引用了不存在的出站"
        );
        ensure!(
            outbound_by_tag[self.route.default.as_str()].kind() != OutboundKind::ShadowTls,
            "route.default 不得使用 shadowtls 出站"
        );
        // 独立出口无法执行内核的选路，连 selector 中的间接拒绝也不能保证。
        if self.nw3_egress_services().next().is_some()
            || self.inbounds.iter().any(|inbound| {
                matches!(&inbound.spec, InboundSpec::Nw3(nw3) if !matches!(nw3.out, Nw3Out::Direct))
            })
        {
            ensure!(
                self.route.rules.is_empty()
                    && outbound_by_tag[self.route.default.as_str()].kind() == OutboundKind::Direct,
                "NW3 独立出口（Portal out=egress/SOCKS 或 nw3_egress）不能执行内核 route；请与自定义路由分进程部署，并在进程外限制出口"
            );
        }
        for (index, rule) in self.route.rules.iter().enumerate() {
            ensure!(
                outbound_tags.contains(rule.outbound.as_str()),
                "route.rules[{index}].outbound 引用了不存在的出站"
            );
            ensure!(
                outbound_by_tag[rule.outbound.as_str()].kind() != OutboundKind::ShadowTls,
                "route.rules[{index}].outbound 不得使用 shadowtls 出站"
            );
            ensure!(
                rule.inbounds
                    .iter()
                    .all(|tag| inbound_tags.contains(tag.as_str())),
                "route.rules[{index}].inbounds 引用了不存在的入口"
            );
            ensure!(
                rule.ports.iter().all(|range| range.start <= range.end),
                "route.rules[{index}].ports 的起始端口不得大于结束端口"
            );
            // 域名项可以是具体域名，也可以是地理数据集引用
            // （`geosite:cn` / `rule_set:ads`）。
            ensure!(
                rule.domains.iter().all(|domain| {
                    dubhe_core::geo_config::code_of(domain).is_some() || valid_domain(domain)
                }),
                "route.rules[{index}].domains 必须是非空的 ASCII 精确域名或 geosite:/rule_set: 引用"
            );
            // `ip_cidrs` 的字符串项只能是地理引用；其它字符串在这里拒绝，
            // 且错误信息不回显原文（可能是敏感输入）。
            for entry in &rule.ip_cidrs {
                if let crate::IpEntry::Geo(value) = entry {
                    ensure!(
                        dubhe_core::geo_config::code_of(value).is_some(),
                        "route.rules[{index}].ip_cidrs 的字符串项必须是 geoip: 或 mmdb: 引用"
                    );
                }
            }
            ensure!(
                rule.domain_suffix
                    .iter()
                    .all(|suffix| valid_domain_fragment(suffix)),
                "route.rules[{index}].domain_suffix 必须是非空 ASCII 域名后缀"
            );
            ensure!(
                rule.domain_keyword.iter().all(|keyword| !keyword.is_empty()
                    && keyword.is_ascii()
                    && !keyword.chars().any(char::is_whitespace)),
                "route.rules[{index}].domain_keyword 必须是非空 ASCII 关键字"
            );
            // 正则在配置加载期就编译，`check` 能直接报错而不是等到起服务。
            for pattern in &rule.domain_regex {
                ensure!(
                    regex::Regex::new(pattern).is_ok(),
                    "route.rules[{index}].domain_regex {pattern:?} 不是合法正则"
                );
            }
            // 没有任何匹配条件又开了 invert，等价于「永不匹配」，几乎肯定是写错了。
            if rule.invert {
                ensure!(
                    !(rule.inbounds.is_empty()
                        && rule.networks.is_empty()
                        && rule.domains.is_empty()
                        && rule.domain_suffix.is_empty()
                        && rule.domain_keyword.is_empty()
                        && rule.domain_regex.is_empty()
                        && rule.ip_cidrs.is_empty()
                        && !rule.ip_is_private
                        && rule.ports.is_empty()),
                    "route.rules[{index}] 使用 invert 时必须至少有一个匹配条件"
                );
            }
        }
        let mut service_tags = HashSet::new();
        for (index, service) in self.services.iter().enumerate() {
            ensure!(valid_tag(&service.tag), "services[{index}].tag 格式无效");
            ensure!(
                service_tags.insert(service.tag.as_str()),
                "services[{index}].tag 重复"
            );
            match &service.spec {
                ServiceSpec::Nw3Egress(egress) => validate_nw3_egress(egress, index)?,
                ServiceSpec::ReverseBridge(bridge) => {
                    ensure!(
                        (100..=600_000).contains(&bridge.reconnect_ms),
                        "services[{index}].reconnect_ms 必须在100到600000之间"
                    );
                    let outbound = outbound_by_tag
                        .get(bridge.outbound.as_str())
                        .ok_or_else(|| anyhow!("services[{index}].outbound 引用了不存在的出站"))?;
                    ensure!(
                        outbound.kind() == OutboundKind::Vless,
                        "services[{index}].outbound 必须是 vless 出站"
                    );
                }
            }
        }
        // Xray 写法 `users[].reverse.tag`：声明的 tag 必须指向一个 `reverse`
        // 出站，否则命令 4 在运行期才报错。
        for (index, inbound) in self.inbounds.iter().enumerate() {
            let InboundSpec::Vless(vless) = &inbound.spec else {
                continue;
            };
            if inbound.transport.is_some() {
                continue;
            }
            let users = &vless.users;
            for (user_index, user) in users.iter().enumerate() {
                let Some(reverse) = user.reverse.as_ref() else {
                    continue;
                };
                ensure!(
                    valid_tag(&reverse.tag),
                    "inbounds[{index}].users[{user_index}].reverse.tag 格式无效"
                );
                let target = outbound_by_tag.get(reverse.tag.as_str()).ok_or_else(|| {
                    anyhow!("inbounds[{index}].users[{user_index}].reverse.tag 引用了不存在的出站")
                })?;
                ensure!(
                    target.kind() == OutboundKind::Reverse,
                    "inbounds[{index}].users[{user_index}].reverse.tag 必须指向 reverse 出站"
                );
            }
        }
        Ok(())
    }
}

fn validate_nw3_egress(egress: &Nw3EgressService, index: usize) -> Result<()> {
    ensure!(
        !egress.endpoint.is_empty(),
        "services[{index}].endpoint 不得为空"
    );
    ensure!(
        egress.endpoint.is_ascii()
            && !egress
                .endpoint
                .chars()
                .any(|ch| ch.is_whitespace() || matches!(ch, '?' | '#' | '@')),
        "services[{index}].endpoint 必须是不含空白、?、#、@ 的 ASCII 端点"
    );
    ensure!(
        egress.key.len() == 32
            && egress
                .key
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')),
        "services[{index}].key 必须是32个小写十六进制字符"
    );
    for (name, value) in [("sni", &egress.sni), ("pin", &egress.pin)] {
        if let Some(value) = value {
            ensure!(
                !value.is_empty() && value.is_ascii(),
                "services[{index}].{name} 必须是非空 ASCII 字符串"
            );
        }
    }
    let dials = [
        egress.dial.is_some(),
        egress.dial4.is_some(),
        egress.dial6.is_some(),
    ];
    ensure!(
        dials.iter().filter(|present| **present).count() <= 1,
        "services[{index}].dial、dial4、dial6 互斥"
    );
    Ok(())
}
