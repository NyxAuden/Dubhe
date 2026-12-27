use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::Result;
use ipnet::IpNet;

#[cfg(all(test, feature = "geo"))]
use crate::config::Rule;
use crate::config::{Config, DomainStrategy, Outbound, OutboundKind};
use crate::session::{Host, Network, Target};

mod matcher;
mod outbound;
mod rule;

pub use crate::outbound::ProxyOutbound;
#[allow(unused_imports)]
pub(crate) use crate::outbound::XhttpDownloadPrepared;
use matcher::{DomainGroup, IpSet, canonical_cidr};
pub(crate) use matcher::{SuffixTrie, normalize_domain};
pub(crate) use outbound::UrltestGroup;
pub use outbound::{DirectBind, Selected, check_outbounds};
use outbound::{Resolved, proxy_outbounds, resolve_outbound, resolved_select};
pub(crate) use rule::InitialRoute;
use rule::{CompiledRule, RuleMatch};
#[cfg(feature = "geo")]
use rule::{expand_geo, ipnet_of};

#[derive(Clone, Debug)]
pub struct Router {
    default: Resolved,
    domain_strategy: DomainStrategy,
    rules: Vec<CompiledRule>,
    urltest_groups: Vec<Arc<UrltestGroup>>,
    /// 已编译的代理出站；反向 Bridge 需要按 tag 取得与普通路由相同的实例。
    proxies: HashMap<String, Arc<ProxyOutbound>>,
}

impl Router {
    pub fn new(config: &Config) -> Result<Self> {
        // 也校验由库调用方直接构造或修改的配置，保证默认出站一定存在。
        config.validate()?;
        let outbounds: HashMap<&str, &Outbound> = config
            .outbounds
            .iter()
            .map(|outbound| (outbound.tag.as_str(), outbound))
            .collect();
        let proxies = proxy_outbounds(config)?;
        let mut groups: HashMap<String, Arc<UrltestGroup>> = HashMap::new();
        let mut resolve = |tag: &str| {
            resolve_outbound(tag, &outbounds, &proxies, &mut groups, &mut HashSet::new())
        };
        // 数据集只在构建阶段临时加载；规则展开完成后仅保留轻量的 `Arc<Mmdb>`，
        // 原始 `geosite`/`geoip` 词表随局部变量离开作用域立即释放。
        #[cfg(feature = "geo")]
        let geo_data = match config.geo.as_ref() {
            Some(geo) => Some(crate::geo::load(geo)?),
            None => None,
        };
        #[cfg(feature = "geo")]
        let mmdb_handle = geo_data.as_ref().and_then(crate::geo::GeoData::mmdb);
        #[cfg(not(feature = "geo"))]
        if config.geo.is_some() {
            anyhow::bail!("当前构建未启用 geo 功能（编译时需启用 --features geo）");
        }
        #[cfg(feature = "geo")]
        let mut expansion = crate::geo::ExpansionBudget::default();
        let rules = config
            .route
            .rules
            .iter()
            .enumerate()
            .map(|(rule_index, rule)| {
                let destination = resolve(&rule.outbound)?;
                #[cfg(not(feature = "geo"))]
                {
                    let _ = rule_index;
                    let has_geo_domain = rule
                        .domains
                        .iter()
                        .any(|value| dubhe_core::geo_config::code_of(value).is_some());
                    let has_geo_ip = rule
                        .ip_cidrs
                        .iter()
                        .any(|entry| matches!(entry, crate::config::IpEntry::Geo(_)));
                    if has_geo_domain || has_geo_ip {
                        anyhow::bail!(
                            "规则引用了地理数据集，但当前构建未启用 geo 功能（编译时需启用 --features geo）"
                        );
                    }
                }
                // `geosite:` / `geoip:` 在此展开成具体项；`mmdb:` 留到运行期。
                #[cfg(feature = "geo")]
                let expanded = expand_geo(geo_data.as_ref(), rule, rule_index, &mut expansion)?;
                let mut domain_group = DomainGroup::default();
                for value in &rule.domains {
                    if dubhe_core::geo_config::code_of(value).is_none() {
                        domain_group
                            .exact
                            .insert(Box::<str>::from(normalize_domain(value)));
                    }
                }
                #[cfg(feature = "geo")]
                {
                    let mut geo_regex_patterns = Vec::new();
                    for item in &expanded.domains {
                        match item {
                            crate::geo::DomainMatcher::Full(value) => {
                                domain_group.exact.insert(Box::<str>::from(value.as_str()));
                            }
                            crate::geo::DomainMatcher::Suffix(value) => {
                                domain_group.suffixes.insert_suffix(value);
                            }
                            crate::geo::DomainMatcher::Subdomain(value) => {
                                domain_group.suffixes.insert_subdomain(value);
                            }
                            crate::geo::DomainMatcher::Keyword(value) => {
                                domain_group.keywords.push(Box::<str>::from(value.as_str()));
                            }
                            crate::geo::DomainMatcher::Regex(value) => {
                                // 先单条验证，保留具体失败正则的错误信息。
                                regex::Regex::new(value).map_err(|error| {
                                    anyhow::anyhow!("地理数据里的正则 {value:?} 无效: {error}")
                                })?;
                                geo_regex_patterns.push(value.as_str());
                            }
                        }
                    }
                    if !geo_regex_patterns.is_empty() {
                        domain_group.regex = Some(
                            regex::RegexSet::new(geo_regex_patterns).map_err(|error| {
                                anyhow::anyhow!("地理数据里的正则集合编译失败: {error}")
                            })?,
                        );
                    }
                }
                let mut domain_suffix = SuffixTrie::default();
                for suffix in &rule.domain_suffix {
                    domain_suffix.insert_suffix(&normalize_domain(suffix));
                }
                let domain_keyword: Vec<Box<str>> = rule
                    .domain_keyword
                    .iter()
                    .map(|keyword| Box::<str>::from(keyword.to_ascii_lowercase()))
                    .collect();
                let domain_regex = if rule.domain_regex.is_empty() {
                    None
                } else {
                    for pattern in &rule.domain_regex {
                        regex::Regex::new(pattern).map_err(|error| {
                            anyhow::anyhow!("route.rules 的 domain_regex {pattern:?} 无效: {error}")
                        })?;
                    }
                    Some(regex::RegexSet::new(&rule.domain_regex).map_err(|error| {
                        anyhow::anyhow!("route.rules 的 domain_regex 集合编译失败: {error}")
                    })?)
                };
                #[cfg_attr(not(feature = "geo"), allow(unused_mut))]
                let mut ip_nets: Vec<IpNet> = rule
                    .ip_cidrs
                    .iter()
                    .filter_map(|entry| match entry {
                        crate::config::IpEntry::Cidr(net) => Some(canonical_cidr(*net)),
                        crate::config::IpEntry::Geo(_) => None,
                    })
                    .collect();
                #[cfg(feature = "geo")]
                for cidr in expanded.ips {
                    ip_nets.push(canonical_cidr(ipnet_of(cidr)?));
                }
                let ip_set = IpSet::from_nets(ip_nets);
                #[cfg(feature = "geo")]
                let mmdb_codes: Vec<Box<str>> = expanded
                    .mmdb_codes
                    .into_iter()
                    .map(|code| Box::<str>::from(code.to_ascii_lowercase()))
                    .collect();
                #[cfg(feature = "geo")]
                let mmdb = (!mmdb_codes.is_empty())
                    .then(|| mmdb_handle.clone())
                    .flatten();
                Ok(CompiledRule {
                    inbounds: rule
                        .inbounds
                        .iter()
                        .map(|tag| Box::<str>::from(tag.as_str()))
                        .collect(),
                    networks: rule.networks.clone(),
                    domain_group,
                    domain_suffix,
                    domain_keyword,
                    domain_regex,
                    ip_set,
                    ip_is_private: rule.ip_is_private,
                    #[cfg(feature = "geo")]
                    geo_domain_used: expanded.domain_used,
                    #[cfg(feature = "geo")]
                    mmdb_codes,
                    #[cfg(feature = "geo")]
                    geo_ip_used: expanded.ip_used,
                    #[cfg(feature = "geo")]
                    mmdb,
                    ports: rule.ports.clone(),
                    invert: rule.invert,
                    destination,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let default = resolve(&config.route.default)?;
        let mut urltest_groups: Vec<_> = groups.into_values().collect();
        urltest_groups.sort_by(|left, right| left.tag().cmp(right.tag()));
        // 仅保存匹配条件及已解析的出站类型，不保存入口用户或密码。
        Ok(Self {
            default,
            domain_strategy: config.route.domain_strategy,
            rules,
            urltest_groups,
            proxies,
        })
    }

    /// 按 tag 取得已编译的代理出站；仅用于反向 Bridge 等主动拨号角色。
    #[cfg_attr(not(any(feature = "vless", feature = "vmess")), allow(dead_code))]
    pub(crate) fn proxy_by_tag(&self, tag: &str) -> Option<Arc<ProxyOutbound>> {
        self.proxies.get(tag).cloned()
    }

    /// 运行时仍可能保留旧Context快照；热替换必须显式停止其空闲出站池。
    pub(crate) fn close_outbound_pools(&self) {
        for proxy in self.proxies.values() {
            proxy.driver.close_pools();
            #[cfg(feature = "quic")]
            if let Some(quic) = &proxy.quic {
                quic.close();
            }
        }
    }

    pub fn select(&self, inbound: &str, network: Network, target: &Target) -> OutboundKind {
        self.select_outbound(inbound, network, target).kind
    }

    /// 返回完整选择结果；上游代理的出站额外带上握手所需信息。
    pub fn select_outbound(&self, inbound: &str, network: Network, target: &Target) -> Selected {
        self.select_with(inbound, network, target, None)
    }

    /// 解析后 IP 规则使用的选择入口；`resolved` 是域名目标的解析结果。
    pub(crate) fn select_with(
        &self,
        inbound: &str,
        network: Network,
        target: &Target,
        resolved: Option<&[IpAddr]>,
    ) -> Selected {
        let literal = match target.host {
            Host::Ip(ip) => Some([ip]),
            Host::Domain(_) => None,
        };
        self.select_for_target(
            inbound,
            network,
            target,
            target.port,
            literal.as_ref().map(|ips| ips.as_slice()).or(resolved),
        )
    }

    /// 单趟选路入口：无 IP 时首次命中即短路，遇首个需要 IP 的规则返回断点继续，
    /// 避免每次连接先全表扫 `has_ip_candidates` 再全表扫 `select_for_target`。
    pub(crate) fn select_initial(
        &self,
        inbound: &str,
        network: Network,
        route: &Target,
        port: u16,
        ips: Option<&[IpAddr]>,
    ) -> InitialRoute {
        if ips.is_some() {
            return InitialRoute::Decided(
                self.select_for_target_from(inbound, network, route, port, ips, 0),
            );
        }
        let domain = match &route.host {
            Host::Domain(domain) => Some(normalize_domain(domain)),
            Host::Ip(_) => None,
        };
        for (index, rule) in self.rules.iter().enumerate() {
            match rule.evaluate(inbound, network, port, domain.as_deref(), None) {
                RuleMatch::Hit => {
                    return InitialRoute::Decided(resolved_select(&rule.destination, true));
                }
                RuleMatch::NeedIp => return InitialRoute::NeedDns { from_rule: index },
                RuleMatch::Miss => {}
            }
        }
        InitialRoute::Decided(resolved_select(&self.default, false))
    }

    pub(crate) fn select_for_target(
        &self,
        inbound: &str,
        network: Network,
        route: &Target,
        port: u16,
        ips: Option<&[IpAddr]>,
    ) -> Selected {
        self.select_for_target_from(inbound, network, route, port, ips, 0)
    }

    pub(crate) fn select_for_target_from(
        &self,
        inbound: &str,
        network: Network,
        route: &Target,
        port: u16,
        ips: Option<&[IpAddr]>,
        start_rule: usize,
    ) -> Selected {
        let domain = match &route.host {
            Host::Domain(domain) => Some(normalize_domain(domain)),
            Host::Ip(_) => None,
        };
        let multi_ip = ips.is_some_and(|ips| ips.len() > 1);
        let mut matched = None;
        let mut first_need_ip = None;
        let mut base_cache = Vec::new();
        for (index, rule) in self.rules.iter().enumerate().skip(start_rule) {
            let base_matched =
                rule.matches_base_conditions(inbound, network, port, domain.as_deref());
            if first_need_ip.is_none()
                && rule.evaluate_after_base(base_matched, None) == RuleMatch::NeedIp
            {
                first_need_ip = Some(index);
            }
            if multi_ip && first_need_ip.is_some() {
                base_cache.push(base_matched);
            }
            if rule.evaluate_after_base(base_matched, ips) == RuleMatch::Hit {
                matched = Some(index);
                break;
            }
        }
        let destination = matched.map_or(&self.default, |index| &self.rules[index].destination);
        let mut selected = resolved_select(destination, matched.is_some());
        // 保留整组地址的选路结果；仅当至少有一条已扫描规则依赖 IP 且存在多个地址时，
        // 才从首个 NeedIp 规则开始逐地址复核，并复用已计算的 base_matched 避免重复跑正则/Trie。
        if let Some(addresses) = ips.filter(|ips| ips.len() > 1)
            && let Some(check_from) = first_need_ip
        {
            let upper = matched.map_or(self.rules.len(), |idx| idx + 1);
            debug_assert_eq!(base_cache.len(), upper - check_from);
            selected.permitted = Some(
                addresses
                    .iter()
                    .copied()
                    .filter(|ip| {
                        let single = std::slice::from_ref(ip);
                        let per_ip = self.rules[check_from..upper]
                            .iter()
                            .zip(base_cache.iter().copied())
                            .position(|(rule, base_matched)| {
                                rule.evaluate_after_base(base_matched, Some(single))
                                    == RuleMatch::Hit
                            })
                            .map(|offset| check_from + offset);
                        per_ip == matched
                    })
                    .collect(),
            );
        }
        selected
    }

    /// 参与本路由器选路的 urltest 组；未引用的组不会探测。
    pub(crate) fn urltest_groups(&self) -> &[Arc<UrltestGroup>] {
        &self.urltest_groups
    }

    /// 该目标是否可能命中带 IP CIDR 的规则。
    ///
    /// 仅检查除 `ip_cidrs` 外的全部条件；用于避免对不可能影响结果的域名
    /// 发起无意义的 DNS 查询。
    pub(crate) fn has_ip_candidates(
        &self,
        inbound: &str,
        network: Network,
        target: &Target,
        port: u16,
    ) -> bool {
        let domain = match &target.host {
            Host::Domain(domain) => Some(normalize_domain(domain)),
            Host::Ip(_) => None,
        };
        // 复用同一求值函数：只有真的因为缺地址而无法判定的规则才值得解析。
        self.rules.iter().any(|rule| {
            rule.evaluate(inbound, network, port, domain.as_deref(), None) == RuleMatch::NeedIp
        })
    }

    /// 域名目标的 IP 规则匹配策略。
    pub(crate) fn domain_strategy(&self) -> DomainStrategy {
        self.domain_strategy
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod base_cache_tests {
    use super::*;

    #[test]
    fn multi_ip_need_ip_and_invert_reuse_base_conditions_accurately() {
        let value = serde_json::json!({
            "version": 2,
            "inbounds": [{"type": "socks5", "tag": "s", "listen": "127.0.0.1:0"}],
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "reject", "tag": "reject"}
            ],
            "route": {
                "default": "direct",
                "rules": [
                    {"domain_suffix": ["pure.test"], "outbound": "reject"},
                    {"domain_regex": ["^mixed\\."], "ip_cidrs": ["192.0.2.0/24"], "outbound": "direct"},
                    {"domain_suffix": ["inv.test"], "ip_cidrs": ["10.0.0.0/8"], "invert": true, "outbound": "reject"},
                    {"domain_suffix": ["inv.test"], "ip_cidrs": ["198.51.100.0/24"], "outbound": "reject"}
                ]
            }
        });
        let config = crate::config::Config::from_json(&value.to_string()).unwrap();
        let router = Router::new(&config).unwrap();

        let listed: IpAddr = "192.0.2.7".parse().unwrap();
        let unlisted: IpAddr = "198.51.100.9".parse().unwrap();
        let priv_ip: IpAddr = "10.1.2.3".parse().unwrap();

        // 命中带正则的 IP 规则：只允许满足条件的 listed 地址。
        let mixed = Target {
            host: Host::Domain("mixed.example".into()),
            port: 443,
        };
        let sel =
            router.select_for_target("s", Network::Tcp, &mixed, 443, Some(&[listed, unlisted]));
        assert!(sel.matched);
        assert_eq!(sel.kind, OutboundKind::Direct);
        assert_eq!(sel.permitted.as_deref(), Some(&[listed][..]));

        // 纯域名规则在任何 NeedIp 之前命中：permitted 保持 None。
        let pure = Target {
            host: Host::Domain("a.pure.test".into()),
            port: 443,
        };
        let sel_pure =
            router.select_for_target("s", Network::Tcp, &pure, 443, Some(&[listed, unlisted]));
        assert!(sel_pure.matched);
        assert_eq!(sel_pure.kind, OutboundKind::Reject);
        assert!(sel_pure.permitted.is_none());

        // invert + 多 IP（未命中任何规则，回落默认 direct）：
        // priv_ip 单独求值也回落默认（保留），listed 单独求值会命中取反规则（剔除）。
        let inv = Target {
            host: Host::Domain("a.inv.test".into()),
            port: 443,
        };
        let sel_inv =
            router.select_for_target("s", Network::Tcp, &inv, 443, Some(&[priv_ip, listed]));
        assert!(!sel_inv.matched);
        assert_eq!(sel_inv.kind, OutboundKind::Direct);
        assert_eq!(sel_inv.permitted.as_deref(), Some(&[priv_ip][..]));

        // invert + 后继 IP 规则：整组命中第 4 条（reject），但任一单 IP 都无法复现同一命中。
        let sel_inv_hit = router.select_for_target(
            "s",
            Network::Tcp,
            &inv,
            443,
            Some(&[priv_ip, listed, unlisted]),
        );
        assert!(sel_inv_hit.matched);
        assert_eq!(sel_inv_hit.kind, OutboundKind::Reject);
        assert_eq!(sel_inv_hit.permitted.as_deref(), Some(&[][..]));

        // 交叉核对 evaluate_after_base 与 evaluate 的单条规则语义完全一致。
        for target in [&mixed, &inv, &pure] {
            let domain = match &target.host {
                Host::Domain(d) => Some(normalize_domain(d)),
                Host::Ip(_) => None,
            };
            for rule in &router.rules {
                let base = rule.matches_base_conditions("s", Network::Tcp, 443, domain.as_deref());
                for resolved in [
                    None,
                    Some(&[][..]),
                    Some(&[priv_ip][..]),
                    Some(&[listed, unlisted][..]),
                ] {
                    assert_eq!(
                        rule.evaluate_after_base(base, resolved),
                        rule.evaluate("s", Network::Tcp, 443, domain.as_deref(), resolved)
                    );
                }
            }
        }
    }
}
