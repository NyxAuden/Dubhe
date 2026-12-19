//! 已编译路由规则、地理数据展开与求值逻辑。

use std::net::IpAddr;
#[cfg(feature = "geo")]
use std::sync::Arc;

#[cfg(feature = "geo")]
use anyhow::{Context, Result};
#[cfg(feature = "geo")]
use ipnet::IpNet;

use crate::config::PortRange;
#[cfg(feature = "geo")]
use crate::config::Rule;
use crate::session::Network;

use super::matcher::{DomainGroup, IpSet, SuffixTrie, is_private_ip};
use super::outbound::{Resolved, Selected};

/// 展开一条规则里的地理数据引用。
///
/// 没有配置 `geo` 段时，出现 `geosite:` 等引用会直接报错——静默跳过会让
/// 用户以为规则生效了。
#[cfg(feature = "geo")]
pub(super) fn expand_geo(
    geo_data: Option<&crate::geo::GeoData>,
    rule: &Rule,
    rule_index: usize,
    budget: &mut crate::geo::ExpansionBudget,
) -> Result<crate::geo::Expanded> {
    let geo_ip_refs: Vec<String> = rule
        .ip_cidrs
        .iter()
        .filter_map(|entry| match entry {
            crate::config::IpEntry::Geo(value) => Some(value.clone()),
            crate::config::IpEntry::Cidr(_) => None,
        })
        .collect();
    let has_domain_refs = rule
        .domains
        .iter()
        .any(|value| crate::geo::code_of(value).is_some());
    if !has_domain_refs && geo_ip_refs.is_empty() {
        return Ok(crate::geo::Expanded::default());
    }
    let Some(data) = geo_data else {
        let sample = rule
            .domains
            .iter()
            .find(|value| crate::geo::code_of(value).is_some())
            .map(String::as_str)
            .or_else(|| geo_ip_refs.first().map(String::as_str))
            .unwrap_or("geosite:");
        anyhow::bail!(
            "规则引用了 {sample}，但配置里没有 geo 段；请设置 geo.geosite / geo.geoip / geo.mmdb，或改成具体值"
        );
    };
    crate::geo::expand(data, &rule.domains, &geo_ip_refs, rule_index, budget)
}

#[cfg(feature = "geo")]
pub(super) fn ipnet_of(cidr: crate::geo::Cidr) -> Result<IpNet> {
    IpNet::new(cidr.addr, cidr.prefix)
        .with_context(|| format!("地理数据里的 CIDR 无效: {}/{}", cidr.addr, cidr.prefix))
}

/// 单趟选路结果：要么已经决定，要么遇到首个因缺 IP 无法判定的规则下标。
pub(crate) enum InitialRoute {
    Decided(Selected),
    NeedDns { from_rule: usize },
}

/// 一条规则的求值结果。
///
/// `NeedIp` 表示「目标域名尚未解析，IP 条件无法判定」。它**不参与取反**：
/// 否则 `invert` 会把「还不知道」当成「不命中」，凭空命中一条 IP 规则。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RuleMatch {
    Hit,
    Miss,
    NeedIp,
}

impl RuleMatch {
    /// `invert` 只交换命中与不命中；`NeedIp` 保持未知。
    fn negate(self) -> Self {
        match self {
            Self::Hit => Self::Miss,
            Self::Miss => Self::Hit,
            Self::NeedIp => Self::NeedIp,
        }
    }
}

/// IP 维度的判定结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IpOutcome {
    /// 没有任何 IP 条件。
    Always,
    /// 有 IP 条件，但集合为空（例如空分类），永远不成立。
    Never,
    /// 需要目标地址才能判定。
    NeedIp,
    /// 已判定。
    Value(bool),
}

#[derive(Clone, Debug)]
pub(super) struct CompiledRule {
    pub(super) inbounds: Vec<Box<str>>,
    pub(super) networks: Vec<Network>,
    /// `domains` 与地理展开项的合并索引 OR 组。
    pub(super) domain_group: DomainGroup,
    pub(super) domain_suffix: SuffixTrie,
    pub(super) domain_keyword: Vec<Box<str>>,
    /// 配置期已编译为单个 `RegexSet`；非法正则在校验阶段就被拒绝。
    pub(super) domain_regex: Option<regex::RegexSet>,
    pub(super) ip_set: IpSet,
    pub(super) ip_is_private: bool,
    #[cfg(feature = "geo")]
    pub(super) geo_domain_used: bool,
    #[cfg(feature = "geo")]
    pub(super) mmdb_codes: Vec<Box<str>>,
    #[cfg(feature = "geo")]
    pub(super) geo_ip_used: bool,
    /// 仅保留轻量的 `Arc<Mmdb>` 句柄；展开完成后整个原始 `GeoData` 立即释放。
    #[cfg(feature = "geo")]
    pub(super) mmdb: Option<Arc<crate::geo::Mmdb>>,
    pub(super) ports: Vec<PortRange>,
    /// 反转本条规则的匹配结果。
    pub(super) invert: bool,
    pub(super) destination: Resolved,
}

/// 去掉内部 relay 前缀，还原为配置里可见的入口 tag。
///
/// NW3 的 `out=direct` 经内部 SOCKS5 进入控制面，那条连接的 `inbound`
/// 是 `__nw3_relay:<原 tag>`。规则里写的是原 tag，因此匹配前先归一化；
/// 否则 `inbounds: ["nw3-in"]` 对 NW3 流量永远不成立。
fn inbound_tag(inbound: &str) -> &str {
    inbound
        .strip_prefix(crate::runtime::NW3_RELAY_PREFIX)
        .unwrap_or(inbound)
}

impl CompiledRule {
    pub(super) fn evaluate(
        &self,
        inbound: &str,
        network: Network,
        port: u16,
        domain: Option<&str>,
        resolved: Option<&[IpAddr]>,
    ) -> RuleMatch {
        let base_matched = self.matches_base_conditions(inbound, network, port, domain);
        self.evaluate_after_base(base_matched, resolved)
    }

    pub(crate) fn matches_base_conditions(
        &self,
        inbound: &str,
        network: Network,
        port: u16,
        domain: Option<&str>,
    ) -> bool {
        self.matches_base(inbound, network, port, domain)
    }

    pub(crate) fn evaluate_after_base(
        &self,
        base_matched: bool,
        resolved: Option<&[IpAddr]>,
    ) -> RuleMatch {
        // 基础条件不成立时，**取反仍然要生效**：端口不符已经足以确定
        // 「这条规则不匹配」，取反后就应当是命中，且不需要地址证据。
        let result = if base_matched {
            match self.ip_outcome(resolved) {
                IpOutcome::Always => RuleMatch::Hit,
                IpOutcome::Never => RuleMatch::Miss,
                IpOutcome::NeedIp => RuleMatch::NeedIp,
                IpOutcome::Value(true) => RuleMatch::Hit,
                IpOutcome::Value(false) => RuleMatch::Miss,
            }
        } else {
            RuleMatch::Miss
        };
        // invert 只翻转本条规则，不影响其它规则；未知保持未知。
        if self.invert { result.negate() } else { result }
    }

    /// 判定 IP 维度。
    ///
    /// 设计要点：
    /// - **同一个候选 IP** 必须同时满足 `ip_is_private` 与 CIDR/mmdb 组，
    ///   不能两个条件各自由不同地址满足（否则「命中」没有可指认的依据）。
    /// - 域名未解析时返回 `NeedIp`，交由调用方决定是否解析；
    ///   它不会在 `invert` 下变成命中。
    fn has_mmdb_codes(&self) -> bool {
        #[cfg(feature = "geo")]
        {
            !self.mmdb_codes.is_empty()
        }
        #[cfg(not(feature = "geo"))]
        {
            false
        }
    }

    fn has_geo_ip_used(&self) -> bool {
        #[cfg(feature = "geo")]
        {
            self.geo_ip_used
        }
        #[cfg(not(feature = "geo"))]
        {
            false
        }
    }

    fn has_geo_domain_used(&self) -> bool {
        #[cfg(feature = "geo")]
        {
            self.geo_domain_used
        }
        #[cfg(not(feature = "geo"))]
        {
            false
        }
    }

    fn ip_outcome(&self, resolved: Option<&[IpAddr]>) -> IpOutcome {
        let has_group = !self.ip_set.is_empty() || self.has_mmdb_codes();
        if !self.ip_is_private && !has_group {
            // 完全没有 IP 条件；但如果引用过地理集合且展开为空，
            // 那是「有条件且永远不成立」，不能当成「没有条件」。
            return if self.has_geo_ip_used() {
                IpOutcome::Never
            } else {
                IpOutcome::Always
            };
        }
        if self.has_geo_ip_used() && !has_group {
            return IpOutcome::Never;
        }
        match resolved {
            Some(addresses) if !addresses.is_empty() => {
                IpOutcome::Value(addresses.iter().any(|ip| self.permits_ip(*ip)))
            }
            _ => IpOutcome::NeedIp,
        }
    }

    /// 单个地址是否满足本规则的 IP 条件；`invert` 在整条规则上处理。
    fn permits_ip(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let has_group = !self.ip_set.is_empty() || self.has_mmdb_codes() || self.has_geo_ip_used();
        (!self.ip_is_private || is_private_ip(&ip))
            && (!has_group || self.ip_set.contains(ip) || self.mmdb_hit(ip))
    }

    fn mmdb_hit(&self, ip: IpAddr) -> bool {
        #[cfg(feature = "geo")]
        {
            self.mmdb
                .as_deref()
                .is_some_and(|mmdb| mmdb.matches_any(ip, &self.mmdb_codes))
        }
        #[cfg(not(feature = "geo"))]
        {
            let _ = ip;
            false
        }
    }

    /// 除 `ip_cidrs` 外的全部条件。
    fn matches_base(
        &self,
        inbound: &str,
        network: Network,
        port: u16,
        domain: Option<&str>,
    ) -> bool {
        // 空字段不限制；不同字段取交集，同字段的多个值取并集。
        (self.inbounds.is_empty()
            || self
                .inbounds
                .iter()
                .any(|tag| tag.as_ref() == inbound_tag(inbound)))
            && (self.networks.is_empty() || self.networks.contains(&network))
            // `domains` 与地理展开项已合并入 `domain_group`（同一 OR 组）。
            && if self.domain_group.is_empty() {
                // 配了 geo 却展开为空（例如空分类）时，必须视为「永不匹配」，
                // 不能退化成「没有条件」。
                !self.has_geo_domain_used()
            } else {
                domain.is_some_and(|domain| self.domain_group.matches(domain))
            }
            && (self.domain_suffix.is_empty()
                || domain.is_some_and(|domain| self.domain_suffix.matches(domain)))
            && (self.domain_keyword.is_empty()
                || domain.is_some_and(|domain| {
                    self.domain_keyword
                        .iter()
                        .any(|keyword| domain.contains(keyword.as_ref()))
                }))
            && (self.domain_regex.is_none()
                || domain.is_some_and(|domain| {
                    self.domain_regex
                        .as_ref()
                        .is_some_and(|set| set.is_match(domain))
                }))
            && (self.ports.is_empty()
                || self
                    .ports
                    .iter()
                    .any(|range| (range.start..=range.end).contains(&port)))
    }
}
