//! 域名后缀树、域名 OR 匹配组与有序 IP 区间集合。

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use ipnet::IpNet;

pub(super) fn canonical_cidr(net: IpNet) -> IpNet {
    // 只有完全落在 ::ffff:0:0/96 内的前缀才表示 IPv4 规则。
    if let IpNet::V6(v6) = net
        && let Some(prefix) = v6.prefix_len().checked_sub(96)
        && let Some(ip) = v6.network().to_ipv4_mapped()
    {
        return IpNet::V4(ipnet::Ipv4Net::new_assert(ip, prefix));
    }
    net
}

/// 反转标签域名后缀前缀树：O(域名标签数) 匹配，零堆分配。
/// 同时支持「自身及子域」（`Suffix`）与「仅严格子域」（`Subdomain`）。
#[derive(Clone, Debug, Default)]
struct SuffixNode {
    children: HashMap<Box<str>, SuffixNode>,
    match_self_and_sub: bool,
    match_sub_only: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SuffixTrie {
    root: SuffixNode,
    pub(super) len: usize,
}

impl SuffixTrie {
    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn insert_suffix(&mut self, raw: &str) {
        let core = raw.trim_start_matches('.');
        if core.is_empty() {
            return;
        }
        let mut node = &mut self.root;
        for label in core.rsplit('.') {
            node = node.children.entry(Box::<str>::from(label)).or_default();
        }
        if !node.match_self_and_sub {
            node.match_self_and_sub = true;
            self.len += 1;
        }
    }

    #[cfg(feature = "geo")]
    pub(super) fn insert_subdomain(&mut self, raw: &str) {
        let core = raw.trim_start_matches('.');
        if core.is_empty() {
            return;
        }
        let mut node = &mut self.root;
        for label in core.rsplit('.') {
            node = node.children.entry(Box::<str>::from(label)).or_default();
        }
        if !node.match_sub_only {
            node.match_sub_only = true;
            self.len += 1;
        }
    }

    pub(crate) fn matches(&self, domain: &str) -> bool {
        if self.len == 0 {
            return false;
        }
        let mut node = &self.root;
        let mut remaining = domain.len();
        for label in domain.rsplit('.') {
            let Some(next) = node.children.get(label) else {
                return false;
            };
            node = next;
            let remaining_before = remaining.saturating_sub(label.len());
            if node.match_self_and_sub {
                return true;
            }
            // Subdomain 语义：`prefix.ends_with('.') && prefix.len() > 1`，
            // 即在当前匹配后缀前至少存在 1 字节非空标签加 1 字节 '.'。
            if node.match_sub_only && remaining_before > 1 {
                return true;
            }
            remaining = remaining_before.saturating_sub(1);
        }
        false
    }
}

/// 排序合并后的无重叠闭区间 IPv4/IPv6 前缀表：O(log N) 二分查找，无移位溢出。
#[derive(Clone, Debug, Default)]
pub(super) struct IpSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpSet {
    pub(super) fn from_nets(nets: impl IntoIterator<Item = IpNet>) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for net in nets {
            match canonical_cidr(net) {
                IpNet::V4(net) => v4.push((u32::from(net.network()), u32::from(net.broadcast()))),
                IpNet::V6(net) => v6.push((u128::from(net.network()), u128::from(net.broadcast()))),
            }
        }
        Self {
            v4: merge_u32_ranges(v4),
            v6: merge_u128_ranges(v6),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub(super) fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let addr = u32::from(v4);
                let pos = self.v4.partition_point(|&(start, _)| start <= addr);
                pos > 0 && addr <= self.v4[pos - 1].1
            }
            IpAddr::V6(v6) => {
                let addr = u128::from(v6);
                let pos = self.v6.partition_point(|&(start, _)| start <= addr);
                pos > 0 && addr <= self.v6[pos - 1].1
            }
        }
    }
}

fn merge_u32_ranges(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if ranges.len() <= 1 {
        return ranges;
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(end);
            continue;
        }
        merged.push((start, end));
    }
    merged
}

fn merge_u128_ranges(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if ranges.len() <= 1 {
        return ranges;
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(end);
            continue;
        }
        merged.push((start, end));
    }
    merged
}

/// 索引化的域名 OR 匹配组（承载 `domains` 及其展开出的 `geosite:` / `rule_set:` 条目）。
#[derive(Clone, Debug, Default)]
pub(super) struct DomainGroup {
    pub(super) exact: HashSet<Box<str>>,
    pub(super) suffixes: SuffixTrie,
    pub(super) keywords: Vec<Box<str>>,
    pub(super) regex: Option<regex::RegexSet>,
}

impl DomainGroup {
    pub(super) fn is_empty(&self) -> bool {
        self.exact.is_empty()
            && self.suffixes.is_empty()
            && self.keywords.is_empty()
            && self.regex.is_none()
    }

    pub(super) fn matches(&self, domain: &str) -> bool {
        self.exact.contains(domain)
            || self.suffixes.matches(domain)
            || self
                .keywords
                .iter()
                .any(|keyword| domain.contains(keyword.as_ref()))
            || self.regex.as_ref().is_some_and(|set| set.is_match(domain))
    }
}

/// 非公网地址，与 sing-box v1.14.4 的 `!N.IsPublicAddr` 逐条对齐，其定义是：
/// `IsPrivate || IsLoopback || IsMulticast || IsLinkLocalUnicast ||
/// IsInterfaceLocalMulticast || IsUnspecified`。
///
/// 因此**不包含** CGNAT 100.64.0.0/10（Go `netip.IsPrivate` 只认 RFC1918 与
/// fc00::/7），也不包含 IPv4 广播地址。不要凭直觉扩充这个集合。
pub(crate) fn is_private_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_link_local()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_multicast() || v6.is_unspecified()
                // fc00::/7：Go IsPrivate 的 IPv6 部分
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                // fe80::/10：Go IsLinkLocalUnicast
                || (v6.segments()[0] & 0xffc0) == 0xfe80
            // ff01::/16：Go IsInterfaceLocalMulticast（被 is_multicast 覆盖）
        }
    }
}

pub(crate) fn normalize_domain(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}
