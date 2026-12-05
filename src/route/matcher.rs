//! 域名 OR 匹配组与 `dubhe_core::matcher` 重导出。

use std::collections::HashSet;

pub(super) use dubhe_core::matcher::{IpSet, canonical_cidr};
pub(crate) use dubhe_core::matcher::{SuffixTrie, is_private_ip, normalize_domain};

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
