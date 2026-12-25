//! 用户规则快照只在新流判路时读取。已绑定的流不进入这里。
use super::{Action, Ordering, SocketAddrV4};
use crate::udp_policy::{RuleDomains, valid_domain};
use arc_swap::ArcSwapOption;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::sync::{Arc, atomic::AtomicU64};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub process: String,
    pub protocol: String,
    // 旧版文件通过 remote 表示精确端点，不能因为格式更新而放宽条件。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<SocketAddrV4>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_suffix: Option<String>,
    pub action: Action,
    pub enabled: bool,
    pub head: bool,
}

fn excluded_ip(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.octets()[0] == 0 || ip.octets()[0] >= 224
}
impl Rule {
    fn check_target(&self, peer: SocketAddrV4) -> Result<(), &'static str> {
        if self.remote.is_some()
            && (self.dst_ip.is_some() || self.dst_port.is_some() || self.domain_suffix.is_some())
        {
            return Err("不能混用旧版端点和分项条件");
        }
        let (ip, port) = match self.remote {
            Some(addr) => (Some(*addr.ip()), Some(addr.port())),
            None => (self.dst_ip, self.dst_port),
        };
        if ip.is_some_and(excluded_ip)
            || port == Some(0)
            || (self.protocol == "UDP"
                && (port == Some(53) || (ip == Some(*peer.ip()) && port == Some(peer.port()))))
        {
            return Err("目标必须为有效单播 IPv4 和端口，禁止回环、DNS 或隧道自身");
        }
        if let Some(name) = &self.domain_suffix {
            let suffix = name.strip_suffix('.').unwrap_or(name);
            if suffix.ends_with('.') || suffix.starts_with("*.") || !valid_domain(suffix) {
                return Err("域名后缀无效，请填写 example.com 格式");
            }
        }
        Ok(())
    }
    fn matches_target(&self, remote: SocketAddrV4, domains: &RuleDomains<'_>) -> bool {
        if let Some(addr) = self.remote {
            return addr == remote;
        }
        if let Some(ip) = self.dst_ip
            && ip != *remote.ip()
        {
            return false;
        }
        if let Some(port) = self.dst_port
            && port != remote.port()
        {
            return false;
        }
        if let Some(suffix) = &self.domain_suffix {
            return domains.matches(suffix);
        }
        true
    }
}
pub struct Rules {
    peer: SocketAddrV4,
    entries: Vec<Rule>,
    hits: [AtomicU64; 32],
}
static ACTIVE: ArcSwapOption<Rules> = ArcSwapOption::const_empty();

impl Rules {
    /// # Errors
    /// 首部必须在尾部之前。用户规则不能修改 DNS、隧道或回环流量。
    pub fn compile(entries: &[Rule], peer: SocketAddrV4) -> Result<Self, &'static str> {
        if entries.len() > 32 {
            return Err("用户规则最多 32 条");
        }
        let mut tail = false;
        for rule in entries {
            let name = &rule.process;

            if name.len() <= 4
                || name.len() > 255
                || !name.to_ascii_lowercase().ends_with(".exe")
                || name.trim() != name
                || name.contains(['/', '\\', '*', '?', ':', '<', '>', '|', '"'])
                || name.chars().any(char::is_control)
                || !matches!(rule.protocol.as_str(), "TCP" | "UDP")
                || rule.action == Action::Redirect
            {
                return Err("请填写具体 exe 文件名、TCP 或 UDP 和有效动作");
            }
            rule.check_target(peer)?;
            if tail && rule.head {
                return Err("首部规则必须在尾部规则之前");
            }
            tail = !rule.head;
        }
        Ok(Self {
            peer,
            entries: entries.to_vec(),
            hits: [const { AtomicU64::new(0) }; 32],
        })
    }
    fn decide(
        &self,
        protocol: &str,
        process: &str,
        remote: SocketAddrV4,
        matched: bool,
        domains: &RuleDomains<'_>,
    ) -> Option<(Action, usize)> {
        // 目标留空的规则也必须保留基础排除范围。
        if excluded_ip(*remote.ip())
            || remote.port() == 0
            || (protocol == "UDP" && (remote.port() == 53 || remote == self.peer))
        {
            return None;
        }
        for (index, rule) in self.entries.iter().enumerate() {
            if !rule.head && matched {
                break;
            }
            if rule.enabled
                && rule.protocol == protocol
                && rule.process.eq_ignore_ascii_case(process)
                && rule.matches_target(remote, domains)
            {
                self.hits[index].fetch_add(1, Ordering::Relaxed);
                return Some((rule.action, index + 1));
            }
        }
        None
    }
}

pub fn publish(rules: Option<Rules>) {
    ACTIVE.store(rules.map(Arc::new));
}
#[must_use]
pub fn hits() -> Vec<u64> {
    let active = ACTIVE.load();
    let mut counts = Vec::new();
    if let Some(rules) = active.as_ref() {
        for hit in &rules.hits[..rules.entries.len()] {
            counts.push(hit.load(Ordering::Relaxed));
        }
    }
    counts
}
pub(super) fn decide(
    protocol: &str,
    process: &str,
    remote: SocketAddrV4,
    matched: bool,
    domains: &RuleDomains<'_>,
) -> Option<(Action, usize)> {
    ACTIVE
        .load()
        .as_ref()?
        .decide(protocol, process, remote, matched, domains)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ordered_actions_and_limits() {
        let peer = "192.0.2.9:19083".parse().unwrap();
        let remote = "192.0.2.1:443".parse().unwrap();
        let mut rule = Rule {
            process: "curl.exe".into(),
            protocol: "TCP".into(),
            remote: Some(remote),
            dst_ip: None,
            dst_port: None,
            domain_suffix: None,
            action: Action::Block,
            head: true,
            enabled: true,
        };
        let domains = RuleDomains::Question(None);
        let mut last = rule.clone();
        last.action = Action::Direct;
        last.head = false;
        let first = Rules::compile(&[rule.clone(), last.clone()], peer).unwrap();
        assert_eq!(
            first.decide("TCP", "CURL.EXE", remote, true, &domains),
            Some((Action::Block, 1))
        );
        assert_eq!(
            first.decide("UDP", "curl.exe", remote, false, &domains),
            None
        );
        assert_eq!(
            first.decide("TCP", "other.exe", remote, false, &domains),
            None
        );
        assert_eq!(first.decide("TCP", "curl.exe", peer, false, &domains), None);
        rule.enabled = false;
        let second = Rules::compile(&[rule.clone(), last.clone()], peer).unwrap();
        assert_eq!(
            second.decide("TCP", "curl.exe", remote, true, &domains),
            None
        );
        assert_eq!(
            second.decide("TCP", "curl.exe", remote, false, &domains),
            Some((Action::Direct, 2))
        );
        assert!(Rules::compile(&[last, rule.clone()], peer).is_err());
        assert!(Rules::compile(&vec![rule.clone(); 32], peer).is_ok());
        assert!(Rules::compile(&vec![rule.clone(); 33], peer).is_err());
        rule.protocol = "UDP".into();
        for address in [
            "127.0.0.1:1",
            "192.0.2.9:19083",
            "192.0.2.1:53",
            "224.0.0.1:1",
            "192.0.2.1:0",
        ] {
            rule.remote = Some(address.parse().unwrap());
            assert!(Rules::compile(&[rule.clone()], peer).is_err());
        }
        rule.remote = Some(remote);
        rule.process = "*.exe".into();
        assert!(Rules::compile(&[rule], peer).is_err());
    }
    #[test]
    fn optional_targets_and_cached_domains() {
        let peer = "192.0.2.9:19083".parse().unwrap();
        let dest = "192.0.2.1:443".parse().unwrap();
        let none = RuleDomains::Question(None);
        let mut rule:Rule=serde_json::from_str(r#"{"process":"curl.exe","protocol":"UDP","action":"proxy","head":true,"enabled":true}"#).unwrap();
        let any = Rules::compile(std::slice::from_ref(&rule), peer).unwrap();
        assert_eq!(
            any.decide("UDP", "curl.exe", dest, false, &none),
            Some((Action::Proxy, 1))
        );
        for addr in [
            peer,
            "192.0.2.1:53".parse().unwrap(),
            "127.0.0.1:123".parse().unwrap(),
        ] {
            assert_eq!(any.decide("UDP", "curl.exe", addr, false, &none), None);
        }
        rule.dst_port = Some(443);
        rule.dst_ip = Some(*dest.ip());
        rule.domain_suffix = Some("example.test".into());
        let scoped = Rules::compile(std::slice::from_ref(&rule), peer).unwrap();
        let cached = RuleDomains::Cached(Some(Arc::new(vec!["WWW.EXAMPLE.TEST.".into()])));
        assert_eq!(
            scoped.decide("UDP", "curl.exe", dest, false, &cached),
            Some((Action::Proxy, 1))
        );
        assert_eq!(scoped.decide("UDP", "curl.exe", dest, false, &none), None);
        assert_eq!(
            scoped.decide(
                "UDP",
                "curl.exe",
                dest,
                false,
                &RuleDomains::Question(Some("badexample.test"))
            ),
            None
        );
        for addr in ["192.0.2.1:80", "192.0.2.2:443"] {
            assert_eq!(
                scoped.decide("UDP", "curl.exe", addr.parse().unwrap(), false, &cached),
                None
            );
        }
        rule.remote = Some(dest);
        assert!(Rules::compile(std::slice::from_ref(&rule), peer).is_err());
        rule.remote = None;
        for name in ["", "*.test", "a..b", "a.test..", "https://example.test"] {
            rule.domain_suffix = Some(name.into());
            assert!(Rules::compile(std::slice::from_ref(&rule), peer).is_err());
        }
    }
}
