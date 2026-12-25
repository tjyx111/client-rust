//! UDP 会话规则在启动时编译。规则表只读，流绑定由数据面持有。
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddrV4};

use crate::UdpFlow;

const MAX_RULES: usize = 64;
const MAX_FLOWS: usize = 4096;
pub const MAX_GAME_RULES_BODY: usize = 16_384;

/// 校验控制面返回的游戏规则候选，保留服务端顺序。
///
/// # Errors
/// 响应超限、JSON 不合法或任一字段不符合游戏级规则合同。
pub fn parse_game_rules(bytes: &[u8], game: &str) -> Result<serde_json::Value, &'static str> {
    if bytes.len() > MAX_GAME_RULES_BODY {
        return Err("game_rules_size");
    }
    let snapshot: serde_json::Value = match serde_json::from_slice(bytes) {
        Ok(snapshot) => snapshot,
        Err(_) => return Err("game_rules_json"),
    };
    let Some(rules) = snapshot["rules"].as_array() else {
        return Err("game_rules_schema");
    };
    if snapshot["schema_version"].as_u64() != Some(1)
        || snapshot["game"].as_str() != Some(game)
        || snapshot["rule_version"].as_u64().is_none()
        || rules.len() > MAX_RULES
    {
        return Err("game_rules_schema");
    }
    // revision 只用于描述，不能用它推断版本或区服。
    if let Some(description) = snapshot.get("revision") {
        let Some(revision) = description.as_str() else {
            return Err("game_rules_schema");
        };
        if revision.is_empty() || revision.len() > 128 || revision.chars().any(char::is_control) {
            return Err("game_rules_schema");
        }
    }
    for rule in rules {
        let protocol = rule["protocol"].as_str();
        let action = rule["action"].as_str();
        if !matches!(protocol, Some("dns" | "udp" | "tcp"))
            || !matches!(action, Some("direct" | "block" | "proxy"))
            || (protocol == Some("dns")
                && action == Some("proxy")
                && rule.get("resolver").is_none())
        {
            return Err("game_rules_rule");
        }
        let Some(fields) = rule.as_object() else {
            return Err("game_rules_rule");
        };
        for (key, value) in fields {
            let valid = match key.as_str() {
                "protocol" | "action" => true,
                "process" => value.as_str().is_some_and(|name| {
                    !name.is_empty()
                        && name.len() <= 260
                        && !name.contains(['/', '\\'])
                        && !name.chars().any(char::is_control)
                }),
                "domain_suffix" => value.as_str().is_some_and(|suffix| {
                    let suffix = suffix.strip_suffix('.').unwrap_or(suffix);
                    !suffix.starts_with("*.") && !suffix.ends_with('.') && valid_domain(suffix)
                }),
                "dst_ip" => value
                    .as_str()
                    .is_some_and(|ip| ip.parse::<Ipv4Addr>().is_ok()),
                "dst_port" => value
                    .as_u64()
                    .is_some_and(|port| (1..=65_535).contains(&port)),
                "resolver" => {
                    protocol == Some("dns")
                        && action == Some("proxy")
                        && value.as_str().is_some_and(|address| {
                            address.parse::<SocketAddrV4>().is_ok_and(|resolver| {
                                resolver.port() != 0
                                    && !resolver.ip().is_unspecified()
                                    && !resolver.ip().is_broadcast()
                                    && !resolver.ip().is_multicast()
                            })
                        })
                }
                _ => false,
            };
            if !valid {
                return Err("game_rules_rule");
            }
        }
    }
    Ok(snapshot)
}

#[derive(Clone, Copy, Debug, Deserialize, serde::Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Direct,
    Block,
    Proxy,
    Redirect,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum Protocol {
    Udp,
    Dns,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    game_id: String,
    platform: u32,
    game_area: u32,
    proxy_mode: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u32,
    scope: Scope,
    owned_processes: Vec<String>,
    dns_default: Action,
    rules: Vec<Rule>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    id: String,
    priority: u32,
    #[serde(rename = "match")]
    conditions: Conditions,
    action: Action,
    target: Option<String>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Conditions {
    protocols: Vec<Protocol>,
    #[serde(default)]
    processes: Vec<String>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    ips: Vec<Prefix>,
    #[serde(default)]
    ports: Vec<Port>,
}

#[derive(Clone, Deserialize)]
#[serde(try_from = "String")]
struct Prefix(u32, u32);

impl TryFrom<String> for Prefix {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let (addr, bits) = value.split_once('/').unwrap_or((&value, "32"));
        let ip: Ipv4Addr = addr.parse().map_err(|_| "udp-rule-ip")?;
        let bits: u32 = bits.parse().map_err(|_| "udp-rule-prefix")?;
        if bits > 32 {
            return Err("udp-rule-prefix");
        }
        let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
        Ok(Self(u32::from(ip) & mask, mask))
    }
}

#[derive(Clone, Deserialize)]
#[serde(try_from = "String")]
struct Port(u16, u16);

impl TryFrom<String> for Port {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        let (start, end) = value.split_once('-').unwrap_or((&value, &value));
        let start = start.parse().map_err(|_| "udp-rule-port")?;
        let end = end.parse().map_err(|_| "udp-rule-port")?;
        if start == 0 || start > end {
            return Err("udp-rule-port");
        }
        Ok(Self(start, end))
    }
}

pub struct UdpPolicy {
    scope: (String, u32),
    owners: Vec<String>,
    udp: Vec<Rule>,
    dns: Vec<Rule>,
    remote: Option<Vec<GameRule>>,
}

#[derive(Deserialize)]
struct GameRule {
    protocol: String,
    process: Option<String>,
    domain_suffix: Option<String>,
    dst_ip: Option<Ipv4Addr>,
    dst_port: Option<u16>,
    action: Action,
    resolver: Option<SocketAddrV4>,
}

/// DNS 请求直接匹配问题名，普通新流按目的 IP 查询本会话学习的域名。
pub(crate) enum RuleDomains<'a> {
    Question(Option<&'a str>),
    Cached(Option<std::sync::Arc<Vec<String>>>),
}

impl RuleDomains<'_> {
    pub(crate) fn matches(&self, suffix: &str) -> bool {
        match self {
            Self::Question(Some(name)) => domain_matches(name, suffix),
            Self::Question(None) => false,
            Self::Cached(names) => {
                if let Some(names) = names {
                    for name in names.iter() {
                        if domain_matches(name, suffix) {
                            return true;
                        }
                    }
                }
                false
            }
        }
    }
}

impl UdpPolicy {
    /// 将已校验响应一次编译为会话拥有的规则，保留声明顺序。
    ///
    /// # Errors
    /// 候选缺少规则数组或规则转换失败。
    pub fn from_game_snapshot(mut snapshot: serde_json::Value) -> Result<Self, String> {
        let mut rules: Vec<GameRule> =
            serde_json::from_value(snapshot["rules"].take()).map_err(|_| "game_rules_compile")?;
        // 通配进程与省略进程条件等价。在加载快照时统一，逐包匹配无需处理特例。
        for rule in &mut rules {
            if rule.process.as_deref() == Some("*") {
                rule.process = None;
            }
        }
        Ok(Self {
            scope: (
                snapshot["game"].as_str().ok_or("game_rules_schema")?.into(),
                0,
            ),
            owners: Vec::new(),
            udp: Vec::new(),
            dns: Vec::new(),
            remote: Some(rules),
        })
    }

    /// 返回首条匹配规则及其 DNS 上游。
    #[must_use]
    pub fn route(
        &self,
        process: &str,
        dest: SocketAddrV4,
        dns: bool,
        domain: Option<&str>,
    ) -> (Action, Option<SocketAddrV4>) {
        let (action, resolver, _) =
            self.route_with_domains(process, dest, dns, domain, &RuleDomains::Question(domain));
        (action, resolver)
    }

    pub(crate) fn route_with_domains(
        &self,
        process: &str,
        dest: SocketAddrV4,
        dns: bool,
        domain: Option<&str>,
        domains: &RuleDomains<'_>,
    ) -> (Action, Option<SocketAddrV4>, Option<usize>) {
        let Some(rules) = &self.remote else {
            return (self.decide(process, dest, dns, domain), None, None);
        };
        Self::route_remote(
            rules,
            process,
            dest,
            if dns { "dns" } else { "udp" },
            domains,
        )
    }

    pub(crate) fn route_tcp(
        &self,
        process: &str,
        dest: SocketAddrV4,
        domains: &RuleDomains<'_>,
    ) -> Action {
        self.tcp_decision(process, dest, domains).0
    }
    pub(crate) fn tcp_decision(
        &self,
        process: &str,
        dest: SocketAddrV4,
        domains: &RuleDomains,
    ) -> (Action, Option<usize>) {
        match &self.remote {
            Some(rules) => {
                let (action, _, index) = Self::route_remote(rules, process, dest, "tcp", domains);
                (action, index)
            }
            None => (Action::Direct, None),
        }
    }

    fn route_remote(
        rules: &[GameRule],
        process: &str,
        dest: SocketAddrV4,
        protocol: &str,
        domains: &RuleDomains<'_>,
    ) -> (Action, Option<SocketAddrV4>, Option<usize>) {
        let mut process_fallback = None;
        for (index, rule) in rules.iter().enumerate() {
            if rule.protocol != protocol {
                continue;
            }
            match &rule.process {
                Some(name) if !name.eq_ignore_ascii_case(process) => continue,
                _ => {}
            }
            if rule.process.is_some()
                && rule.dst_ip.is_none()
                && rule.dst_port.is_none()
                && rule.domain_suffix.is_none()
            {
                // 同进程、同协议的兜底仅在目标规则均未命中时生效。
                process_fallback.get_or_insert((rule.action, rule.resolver, Some(index)));
                continue;
            }
            match rule.dst_ip {
                Some(ip) if ip != *dest.ip() => continue,
                _ => {}
            }
            match rule.dst_port {
                Some(port) if port != dest.port() => continue,
                _ => {}
            }
            match &rule.domain_suffix {
                Some(suffix) if !domains.matches(suffix) => continue,
                _ => {}
            }
            return (rule.action, rule.resolver, Some(index));
        }
        process_fallback.unwrap_or((Action::Direct, None, None))
    }

    #[must_use]
    pub(crate) fn is_remote(&self) -> bool {
        self.remote.is_some()
    }

    /// 编译会话独占的规则。当前宿主只有主隧道路由。
    ///
    /// # Errors
    /// 版本、范围、容量、规则格式或出口无效。
    pub fn compile(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > 64 * 1024 {
            return Err("udp-policy-size".into());
        }
        let config: Config =
            serde_json::from_slice(bytes).map_err(|e| format!("udp-policy-json: {e}"))?;
        if config.version != 1
            || config.scope.game_id.trim().is_empty()
            || config.scope.platform != 3
            || config.scope.proxy_mode != "process"
            || config.dns_default != Action::Direct
        {
            return Err("udp-policy-scope".into());
        }
        if config.rules.len() > MAX_RULES
            || config.owned_processes.len() > 512
            || config
                .owned_processes
                .iter()
                .any(|name| name.trim().is_empty() || name.len() > 260)
        {
            return Err("udp-policy-capacity".into());
        }
        let mut policy = Self {
            scope: (config.scope.game_id, config.scope.game_area),
            owners: config.owned_processes,
            udp: Vec::new(),
            dns: Vec::new(),
            remote: None,
        };
        let mut ids = HashSet::new();
        let mut values = policy.owners.len();
        for rule in config.rules {
            let c = &rule.conditions;
            let sizes = [
                c.processes.len(),
                c.domains.len(),
                c.ips.len(),
                c.ports.len(),
            ];
            values += sizes.iter().sum::<usize>();
            if rule.id.trim().is_empty()
                || !ids.insert(rule.id.clone())
                || c.protocols.is_empty()
                || c.protocols.len() > 2
                || sizes.iter().all(|&len| len == 0)
                || sizes.iter().any(|&len| len > 512)
                || values > 1024
                || c.processes
                    .iter()
                    .any(|p| p.trim().is_empty() || p.len() > 260)
                || c.domains.iter().any(|name| !valid_domain(name))
            {
                return Err(format!("udp-policy-invalid-rule: {}", rule.id));
            }
            if rule.action == Action::Redirect {
                if rule.target.as_deref() != Some("primary") {
                    return Err(format!("udp-policy-exit-not-ready: {}", rule.id));
                }
            } else if rule.target.is_some() {
                return Err(format!("udp-policy-unexpected-target: {}", rule.id));
            }
            if c.protocols.iter().any(|p| matches!(p, Protocol::Udp)) {
                if !c.domains.is_empty() {
                    return Err(format!(
                        "udp-policy-domain-evidence-unavailable: {}",
                        rule.id
                    ));
                }
                policy.udp.push(rule.clone());
            }
            if c.protocols.iter().any(|p| matches!(p, Protocol::Dns)) {
                policy.dns.push(rule);
            }
        }
        for rules in [&mut policy.udp, &mut policy.dns] {
            // 稳定排序保留同优先级的声明顺序。
            rules.sort_by_key(|r| (r.action != Action::Block, r.priority));
        }
        Ok(policy)
    }

    #[must_use]
    pub fn scope(&self) -> (&str, u32) {
        (&self.scope.0, self.scope.1)
    }

    #[must_use]
    pub fn decide(
        &self,
        process: &str,
        remote: SocketAddrV4,
        dns: bool,
        query: Option<&str>,
    ) -> Action {
        let name = process.rsplit(['/', '\\']).next().unwrap_or(process);
        if !self.owners.iter().any(|p| p.eq_ignore_ascii_case(name)) {
            return Action::Direct;
        }
        let rules = if dns { &self.dns } else { &self.udp };
        rules
            .iter()
            .find(|rule| rule.conditions.matches(name, remote, query))
            .map_or(Action::Direct, |rule| rule.action)
    }
}

pub(crate) fn domain_matches(name: &str, suffix: &str) -> bool {
    let name = name.trim_end_matches('.');
    let suffix = suffix.trim_end_matches('.');
    if name.eq_ignore_ascii_case(suffix) {
        return true;
    }
    name.len()
        .checked_sub(suffix.len() + 1)
        .is_some_and(|offset| {
            name.as_bytes()[offset] == b'.'
                && name
                    .get(offset + 1..)
                    .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
        })
}

pub(crate) fn valid_domain(name: &str) -> bool {
    let name = name
        .strip_prefix("*.")
        .unwrap_or(name)
        .trim_end_matches('.');
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

impl Conditions {
    fn matches(&self, process: &str, remote: SocketAddrV4, query: Option<&str>) -> bool {
        (self.processes.is_empty()
            || self
                .processes
                .iter()
                .any(|p| p.eq_ignore_ascii_case(process)))
            && (self.ips.is_empty()
                || self
                    .ips
                    .iter()
                    .any(|p| u32::from(*remote.ip()) & p.1 == p.0))
            && (self.ports.is_empty()
                || self
                    .ports
                    .iter()
                    .any(|p| (p.0..=p.1).contains(&remote.port())))
            && (self.domains.is_empty()
                || query.is_some_and(|query| {
                    let query = query.trim_end_matches('.');
                    self.domains.iter().any(|pattern| {
                        let pattern = pattern.trim_end_matches('.');
                        if let Some(suffix) = pattern.strip_prefix("*.") {
                            query
                                .len()
                                .checked_sub(suffix.len() + 1)
                                .is_some_and(|dot| {
                                    query.as_bytes().get(dot) == Some(&b'.')
                                        && query
                                            .get(dot + 1..)
                                            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
                                })
                        } else {
                            query.eq_ignore_ascii_case(pattern)
                        }
                    })
                }))
    }
}

/// 每个宿主只持有一个会话的流绑定。
pub(crate) struct UdpFlows {
    endpoints: HashMap<u64, HashMap<(SocketAddrV4, SocketAddrV4), Action>>,
    count: usize,
}

impl UdpFlows {
    pub(crate) fn new() -> Self {
        Self {
            endpoints: HashMap::with_capacity(MAX_FLOWS),
            count: 0,
        }
    }

    pub(crate) fn action(&self, flow: UdpFlow) -> Option<Action> {
        self.endpoints.get(&flow.0)?.get(&(flow.1, flow.2)).copied()
    }

    pub(crate) fn decide(
        &mut self,
        flow: UdpFlow,
        selected: Action,
    ) -> Result<Action, &'static str> {
        if let Some(action) = self.action(flow) {
            return Ok(action);
        }
        if self.count >= MAX_FLOWS {
            return Err("udp-flow-full");
        }
        let action = selected;
        self.endpoints
            .entry(flow.0)
            .or_default()
            .insert((flow.1, flow.2), action);
        self.count += 1;
        Ok(action)
    }

    pub(crate) fn close(&mut self, flow: UdpFlow) {
        if let Some(actions) = self.endpoints.get_mut(&flow.0) {
            self.count -= usize::from(actions.remove(&(flow.1, flow.2)).is_some());
            if actions.is_empty() {
                self.endpoints.remove(&flow.0);
            }
        }
    }

    pub(crate) fn close_endpoint(&mut self, endpoint: u64) {
        if let Some(actions) = self.endpoints.remove(&endpoint) {
            self.count -= actions.len();
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn cs2_snapshot_routes_steam_game_and_process_independent_traffic() {
        let policy = UdpPolicy::from_game_snapshot(serde_json::json!({
            "game":"cs2", "rules":[
                {"process":"steam.exe","protocol":"udp","action":"proxy"},
                {"process":"cs2.exe","protocol":"udp","action":"direct"},
                {"process":"steamwebhelper.exe","protocol":"tcp","action":"block"},
                {"process":"steam.exe","protocol":"dns","action":"block"},
                {"protocol":"udp","dst_port":27015,"action":"block"}
            ]
        }))
        .unwrap();
        let ordinary = "192.0.2.10:4000".parse().unwrap();
        let special = "192.0.2.10:27015".parse().unwrap();
        assert_eq!(
            policy.route("Steam.exe", ordinary, false, None).0,
            Action::Proxy
        );
        assert_eq!(
            policy.route("cs2.exe", ordinary, false, None).0,
            Action::Direct
        );
        assert_eq!(
            policy.route("helper.exe", special, false, None).0,
            Action::Block
        );
        assert_eq!(
            policy
                .route("steam.exe", ordinary, true, Some("game.test"))
                .0,
            Action::Block
        );
        assert_eq!(
            policy.route_tcp("steamwebhelper.exe", ordinary, &RuleDomains::Question(None)),
            Action::Block
        );
    }

    #[test]
    fn remote_game_target_rules_keep_wire_order_before_process_fallback() {
        use super::{Action, UdpPolicy, parse_game_rules};
        let rules = br#"{
          "schema_version":1,"revision":"process-fallback","game":"cs2","rule_version":1,
          "rules":[
            {"protocol":"udp","process":"cs2.exe","action":"proxy"},
            {"protocol":"udp","process":"cs2.exe","action":"block"},
            {"protocol":"udp","dst_ip":"192.0.2.4","dst_port":443,"action":"block"},
            {"protocol":"udp","process":"cs2.exe","domain_suffix":"example.test","action":"direct"},
            {"protocol":"udp","dst_ip":"192.0.2.4","action":"block"},
            {"protocol":"tcp","process":"cs2.exe","action":"proxy"},
            {"protocol":"tcp","dst_ip":"192.0.2.4","action":"direct"},
            {"protocol":"dns","process":"cs2.exe","action":"proxy","resolver":"192.0.2.53:53"},
            {"protocol":"dns","domain_suffix":"blocked.test","action":"block"}
          ]
        }"#;
        let policy =
            UdpPolicy::from_game_snapshot(parse_game_rules(rules, "cs2").unwrap()).unwrap();
        for (name, dest, domain, expected) in [
            (
                "CS2.EXE",
                "192.0.2.4:443",
                Some("example.test"),
                Action::Block,
            ),
            (
                "cs2.exe",
                "192.0.2.4:444",
                Some("example.test"),
                Action::Direct,
            ),
            ("cs2.exe", "192.0.2.4:444", None, Action::Block),
            ("cs2.exe", "192.0.2.5:443", None, Action::Proxy),
            (
                "other.exe",
                "192.0.2.5:443",
                Some("example.test"),
                Action::Direct,
            ),
        ] {
            let dest = dest.parse().unwrap();
            assert_eq!(
                policy.route(name, dest, false, domain).0,
                expected,
                "{name} {dest}"
            );
        }
        let other_target = "192.0.2.5:443".parse().unwrap();
        assert_eq!(
            policy.route_tcp("cs2.exe", other_target, &RuleDomains::Question(None)),
            Action::Proxy
        );
        assert_eq!(
            policy.route_tcp(
                "cs2.exe",
                "192.0.2.4:443".parse().unwrap(),
                &RuleDomains::Question(None)
            ),
            Action::Direct
        );
        let resolver = "192.0.2.53:53".parse().unwrap();
        assert_eq!(
            policy.route("cs2.exe", resolver, true, Some("blocked.test")),
            (Action::Block, None)
        );
        assert_eq!(
            policy.route("cs2.exe", resolver, true, Some("elsewhere.test")),
            (Action::Proxy, Some(resolver))
        );
        assert_eq!(
            policy.route("other.exe", resolver, true, Some("elsewhere.test")),
            (Action::Direct, None)
        );
    }

    #[test]
    fn remote_game_rules_validate_the_whole_candidate_in_wire_order() {
        fn parse(value: &serde_json::Value) -> Result<serde_json::Value, &'static str> {
            super::parse_game_rules(&serde_json::to_vec(value).unwrap(), "cs2")
        }

        let mut candidate = serde_json::json!({
            "schema_version": 1, "revision": "lab-1", "game": "cs2", "rule_version":1,
            "rules": [
                {"protocol":"dns","process":"svchost.exe","domain_suffix":"game.test.",
                 "action":"proxy","resolver":"192.0.2.53:53"},
                {"protocol":"udp","action":"direct"}
            ]
        });
        assert_eq!(parse(&candidate).unwrap(), candidate);
        candidate["rules"][0]["action"] = serde_json::json!("direct");
        assert_eq!(parse(&candidate), Err("game_rules_rule"));
        candidate["rules"] = serde_json::json!([]);
        assert!(parse(&candidate).is_ok());
        let rule = serde_json::json!({"protocol":"udp","action":"direct"});
        candidate["rules"] = serde_json::json!(vec![rule.clone(); super::MAX_RULES]);
        assert!(parse(&candidate).is_ok());
        candidate["rules"].as_array_mut().unwrap().push(rule);
        assert_eq!(parse(&candidate), Err("game_rules_schema"));
        candidate["rules"] = serde_json::json!([]);
        let mut bytes = serde_json::to_vec(&candidate).unwrap();
        bytes.resize(super::MAX_GAME_RULES_BODY, b' ');
        assert!(super::parse_game_rules(&bytes, "cs2").is_ok());
        bytes.push(b' ');
        assert_eq!(
            super::parse_game_rules(&bytes, "cs2"),
            Err("game_rules_size")
        );
        candidate["schema_version"] = serde_json::json!(2);
        assert_eq!(parse(&candidate), Err("game_rules_schema"));
    }

    use super::*;

    #[test]
    fn wildcard_matches_known_and_unknown_processes() {
        let rules = serde_json::json!({"game":"cs2","rules":[
            {"protocol":"udp","process":"steam.exe","dst_port":1234,"action":"proxy"},
            {"protocol":"udp","process":"*","dst_port":1234,"action":"block"}
        ]});
        let policy = UdpPolicy::from_game_snapshot(rules).unwrap();
        let dest = "192.0.2.1:1234".parse().unwrap();
        assert_eq!(
            policy.route("steam.exe", dest, false, None).0,
            Action::Proxy
        );
        for process in ["", "helper.exe"] {
            assert_eq!(policy.route(process, dest, false, None).0, Action::Block);
        }
    }

    #[test]
    fn snapshot_matches_game_and_requires_integer_version() {
        let bytes = br#"{"schema_version":1,"rule_version":10001,"game":"chess","rules":[]}"#;
        let candidate = super::parse_game_rules(bytes, "chess").unwrap();
        assert_eq!(
            super::UdpPolicy::from_game_snapshot(candidate)
                .unwrap()
                .scope()
                .0,
            "chess"
        );
        assert_eq!(
            super::parse_game_rules(bytes, "other"),
            Err("game_rules_schema")
        );
        let mut value: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        value["area"] = serde_json::json!("south");
        for version in [0, 1, u64::MAX] {
            value["rule_version"] = serde_json::json!(version);
            let encoded = serde_json::to_vec(&value).unwrap();
            assert_eq!(parse_game_rules(&encoded, "chess").unwrap(), value);
        }
        value.as_object_mut().unwrap().remove("rule_version");
        value["revision"] = serde_json::json!("old-area-v1");
        assert_eq!(
            parse_game_rules(&serde_json::to_vec(&value).unwrap(), "chess"),
            Err("game_rules_schema")
        );
        for invalid in [
            "null",
            "true",
            "-1",
            "1.5",
            "1.0",
            r#""1""#,
            "18446744073709551616",
        ] {
            let encoded = format!(
                r#"{{"schema_version":1,"game":"chess","rule_version":{invalid},"rules":[]}}"#
            );
            assert_eq!(
                parse_game_rules(encoded.as_bytes(), "chess"),
                Err("game_rules_schema"),
                "{invalid}"
            );
        }
        value["rule_version"] = serde_json::json!(1);
        for invalid in [
            serde_json::Value::Null,
            serde_json::json!(42),
            serde_json::json!(""),
            serde_json::json!("bad\n"),
            serde_json::json!("x".repeat(129)),
        ] {
            value["revision"] = invalid;
            assert_eq!(
                parse_game_rules(&serde_json::to_vec(&value).unwrap(), "chess"),
                Err("game_rules_schema")
            );
        }
    }

    #[test]
    fn game_is_configuration_and_unknown_exit_is_rejected() {
        let bytes = include_bytes!("../../../../fixtures/design-freeze/udp-policy-cs2.json");
        let policy = UdpPolicy::compile(bytes).unwrap();
        let dns = "192.0.2.53:53".parse().unwrap();
        assert_eq!(policy.scope(), ("cs2", 0));
        assert_eq!(
            policy.decide("svchost.exe", dns, true, Some("x.steamserver.net")),
            Action::Proxy
        );
        assert_eq!(
            policy.decide("svchost.exe", dns, true, Some("steamserver.net")),
            Action::Direct
        );
        assert_eq!(
            policy.decide("other.exe", dns, true, Some("x.steamserver.net")),
            Action::Direct
        );
        let unknown = std::str::from_utf8(bytes).unwrap().replace(
            r#""action": "proxy""#,
            r#""action": "redirect", "target": "missing""#,
        );
        assert!(
            matches!(UdpPolicy::compile(unknown.as_bytes()), Err(error) if error.starts_with("udp-policy-exit-not-ready"))
        );
    }

    #[test]
    fn ordinary_flow_reuses_verdict_until_closed_and_instances_are_independent() {
        let mut flows = UdpFlows::new();
        let flow = (
            1,
            "192.0.2.1:40000".parse().unwrap(),
            "192.0.2.2:27015".parse().unwrap(),
        );
        assert_eq!(flows.decide(flow, Action::Redirect), Ok(Action::Redirect));
        assert_eq!(flows.decide(flow, Action::Direct), Ok(Action::Redirect));
        let reused = (2, flow.1, flow.2);
        assert_eq!(flows.decide(reused, Action::Direct), Ok(Action::Direct));
        flows.close(flow);
        assert_eq!(flows.decide(flow, Action::Block), Ok(Action::Block));
        assert_eq!(flows.decide(reused, Action::Direct), Ok(Action::Direct));
    }
}
