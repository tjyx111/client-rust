//! 本机运维记录只保存端点、规则与累计字节，容量固定。
pub mod custom;
use crate::{UdpFlow, udp_host::ProcessRoute, udp_policy::Action};
use serde::Serialize;
use std::collections::BTreeMap;
use std::net::SocketAddrV4;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};

static ENABLED: AtomicBool = AtomicBool::new(false);
static MISSED: AtomicU64 = AtomicU64::new(0);
// 只在驱动启动前或停止后清空。运行期间新增规则只发布一次，读者无需等待写者。
static RULES: std::sync::RwLock<[std::sync::OnceLock<LocalRule>; 32]> =
    std::sync::RwLock::new([const { std::sync::OnceLock::new() }; 32]);
static RULE_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static STATE: LazyLock<Mutex<State>> = LazyLock::new(default_state);
fn default_state() -> Mutex<State> {
    Mutex::new(State::default())
}

#[derive(Default)]
struct State {
    node: String,
    generation: u64,
    next: u64,
    rows: BTreeMap<(&'static str, UdpFlow), Row>,
    rules: Vec<LocalRule>,
}
#[derive(Clone, Serialize)]
struct LocalRule {
    id: u64,
    protocol: String,
    process: String,
    remote: SocketAddrV4,
}
#[derive(Clone, Serialize)]
struct Row {
    id: u64,
    protocol: &'static str,
    process: String,
    local: SocketAddrV4,
    remote: SocketAddrV4,
    action: &'static str,
    rule: String,
    up: u64,
    down: u64,
    state: &'static str,
}
pub fn enable(value: bool) {
    ENABLED.store(value, Ordering::Release);
}
/// # Panics
/// 上一次会话重置异常退出并破坏内部状态。
pub fn session(node: String) {
    let mut s = STATE.lock().expect("operations session");
    RULE_COUNT.store(0, Ordering::Release);
    *RULES.write().expect("session reset") = [const { std::sync::OnceLock::new() }; 32];
    s.generation = s.generation.wrapping_add(1);
    s.node = node;
    s.rows.clear();
    s.rules.clear();
    MISSED.store(0, Ordering::Relaxed);
}
#[must_use]
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Acquire)
}
/// 新流使用本次会话内的精确代理规则，保留控制面阻断优先级。
#[cfg(test)]
fn decide(
    protocol: &'static str,
    flow: UdpFlow,
    process: &str,
    base: Action,
    matched: Option<usize>,
) -> Action {
    decide_scoped(
        protocol,
        flow,
        process,
        base,
        matched,
        ProcessRoute::Policy,
        &crate::udp_policy::RuleDomains::Question(None),
    )
}

pub(crate) fn decide_scoped(
    protocol: &'static str,
    flow: UdpFlow,
    process: &str,
    base: Action,
    matched: Option<usize>,
    scope: ProcessRoute,
    domains: &crate::udp_policy::RuleDomains<'_>,
) -> Action {
    // 桌面策略及显式目标可使用自定义规则，未知进程和范围外流量仍按原范围处理。
    let mut user_id = None;
    let mut action = base;
    if matches!(scope, ProcessRoute::Policy | ProcessRoute::Target)
        && let Some((decision, index)) =
            custom::decide(protocol, process, flow.2, matched.is_some(), domains)
    {
        action = decision;
        user_id = Some(index);
    }
    let mut local_id = None;
    if matches!(scope, ProcessRoute::Policy)
        && user_id.is_none()
        && base == Action::Direct
        && RULE_COUNT.load(Ordering::Acquire) > 0
    {
        let Ok(rules) = RULES.try_read() else {
            // 仅会话换代独占规则槽，旧代规则不能进入新会话。
            return base;
        };
        for slot in rules.iter() {
            let Some(rule) = slot.get() else {
                break;
            };
            if rule.protocol == protocol
                && rule.process.eq_ignore_ascii_case(process)
                && rule.remote == flow.2
            {
                action = Action::Proxy;
                local_id = Some(rule.id);
                break;
            }
        }
    }
    let action = if user_id.is_some() {
        action
    } else {
        scope.action(action)
    };
    if !enabled() {
        return action;
    }
    let Ok(mut s) = STATE.try_lock() else {
        MISSED.fetch_add(1, Ordering::Relaxed);
        return action;
    };
    let key = (protocol, flow);
    if !s.rows.contains_key(&key) && s.rows.len() >= 4096 {
        MISSED.fetch_add(1, Ordering::Relaxed);
        return action;
    }
    let label = match (user_id, local_id) {
        (Some(id), _) => format!("U{id}"),
        (_, Some(id)) => format!("L{id}"),
        _ => match matched {
            Some(i) => format!("G{}", i + 1),
            None => "默认动作".into(),
        },
    };
    let name = match action {
        Action::Direct => "直连",
        Action::Proxy | Action::Redirect => "代理",
        Action::Block => "阻断",
    };
    if let Some(row) = s.rows.get_mut(&key) {
        row.action = name;
        row.rule = label;
        return action;
    }
    s.next += 1;
    let row = Row {
        id: s.next,
        protocol,
        process: process.to_owned(),
        local: flow.1,
        remote: flow.2,
        action: name,
        rule: label,
        up: 0,
        down: 0,
        state: "已判路",
    };
    s.rows.insert(key, row);
    action
}
pub(crate) fn udp_transfer(flow: UdpFlow, inbound: bool, bytes: usize) {
    let protocol = if flow.2.port() == 53 { "DNS" } else { "UDP" };
    let state = if inbound { "已回投" } else { "已发送" };
    transfer(protocol, flow, inbound, bytes, state);
}
pub fn transfer(
    protocol: &'static str,
    flow: UdpFlow,
    inbound: bool,
    count: usize,
    status: &'static str,
) {
    if !enabled() {
        return;
    }
    let Ok(mut s) = STATE.try_lock() else {
        MISSED.fetch_add(1, Ordering::Relaxed);
        return;
    };
    if let Some(row) = s.rows.get_mut(&(protocol, flow)) {
        row.state = status;
        if inbound {
            row.down = row.down.saturating_add(count as u64);
        } else {
            row.up = row.up.saturating_add(count as u64);
        }
    } else {
        MISSED.fetch_add(1, Ordering::Relaxed);
    }
}
#[must_use]
/// # Panics
/// 观测状态的写入者在更新期间异常退出。
pub fn snapshot() -> serde_json::Value {
    let (node, generation, rows, rules) = {
        let s = STATE.lock().expect("operations snapshot");
        (
            s.node.clone(),
            s.generation,
            s.rows.values().cloned().collect::<Vec<_>>(),
            s.rules.clone(),
        )
    };
    serde_json::json!({"node":node,"generation":generation,"rows":rows,"rules":rules,"missed":MISSED.load(Ordering::Relaxed)})
}
/// # Errors
/// 仅接受来自同一会话已观测的直连 TCP/UDP 连接，最多 32 条。
pub fn proxy_rule(generation: u64, id: u64) -> Result<(), &'static str> {
    let mut s = STATE.lock().map_err(|_| "规则状态不可用")?;
    if generation != s.generation || s.node.is_empty() {
        return Err("会话已切换");
    }
    let mut selected = None;
    for row in s.rows.values() {
        if row.id == id {
            selected = Some(row.clone());
            break;
        }
    }
    let row = selected.ok_or("连接已过期")?;
    if row.action != "直连" || row.protocol == "DNS" || row.process.is_empty() {
        return Err("请选择进程已识别的直连 TCP 或 UDP");
    }
    for rule in &s.rules {
        if rule.protocol == row.protocol && rule.remote == row.remote && rule.process == row.process
        {
            return Ok(());
        }
    }
    if s.rules.len() >= 32 {
        return Err("本地规则已满");
    }
    let id = s.rules.len() as u64 + 1;
    let rule = LocalRule {
        id,
        protocol: row.protocol.into(),
        remote: row.remote,
        process: row.process,
    };
    let slots = RULES.read().map_err(|_| "规则不可用")?;
    if slots[s.rules.len()].set(rule.clone()).is_err() {
        return Err("规则槽位已使用");
    }
    s.rules.push(rule);
    RULE_COUNT.store(s.rules.len(), Ordering::Release);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::udp_policy::{RuleDomains, UdpPolicy};

    fn recorded_row(id: u64) -> serde_json::Value {
        let data = snapshot();
        for row in data["rows"].as_array().unwrap() {
            if row["id"] == id {
                return row.clone();
            }
        }
        panic!("missing traffic record {id}");
    }

    #[test]
    fn protocol_actions_and_snapshot_limits() {
        // 进程级观测开关和记录表只在子进程中修改，避免干扰并行的真实判路测试。
        if std::env::var_os("SDK_MATRIX_ISOLATED_TEST").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "operations::tests::protocol_actions_and_snapshot_limits",
                ])
                .env("SDK_MATRIX_ISOLATED_TEST", "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        session("fixture".into());
        enable(true);
        let policy = UdpPolicy::from_game_snapshot(serde_json::json!({
            "game":"cs2", "rules":[
                {"protocol":"tcp","process":"cs2.exe","action":"proxy"},
                {"protocol":"udp","process":"cs2.exe","action":"proxy"},
                {"protocol":"dns","process":"cs2.exe","action":"proxy","resolver":"192.0.2.53:53"},
                {"protocol":"tcp","process":"blocked.exe","action":"block"},
                {"protocol":"udp","process":"blocked.exe","action":"block"},
                {"protocol":"dns","process":"blocked.exe","action":"block"}
            ]
        }))
        .unwrap();
        let local = "192.0.2.1:40500".parse().unwrap();
        let dest = "192.0.2.2:27015".parse().unwrap();
        let dns = "192.0.2.2:53".parse().unwrap();
        let mut id = 0;
        for (process, expected, label) in [
            ("CS2.EXE", Action::Proxy, "代理"),
            ("blocked.exe", Action::Block, "阻断"),
            ("other.exe", Action::Direct, "直连"),
        ] {
            for protocol in ["TCP", "UDP", "DNS"] {
                id += 1;
                let is_dns = protocol == "DNS";
                let remote = if is_dns { dns } else { dest };
                let query = if is_dns { Some("game.test") } else { None };
                let domains = RuleDomains::Question(query);
                let (base, index) = if protocol == "TCP" {
                    policy.tcp_decision(process, remote, &domains)
                } else {
                    let (action, _, rule) =
                        policy.route_with_domains(process, remote, is_dns, query, &domains);
                    (action, rule)
                };
                assert_eq!(
                    decide(protocol, (id, local, remote), process, base, index),
                    expected
                );
                let row = recorded_row(id);
                assert_eq!(row["action"], label);
                assert_eq!(row["protocol"], protocol);
            }
        }
        // 同一 DNS 流的新判定会覆盖上一条显示，不能按行数统计查询次数。
        let flow = (id, local, dns);
        assert_eq!(
            decide("DNS", flow, "other.exe", Action::Block, Some(6)),
            Action::Block
        );
        let data = snapshot();
        assert_eq!(data["rows"].as_array().unwrap().len(), 9);
        assert_eq!(recorded_row(id)["action"], "阻断");
        for next in 10..=4097 {
            assert_eq!(
                decide(
                    "UDP",
                    (next, local, dest),
                    "cs2.exe",
                    Action::Proxy,
                    Some(1)
                ),
                Action::Proxy
            );
        }
        let full = snapshot();
        assert_eq!(full["rows"].as_array().unwrap().len(), 4096);
        assert_eq!(full["missed"], 1);
        session(String::new());
        assert_eq!(snapshot()["missed"], 0);
        assert_eq!(snapshot()["rows"], serde_json::json!([]));
    }

    #[test]
    fn exact_proxy_rule_preserves_block_and_expires_with_session() {
        // 观测开关是进程级状态。在独立测试进程中运行，避免改变并行测试的观测范围。
        if std::env::var_os("SDK_OPS_ISOLATED_TEST").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "operations::tests::exact_proxy_rule_preserves_block_and_expires_with_session",
                ])
                .env("SDK_OPS_ISOLATED_TEST", "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        session("fixture".into());
        enable(true);
        let flow = (
            u64::MAX,
            "127.0.0.1:10123".parse().unwrap(),
            "192.0.2.124:4884".parse().unwrap(),
        );
        assert_eq!(
            decide("UDP", flow, "ops-test.exe", Action::Direct, Some(2)),
            Action::Direct
        );
        udp_transfer(flow, false, 24);
        udp_transfer(flow, true, 35);
        let data = snapshot();
        let generation = data["generation"].as_u64().unwrap();
        let rows = data["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row["rule"], "G3");
        assert_eq!(row["up"], 24);
        assert_eq!(row["down"], 35);
        let id = row["id"].as_u64().unwrap();
        assert!(proxy_rule(generation + 1, id).is_err());
        proxy_rule(generation, id).unwrap();
        enable(false);
        assert_eq!(
            decide("UDP", flow, "ops-test.exe", Action::Direct, None),
            Action::Proxy
        );
        assert_eq!(
            decide("UDP", flow, "ops-test.exe", Action::Block, None),
            Action::Block
        );
        assert_eq!(
            decide("TCP", flow, "ops-test.exe", Action::Direct, None),
            Action::Direct
        );
        session(String::new());
        assert!(proxy_rule(generation, id).is_err());
        assert_eq!(
            decide("UDP", flow, "ops-test.exe", Action::Direct, None),
            Action::Direct
        );
    }
}
