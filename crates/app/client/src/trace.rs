use simple_vpn_foundation::UdpFlow;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
};
use std::{
    hash::{BuildHasher, RandomState},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const CAPACITY: usize = 64;
const SAMPLE_LIMIT: usize = 6;

#[derive(Clone, Copy)]
enum Correlation {
    None,
    Tcp(u64),
    UdpEndpoint(u64),
    UdpFlow(UdpFlow),
}

#[derive(Clone, Copy)]
struct Event {
    stage: &'static str,
    result: &'static str,
    elapsed_us: u64,
    endpoint: Option<u64>,
    flow: Option<u64>,
}

struct Queue {
    events: std::collections::VecDeque<Event>,
    key: RandomState,
    started: Instant,
    started_at_unix_ms: Option<u64>,
    generation: u64,
    operation_id: String,
    http_request_ids: Vec<String>,
    udp_auth_request_id: Option<u64>,
    driver_result: Option<&'static str>,
    forwarding_result: Option<&'static str>,
    active: bool,
}
static ENABLED: AtomicBool = AtomicBool::new(false);
static DROPPED: AtomicU64 = AtomicU64::new(0);
static EVENTS: Mutex<Option<Queue>> = Mutex::new(None);

pub(super) struct Session;

impl Session {
    pub(super) fn start() -> Self {
        let mut events = EVENTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if events.is_none() {
            *events = Some(new_queue());
        }
        DROPPED.store(0, Relaxed);
        ENABLED.store(true, Relaxed);
        Self
    }
}

fn new_queue() -> Queue {
    Queue {
        events: std::collections::VecDeque::with_capacity(CAPACITY),
        key: RandomState::new(),
        started: Instant::now(),
        started_at_unix_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok()),
        generation: 0,
        operation_id: new_operation_id(),
        http_request_ids: Vec::with_capacity(8),
        udp_auth_request_id: None,
        driver_result: None,
        forwarding_result: None,
        active: true,
    }
}

pub(super) fn begin_operation() {
    let mut events = EVENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *events = Some(new_queue());
    DROPPED.store(0, Relaxed);
}

pub(super) fn operation_http_request(request_id: &str) {
    let mut events = EVENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(queue) = events.as_mut() else { return };
    if !queue.active {
        return;
    }
    if queue.http_request_ids.len() < 8 {
        queue.http_request_ids.push(request_id.to_owned());
    }
}

pub(super) fn operation_udp_auth(request_id: u64) {
    let mut events = EVENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(queue) = events.as_mut()
        && queue.active
    {
        queue.udp_auth_request_id = Some(request_id);
    }
}

pub(super) fn operation_phase(stage: &'static str, result: &'static str) {
    let mut events = EVENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(queue) = events.as_mut() else { return };
    if !queue.active {
        return;
    }
    if stage == "driver" {
        queue.driver_result = Some(result);
    }
    if stage == "forwarding" {
        queue.forwarding_result = Some(result);
    }
}

pub(super) fn end_operation() {
    let mut events = EVENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(queue) = events.as_mut() {
        queue.active = false;
    }
}

pub(super) fn operation_snapshot() -> Option<serde_json::Value> {
    let events = EVENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let queue = events.as_ref()?;
    Some(serde_json::json!({
        "operation_id": queue.operation_id,
        "http_request_ids": queue.http_request_ids,
        "udp_auth_request_id": queue.udp_auth_request_id.map(|value| format!("{value:016x}")),
        "driver_result": queue.driver_result,
        "forwarding_result": queue.forwarding_result,
    }))
}

fn new_operation_id() -> String {
    let mut bytes = [0_u8; 16];
    if getrandom::fill(&mut bytes).is_err() {
        return "operation-id-unavailable".into();
    }
    format!("{:032x}", u128::from_be_bytes(bytes))
}

impl Drop for Session {
    fn drop(&mut self) {
        ENABLED.store(false, Relaxed);
        *EVENTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }
}

// 回调只发布常量。锁竞争或容量耗尽时丢弃诊断事件。
pub(super) fn event(stage: &'static str, result: &'static str) {
    publish(stage, result, Correlation::None);
}

pub(super) fn tcp(stage: &'static str, result: &'static str, id: u64) {
    publish(
        stage,
        result,
        if id == 0 {
            Correlation::None
        } else {
            Correlation::Tcp(id)
        },
    );
}

pub(super) fn udp_endpoint(stage: &'static str, result: &'static str, instance: u64) {
    publish(stage, result, Correlation::UdpEndpoint(instance));
}

pub(super) fn udp_flow(stage: &'static str, result: &'static str, flow: UdpFlow) {
    publish(stage, result, Correlation::UdpFlow(flow));
}

pub(super) fn begin_capture() -> Option<fn(&'static str, &'static str, UdpFlow)> {
    if enabled()
        && let Some(queue) = EVENTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
    {
        queue.generation = queue.generation.wrapping_add(1);
        return Some(udp_flow);
    }
    None
}

fn publish(stage: &'static str, result: &'static str, correlation: Correlation) {
    if !ENABLED.load(Relaxed) {
        return;
    }
    let Ok(mut queue) = EVENTS.try_lock() else {
        DROPPED.fetch_add(1, Relaxed);
        return;
    };
    let Some(queue) = queue.as_mut() else { return };
    if queue.events.len() == CAPACITY {
        DROPPED.fetch_add(1, Relaxed);
        return;
    }
    let key = &queue.key;
    let generation = queue.generation;
    let (endpoint, flow) = match correlation {
        Correlation::None => (None, None),
        Correlation::Tcp(id) => (
            Some(key.hash_one((generation, "tcp_endpoint", id))),
            Some(key.hash_one((generation, "tcp_flow", id))),
        ),
        Correlation::UdpEndpoint(instance) => (
            Some(key.hash_one((generation, "udp_endpoint", instance))),
            None,
        ),
        Correlation::UdpFlow(flow) => (
            Some(key.hash_one((generation, "udp_endpoint", flow.0))),
            Some(key.hash_one((generation, "udp_flow", flow))),
        ),
    };
    queue.events.push_back(Event {
        stage,
        result,
        endpoint,
        flow,
        elapsed_us: u64::try_from(queue.started.elapsed().as_micros()).unwrap_or(u64::MAX),
    });
}

pub(super) fn enabled() -> bool {
    ENABLED.load(Relaxed)
}

pub(super) fn delivery_failed(count: u64) {
    DROPPED.fetch_add(count, Relaxed);
}

pub(super) fn snapshot() -> Option<serde_json::Value> {
    if !ENABLED.load(Relaxed) {
        return None;
    }
    let (batch, pending, started_at_unix_ms, operation_id) = {
        let mut queue = EVENTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let queue = queue.as_mut()?;
        let count = queue.events.len().min(SAMPLE_LIMIT);
        let mut batch = [None; SAMPLE_LIMIT];
        for slot in &mut batch[..count] {
            *slot = queue.events.pop_front();
        }
        (
            batch,
            queue.events.len(),
            queue.started_at_unix_ms,
            queue.operation_id.clone(),
        )
    };
    Some(serde_json::json!({
        "events": batch.into_iter().flatten().map(|event|
            serde_json::json!({"stage": event.stage, "result": event.result,
                "elapsed_us": event.elapsed_us,
                "endpoint_id": event.endpoint.map(|value| format!("{value:016x}")),
                "flow_id": event.flow.map(|value| format!("{value:016x}"))})).collect::<Vec<_>>(),
        "started_at_unix_ms": started_at_unix_ms,
        "operation_id": operation_id,
        "pending": pending,
        "dropped_total": DROPPED.load(Relaxed)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_is_disabled_by_default_and_drops_when_full_or_contended() {
        const CHILD_FLAG: &str = "SVPN_TRACE_UNIT_CHILD";
        if std::env::var_os(CHILD_FLAG).is_none() {
            // 独立进程持有全局 trace，避免其他并行 callback 测试混入样本。
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "trace::tests::trace_is_disabled_by_default_and_drops_when_full_or_contended",
                    "--nocapture",
                ])
                .env(CHILD_FLAG, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        event("test", "disabled");
        assert!(snapshot().is_none());
        let session = Session::start();
        let lock = EVENTS.lock().unwrap();
        event("test", "contended");
        drop(lock);
        for _ in 0..=CAPACITY {
            event("test", "queued");
        }
        let sample = snapshot().unwrap();
        assert_eq!(sample["dropped_total"], 2);
        assert_eq!(sample["pending"], CAPACITY - SAMPLE_LIMIT);
        assert_eq!(sample["events"].as_array().unwrap().len(), SAMPLE_LIMIT);
        for _ in 1..CAPACITY.div_ceil(SAMPLE_LIMIT) {
            snapshot().unwrap();
        }
        let local = "192.0.2.20:40001".parse().unwrap();
        let remote = "192.0.2.2:19000".parse().unwrap();
        let first = (1, local, remote);
        let second = (1, local, "192.0.2.2:19001".parse().unwrap());
        udp_endpoint("udp_created", "registered", 1);
        udp_flow("udp_send", "accepted", first);
        udp_flow("udp", "tunnel_sent", second);
        udp_flow("udp_reinject", "posted", first);
        tcp("tcp_connect_request", "pending", 1);
        tcp("tcp_reinject", "posted", 1);
        let sample = snapshot().unwrap();
        let events = sample["events"].as_array().unwrap();
        assert_eq!(events[0]["endpoint_id"], events[1]["endpoint_id"]);
        assert_eq!(events[1]["endpoint_id"], events[2]["endpoint_id"]);
        assert_eq!(events[1]["flow_id"], events[3]["flow_id"]);
        assert_ne!(events[1]["flow_id"], events[2]["flow_id"]);
        assert_ne!(events[1]["endpoint_id"], events[4]["endpoint_id"]);
        assert_eq!(events[4]["flow_id"], events[5]["flow_id"]);
        assert!(
            events
                .windows(2)
                .all(|pair| pair[0]["elapsed_us"].as_u64().unwrap()
                    <= pair[1]["elapsed_us"].as_u64().unwrap())
        );
        assert!(!sample.to_string().contains("192.0.2."));
        assert!(begin_capture().is_some());
        udp_flow("udp_send", "accepted", first);
        assert_ne!(
            snapshot().unwrap()["events"][0]["flow_id"],
            events[1]["flow_id"]
        );
        println!("{sample}");
        drop(session);
        assert!(snapshot().is_none());
        assert!(EVENTS.lock().unwrap().is_none());
    }

    #[test]
    fn operation_is_fresh_when_trace_is_disabled_and_ignores_late_events() {
        begin_operation();
        operation_http_request("00000000-0000-4000-8000-000000000001");
        operation_udp_auth(7);
        operation_phase("driver", "failed");
        operation_phase("forwarding", "finished");
        let first = operation_snapshot().unwrap();
        end_operation();
        operation_http_request("00000000-0000-4000-8000-000000000002");
        assert_eq!(first["http_request_ids"].as_array().unwrap().len(), 1);
        assert_eq!(
            operation_snapshot().unwrap()["http_request_ids"],
            first["http_request_ids"]
        );
        begin_operation();
        let second = operation_snapshot().unwrap();
        assert_ne!(first["operation_id"], second["operation_id"]);
        assert!(second["http_request_ids"].as_array().unwrap().is_empty());
    }
}
