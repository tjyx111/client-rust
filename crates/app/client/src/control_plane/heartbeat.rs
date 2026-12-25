//! 账号持有心跳任务，节点会话和游戏捕获不参与在线判定。
use super::{Account, control_origin, fixed_control_client};
use reqwest::{StatusCode, Url, blocking::Client, header};
use std::io::Read;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError, sync_channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub(super) mod device;

pub(crate) struct Heartbeat {
    stop: Option<SyncSender<()>>,
    worker: Option<JoinHandle<Option<String>>>,
}

static ACTIVE_SESSION: std::sync::OnceLock<std::sync::Mutex<Option<String>>> =
    std::sync::OnceLock::new();

pub(crate) fn set_active_session(session_id: Option<String>) {
    if let Ok(mut current) = ACTIVE_SESSION
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
    {
        *current = session_id;
    }
}

// 和 GUI 任务一样，启动槽只用于把本次账号的资源交给具名线程入口。
struct Worker {
    client: Client,
    endpoint: Url,
    bearer: zeroize::Zeroizing<String>,
    events: Receiver<()>,
}
static STARTING: std::sync::Mutex<Option<Worker>> = std::sync::Mutex::new(None);

fn run_heartbeat() -> Option<String> {
    let worker = STARTING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    let Some(worker) = worker else {
        eprintln!("sdk_heartbeat_stopped=missing_worker");
        return None;
    };
    heartbeat_loop(
        &worker.client,
        &worker.endpoint,
        &worker.bearer,
        &worker.events,
    )
}

impl Heartbeat {
    pub(crate) fn start(origin: &str, account: &Account) -> Result<Self, &'static str> {
        let endpoint = control_origin(origin)?
            .join("/v1/sdk/heartbeat")
            .map_err(|_| "control_plane_url")?;
        let client = fixed_control_client()?;
        let (stop, events) = sync_channel(0);
        let Ok(mut pending) = STARTING.lock() else {
            return Err("sdk_heartbeat_worker_start");
        };
        if pending.is_some() {
            return Err("sdk_heartbeat_worker_start");
        }
        *pending = Some(Worker {
            client,
            endpoint,
            bearer: account.token.clone(),
            events,
        });
        let worker = match std::thread::Builder::new()
            .name("sdk-heartbeat".into())
            .spawn(run_heartbeat)
        {
            Ok(worker) => worker,
            Err(error) => {
                *pending = None;
                eprintln!("sdk_heartbeat_worker_start={:?}", error.kind());
                return Err("sdk_heartbeat_worker_start");
            }
        };
        Ok(Self {
            stop: Some(stop),
            worker: Some(worker),
        })
    }

    // 只接收当前账号线程的终态。未完成时不阻塞 GUI，也不跨账号转发拒绝事件。
    pub(crate) fn take_rejection(&mut self) -> Option<String> {
        if !self.worker.as_ref()?.is_finished() {
            return None;
        }
        match self.worker.take()?.join() {
            Ok(rejection) => rejection,
            Err(_panic) => {
                eprintln!("sdk_heartbeat_stop_failed=worker_panic");
                None
            }
        }
    }
}

impl Drop for Heartbeat {
    fn drop(&mut self) {
        set_active_session(None);
        drop(self.stop.take());
        if let Some(worker) = self.worker.take()
            && worker.join().is_err()
        {
            eprintln!("sdk_heartbeat_stop_failed=worker_panic");
        }
    }
}

fn heartbeat_loop(
    client: &Client,
    endpoint: &Url,
    bearer: &str,
    events: &Receiver<()>,
) -> Option<String> {
    // 204 续用同一令牌，不依赖登录时的时间戳或本机时钟。
    while events.try_recv() == Err(TryRecvError::Empty) {
        let next = Instant::now() + Duration::from_secs(10);
        let request_id = match super::new_request_id() {
            Ok(request_id) => request_id,
            Err(reason) => {
                eprintln!("sdk_heartbeat_stopped={reason}");
                return None;
            }
        };
        crate::trace::operation_http_request(&request_id);
        let mut attempt = super::Attempt::new("heartbeat", "", "", &request_id);
        let result = client
            .post(endpoint.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .header("X-Request-Id", request_id.clone())
            .timeout(Duration::from_secs(2))
            .bearer_auth(bearer)
            .body(
                serde_json::json!({
                    "role": "sdk",
                    "session_id": ACTIVE_SESSION
                        .get_or_init(|| std::sync::Mutex::new(None))
                        .lock()
                        .ok()
                        .and_then(|value| value.clone()),
                })
                .to_string(),
            )
            .send();
        crate::trace::event("http_heartbeat", "response");
        match result {
            Ok(mut reply) if reply.status() == StatusCode::NO_CONTENT => {
                attempt.response(&reply);
                record_request_id(&request_id, &reply);
                // HTTP 204 在协议层没有消息体；同时拒绝声明内容的非法响应。
                let empty_headers = reply
                    .headers()
                    .get(header::CONTENT_LENGTH)
                    .is_none_or(|len| len == "0")
                    && !reply.headers().contains_key(header::TRANSFER_ENCODING);
                if empty_headers && matches!(reply.read(&mut [0]), Ok(0)) {
                    attempt.publish("ok");
                    crate::status::heartbeat(0, 204);
                    println!("sdk_heartbeat_ok active=false");
                } else {
                    attempt.publish("invalid_response");
                    crate::status::heartbeat(4, 204);
                    eprintln!("sdk_heartbeat_failed=response_body");
                }
            }
            Ok(reply) => {
                attempt.response(&reply);
                record_request_id(&request_id, &reply);
                let status = reply.status().as_u16();
                crate::status::heartbeat(1, u64::from(status));
                eprintln!("sdk_heartbeat_failed=http_status status={status}");
                let expired = status == StatusCode::UNAUTHORIZED.as_u16();
                if expired {
                    crate::native_udp::request_stop();
                }
                let diagnostic = super::gui_http_error(&mut attempt, reply);
                eprintln!("sdk_heartbeat_http={diagnostic}");
                if expired {
                    return Some(diagnostic);
                }
            }
            Err(error) if error.is_timeout() => {
                attempt.transport("gui_timeout");
                crate::status::heartbeat(2, 0);
                eprintln!("sdk_heartbeat_failed=timeout");
            }
            Err(error) => {
                attempt.transport(&super::gui_transport(&error));
                crate::status::heartbeat(3, 0);
                eprintln!("sdk_heartbeat_failed=transport");
            }
        }
        if events.recv_timeout(next.saturating_duration_since(Instant::now()))
            != Err(RecvTimeoutError::Timeout)
        {
            return None;
        }
    }
    None
}

fn record_request_id(request_id: &str, response: &reqwest::blocking::Response) {
    let response_id = response
        .headers()
        .get("X-Request-Id")
        .and_then(|value| value.to_str().ok());
    let state = match response_id {
        None => "missing",
        Some(value) if !is_uuid(value) => "invalid",
        Some(value) if value == request_id => "matched",
        Some(_) => "reconstructed",
    };
    crate::status::heartbeat_request_ids(
        request_id,
        response_id.filter(|value| is_uuid(value)),
        state,
    );
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.as_bytes().iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}
