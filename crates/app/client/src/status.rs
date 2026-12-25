//! 状态管道只复制进程内原子量。生命周期由普通入口持有。
use serde_json::{Value, json};
use simple_vpn_foundation::vpn_v02::{ReauthObservation, ReauthOutcome};
use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::null_mut,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc::{SyncSender, sync_channel},
    },
    thread::JoinHandle,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_NO_DATA, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, GetLastError,
        INVALID_HANDLE_VALUE, LocalFree,
    },
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        },
        GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_GROUPS, TOKEN_QUERY, TokenLogonSid,
    },
    Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_OUTBOUND, WriteFile},
    System::{
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_NOWAIT,
            PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE,
        },
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

pub(super) const PENDING: u64 = 1;
pub(super) const READY: u64 = 2;
pub(super) const FAILED: u64 = 3;
pub(super) const STOPPED: u64 = 4;
pub(super) static LOGIN: AtomicU64 = AtomicU64::new(0);
pub(super) static ADMISSION: AtomicU64 = AtomicU64::new(0);
pub(super) static DRIVER: AtomicU64 = AtomicU64::new(0);
pub(super) static WORKER: AtomicU64 = AtomicU64::new(0);
pub(super) static SESSION: AtomicU64 = AtomicU64::new(0);

static STARTED: OnceLock<Instant> = OnceLock::new();
static REAUTH: AtomicU64 = AtomicU64::new(0);
const REAUTH_ELAPSED_BITS: u32 = 22;
const REAUTH_START_MAX: u64 = (1 << (64 - REAUTH_ELAPSED_BITS - 2)) - 1;
const REAUTH_ELAPSED_MAX: u64 = (1 << REAUTH_ELAPSED_BITS) - 1;

pub(super) fn set_started(started: Instant) {
    STARTED.get_or_init(|| started);
}

pub(super) fn reset_reauth() {
    REAUTH.store(0, Relaxed);
}

fn encode_reauth(started: Instant, observation: ReauthObservation) -> u64 {
    let (stage, finished) = match observation.outcome {
        None => (1, observation.started),
        Some(ReauthOutcome::Succeeded(at)) => (2, at),
        Some(ReauthOutcome::TimedOut(at)) => (3, at),
    };
    let millis = |at: Instant| at.saturating_duration_since(started).as_millis();
    let first = millis(observation.started);
    let elapsed = u64::try_from(millis(finished).saturating_sub(first))
        .unwrap_or(u64::MAX)
        .min(REAUTH_ELAPSED_MAX);
    let first = u64::try_from(first)
        .unwrap_or(u64::MAX)
        .min(REAUTH_START_MAX);
    // 一次原子写发布整条观测，查询与转发线程之间无需锁或重试。
    (first << (REAUTH_ELAPSED_BITS + 2)) | (elapsed << 2) | stage
}

pub(super) fn publish_reauth(observation: ReauthObservation) {
    if let Some(&started) = STARTED.get() {
        REAUTH.store(encode_reauth(started, observation), Relaxed);
    }
}

fn reauth_snapshot(encoded: u64) -> Option<Value> {
    let (state, terminal) = match encoded & 3 {
        1 => ("pending", false),
        2 => ("succeeded", true),
        3 => ("timed_out", true),
        _ => return None,
    };
    let started = encoded >> (REAUTH_ELAPSED_BITS + 2);
    let elapsed = (encoded >> 2) & REAUTH_ELAPSED_MAX;
    let finished = started + elapsed;
    Some(json!({
        "state": state,
        "started_uptime_ms": started,
        "completed_uptime_ms": terminal.then_some(finished),
        "timeout_uptime_ms": (state == "timed_out").then_some(finished),
        "elapsed_ms": terminal.then_some(elapsed),
        "time_saturated": started == REAUTH_START_MAX || elapsed == REAUTH_ELAPSED_MAX,
    }))
}

#[derive(Clone, Copy)]
pub(super) enum GuiStage {
    Submit,
    LoginTask,
    TlsConfig,
    HttpLogin,
    Lines,
    Result,
    Close,
}

#[derive(Clone, Copy, serde::Serialize)]
struct GuiObservation {
    state: &'static str,
    reason: &'static str,
    http_status: Option<u16>,
    started_at_unix_ms: Option<u64>,
    completed_at_unix_ms: Option<u64>,
}

static GUI: Mutex<[Option<GuiObservation>; 7]> = Mutex::new([None; 7]);

pub(super) fn gui_begin(stage: GuiStage) {
    let mut stages = GUI
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if matches!(stage, GuiStage::Submit) {
        stages[..GuiStage::Close as usize].fill(None);
    }
    stages[stage as usize] = Some(GuiObservation {
        state: "pending",
        reason: "none",
        http_status: None,
        started_at_unix_ms: gui_timestamp(),
        completed_at_unix_ms: None,
    });
}

pub(super) fn gui_finish(stage: GuiStage, reason: &'static str, http_status: Option<u16>) {
    let mut stages = GUI
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let slot = &mut stages[stage as usize];
    *slot = Some(GuiObservation {
        state: if reason == "none" { "ready" } else { "failed" },
        reason,
        http_status,
        started_at_unix_ms: slot.and_then(|record| record.started_at_unix_ms),
        completed_at_unix_ms: gui_timestamp(),
    });
}

fn gui_timestamp() -> Option<u64> {
    match unix_ms() {
        Ok(time) => Some(time),
        Err(error) => {
            eprintln!("sdk_gui_timestamp_failed={error}");
            None
        }
    }
}

fn gui_snapshot() -> Value {
    let stages = *GUI
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let [submit, task, tls, login, lines, result, close] = stages;
    json!({
        "submit": submit, "login_task": task, "tls_config": tls, "http_login": login,
        "lines": lines, "result": result, "close": close
    })
}

pub(super) fn gui_closed() {
    gui_finish(GuiStage::Close, "none", None);
    // 管道即将退出，保留可机器读取的末次状态。
    let mut event = json!({"event": "sdk_gui_closed", "gui": gui_snapshot()});
    if let Some(reauth) = reauth_snapshot(REAUTH.load(Relaxed)) {
        event["vpn_v02_reauth"] = reauth;
    }
    eprintln!("{event}");
}
#[derive(Clone)]
struct HeartbeatStatus {
    ok: u64,
    errors: u64,
    last: u64,
    category: u64,
    http: u64,
    request_id: String,
    response_request_id: String,
    request_id_state: String,
}

static HEARTBEAT: Mutex<HeartbeatStatus> = Mutex::new(HeartbeatStatus {
    ok: 0,
    errors: 0,
    last: 0,
    category: 0,
    http: 0,
    request_id: String::new(),
    response_request_id: String::new(),
    request_id_state: String::new(),
});

pub(super) fn heartbeat(category: u64, http: u64) {
    // 低频心跳状态与计数一次发布，查询不会读取到半次更新。
    let mut heartbeat = HEARTBEAT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if category == 0 {
        heartbeat.ok = heartbeat.ok.saturating_add(1);
    } else {
        heartbeat.errors = heartbeat.errors.saturating_add(1);
    }
    heartbeat.http = http;
    heartbeat.category = category;
    if let Ok(time) = unix_ms() {
        heartbeat.last = time;
    }
}

pub(super) fn heartbeat_request_ids(
    request_id: &str,
    response_request_id: Option<&str>,
    state: &str,
) {
    let mut heartbeat = HEARTBEAT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    request_id.clone_into(&mut heartbeat.request_id);
    response_request_id
        .unwrap_or_default()
        .clone_into(&mut heartbeat.response_request_id);
    state.clone_into(&mut heartbeat.request_id_state);
}

pub(super) fn set(state: &AtomicU64, value: u64) {
    state.store(value, Relaxed);
}

// 组合根完成驱动、回调和 DLL 清理后才发布终态。
pub(super) fn finish_native_session(success: bool) {
    let terminal = if success { STOPPED } else { FAILED };
    DRIVER.store(terminal, std::sync::atomic::Ordering::Release);
    match SESSION.compare_exchange(
        READY,
        terminal,
        std::sync::atomic::Ordering::AcqRel,
        std::sync::atomic::Ordering::Acquire,
    ) {
        Ok(_) | Err(_) => {}
    }
    WORKER.store(terminal, std::sync::atomic::Ordering::Release);
}

pub(super) fn stage<T, E>(state: &AtomicU64, run: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
    state.store(PENDING, Relaxed);
    let result = run();
    state.store(if result.is_ok() { READY } else { FAILED }, Relaxed);
    result
}

fn name(state: &AtomicU64) -> &'static str {
    match state.load(std::sync::atomic::Ordering::Acquire) {
        PENDING => "pending",
        READY => "ready",
        FAILED => "failed",
        STOPPED => "stopped",
        _ => "inactive",
    }
}

fn unix_ms() -> io::Result<u64> {
    let age = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    u64::try_from(age.as_millis()).map_err(io::Error::other)
}

fn snapshot(started: Instant) -> io::Result<Value> {
    let mut sample = operations_snapshot(started)?;
    if let Some(trace) = crate::trace::snapshot() {
        sample["metrics"]["trace"] = trace;
    }
    Ok(sample)
}

pub(super) fn operations_snapshot(started: Instant) -> io::Result<Value> {
    let worker = name(&WORKER);
    let heartbeat = HEARTBEAT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let heartbeat_error = match heartbeat.category {
        1 => "http_status",
        2 => "timeout",
        3 => "transport",
        4 => "response_body",
        _ => "none",
    };
    let mut metrics = crate::native_udp::status_metrics();
    metrics["heartbeat_success_total"] = json!(heartbeat.ok);
    metrics["heartbeat_failure_total"] = json!(heartbeat.errors);
    let mut sample = json!({
        "schema_version": 1,
        "component": "simple-vpn-client",
        "version": env!("CARGO_PKG_VERSION"),
        "sampled_at_unix_ms": unix_ms()?,
        "uptime_ms": u64::try_from(started.elapsed().as_millis()).map_err(io::Error::other)?,
        "state": {
            "login": name(&LOGIN), "admission": name(&ADMISSION),
            "gui": gui_snapshot(),
            "driver": name(&DRIVER), "worker": worker,
            "session": name(&SESSION),
            "heartbeat_error": heartbeat_error,
            "heartbeat_http_status": heartbeat.http,
            "heartbeat_last_completed_unix_ms": heartbeat.last,
            "heartbeat_request_id": heartbeat.request_id,
            "heartbeat_response_request_id": heartbeat.response_request_id,
            "heartbeat_request_id_state": heartbeat.request_id_state
        },
        "metrics": metrics
    });
    if let Some(operation) = crate::trace::operation_snapshot() {
        sample["state"]["operation"] = operation;
    }
    if let Some(reauth) = reauth_snapshot(REAUTH.load(Relaxed)) {
        sample["state"]["vpn_v02_reauth"] = reauth;
    }
    Ok(sample)
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn pipe() -> io::Result<OwnedHandle> {
    let mut token = null_mut();
    // 仅查询本进程的登录 SID。管理员权限或同一账号的另一次登录不加入 DACL。
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut groups = [0_usize; 32];
    let mut size = 0;
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenLogonSid,
            groups.as_mut_ptr().cast(),
            256,
            &raw mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let groups = unsafe { &*groups.as_ptr().cast::<TOKEN_GROUPS>() };
    if groups.GroupCount != 1 {
        return Err(io::Error::other("status_logon_sid"));
    }
    let mut sid = null_mut();
    if unsafe { ConvertSidToStringSidW(groups.Groups[0].Sid, &raw mut sid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // ConvertSidToStringSidW 返回 NUL 结尾的已分配字符串。
    let len = (0..192).find(|offset| unsafe { *sid.add(*offset) } == 0);
    let text =
        len.map(|len| String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid, len) }));
    unsafe {
        LocalFree(sid.cast());
    }
    let sid = text.ok_or_else(|| io::Error::other("status_logon_sid_length"))?;
    let sddl = wide(&format!("D:P(A;;GR;;;{sid})"));
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &raw mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).expect("Win32 ABI"),
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let path = wide(&format!(
        r"\\.\pipe\simple-vpn-client-status-{}",
        std::process::id()
    ));
    let handle = unsafe {
        CreateNamedPipeW(
            path.as_ptr(),
            PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            4096,
            0,
            0,
            &raw const attributes,
        )
    };
    let error = io::Error::last_os_error();
    unsafe {
        LocalFree(descriptor);
    }
    if handle == INVALID_HANDLE_VALUE {
        return Err(error);
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

pub(super) struct Server {
    stop: Option<SyncSender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    pub(super) fn start(started: Instant) -> io::Result<Self> {
        let pipe = pipe()?;
        let (stop, signal) = sync_channel(1);
        let thread = std::thread::Builder::new()
            .name("sdk-status".into())
            .spawn(move || {
                let handle = pipe.as_raw_handle();
                loop {
                    // 单实例非阻塞输出。保留报文至短读取窗口结束，停止信号可立即打断等待。
                    let connected = unsafe { ConnectNamedPipe(handle, null_mut()) };
                    let status = unsafe { GetLastError() };
                    if connected != 0 || status == ERROR_PIPE_CONNECTED {
                        if let Err(error) = write_snapshot(&pipe, started) {
                            eprintln!("sdk_status_sample_failed={error}");
                        }
                        if signal.recv_timeout(Duration::from_millis(250)).is_ok() {
                            break;
                        }
                        disconnect(handle);
                    } else if status == ERROR_NO_DATA {
                        disconnect(handle);
                    } else if status != ERROR_PIPE_LISTENING {
                        eprintln!("sdk_status_pipe_failed={status}");
                        break;
                    }
                    match signal.recv_timeout(Duration::from_millis(15)) {
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        _ => break,
                    }
                }
            })?;
        Ok(Self {
            stop: Some(stop),
            thread: Some(thread),
        })
    }
}

fn disconnect(handle: windows_sys::Win32::Foundation::HANDLE) {
    if unsafe { DisconnectNamedPipe(handle) } == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(233) {
            eprintln!("sdk_status_disconnect_failed={error}");
        }
    }
}

fn write_snapshot(pipe: &OwnedHandle, started: Instant) -> io::Result<()> {
    let sample = snapshot(started)?;
    let trace_count = sample["metrics"]["trace"]["events"]
        .as_array()
        .map_or(0, |events| events.len() as u64);
    let result = write_sample(pipe, &sample);
    if result.is_err() && trace_count != 0 {
        crate::trace::delivery_failed(trace_count);
    }
    result
}

fn write_sample(pipe: &OwnedHandle, sample: &Value) -> io::Result<()> {
    let data = serde_json::to_vec(sample).map_err(io::Error::other)?;
    if data.len() > 4096 {
        return Err(io::Error::other("status_message_size"));
    }
    let length = u32::try_from(data.len()).map_err(io::Error::other)?;
    let mut written = 0;
    if unsafe {
        WriteFile(
            pipe.as_raw_handle(),
            data.as_ptr(),
            length,
            &raw mut written,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if written != length {
        return Err(io::Error::other("status_message_not_delivered"));
    }
    Ok(())
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            match stop.try_send(()) {
                Ok(()) | Err(std::sync::mpsc::TrySendError::Disconnected(())) => {}
                Err(std::sync::mpsc::TrySendError::Full(())) => {
                    eprintln!("sdk_status_stop_already_pending");
                }
            }
        }
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            eprintln!("sdk_status_worker_panicked");
        }
    }
}

#[cfg(test)]
#[path = "../tests/support/status_pipe.rs"]
mod status_pipe;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reauth_status_pipe_keeps_latest_outcome_on_repeated_reads() {
        let started = Instant::now();
        set_started(started);
        let server = Server::start(started).unwrap();
        let pid = std::process::id();
        let read = || status_pipe::read(pid).unwrap()["state"]["vpn_v02_reauth"].clone();
        assert!(read().is_null());

        let first = started + Duration::from_millis(25);
        publish_reauth(ReauthObservation {
            started: first,
            outcome: None,
        });
        let pending = read();
        assert_eq!(pending["state"], "pending");
        assert_eq!(pending["started_uptime_ms"], 25);
        assert!(pending["elapsed_ms"].is_null());

        for (outcome, state, elapsed) in [
            (
                ReauthOutcome::Succeeded(first + Duration::from_millis(100)),
                "succeeded",
                100,
            ),
            (
                ReauthOutcome::TimedOut(first + Duration::from_mins(1)),
                "timed_out",
                60_000,
            ),
        ] {
            publish_reauth(ReauthObservation {
                started: first,
                outcome: Some(outcome),
            });
            let terminal = read();
            assert_eq!(terminal["state"], state);
            assert_eq!(terminal["started_uptime_ms"], 25);
            assert_eq!(terminal["completed_uptime_ms"], 25 + elapsed);
            assert_eq!(terminal["elapsed_ms"], elapsed);
            assert_eq!(terminal["time_saturated"], false);
            if state == "timed_out" {
                assert_eq!(terminal["timeout_uptime_ms"], 25 + elapsed);
            } else {
                assert!(terminal["timeout_uptime_ms"].is_null());
            }
            assert_eq!(read(), terminal);
        }
        let _trace = crate::trace::Session::start();
        for id in 1..=6 {
            crate::trace::tcp("tcp_connect_request", "pending", id);
        }
        let sample = status_pipe::read(pid).unwrap();
        assert_eq!(
            sample["metrics"]["trace"]["events"]
                .as_array()
                .unwrap()
                .len(),
            6
        );
        assert_eq!(sample["state"]["vpn_v02_reauth"]["state"], "timed_out");
        reset_reauth();
        assert!(read().is_null());
        drop(server);
    }
}
