//! 固定版 NFAPI UDP 接线。驱动只接管获准的测试 PID 和 Host-Only 目标。
mod process_scope;
mod stable_sequence;
mod tcp;
use super::{
    DeleteRulesFn, NF_MANUAL_DRIVER_LIFECYCLE, NF_PRESERVE_TEREDO_AND_OFFLOAD, NfApiFunctions,
    SetConsoleCtrlHandler, SetOptionsFn, SetRulesFn, TcpTargetProcess, event_handler_with_udp_send,
    init_driver, read_issued_session, sha256_file, tcp_rule,
};
use crate::trace::event as trace_event;
use process_scope::ProcessScope;
use serde::Deserialize;
use simple_vpn_foundation::{EncryptedUdpSession, UdpFlow};
use simple_vpn_foundation::{
    udp_host::{
        PacketDelivery, ProcessRoute, UdpCallback, UdpDownlink, UdpPolicyAdmission, UdpPolicyHost,
        UdpReplyPath, udp_policy_host,
    },
    udp_policy::UdpPolicy,
};
use simple_vpn_native_library::NativeLibrary;
use std::{
    ffi::{c_char, c_void},
    net::{SocketAddrV4, UdpSocket},
    os::windows::io::{AsRawHandle, AsRawSocket, FromRawHandle, OwnedHandle},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering},
        mpsc::{Receiver, SyncSender, TryRecvError, sync_channel},
    },
    time::{Duration, Instant, SystemTime},
};

const DLL_SHA: &str = "a4981dd3e8e0449ec6c907858fc6b0754f05727fe368a4d511df901c6856d4ad";
const SYS_SHA: &str = "ddc689515291f9ef0eccbe022b3cf406041d61024fbd7e98ad1422cc03733201";
const LIMIT: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u32,
    pid: u32,
    target: SocketAddrV4,
    peer: SocketAddrV4,
    binding: String,
    policy: serde_json::Value,
    mode: Option<WireMode>,
    inner_mtu: Option<usize>,
    stable_sequence_state: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum WireMode {
    Legacy,
    Svx1,
    StableChacha,
}

pub(super) struct Startup {
    targets: Vec<SocketAddrV4>,
    binding: Option<(TcpTargetProcess, String)>,
    desktop_capture: bool,
    scope: Option<Arc<ProcessScope>>,
    admission: UdpPolicyAdmission,
    host: UdpPolicyHost,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn QueryFullProcessImageNameW(
        handle: *mut c_void,
        flags: u32,
        name: *mut u16,
        size: *mut u32,
    ) -> i32;
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    fn CreateEventW(
        attributes: *const c_void,
        manual: i32,
        initial: i32,
        name: *const u16,
    ) -> *mut c_void;
    fn SetEvent(event: *mut c_void) -> i32;
    fn WaitForMultipleObjects(
        count: u32,
        handles: *const *mut c_void,
        all: i32,
        timeout: u32,
    ) -> u32;
}

#[repr(C)]
struct NetworkEvents {
    mask: i32,
    errors: [i32; 10],
}

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAEventSelect(socket: usize, event: *mut c_void, mask: i32) -> i32;
    fn WSAEnumNetworkEvents(socket: usize, event: *mut c_void, result: *mut NetworkEvents) -> i32;
    fn WSAGetLastError() -> i32;
}

struct Events {
    queue: OwnedHandle,
    replies: OwnedHandle,
    socket: Option<OwnedHandle>,
    tunnel: usize,
}

fn event(manual: bool) -> Result<OwnedHandle, String> {
    // 未命名事件由会话持有。
    let handle = unsafe { CreateEventW(std::ptr::null(), i32::from(manual), 0, std::ptr::null()) };
    if handle.is_null() {
        return Err(format!(
            "native_udp_event: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

impl Events {
    fn new(tunnel: &UdpSocket) -> Result<Self, String> {
        let events = Self {
            queue: event(false)?,
            replies: event(false)?,
            socket: Some(event(true)?),
            tunnel: usize::try_from(tunnel.as_raw_socket())
                .map_err(|_| "native_udp_socket_handle")?,
        };
        // FD_READ 在 recv 调用后重新启用。Winsock 持有事件关联直到显式解除。
        if unsafe { WSAEventSelect(events.tunnel, events.socket_handle(), 1) } != 0 {
            return Err(format!("native_udp_socket_event: {}", unsafe {
                WSAGetLastError()
            }));
        }
        Ok(events)
    }

    fn socket_handle(&self) -> *mut c_void {
        self.socket
            .as_ref()
            .map_or(std::ptr::null_mut(), AsRawHandle::as_raw_handle)
    }

    fn clear_socket(&self) -> Result<(), String> {
        let mut events = NetworkEvents {
            mask: 0,
            errors: [0; 10],
        };
        // 读取网络事件与重置已关联事件由 Winsock 原子完成。
        if unsafe { WSAEnumNetworkEvents(self.tunnel, self.socket_handle(), &raw mut events) } != 0
        {
            return Err(format!("native_udp_socket_enum: {}", unsafe {
                WSAGetLastError()
            }));
        }
        if events.mask & 1 != 0 && events.errors[0] != 0 {
            return Err(format!("native_udp_socket_read: {}", events.errors[0]));
        }
        Ok(())
    }
}

impl Drop for Events {
    fn drop(&mut self) {
        // 脱离关联后才释放事件。失败时让事件保持有效直到进程退出。
        if unsafe { WSAEventSelect(self.tunnel, std::ptr::null_mut(), 0) } != 0 {
            eprintln!("native_udp_socket_detach: {}", unsafe { WSAGetLastError() });
            std::mem::forget(self.socket.take());
        }
    }
}

pub(super) fn module_absent() -> bool {
    let name: Vec<u16> = "nfapi.dll".encode_utf16().chain([0]).collect();
    // 查询模块表，不获取额外模块引用。
    unsafe { GetModuleHandleW(name.as_ptr()).is_null() }
}

pub(super) fn prepare(source: &str, dll: &Path, sys: &Path) -> Result<Startup, String> {
    let json: serde_json::Value = serde_json::from_str(source).map_err(|e| e.to_string())?;
    if json.get("control_plane").is_some() {
        return Err("legacy_managed_admission_retired".into());
    }
    if json.get("policy").is_none() {
        UdpPolicy::compile(source.as_bytes())?;
        return Err("native_udp_unavailable reason=unverified_endpoint_post_lifetime; 缺少受控 UDP 会话配置".into());
    }
    let config: Config = serde_json::from_value(json).map_err(|e| e.to_string())?;
    validate_scope(config.pid, config.target)?;
    if config.version != 1
        || !(config.peer.ip().is_loopback() || *config.peer.ip() == *config.target.ip())
        || config.peer.port() == 0
        || config.peer == config.target
    {
        return Err("native_udp_scope_unsupported".into());
    }
    validate_assets(dll, sys)?;
    if config.binding.len() != 24 || !config.binding.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("native_udp_binding_invalid".into());
    }
    let mut binding = [0; 12];
    for (index, byte) in binding.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&config.binding[index * 2..index * 2 + 2], 16)
            .map_err(|e| e.to_string())?;
    }
    let session = read_issued_session(binding)?;
    let session = match config.mode {
        Some(WireMode::StableChacha) => {
            if config.inner_mtu.is_some() {
                return Err("inner-mtu-requires-svx1".into());
            }
            let path = config
                .stable_sequence_state
                .ok_or("stable-state-required")?;
            session
                .with_stable_chacha(|fingerprint| stable_sequence::reserve(&path, fingerprint))?
        }
        _ if config.stable_sequence_state.is_some() => {
            return Err("stable-state-requires-stable-chacha".into());
        }
        Some(WireMode::Svx1) => session.with_svx1(config.inner_mtu)?,
        _ if config.inner_mtu.is_some() => return Err("inner-mtu-requires-svx1".into()),
        Some(WireMode::Legacy) | None => session,
    };
    prepare_host(
        config.pid,
        vec![config.target],
        config.peer,
        UdpPolicy::compile(
            &serde_json::to_vec(&config.policy).map_err(|error| error.to_string())?,
        )?,
        session,
    )
}

pub(super) fn validate_scope(pid: u32, target: SocketAddrV4) -> Result<(), String> {
    if pid == 0 || pid == std::process::id() || !valid_target(target) {
        return Err("native_udp_scope_unsupported".into());
    }
    Ok(())
}

fn validate_assets(dll: &Path, sys: &Path) -> Result<(), String> {
    if sha256_file(dll)? != DLL_SHA || sha256_file(sys)? != SYS_SHA {
        return Err("native_udp_assets_unverified".into());
    }
    Ok(())
}

fn prepare_host(
    pid: u32,
    targets: Vec<SocketAddrV4>,
    peer: SocketAddrV4,
    policy: UdpPolicy,
    session: EncryptedUdpSession,
) -> Result<Startup, String> {
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    socket.connect(peer).map_err(|e| e.to_string())?;
    prepare_socket(pid, targets, peer, policy, session, socket)
}

fn prepare_socket(
    pid: u32,
    targets: Vec<SocketAddrV4>,
    peer: SocketAddrV4,
    policy: UdpPolicy,
    session: EncryptedUdpSession,
    socket: UdpSocket,
) -> Result<Startup, String> {
    if targets.contains(&peer) {
        return Err("game_target_tunnel_peer".into());
    }
    let binding = if pid == 0 {
        None
    } else {
        Some(open_binding(pid)?)
    };
    let (admission, host) = udp_policy_host(socket, session, policy).map_err(str::to_owned)?;
    Ok(Startup {
        targets,
        binding,
        desktop_capture: false,
        scope: None,
        admission,
        host,
    })
}

fn check_desktop_driver(dll: &Path, sys: &Path) -> Result<(), String> {
    validate_assets(dll, sys)?;
    crate::check_driver_access()
}

pub(super) fn prepare_v02_gui(
    source: &str,
    assets: (&Path, &Path),
    bearer: &str,
    rule_owner: &str,
    desktop_feedback: bool,
    target: Option<&Path>,
) -> Result<Startup, String> {
    use zeroize::Zeroizing;

    check_desktop_driver(assets.0, assets.1)?;
    // 编译时只接受配给的 32 字节原始密钥，缺失或长度不符直接构建失败。
    let key: Zeroizing<[u8; 32]> =
        Zeroizing::new(*include_bytes!("../../../../vpn-config/vpn-keys/udp32.bin"));
    let (issued, policy, store) = crate::status::stage(&crate::status::ADMISSION, || {
        crate::control_plane::prepare_v02_gui(source, bearer, rule_owner, desktop_feedback)
    })?;
    crate::control_plane::set_active_session(Some(issued.session_id.to_string()));
    let peer = issued.node_endpoint;
    trace_event("udp_auth", "started");
    let (socket, session) = dial_v02(peer, key, issued.session_id, issued.token, issued.peer_ip)
        .inspect_err(|reason| trace_event("vpn_v02_dial", reason))?;
    trace_event("udp_auth", "admitted");
    let mut startup = prepare_socket(0, Vec::new(), peer, policy, session, socket)?;
    store.start(format!("{} · {peer}", issued.node_id), peer)?;
    startup.desktop_capture = true;
    if let Some(path) = target {
        startup.scope = Some(Arc::new(ProcessScope::new(path.to_owned())));
    }
    Ok(startup)
}

pub(super) fn dial_v02(
    peer: SocketAddrV4,
    key: zeroize::Zeroizing<[u8; 32]>,
    sid: u64,
    token: zeroize::Zeroizing<String>,
    virtual_ip: std::net::Ipv4Addr,
) -> Result<(UdpSocket, EncryptedUdpSession), &'static str> {
    use simple_vpn_foundation::vpn_v02::{AUTH_OK, ClientControl};
    use socket2::{Domain, Protocol, Socket, Type};

    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|_| "vpn-v02-dial-socket")?;
    socket
        .connect(&std::net::SocketAddr::V4(peer).into())
        .map_err(|_| "vpn-v02-dial-connect")?;
    let socket: UdpSocket = socket.into();
    socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .map_err(|_| "vpn-v02-read-timeout")?;
    socket
        .set_write_timeout(Some(Duration::from_millis(50)))
        .map_err(|_| "vpn-v02-write-timeout")?;
    let mut control = ClientControl::new(peer, key, sid, token, Instant::now())?;
    let mut traced_request_id = None;
    let mut buffer = [0u8; 64];
    while !control.admitted() {
        check_cancelled().map_err(|_| "vpn-v02-cancelled")?;
        if crate::gui::stopping() {
            return Err("vpn-v02-cancelled");
        }
        control.tick(Instant::now(), |frame| {
            socket.send(frame).map_err(|_| "vpn-v02-auth-send")?;
            Ok(())
        })?;
        if traced_request_id != control.request_id() {
            if let Some(request_id) = control.request_id() {
                crate::trace::operation_udp_auth(request_id);
            }
            traced_request_id = control.request_id();
        }
        match socket.recv(&mut buffer) {
            Ok(size) => {
                if let Ok((AUTH_OK, plain)) = control.decode(&buffer[..size]) {
                    control.on_control(AUTH_OK, &plain[16..], Instant::now())?;
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::ConnectionReset
                ) || error.raw_os_error() == Some(10040) => {}
            Err(_) => return Err("vpn-v02-auth-receive"),
        }
    }
    let mut session = EncryptedUdpSession::from_vpn_v02(sid, virtual_ip.octets(), control);
    if socket.set_read_timeout(None).is_err() {
        session.abort_v02_startup(&socket);
        return Err("vpn-v02-read-timeout");
    }
    crate::gui::publish_phase(crate::gui::Phase::Connected);
    Ok((socket, session))
}

fn valid_target(target: SocketAddrV4) -> bool {
    let address = target.ip();
    target.port() != 0
        && !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_broadcast()
        && !address.is_multicast()
}

fn open_binding(pid: u32) -> Result<(TcpTargetProcess, String), String> {
    let (process, path) = open_image(pid)?;
    Ok((process, image_name(&path)?))
}

fn image_name(path: &Path) -> Result<String, String> {
    Ok(path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .ok_or("native_udp_process_name")?
        .to_owned())
}

fn open_image(pid: u32) -> Result<(TcpTargetProcess, PathBuf), String> {
    // 在同一进程句柄上核验名称和存活，避免在回调中查询进程。
    let process = TcpTargetProcess::open_with_access(pid, 0x1000)?;
    let mut image = [0_u16; 1024];
    let mut size = 1024;
    // 缓冲区以 UTF-16 单元计，进程句柄在整个会话有效。
    if unsafe {
        QueryFullProcessImageNameW(
            process.handle.as_raw_handle(),
            0,
            image.as_mut_ptr(),
            &raw mut size,
        )
    } == 0
    {
        return Err(format!(
            "native_udp_process_image: {}",
            std::io::Error::last_os_error()
        ));
    }
    let path = String::from_utf16(&image[..size as usize]).map_err(|e| e.to_string())?;
    if !process.is_live() {
        return Err("game_process_identity".into());
    }
    Ok((process, PathBuf::from(path)))
}

type Post = unsafe extern "C" fn(u64, *const u8, *const c_char, i32, *mut c_void) -> i32;

#[derive(Clone, Copy)]
pub(super) struct Api {
    send: Post,
    receive: Post,
    set: SetRulesFn,
    delete: DeleteRulesFn,
    options: SetOptionsFn,
    complete_tcp: super::CompleteTcpFn,
    post_ip: super::IpPostFn,
}

impl Api {
    pub(super) fn load(lib: &NativeLibrary) -> Result<Self, String> {
        macro_rules! symbol {
            ($symbol:expr, $ty:ty) => {{
                // 导出签名由固定版 C ABI 定义，模块持有至会话退出。
                let address = unsafe { lib.required_symbol($symbol) }.map_err(|e| e.to_string())?;
                unsafe { std::mem::transmute::<*mut c_void, $ty>(address.as_ptr()) }
            }};
        }
        Ok(Self {
            send: symbol!(c"nf_udpPostSend", Post),
            receive: symbol!(c"nf_udpPostReceive", Post),
            set: symbol!(c"nf_setRules", SetRulesFn),
            delete: symbol!(c"nf_deleteRules", DeleteRulesFn),
            options: symbol!(c"nf_setOptions", SetOptionsFn),
            complete_tcp: symbol!(c"nf_completeTCPConnectRequest", super::CompleteTcpFn),
            post_ip: symbol!(c"nf_ipPostReceive", super::IpPostFn),
        })
    }
}

struct Callbacks {
    admission: Arc<UdpPolicyAdmission>,
    process: Option<TcpTargetProcess>,
    name: String,
    targets: Vec<SocketAddrV4>,
    next: u64,
    retired: SyncSender<u64>,
    identity_jobs: Option<IdentityJobs>,
    identities: [Option<Arc<EndpointIdentity>>; LIMIT],
    scope: Option<Arc<ProcessScope>>,
}

struct IdentityJobs {
    packets: [SyncSender<IdentityPacket>; 2],
    ready: SyncSender<()>,
}

struct IdentityPacket {
    instance: u64,
    identity: Arc<EndpointIdentity>,
    queued_at: Instant,
    connection: [u8; 34],
    remote: [u8; 16],
    options: Vec<u8>,
    payload: Vec<u8>,
}

#[derive(Default)]
struct EndpointIdentity {
    result: OnceLock<Result<String, ()>>,
    route: OnceLock<ProcessRoute>,
    observed: Option<SystemTime>,
    pending: [AtomicUsize; 2],
}

impl EndpointIdentity {
    fn route_for_packet(&self) -> Option<ProcessRoute> {
        self.route.get().copied()
    }

    fn ready(&self, dns: usize) -> Option<&Result<String, ()>> {
        // 工作线程提交完该实例的最后一包后，回调才可切换入口。
        if self.pending[dns].load(Ordering::Acquire) == 0 {
            self.result.get()
        } else {
            None
        }
    }
}

struct Endpoint {
    id: AtomicU64,
    pid: AtomicU64,
    generation: AtomicU64,
}

// 厂商回调是槽位的唯一写入者。数据面只读取，投递前再次核对实例。
static ENDPOINTS: [Endpoint; LIMIT] = [const {
    Endpoint {
        id: AtomicU64::new(0),
        pid: AtomicU64::new(0),
        generation: AtomicU64::new(0),
    }
}; LIMIT];
// 收发共享会话与端点身份。发布、退役和关闭需要独占访问。
static CALLBACKS: RwLock<Option<Callbacks>> = RwLock::new(None);
static REPLY_WAKE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static WAKE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static CONSOLE_EVENT: Mutex<usize> = Mutex::new(0);
static STOP: AtomicBool = AtomicBool::new(false);

pub(super) fn request_stop() {
    STOP.store(true, Ordering::Release);
    wake_control();
}
static FAILURE: AtomicU64 = AtomicU64::new(0);
static FULL: AtomicU64 = AtomicU64::new(0);
static FIRST_FULL: AtomicU64 = AtomicU64::new(0);
static FORWARD_FULL: AtomicU64 = AtomicU64::new(0);
static DNS_FULL: AtomicU64 = AtomicU64::new(0);
static IDENTITY_FULL: AtomicU64 = AtomicU64::new(0);
static QUEUE_BUSY: AtomicU64 = AtomicU64::new(0);
static QUEUE_CLOSED: AtomicU64 = AtomicU64::new(0);
static IDENTITY_WAIT_SAMPLES: AtomicU64 = AtomicU64::new(0);
static IDENTITY_WAIT_US: AtomicU64 = AtomicU64::new(0);
static IDENTITY_WAIT_MAX_US: AtomicU64 = AtomicU64::new(0);
static IDENTITY_FAST: AtomicU64 = AtomicU64::new(0);
static BATCHES: AtomicU64 = AtomicU64::new(0);
static WORKERS: AtomicU64 = AtomicU64::new(0);
static CREATED: AtomicU64 = AtomicU64::new(0);
static CLOSED: AtomicU64 = AtomicU64::new(0);
static REJECTED: AtomicU64 = AtomicU64::new(0);
static POSTED: AtomicU64 = AtomicU64::new(0);
static TUNNEL_REPLIES: AtomicU64 = AtomicU64::new(0);
static DIRECT_UDP_REPLIES: AtomicU64 = AtomicU64::new(0);
static DIRECT_DNS_REPLIES: AtomicU64 = AtomicU64::new(0);
static TUNNEL_TCP_REPLIES: AtomicU64 = AtomicU64::new(0);
static TUNNEL_SENT: AtomicU64 = AtomicU64::new(0);

static CLEANUP_REQUIRES_RESTART: AtomicBool = AtomicBool::new(false);

pub(super) fn cleanup_requires_restart() -> bool {
    CLEANUP_REQUIRES_RESTART.load(Ordering::Acquire)
}

pub(super) fn mark_cleanup_incomplete() {
    CLEANUP_REQUIRES_RESTART.store(true, Ordering::Release);
}

pub(super) fn status_metrics() -> serde_json::Value {
    serde_json::json!({
        "nfapi_post_accepted_total": POSTED.load(Ordering::Relaxed),
        "tunnel_replies_delivered_total": TUNNEL_REPLIES.load(Ordering::Relaxed),
        "direct_udp_replies_delivered_total": DIRECT_UDP_REPLIES.load(Ordering::Relaxed),
        "direct_dns_replies_delivered_total": DIRECT_DNS_REPLIES.load(Ordering::Relaxed),
        "tunnel_tcp_replies_delivered_total": TUNNEL_TCP_REPLIES.load(Ordering::Relaxed),
        "tunnel_packets_sent_total": TUNNEL_SENT.load(Ordering::Relaxed),
        "udp_keepalive_sent_total": 0,
        "udp_keepalive_acked_total": 0,
        "udp_control_rejected_acks_total": 0,
        "cleanup_requires_restart": cleanup_requires_restart(),
        "tcp_stop_pending_endpoints": 0,
        "tcp_stop_retained_capture_total": 0,
        "tcp_idle_released_total": tcp::IDLE_RETIRED.load(Ordering::Relaxed),
        "tcp_endpoint_close_last_state": tcp::CLOSE_TCP_STATE.load(Ordering::Relaxed),
        "tcp_endpoint_close_last_error": tcp::CLOSE_FAILURE.load(Ordering::Relaxed),
        "tcp_rule_update_failure_total": tcp::RULE_FAILURE.load(Ordering::Relaxed),
        "tcp_connect_overflow_total": tcp::CONNECT_OVERFLOW.load(Ordering::Relaxed),
        "tcp_packet_queue_rejected_total": tcp::PACKET_QUEUE_REJECTED.load(Ordering::Relaxed),
        "tcp_close_released_total": tcp::FIN_RETIRED.load(Ordering::Relaxed),
        "tcp_reset_released_total": tcp::RESET_RETIRED.load(Ordering::Relaxed),
        "udp_rejected_total": REJECTED.load(Ordering::Relaxed),
        "udp_queue_full_total": FULL.load(Ordering::Relaxed),
        "udp_first_queue_full_total": FIRST_FULL.load(Ordering::Relaxed),
        "udp_forward_queue_full_total": FORWARD_FULL.load(Ordering::Relaxed),
        "udp_dns_queue_full_total": DNS_FULL.load(Ordering::Relaxed),
        "udp_identity_queue_full_total": IDENTITY_FULL.load(Ordering::Relaxed),
        "udp_queue_busy_total": QUEUE_BUSY.load(Ordering::Relaxed),
        "udp_queue_closed_total": QUEUE_CLOSED.load(Ordering::Relaxed),
        "udp_identity_fast_admitted_total": IDENTITY_FAST.load(Ordering::Relaxed),
        "udp_identity_queue_wait_samples_total": IDENTITY_WAIT_SAMPLES.load(Ordering::Relaxed),
        "udp_identity_queue_wait_us_total": IDENTITY_WAIT_US.load(Ordering::Relaxed),
        "udp_identity_queue_wait_max_us": IDENTITY_WAIT_MAX_US.load(Ordering::Relaxed),
        "udp_worker_batches_total": BATCHES.load(Ordering::Relaxed),
        "nfapi_workers": WORKERS.load(Ordering::Relaxed),
        "udp_endpoints_created_total": CREATED.load(Ordering::Relaxed),
        "udp_endpoints_closed_total": CLOSED.load(Ordering::Relaxed),
    })
}

fn wake() {
    let handle = WAKE.load(Ordering::Acquire);
    if !handle.is_null() && unsafe { SetEvent(handle) } == 0 {
        fail(7);
    }
}

fn fail(reason: u64) {
    match FAILURE.compare_exchange(0, reason, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) if reason != 7 => wake(),
        Ok(_) | Err(_) => {}
    }
}

extern "system" fn console_stop(kind: u32) -> i32 {
    if kind > 1 {
        return 0;
    }
    STOP.store(true, Ordering::Release);
    wake_control();
    1
}

pub(super) fn wake_control() {
    let event = CONSOLE_EVENT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if *event != 0 && unsafe { SetEvent(*event as *mut c_void) } == 0 {
        fail(7);
    }
}

pub(super) fn check_cancelled() -> Result<(), String> {
    if STOP.load(Ordering::Acquire) || crate::gui::stopping() {
        return Err("native_udp_start_cancelled".into());
    }
    Ok(())
}

pub(super) fn with_console_stop(run: impl FnOnce() -> crate::ExitCode) -> crate::ExitCode {
    STOP.store(false, Ordering::Release);
    if unsafe { SetConsoleCtrlHandler(Some(console_stop), 1) } == 0 {
        eprintln!(
            "native_udp_console_handler: {}",
            std::io::Error::last_os_error()
        );
        return crate::ExitCode::FAILURE;
    }
    let result = run();
    if unsafe { SetConsoleCtrlHandler(Some(console_stop), 0) } == 0 {
        eprintln!(
            "native_udp_console_cleanup: {}",
            std::io::Error::last_os_error()
        );
        return crate::ExitCode::FAILURE;
    }
    result
}

fn endpoint(id: u64) -> Option<(usize, &'static Endpoint)> {
    for (index, slot) in ENDPOINTS.iter().enumerate() {
        if slot.generation.load(Ordering::Acquire) != 0 && slot.id.load(Ordering::Relaxed) == id {
            return Some((index, slot));
        }
    }
    None
}

fn native_id(instance: u64) -> Option<u64> {
    let Ok(index) = usize::try_from(instance % LIMIT as u64) else {
        return None;
    };
    let slot = &ENDPOINTS[index];
    if instance == 0 || slot.generation.load(Ordering::SeqCst) != instance {
        return None;
    }
    let id = slot.id.load(Ordering::SeqCst);
    (slot.generation.load(Ordering::SeqCst) == instance).then_some(id)
}

unsafe extern "C" fn thread_start() {
    trace_event("thread_start", "entered");
    WORKERS.fetch_add(1, Ordering::AcqRel);
}
unsafe extern "C" fn thread_end() {
    trace_event("thread_end", "entered");
    WORKERS.fetch_sub(1, Ordering::AcqRel);
}

unsafe extern "C" fn created(id: u64, info: *mut c_void) {
    trace_event("udp_created", "entered");
    if info.is_null() {
        trace_event("udp_created", "invalid_info");
        return;
    }
    // NF_UDP_CONN_INFO 的前 4 字节为未对齐 PID。
    let pid = unsafe { info.cast::<u32>().read_unaligned() };
    let Ok(mut holder) = CALLBACKS.try_write() else {
        trace_event("udp_created", "busy");
        fail(1);
        return;
    };
    let Some(state) = holder.as_mut() else {
        trace_event("udp_created", "inactive");
        return;
    };
    if state
        .process
        .as_ref()
        .is_some_and(|process| pid != process.pid || !process.is_live())
    {
        trace_event("udp_created", "unrelated");
        return;
    }
    if endpoint(id).is_some() {
        trace_event("udp_created", "duplicate");
        fail(2);
        return;
    }
    let Some(index) = ENDPOINTS
        .iter()
        .position(|slot| slot.generation.load(Ordering::Relaxed) == 0)
    else {
        trace_event("udp_created", "capacity");
        if state.identity_jobs.is_none() {
            fail(3);
        }
        return;
    };
    let Some(next) = state.next.checked_add(LIMIT as u64) else {
        trace_event("udp_created", "generation_exhausted");
        fail(4);
        return;
    };
    state.next = next;
    if state.identity_jobs.is_some() {
        let observed = if state.scope.is_some() {
            Some(SystemTime::now())
        } else {
            None
        };
        state.identities[index] = Some(Arc::new(EndpointIdentity {
            observed,
            ..EndpointIdentity::default()
        }));
    }
    ENDPOINTS[index].id.store(id, Ordering::SeqCst);
    ENDPOINTS[index].pid.store(u64::from(pid), Ordering::SeqCst);
    ENDPOINTS[index]
        .generation
        .store(next + index as u64, Ordering::SeqCst);
    CREATED.fetch_add(1, Ordering::Relaxed);
    crate::trace::udp_endpoint("udp_created", "registered", next + index as u64);
    wake();
}

unsafe extern "C" fn closed(id: u64, _: *mut c_void) {
    trace_event("udp_closed", "entered");
    let Ok(mut holder) = CALLBACKS.try_write() else {
        trace_event("udp_closed", "busy");
        fail(5);
        return;
    };
    if let Some(state) = holder.as_mut()
        && let Some((index, slot)) = endpoint(id)
    {
        let instance = slot.generation.swap(0, Ordering::SeqCst);
        state.identities[index] = None;
        CLOSED.fetch_add(1, Ordering::Relaxed);
        if let Err(error) = state.retired.try_send(instance) {
            crate::trace::udp_endpoint("udp_closed", "retirement_failed", instance);
            fail(match error {
                std::sync::mpsc::TrySendError::Full(_) => 8,
                std::sync::mpsc::TrySendError::Disconnected(_) => 9,
            });
        } else {
            crate::trace::udp_endpoint("udp_closed", "retired", instance);
        }
        wake();
    } else {
        trace_event("udp_closed", "unknown_endpoint");
    }
}

unsafe extern "C" fn send(
    id: u64,
    remote: *const u8,
    data: *const c_char,
    len: i32,
    options: *mut c_void,
) {
    let raw = DriverDatagram {
        id,
        remote,
        data,
        len,
        options,
    };
    let mut correlation = (None, None);
    let result = unsafe { raw.uplink(&CALLBACKS, &mut correlation) };
    finish_callback("udp_send", correlation, result);
}

unsafe extern "C" fn receive(
    id: u64,
    remote: *const u8,
    data: *const c_char,
    len: i32,
    options: *mut c_void,
) {
    let raw = DriverDatagram {
        id,
        remote,
        data,
        len,
        options,
    };
    let mut correlation = (None, None);
    let result = unsafe { raw.downlink(&CALLBACKS, &mut correlation) };
    finish_callback("udp_receive", correlation, result);
}

fn finish_callback(
    stage: &'static str,
    correlation: (Option<u64>, Option<UdpFlow>),
    result: Result<(), &'static str>,
) {
    let outcome = result.err().unwrap_or("accepted");
    if let Some(flow) = correlation.1 {
        crate::trace::udp_flow(stage, outcome, flow);
    } else if let Some(instance) = correlation.0 {
        crate::trace::udp_endpoint(stage, outcome, instance);
    } else {
        trace_event(stage, outcome);
    }
    if stage == "udp_receive" && result.is_ok() {
        let handle = REPLY_WAKE.load(Ordering::Acquire);
        if !handle.is_null() && unsafe { SetEvent(handle) } == 0 {
            fail(7);
        }
        return;
    }
    report_admission(result);
}

struct DriverDatagram {
    id: u64,
    remote: *const u8,
    data: *const c_char,
    len: i32,
    options: *mut c_void,
}
enum ProcessIdentity<'a> {
    Pending(&'a IdentityJobs, &'a Arc<EndpointIdentity>, usize),
    Resolved(&'a str, ProcessRoute),
    Prevalidated,
}

impl DriverDatagram {
    unsafe fn uplink(
        self,
        callbacks: &RwLock<Option<Callbacks>>,
        correlation: &mut (Option<u64>, Option<UdpFlow>),
    ) -> Result<(), &'static str> {
        // 驱动线程不能等待会话更新。持读锁期间，端点身份、队列和回投函数均有效。
        let session_guard = match callbacks.try_read() {
            Ok(guard) => guard,
            Err(_lock_error) => return Err("busy"),
        };
        let Some(session) = session_guard.as_ref() else {
            return Err("inactive");
        };

        // 先按驱动端点识别发包进程。游戏流量的直连、代理或阻断由后续策略决定。
        let (slot, identity) = unsafe { self.classify_endpoint(session, correlation)? };
        let mut connection = [0; 34];
        let mut packet =
            unsafe { self.callback_args(session, slot, &mut connection, correlation)? };
        if let ProcessIdentity::Pending(jobs, endpoint, queue_index) = identity {
            // 身份尚未确认，或同端点同类报文仍在排队。新包交给身份线程，避免越过旧包。
            // queue_index 区分普通 UDP 与 DNS，false 表示该包由发送回调交付。
            return queue_unresolved(jobs, endpoint, &packet, queue_index);
        }

        // 已匹配或预先核验的端点进入上行队列：DNS 按本次查询判路，
        // 普通 UDP 首包等待流裁决，已有裁决的流沿用其动作。队列满或关闭时向调用方返回错误。
        if let ProcessIdentity::Resolved(process_name, route) = identity {
            packet.process = process_name;
            session
                .admission
                .submit_scoped(&packet, route, &mut unexpected_bypass)?;
            IDENTITY_FAST.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        session.admission.submit(&packet, &mut unexpected_bypass)?;
        Ok(())
    }

    unsafe fn downlink(
        self,
        callbacks: &RwLock<Option<Callbacks>>,
        correlation: &mut (Option<u64>, Option<UdpFlow>),
    ) -> Result<(), &'static str> {
        let holder = match callbacks.try_read() {
            Ok(guard) => guard,
            Err(_lock_error) => return Err("busy"),
        };
        let Some(state) = holder.as_ref() else {
            return Err("inactive");
        };
        // 直连回包只核对当前 socket 实例。进程名称只参与上行规则匹配。
        let (_, slot) = self.validate_endpoint(correlation)?;
        let mut connection = [0; 34];
        let args = unsafe { self.callback_args(state, slot, &mut connection, correlation)? };
        state
            .admission
            .submit_receive(&args, &mut unexpected_bypass)?;
        Ok(())
    }

    fn validate_endpoint(
        &self,
        correlation: &mut (Option<u64>, Option<UdpFlow>),
    ) -> Result<(usize, &'static Endpoint), &'static str> {
        let Some((index, slot)) = endpoint(self.id) else {
            return Err("unknown-endpoint");
        };
        let instance = slot.generation.load(Ordering::Relaxed);
        correlation.0 = Some(instance);
        if self.remote.is_null()
            || self.options.is_null()
            || !(0..=65507).contains(&self.len)
            || (self.data.is_null() && self.len != 0)
        {
            return Err("invalid-packet");
        }
        Ok((index, slot))
    }

    unsafe fn classify_endpoint<'a>(
        &self,
        state: &'a Callbacks,
        correlation: &mut (Option<u64>, Option<UdpFlow>),
    ) -> Result<(&'static Endpoint, ProcessIdentity<'a>), &'static str> {
        let (index, slot) = self.validate_endpoint(correlation)?;
        let queue_index =
            usize::from(unsafe { std::slice::from_raw_parts(self.remote, 4) }[2..4] == [0, 53]);
        // DNS 与普通 UDP 各自等待同类旧包完成，再使用已解析的进程身份。
        let identity = state.identities[index].as_deref();
        let ready = match identity {
            Some(entry) => entry.ready(queue_index),
            None => None,
        };
        let route = identity
            .and_then(EndpointIdentity::route_for_packet)
            .unwrap_or(ProcessRoute::Policy);
        let disposition = match ready {
            Some(Ok(name)) => ProcessIdentity::Resolved(name, route),
            // 空名称能命中不限制进程的规则。查询失败的结果也按端点复用。
            Some(Err(())) => ProcessIdentity::Resolved("", route),
            None => match &state.identity_jobs {
                Some(jobs) => ProcessIdentity::Pending(
                    jobs,
                    state.identities[index]
                        .as_ref()
                        .ok_or("udp-identity-missing")?,
                    queue_index,
                ),
                None => ProcessIdentity::Prevalidated,
            },
        };
        Ok((slot, disposition))
    }

    // 切片仅借用当前驱动回调的缓冲区，连接元数据由调用者在栈上持有。
    unsafe fn callback_args<'a>(
        &'a self,
        state: &'a Callbacks,
        slot: &Endpoint,
        connection: &'a mut [u8; 34],
        correlation: &mut (Option<u64>, Option<UdpFlow>),
    ) -> Result<UdpCallback<'a>, &'static str> {
        let Self {
            remote,
            data,
            len,
            options,
            ..
        } = *self;
        if FAILURE.load(Ordering::Acquire) != 0 {
            return Err("udp-state-failed");
        }
        // 固定 WFP ABI 的 options 头为 8 字节，本地地址位于尾部偏移 32。
        let tail = unsafe { options.cast::<u8>().add(4).cast::<i32>().read_unaligned() };
        if !(60..=1024).contains(&tail) {
            return Err("invalid-options");
        }
        let remote = unsafe { std::slice::from_raw_parts(remote, 16) };
        if remote[..2] != [2, 0] {
            return Err("unexpected-target");
        }
        // 桌面模式接收全部 IPv4 目的地址。固定目标仅用于隔离验证入口。
        if !state.targets.is_empty() && !state.targets.contains(&super::tcp_address(remote)) {
            return Err("unexpected-target");
        }
        let Ok(tail_len) = usize::try_from(tail) else {
            return Err("options");
        };
        let options = unsafe { std::slice::from_raw_parts(options.cast::<u8>(), 8 + tail_len) };
        let payload = if len == 0 {
            &[]
        } else {
            let Ok(payload_len) = usize::try_from(len) else {
                return Err("length");
            };
            unsafe { std::slice::from_raw_parts(data.cast::<u8>(), payload_len) }
        };
        let instance = slot.generation.load(Ordering::Relaxed);
        let Ok(pid) = u32::try_from(slot.pid.load(Ordering::Relaxed)) else {
            return Err("udp-pid");
        };
        connection[..4].copy_from_slice(&pid.to_le_bytes());
        connection[4] = 2;
        connection[6..22].copy_from_slice(&options[40..56]);
        if crate::trace::enabled() {
            correlation.1 = udp_trace_flow(instance, &connection[6..22], remote);
        }
        Ok(UdpCallback {
            endpoint: instance,
            process: &state.name,
            tunnel_socket: false,
            connection,
            remote,
            payload,
            length: len,
            options,
        })
    }
}

fn udp_trace_flow(instance: u64, local: &[u8], remote: &[u8]) -> Option<UdpFlow> {
    if !local.starts_with(&[2, 0]) || !remote.starts_with(&[2, 0]) {
        return None;
    }
    Some((
        instance,
        super::tcp_address(local),
        super::tcp_address(remote),
    ))
}

fn queue_unresolved(
    jobs: &IdentityJobs,
    identity: &Arc<EndpointIdentity>,
    args: &UdpCallback<'_>,
    dns: usize,
) -> Result<(), &'static str> {
    let Ok(connection) = args.connection.try_into() else {
        return Err("udp-connection");
    };
    let Ok(remote) = args.remote.try_into() else {
        return Err("udp-remote");
    };
    // 驱动回调返回后不能继续借用原始缓冲区，等待身份时由队列持有报文。
    let packet = IdentityPacket {
        instance: args.endpoint,
        identity: Arc::clone(identity),
        connection,
        remote,
        options: args.options.to_vec(),
        payload: args.payload.to_vec(),
        queued_at: Instant::now(),
    };
    enqueue_identity(&jobs.packets[dns], packet, dns)?;
    match jobs.ready.try_send(()) {
        Ok(()) | Err(std::sync::mpsc::TrySendError::Full(())) => Ok(()),
        Err(std::sync::mpsc::TrySendError::Disconnected(())) => Err("udp-policy-queue-closed"),
    }
}

fn unexpected_bypass(_: UdpFlow, _: &[u8; 16], _: &[u8], _: &[u8]) -> Result<(), &'static str> {
    Err("unexpected-bypass")
}

fn enqueue_identity(
    jobs: &SyncSender<IdentityPacket>,
    packet: IdentityPacket,
    dns: usize,
) -> Result<(), &'static str> {
    packet.identity.pending[dns].fetch_add(1, Ordering::Relaxed);
    match jobs.try_send(packet) {
        Ok(()) => Ok(()),
        Err(std::sync::mpsc::TrySendError::Full(packet)) => {
            packet.identity.pending[dns].fetch_sub(1, Ordering::Release);
            Err(if dns == 0 {
                "udp-identity-queue-full"
            } else {
                "udp-dns-queue-full"
            })
        }
        Err(std::sync::mpsc::TrySendError::Disconnected(packet)) => {
            packet.identity.pending[dns].fetch_sub(1, Ordering::Release);
            Err("udp-policy-queue-closed")
        }
    }
}

fn count_queue_rejection(reason: &str) -> bool {
    let full = match reason {
        "udp-first-queue-full" => &FIRST_FULL,
        "udp-forward-queue-full" => &FORWARD_FULL,
        "udp-dns-queue-full" => &DNS_FULL,
        "udp-identity-queue-full" => &IDENTITY_FULL,
        "udp-queue-busy" => {
            QUEUE_BUSY.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        _ => return false,
    };
    full.fetch_add(1, Ordering::Relaxed);
    FULL.fetch_add(1, Ordering::Relaxed);
    true
}

fn report_admission(result: Result<(), &'static str>) {
    match result {
        Ok(()) => wake(),
        Err(reason) => {
            REJECTED.fetch_add(1, Ordering::Relaxed);
            match reason {
                "udp-policy-queue-closed" => {
                    QUEUE_CLOSED.fetch_add(1, Ordering::Relaxed);
                    fail(6);
                }
                _ => {
                    count_queue_rejection(reason);
                }
            }
        }
    }
}

fn start_identity_worker(
    admission: Arc<UdpPolicyAdmission>,
    scope: Option<Arc<ProcessScope>>,
) -> Result<(IdentityJobs, std::thread::JoinHandle<()>), String> {
    let (ordinary, input) = sync_channel(LIMIT);
    let (dns, dns_input) = sync_channel(LIMIT);
    let (ready, signal) = sync_channel(1);
    let worker = std::thread::Builder::new()
        .name("sdk-udp-identity".into())
        .spawn(move || {
            identity_worker(&[input, dns_input], &signal, &admission, scope.as_deref());
        })
        .map_err(|error| format!("udp-identity-worker: {error}"))?;
    Ok((
        IdentityJobs {
            packets: [ordinary, dns],
            ready,
        },
        worker,
    ))
}

fn identity_worker(
    input: &[Receiver<IdentityPacket>; 2],
    signal: &Receiver<()>,
    admission: &UdpPolicyAdmission,
    scope: Option<&ProcessScope>,
) {
    while signal.recv().is_ok() {
        loop {
            let mut worked = false;
            for dns in [1, 0] {
                if let Ok(packet) = input[dns].try_recv() {
                    worked = true;
                    let wait =
                        u64::try_from(packet.queued_at.elapsed().as_micros()).unwrap_or(u64::MAX);
                    IDENTITY_WAIT_US.fetch_add(wait, Ordering::Relaxed);
                    IDENTITY_WAIT_MAX_US.fetch_max(wait, Ordering::Relaxed);
                    IDENTITY_WAIT_SAMPLES.fetch_add(1, Ordering::Relaxed);
                    if native_id(packet.instance).is_some() {
                        handle_identity_packet(&packet, admission, scope);
                    }
                    packet.identity.pending[dns].fetch_sub(1, Ordering::Release);
                }
            }
            if !worked {
                break;
            }
        }
    }
}

fn handle_identity_packet(
    packet: &IdentityPacket,
    admission: &UdpPolicyAdmission,
    scope: Option<&ProcessScope>,
) {
    // 每个端点实例由同一身份线程解析一次，流规则使用实际发包进程名。
    let identity = &packet.identity.result;
    if identity.get().is_none() {
        let pid = u32::from_le_bytes(packet.connection[..4].try_into().expect("PID"));
        let (resolved, route) = match (scope, packet.identity.observed) {
            (Some(scope), Some(observed)) => match scope.resolve(pid, observed) {
                Ok((name, route)) => (Ok(name), route),
                Err(()) => (Err(()), ProcessRoute::Unknown),
            },
            (Some(_), None) => (Err(()), ProcessRoute::Unknown),
            (None, _) => match open_binding(pid) {
                Ok((_, name)) => (Ok(name), ProcessRoute::Policy),
                Err(_error) => (Err(()), ProcessRoute::Policy),
            },
        };
        packet
            .identity
            .route
            .set(route)
            .expect("single identity worker");
        identity.set(resolved).expect("single identity worker");
    }
    let process_name = match identity.get().expect("identity lookup completed") {
        Ok(name) => name.as_str(),
        Err(()) => "",
    };
    let outcome = if process_name.is_empty() {
        "unknown"
    } else {
        "resolved"
    };
    crate::trace::udp_endpoint("udp_identity", outcome, packet.instance);
    let args = UdpCallback {
        endpoint: packet.instance,
        process: process_name,
        tunnel_socket: false,
        connection: &packet.connection,
        remote: &packet.remote,
        payload: &packet.payload,
        length: i32::try_from(packet.payload.len()).expect("UDP length"),
        options: &packet.options,
    };
    let route = packet
        .identity
        .route_for_packet()
        .unwrap_or(ProcessRoute::Policy);
    let result = admission.submit_scoped(&args, route, &mut unexpected_bypass);
    if let Err(reason) = result {
        REJECTED.fetch_add(1, Ordering::Relaxed);
        if !count_queue_rejection(reason) && reason != "udp-endpoint-closed" {
            fail(11);
        }
    }
    wake();
}

#[link(name = "dnsapi")]
unsafe extern "system" {
    fn DnsFlushResolverCache() -> i32;
}

fn post(
    api: Post,
    flow: UdpFlow,
    remote: &[u8; 16],
    bytes: &[u8],
    options: &[u8],
) -> Result<(), &'static str> {
    if FAILURE.load(Ordering::Acquire) != 0 {
        return Err("udp-state-failed");
    }
    let id = native_id(flow.0).ok_or("udp-endpoint-closed")?;
    let count = i32::try_from(bytes.len()).map_err(|_| "udp-length")?;
    // demo 组合的有限验收覆盖 post 返回后立即覆写三份输入。
    let result = unsafe {
        api(
            id,
            remote.as_ptr(),
            bytes.as_ptr().cast(),
            count,
            options.as_ptr().cast_mut().cast(),
        )
    };
    if result != 0 {
        if native_id(flow.0).is_none() {
            return Err("udp-endpoint-closed");
        }
        return Err("udp-post-failed");
    }
    POSTED.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

fn callback_failure() -> Result<(), String> {
    let reason = match FAILURE.load(Ordering::Acquire) {
        0 => return Ok(()),
        1 => "created-callback-contention",
        2 => "duplicate-endpoint",
        3 => "endpoint-capacity",
        4 => "endpoint-generation-exhausted",
        5 => "closed-callback-contention",
        6 => "policy-queue-closed",
        7 => "wake-event-failed",
        8 => "retirement-queue-full",
        _ => "retirement-queue-closed",
    };
    Err(format!("native_udp_callback_state_failed reason={reason}"))
}

struct DownlinkWorker<'a> {
    stopping: Arc<AtomicBool>,
    events: &'a Events,
    thread: Option<std::thread::JoinHandle<Result<(), String>>>,
}

impl DownlinkWorker<'_> {
    fn stop_and_join(&mut self) -> Result<(), String> {
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        self.stopping.store(true, Ordering::Release);
        if unsafe { SetEvent(self.events.replies.as_raw_handle()) } == 0 {
            fail(7);
        }
        match thread.join() {
            Ok(result) => result,
            Err(_) => Err("downlink-panicked".into()),
        }
    }
}

impl Drop for DownlinkWorker<'_> {
    fn drop(&mut self) {
        // 上行 panic 时也必须等待下行退出，之后才能释放驱动 DLL 和事件。
        if let Err(error) = self.stop_and_join() {
            eprintln!("native_udp_downlink_cleanup: {error}");
        }
    }
}

struct DownlinkExit<'a>(&'a AtomicBool);
impl Drop for DownlinkExit<'_> {
    fn drop(&mut self) {
        if !self.0.load(Ordering::Acquire) {
            fail(12);
        }
    }
}

struct DownlinkTask {
    downlink: UdpDownlink,
    api: Api,
    events: Arc<Events>,
    tcp: Option<tcp::TcpReceive>,
    stopping: Arc<AtomicBool>,
}

// 驱动会话互斥量只允许一个会话启动。此槽只传递一次启动参数，收发循环不访问它。
static DOWNLINK_START: Mutex<Option<DownlinkTask>> = Mutex::new(None);

fn start_downlink<'a>(
    downlink: UdpDownlink,
    api: &Api,
    events: &'a Arc<Events>,
    tcp: Option<tcp::TcpReceive>,
) -> Result<DownlinkWorker<'a>, String> {
    let stopping = Arc::new(AtomicBool::new(false));
    let task = DownlinkTask {
        downlink,
        api: *api,
        events: Arc::clone(events),
        tcp,
        stopping: Arc::clone(&stopping),
    };
    let Ok(mut pending) = DOWNLINK_START.lock() else {
        return Err("downlink-start-state".into());
    };
    if pending.is_some() {
        return Err("downlink-start-busy".into());
    }
    *pending = Some(task);
    let builder = std::thread::Builder::new().name("sdk-downlink".into());
    let thread = match builder.spawn(downlink_worker_main) {
        Ok(thread) => thread,
        Err(error) => {
            *pending = None;
            return Err(format!("downlink-start: {error}"));
        }
    };
    drop(pending);
    Ok(DownlinkWorker {
        stopping,
        events,
        thread: Some(thread),
    })
}

fn downlink_worker_main() -> Result<(), String> {
    let Ok(mut pending) = DOWNLINK_START.lock() else {
        fail(12);
        return Err("downlink-start-state".into());
    };
    let Some(mut task) = pending.take() else {
        fail(12);
        return Err("downlink-start-missing".into());
    };
    drop(pending);
    // 下行遇到错误或 panic 时唤醒上行，避免上行一直等待队列事件。
    let _exit = DownlinkExit(&task.stopping);
    run_downlink(
        &mut task.downlink,
        &task.api,
        &task.events,
        task.tcp.as_ref(),
        &task.stopping,
    )
}

fn run_downlink(
    downlink: &mut UdpDownlink,
    api: &Api,
    events: &Events,
    tcp: Option<&tcp::TcpReceive>,
    stopping: &AtomicBool,
) -> Result<(), String> {
    let handles = [events.socket_handle(), events.replies.as_raw_handle()];
    while !stopping.load(Ordering::Acquire) {
        let mut delivery = DriverDelivery { api, tcp };
        let results = downlink.poll(&mut delivery);
        if downlink.control_received() {
            wake();
        }
        let idle = results == [Ok(false); 3];
        for result in results {
            if let Err(reason) = result {
                match reason {
                    "udp-post-failed" | "tunnel-receive" | "udp-policy-queue-closed" => {
                        return Err(reason.into());
                    }
                    _ => {
                        REJECTED.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        let timeout = if idle { u32::MAX } else { 0 };
        match unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout) } {
            0 => events.clear_socket()?,
            1 | windows_sys::Win32::Foundation::WAIT_TIMEOUT => {}
            _ => {
                return Err(format!(
                    "downlink-wait: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
    }
    Ok(())
}

// 仅绑定目标进程的模式使用这个上限。端点全部退役后立即退出，不固定等待。
fn process_exit_deadline(now: Instant) -> Instant {
    now + Duration::from_millis(500)
}

fn run_uplink(
    host: &mut UdpPolicyHost,
    api: &Api,
    events: &Events,
    process: *mut c_void,
    retired: &Receiver<u64>,
    mut tcp: Option<&mut tcp::ManagedTcp>,
) -> Result<(), String> {
    const BUDGET: usize = 16;
    let handles = [process, events.queue.as_raw_handle()];
    let mut exit_deadline: Option<Instant> = None;
    let mut next_tcp_sweep = Instant::now();
    let mut pending_retirement = None;
    let mut published_reauth = None;
    loop {
        callback_failure()?;
        if STOP.load(Ordering::Acquire) || crate::gui::stopping() {
            let logout = host.logout_v02();
            eprintln!("native_udp_logout={logout}");
            return Ok(());
        }
        if let Err(error) = host.tick_control(Instant::now()) {
            publish_reauth(host, &mut published_reauth);
            return Err(error.into());
        }
        let retire_idle = drain_retired(host, retired, &mut pending_retirement, BUDGET)?;
        if let Some(deadline) = exit_deadline {
            if retire_idle
                && ENDPOINTS
                    .iter()
                    .all(|slot| slot.generation.load(Ordering::Acquire) == 0)
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err("native_udp_missing_endpoint_close".into());
            }
        }
        if let Some(tcp) = tcp.as_deref_mut()
            && Instant::now() >= next_tcp_sweep
        {
            let now = Instant::now();
            tcp.retire(host, now);
            next_tcp_sweep = now + Duration::from_millis(100);
        }
        let idle = poll_uplink_batch(host, api, BUDGET, tcp.as_deref_mut());
        publish_reauth(host, &mut published_reauth);
        let idle = idle?;
        BATCHES.fetch_add(1, Ordering::Relaxed);
        // 每批发布累计值，查询线程不进入转发宿主。
        TUNNEL_SENT.store(host.tunnel_packets_sent(), Ordering::Relaxed);
        // 达到预算时先检查控制事件，随后继续处理。空闲时等待可读、入队、停止或进程退出。
        let deadline = exit_deadline
            .into_iter()
            .chain(host.control_deadline())
            .chain(host.next_dns_expiry())
            .chain(tcp.as_ref().map(|_| next_tcp_sweep))
            .min();
        let timeout = host_wait_timeout(idle && retire_idle, deadline);
        let first = usize::from(process.is_null() || exit_deadline.is_some());
        let count = if first == 0 { 2 } else { 1 };
        // 自动重置的入队事件在等待前保持信号，避免空检查后的入队丢失。
        match unsafe { WaitForMultipleObjects(count, handles[first..].as_ptr(), 0, timeout) } {
            result
                if result == windows_sys::Win32::Foundation::WAIT_TIMEOUT
                    || result as usize + first == 1 => {}
            0 => exit_deadline = Some(process_exit_deadline(Instant::now())),
            _ => {
                return Err(format!(
                    "native_udp_wait: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
    }
}

fn publish_reauth(
    host: &UdpPolicyHost,
    published: &mut Option<simple_vpn_foundation::vpn_v02::ReauthObservation>,
) {
    if let Some(observation) = host.reauth_observation()
        && *published != Some(observation)
    {
        crate::status::publish_reauth(observation);
        *published = Some(observation);
    }
}

fn drain_retired(
    host: &mut UdpPolicyHost,
    retired: &Receiver<u64>,
    pending: &mut Option<u64>,
    budget: usize,
) -> Result<bool, &'static str> {
    for _ in 0..budget {
        let instance = match pending.take() {
            Some(instance) => instance,
            None => match retired.try_recv() {
                Ok(instance) => instance,
                Err(TryRecvError::Empty) => return Ok(true),
                Err(TryRecvError::Disconnected) => {
                    return Err("native_udp_retirement_queue_closed");
                }
            },
        };
        if !host.close_endpoint(instance)? {
            *pending = Some(instance);
            break;
        }
    }
    Ok(false)
}

fn host_wait_timeout(idle: bool, deadline: Option<Instant>) -> u32 {
    if !idle {
        return 0;
    }
    let Some(deadline) = deadline else {
        return u32::MAX;
    };
    let millis = deadline
        .saturating_duration_since(Instant::now())
        .as_millis()
        + 1;
    // Windows reserves the maximum value for an infinite wait.
    u32::try_from(millis)
        .unwrap_or(u32::MAX - 1)
        .min(u32::MAX - 1)
}

struct DriverDelivery<'a> {
    api: &'a Api,
    tcp: Option<&'a tcp::TcpReceive>,
}

impl PacketDelivery for DriverDelivery<'_> {
    fn live(&self, flow: UdpFlow) -> bool {
        native_id(flow.0).is_some()
    }
    fn send_udp(
        &mut self,
        flow: UdpFlow,
        remote: &[u8; 16],
        data: &[u8],
        options: &[u8],
    ) -> Result<(), &'static str> {
        post(self.api.send, flow, remote, data, options)
    }
    fn receive_udp(
        &mut self,
        flow: UdpFlow,
        remote: &[u8; 16],
        data: &[u8],
        options: &[u8],
    ) -> Result<(), &'static str> {
        let result = post(self.api.receive, flow, remote, data, options);
        let original = (flow.0, flow.1, super::tcp_address(remote));
        let stage = if original.2.port() == 53 {
            "dns_reinject"
        } else {
            "udp_reinject"
        };
        if let Err(reason) = result {
            crate::trace::udp_flow(stage, "post_failed", original);
            return Err(reason);
        }
        crate::trace::udp_flow(stage, "posted", original);
        Ok(())
    }

    fn record_udp_reply(&mut self, path: UdpReplyPath) {
        let counter = match path {
            UdpReplyPath::Direct => &DIRECT_UDP_REPLIES,
            UdpReplyPath::DirectDns => &DIRECT_DNS_REPLIES,
            UdpReplyPath::Tunnel => &TUNNEL_REPLIES,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn receive_tcp(&mut self, flow: UdpFlow, packet: &[u8]) -> Result<(), &'static str> {
        match self.tcp {
            Some(tcp) => tcp.receive(flow, packet),
            None => Err("tcp-post-disabled"),
        }
    }
}

fn poll_uplink_batch(
    host: &mut UdpPolicyHost,
    api: &Api,
    budget: usize,
    mut tcp: Option<&mut tcp::ManagedTcp>,
) -> Result<bool, String> {
    for _ in 0..budget {
        let tcp_work = match tcp.as_deref_mut() {
            Some(tcp) => tcp.tick(host)?,
            None => false,
        };
        let mut delivery = DriverDelivery { api, tcp: None };
        let results = host.poll_uplink(&mut delivery);
        if !tcp_work && results == [Ok(false); 2] {
            return Ok(true);
        }
        for error in results.into_iter().filter_map(Result::err) {
            if matches!(
                error,
                "udp-post-failed"
                    | "tunnel-receive"
                    | "udp-policy-queue-closed"
                    | "stable-sequence-exhausted"
            ) {
                return Err(error.into());
            }
            REJECTED.fetch_add(1, Ordering::Relaxed);
        }
    }
    Ok(false)
}

fn join_identity(
    identity_worker_handle: Option<std::thread::JoinHandle<()>>,
    result: Result<(), String>,
) -> Result<(), String> {
    {
        let mut holder = CALLBACKS
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = holder.as_mut() {
            drop(state.identity_jobs.take());
        }
    }
    match identity_worker_handle.map(std::thread::JoinHandle::join) {
        Some(Err(_)) => Err(match result {
            Ok(()) => "udp-identity-worker-panic".into(),
            Err(error) => format!("{error} / udp-identity-worker-panic"),
        }),
        _ => result,
    }
}

fn udp_callbacks() -> super::NfEventHandler {
    let mut callbacks = event_handler_with_udp_send(send);
    callbacks.thread_start = Some(thread_start);
    callbacks.thread_end = Some(thread_end);
    callbacks.udp_receive = Some(receive);
    callbacks.udp_created = Some(created);
    callbacks.udp_closed = Some(closed);
    callbacks
}

fn install_ip_callbacks(
    enabled: bool,
    callbacks: &mut super::NfEventHandler,
    install: super::SetIpEventHandlerFn,
) -> Option<Box<super::NfIpEventHandler>> {
    let mut ip_callbacks = enabled.then(|| Box::new(tcp::callbacks(callbacks)));
    if let Some(handler) = ip_callbacks.as_mut() {
        // 回调表由当前启动持有，到 nf_free 完成并确认回调静止后释放。
        unsafe { install((&raw mut **handler).cast()) };
    }
    ip_callbacks
}

fn close_udp_control(host: &mut UdpPolicyHost, result: Result<(), String>) -> Result<(), String> {
    match host.logout_control() {
        Ok(()) => result,
        Err(error) => match result {
            Ok(()) => Err(error.into()),
            Err(first) => Err(format!("{first} / {error}")),
        },
    }
}

pub(super) fn run(
    startup: Startup,
    api: &Api,
    functions: NfApiFunctions,
) -> (Result<(), String>, bool) {
    let Startup {
        binding,
        desktop_capture,
        scope,
        targets,
        admission,
        mut host,
    } = startup;
    // 事件在本作用域内先于持有原始 socket 的 host 销毁。
    let events = match Events::new(host.tunnel_socket()) {
        Ok(events) => Arc::new(events),
        Err(error) => return (Err(error), true),
    };
    reset_counters();
    host.set_trace(crate::trace::begin_capture());
    let mut callbacks = Box::new(udp_callbacks());
    let ip_callbacks = install_ip_callbacks(desktop_capture, &mut callbacks, functions.2);
    // SDK 已负责服务启停。保留现有 OS 网络选项。
    unsafe {
        (api.options)(
            1,
            NF_PRESERVE_TEREDO_AND_OFFLOAD | NF_MANUAL_DRIVER_LIFECYCLE,
        );
    }
    if let Err(error) = init_driver(functions.1, c"netfilter2", &mut callbacks) {
        std::mem::forget(callbacks);
        std::mem::forget(ip_callbacks);
        return (Err(error), false);
    }
    REPLY_WAKE.store(events.replies.as_raw_handle(), Ordering::Release);
    WAKE.store(events.queue.as_raw_handle(), Ordering::Release);
    let (retire, retired) = sync_channel(LIMIT);
    let mut identity_worker_handle = None;
    let result = (|| {
        let (process, name) =
            binding.map_or_else(Default::default, |(process, name)| (Some(process), name));
        let admission = Arc::new(admission);
        let identity_jobs = if desktop_capture {
            let (jobs, worker) = start_identity_worker(Arc::clone(&admission), scope.clone())?;
            identity_worker_handle = Some(worker);
            Some(jobs)
        } else {
            None
        };
        let state = Callbacks {
            admission,
            process,
            name,
            targets,
            next: 0,
            retired: retire,
            identity_jobs,
            identities: std::array::from_fn(|_| None),
            scope,
        };
        run_initialized(state, &mut host, api, &events, &retired, desktop_capture)
    })();
    let result = join_identity(identity_worker_handle, result);
    let result = close_udp_control(&mut host, result);
    // UDP 模式不安装 IP 表。先结束规则与工作线程，再清空厂商保存的 IP 表指针。
    unsafe {
        (functions.3)();
    }
    let quiescent = WORKERS.load(Ordering::Acquire) == 0;
    if quiescent {
        REPLY_WAKE.store(std::ptr::null_mut(), Ordering::Release);
        WAKE.store(std::ptr::null_mut(), Ordering::Release);
        unsafe {
            (functions.2)(std::ptr::null_mut());
        }
        let mut holder = CALLBACKS
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        drop(holder.take());
    } else {
        std::mem::forget(callbacks);
        std::mem::forget(ip_callbacks);
        std::mem::forget(events);
        std::mem::forget(host);
        std::mem::forget(retired);
    }
    report_counters();
    if quiescent {
        (result.and_then(|()| callback_failure()), true)
    } else {
        let detail = "native_udp_callbacks_not_quiescent";
        let error = match result {
            Ok(()) => detail.into(),
            Err(error) => format!("{error} / {detail}"),
        };
        (Err(error), false)
    }
}

fn report_counters() {
    println!(
        "native_udp_created={} closed={} post_accepted={} rejected={} workers_after_free={}",
        CREATED.load(Ordering::Relaxed),
        CLOSED.load(Ordering::Relaxed),
        POSTED.load(Ordering::Relaxed),
        REJECTED.load(Ordering::Relaxed),
        WORKERS.load(Ordering::Acquire)
    );
    println!(
        "native_udp_queue_full={} queue_closed={} batches={}",
        FULL.load(Ordering::Relaxed),
        QUEUE_CLOSED.load(Ordering::Relaxed),
        BATCHES.load(Ordering::Relaxed)
    );
}

fn reset_counters() {
    FAILURE.store(0, Ordering::Release);
    for counter in [
        &TUNNEL_REPLIES,
        &DIRECT_UDP_REPLIES,
        &DIRECT_DNS_REPLIES,
        &TUNNEL_TCP_REPLIES,
        &TUNNEL_SENT,
        &FULL,
        &FIRST_FULL,
        &FORWARD_FULL,
        &DNS_FULL,
        &IDENTITY_FULL,
        &QUEUE_BUSY,
        &QUEUE_CLOSED,
        &IDENTITY_WAIT_SAMPLES,
        &IDENTITY_WAIT_US,
        &IDENTITY_WAIT_MAX_US,
        &IDENTITY_FAST,
        &BATCHES,
        &CREATED,
        &CLOSED,
        &REJECTED,
        &POSTED,
    ] {
        counter.store(0, Ordering::Relaxed);
    }
    for slot in &ENDPOINTS {
        slot.generation.store(0, Ordering::Relaxed);
    }
}

fn capture_rules(state: &Callbacks, gui: bool) -> Vec<[u8; 83]> {
    if gui {
        return desktop_udp_rules();
    }
    let pid = state.process.as_ref().map_or(0, |process| process.pid);
    state
        .targets
        .iter()
        .map(|target| {
            let mut rule = tcp_rule(pid, None, *target);
            rule[0] = 17;
            rule[8] = 0;
            rule[79] = 2;
            rule
        })
        .collect()
}

fn desktop_udp_rules() -> Vec<[u8; 83]> {
    // SDK 自身优先放行，防止隧道数据包再次进入捕获回调。
    let mut allow_sdk = [0_u8; 83];
    allow_sdk[4..8].copy_from_slice(&std::process::id().to_le_bytes());
    let mut ipv4_udp = [0_u8; 83];
    ipv4_udp[0] = 17;
    ipv4_udp[13] = 2;
    ipv4_udp[79] = 2;
    vec![allow_sdk, ipv4_udp]
}

fn prepare_gui_capture() -> Result<(), String> {
    if unsafe { DnsFlushResolverCache() } == 0 {
        return Err(format!(
            "windows_dns_flush: {}",
            std::io::Error::last_os_error()
        ));
    }
    println!("windows_dns_cache_flushed=1");
    Ok(())
}

fn run_initialized(
    state: Callbacks,
    host: &mut UdpPolicyHost,
    api: &Api,
    events: &Arc<Events>,
    retired: &Receiver<u64>,
    gui: bool,
) -> Result<(), String> {
    let downlink = host.take_downlink()?;
    let mut rules = capture_rules(&state, gui);
    let mut tcp = if gui {
        Some(tcp::ManagedTcp::start(
            api.set,
            api.complete_tcp,
            api.post_ip,
            rules.clone(),
            state.scope.clone(),
        )?)
    } else {
        None
    };
    let Ok(rule_count) = i32::try_from(rules.len()) else {
        return Err("native_udp_rule_count".into());
    };
    let process_handle = match &state.process {
        Some(process) => process.handle.as_raw_handle(),
        None => std::ptr::null_mut(),
    };
    // 清除事件指针后，控制台和 GUI仍可标记停止，但不能访问该句柄。
    *CONSOLE_EVENT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = events.queue.as_raw_handle() as usize;
    let prepared = install_capture(state, api, tcp.as_ref(), &mut rules, rule_count, gui);
    let result = match prepared {
        Ok(()) => run_forwarding(
            host,
            api,
            events,
            retired,
            process_handle,
            tcp.as_mut(),
            downlink,
        ),
        Err(error) => Err(error),
    };
    // 线程已停止并 join，启动失败也从这里撤销 TCP 状态和驱动规则。
    let tcp_cleanup = match &mut tcp {
        Some(tcp) => tcp.stop(host),
        None => Ok(()),
    };
    let result = merge_forwarding_results(result, tcp_cleanup);
    let deleted = unsafe { (api.delete)() };
    trace_event(
        "driver_rules",
        if deleted == 0 {
            "removed"
        } else {
            "remove_failed"
        },
    );
    *CONSOLE_EVENT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = 0;
    if deleted != 0 {
        mark_cleanup_incomplete();
        let detail = format!("native_udp_cleanup rule_status={deleted}");
        return Err(match result {
            Ok(()) => detail,
            Err(error) => format!("{error} / {detail}"),
        });
    }
    result
}

fn install_capture(
    state: Callbacks,
    api: &Api,
    tcp: Option<&tcp::ManagedTcp>,
    rules: &mut [[u8; 83]],
    rule_count: i32,
    gui: bool,
) -> Result<(), String> {
    check_cancelled()?;
    let Ok(mut holder) = CALLBACKS.write() else {
        return Err("udp-state".into());
    };
    *holder = Some(state);
    drop(holder);
    if let Some(tcp) = tcp {
        tcp.install()?;
    } else {
        let status = unsafe { (api.set)(rules.as_mut_ptr(), rule_count) };
        if status != 0 {
            trace_event("driver_rules", "failed");
            return Err("native_udp_set_rule".into());
        }
        trace_event("driver_rules", "installed");
    }
    if gui {
        prepare_gui_capture()?;
    }
    Ok(())
}

fn run_forwarding(
    host: &mut UdpPolicyHost,
    api: &Api,
    events: &Arc<Events>,
    retired: &Receiver<u64>,
    process: *mut c_void,
    tcp: Option<&mut tcp::ManagedTcp>,
    downlink: UdpDownlink,
) -> Result<(), String> {
    crate::trace::operation_phase("forwarding", "starting");
    let tcp_receiver = tcp.as_deref().map(tcp::ManagedTcp::receiver);
    let gui = tcp_receiver.is_some();
    let mut worker = start_downlink(downlink, api, events, tcp_receiver)?;
    // 规则就位且下行线程已创建，启动失败仍由启动回滚分支下线。
    host.mark_forwarding_started();
    if gui {
        crate::gui::publish_phase(crate::gui::Phase::CaptureReady);
    }
    if host.uses_vpn_v02() {
        crate::status::set(&crate::status::SESSION, crate::status::READY);
    }
    crate::status::set(&crate::status::WORKER, crate::status::READY);
    println!("native_udp_ready=1");

    let uplink = run_uplink(host, api, events, process, retired, tcp);
    let downlink = worker.stop_and_join();
    let result = merge_forwarding_results(uplink, downlink);
    crate::trace::operation_phase(
        "forwarding",
        if result.is_ok() { "finished" } else { "failed" },
    );
    result
}

fn merge_forwarding_results(
    first: Result<(), String>,
    second: Result<(), String>,
) -> Result<(), String> {
    match (first, second) {
        (Err(first), Err(second)) => Err(format!("{first} / {second}")),
        (result, Ok(())) | (Ok(()), result) => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v03_driver_start_failure_sends_three_logout_frames_on_original_socket() {
        use simple_vpn_foundation::vpn_v02::{AUTH, AUTH_OK, LOGOUT, open, seal};
        use std::net::{Ipv4Addr, SocketAddr};
        use zeroize::Zeroizing;

        const KEY: [u8; 32] = [7; 32];
        const SID: u64 = 42;
        let node = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        node.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let SocketAddr::V4(peer) = node.local_addr().unwrap() else {
            panic!("expected IPv4 fixture");
        };
        std::thread::scope(|scope| {
            let server = scope.spawn(|| {
                let mut buffer = [0; 2048];
                let (size, client) = node.recv_from(&mut buffer).unwrap();
                let (kind, auth) = open(&KEY, SID, &buffer[..size]).unwrap();
                assert_eq!(kind, AUTH);
                let reply = seal(&KEY, AUTH_OK, SID, &auth[16..24]).unwrap();
                node.send_to(&reply, client).unwrap();
                for _ in 0..3 {
                    let (size, source) = node.recv_from(&mut buffer).unwrap();
                    assert_eq!(source, client);
                    assert_eq!(open(&KEY, SID, &buffer[..size]).unwrap().0, LOGOUT);
                }
                client
            });
            let (socket, session) = dial_v02(
                peer,
                Zeroizing::new(KEY),
                SID,
                Zeroizing::new("AAAAAAAAAAAAAAAAAAAAAA==".into()),
                Ipv4Addr::new(100, 64, 0, 4),
            )
            .unwrap();
            assert_eq!(
                crate::gui::current_phase(),
                crate::gui::Phase::Connected as u8,
                "节点认证完成，尚未安装捕获或提交游戏数据"
            );
            let local = socket.local_addr().unwrap();
            let policy =
                UdpPolicy::from_game_snapshot(serde_json::json!({"game":"fixture","rules":[]}))
                    .unwrap();
            let startup = prepare_socket(0, Vec::new(), peer, policy, session, socket).unwrap();
            let missing = Path::new("");
            let exit = crate::run_driver(missing, missing, None, Some(startup));
            assert_eq!(exit, crate::ExitCode::from(2));
            assert_eq!(server.join().unwrap(), local);
            node.set_nonblocking(true).unwrap();
            assert_eq!(
                node.recv_from(&mut [0; 2048]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            let _released = UdpSocket::bind(local).unwrap();
            println!("startup_failure exit=2 logout_frames=3 socket_released=true");
        });
    }

    #[test]
    fn v02_host_rejects_invalid_transport_before_forwarding() {
        use simple_vpn_foundation::vpn_v02::ClientControl;
        use zeroize::Zeroizing;

        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let std::net::SocketAddr::V4(peer_addr) = peer.local_addr().unwrap() else {
            panic!("expected IPv4 fixture");
        };
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let session = || {
            let control = ClientControl::new(
                peer_addr,
                Zeroizing::new([7; 32]),
                42,
                Zeroizing::new("AAAAAAAAAAAAAAAAAAAAAA==".into()),
                Instant::now(),
            )
            .unwrap();
            EncryptedUdpSession::from_vpn_v02(42, [100, 64, 0, 4], control)
        };
        let policy = || {
            UdpPolicy::from_game_snapshot(serde_json::json!({"game":"fixture","rules":[]})).unwrap()
        };
        assert_eq!(
            udp_policy_host(socket.try_clone().unwrap(), session(), policy()).err(),
            Some("tunnel-peer")
        );
        let other = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(other.local_addr().unwrap()).unwrap();
        assert_eq!(
            udp_policy_host(socket.try_clone().unwrap(), session(), policy()).err(),
            Some("vpn-v02-peer")
        );
        socket.connect(peer_addr).unwrap();
        assert_eq!(
            udp_policy_host(socket, session(), policy()).err(),
            Some("vpn-v02-not-admitted")
        );
    }

    #[test]
    fn v02_gui_dial_authenticates_and_sends_udp_from_the_connected_socket() {
        use simple_vpn_foundation::vpn_v02::{AUTH, AUTH_OK, DATA, KEEPALIVE, LOGOUT, open, seal};
        use std::net::{Ipv4Addr, SocketAddr};
        use zeroize::Zeroizing;

        const KEY: [u8; 32] = [7; 32];
        const SID: u64 = 42;
        let node = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        node.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let SocketAddr::V4(peer) = node.local_addr().unwrap() else {
            panic!("expected IPv4 fixture");
        };
        let vip = Ipv4Addr::new(100, 64, 0, 4);
        std::thread::scope(|scope| {
            let server = scope.spawn(|| {
                let mut buffer = [0; 2048];
                let (size, client) = node.recv_from(&mut buffer).unwrap();
                let (kind, auth) = open(&KEY, SID, &buffer[..size]).unwrap();
                assert_eq!(kind, AUTH);
                let reply = seal(&KEY, AUTH_OK, SID, &auth[16..24]).unwrap();
                node.send_to(&reply, client).unwrap();
                let (size, source) = node.recv_from(&mut buffer).unwrap();
                assert_eq!(source, client);
                let (kind, packet) = open(&KEY, SID, &buffer[..size]).unwrap();
                assert_eq!(kind, DATA);
                assert_eq!(&packet[28..32], &vip.octets());
                assert_eq!(&packet[44..], b"dial-regression");
                let (size, source) = node.recv_from(&mut buffer).unwrap();
                assert_eq!(source, client);
                assert_eq!(open(&KEY, SID, &buffer[..size]).unwrap().0, KEEPALIVE);
                for _ in 0..3 {
                    let (size, source) = node.recv_from(&mut buffer).unwrap();
                    assert_eq!(source, client);
                    assert_eq!(open(&KEY, SID, &buffer[..size]).unwrap().0, LOGOUT);
                }
                client
            });
            let (socket, session) = dial_v02(
                peer,
                Zeroizing::new(KEY),
                SID,
                Zeroizing::new("AAAAAAAAAAAAAAAAAAAAAA==".into()),
                vip,
            )
            .unwrap();
            assert_eq!(
                crate::gui::current_phase(),
                crate::gui::Phase::Connected as u8,
                "节点认证完成，尚未安装捕获或提交游戏数据"
            );
            let local = socket.local_addr().unwrap();
            assert!(local.ip().is_loopback() && local.port() != 0);
            assert_eq!(socket.peer_addr().unwrap(), SocketAddr::V4(peer));
            let policy = UdpPolicy::from_game_snapshot(serde_json::json!({
                "game":"fixture","rules": [{"protocol":"udp","process":"cs2.exe","action":"proxy"}]
            }))
            .unwrap();
            let (admission, mut host) = udp_policy_host(socket, session, policy).unwrap();
            let mut connection = [0_u8; 34];
            connection[4] = 2;
            connection[6..14].copy_from_slice(&[2, 0, 0x9c, 0x41, 192, 0, 2, 20]);
            let args = UdpCallback {
                endpoint: 1,
                process: "cs2.exe",
                tunnel_socket: false,
                connection: &connection,
                remote: &[2, 0, 0x4a, 0x38, 192, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0],
                payload: b"dial-regression",
                length: 15,
                options: &[0; 8],
            };
            admission
                .submit(&args, &mut |_, _, _, _| panic!("unexpected direct path"))
                .unwrap();
            let results = host.poll(
                |_| true,
                &mut |_, _, _, _| panic!("unexpected direct path"),
                &mut |_, _, _, _| panic!("unexpected reply"),
            );
            assert_eq!(results[0], Ok(true));
            assert_eq!(host.tunnel_packets_sent(), 1);
            host.tick_control(host.control_deadline().unwrap()).unwrap();
            host.mark_forwarding_started();
            assert_eq!(host.logout_control(), Ok(()));
            assert_eq!(server.join().unwrap(), local);
            println!("v02_connected local_addr={local} peer_addr={peer}");
        });
    }

    #[test]
    fn udp_directions_share_read_access_and_reject_during_session_update() {
        let callbacks = RwLock::new(None);
        let datagram = || DriverDatagram {
            id: 1,
            remote: std::ptr::null(),
            data: std::ptr::null(),
            len: 0,
            options: std::ptr::null_mut(),
        };
        let reader = callbacks.read().unwrap();
        std::thread::scope(|scope| {
            let up = scope.spawn(|| unsafe { datagram().uplink(&callbacks, &mut (None, None)) });
            let down =
                scope.spawn(|| unsafe { datagram().downlink(&callbacks, &mut (None, None)) });
            assert_eq!(up.join().unwrap(), Err("inactive"));
            assert_eq!(down.join().unwrap(), Err("inactive"));
        });
        drop(reader);
        let _writer = callbacks.write().unwrap();
        assert_eq!(
            unsafe { datagram().uplink(&callbacks, &mut (None, None)) },
            Err("busy")
        );
        assert_eq!(
            unsafe { datagram().downlink(&callbacks, &mut (None, None)) },
            Err("busy")
        );
    }

    #[test]
    fn desktop_capture_allows_sdk_before_capturing_all_ipv4_udp() {
        let rules = desktop_udp_rules();
        let mut allow = [0; 83];
        allow[4..8].copy_from_slice(&std::process::id().to_le_bytes());
        let mut udp = [0; 83];
        udp[0] = 17;
        udp[13] = 2;
        udp[79] = 2;
        assert_eq!(rules, [allow, udp]);
    }

    #[test]
    fn fixture_scope_accepts_distinct_addresses_and_rejects_invalid_targets() {
        let first = "198.51.100.7:18080".parse().unwrap();
        let second = "203.0.113.4:27015".parse().unwrap();
        let pid = std::process::id() ^ 1;
        assert!(validate_scope(pid, first).is_ok());
        assert!(validate_scope(pid, second).is_ok());
        assert!(validate_scope(std::process::id(), first).is_err());
        for target in [
            "0.0.0.0:1",
            "127.0.0.1:1",
            "224.0.0.1:1",
            "255.255.255.255:1",
            "203.0.113.4:0",
        ] {
            assert!(validate_scope(pid, target.parse().unwrap()).is_err());
        }
    }

    #[test]
    fn saturated_identity_queue_rejects_captured_work() {
        let (sender, receiver) = sync_channel(1);
        let identity = Arc::<EndpointIdentity>::default();
        let packet = || IdentityPacket {
            instance: 1,
            identity: Arc::clone(&identity),
            queued_at: Instant::now(),
            connection: [0; 34],
            remote: [0; 16],
            options: Vec::new(),
            payload: Vec::new(),
        };
        assert_eq!(enqueue_identity(&sender, packet(), 0), Ok(()));
        assert_eq!(
            enqueue_identity(&sender, packet(), 0),
            Err("udp-identity-queue-full")
        );
        assert_eq!(receiver.try_recv().unwrap().instance, 1);
        assert_eq!(identity.pending[0].load(Ordering::Relaxed), 1);
        drop(receiver);
        assert_eq!(
            enqueue_identity(&sender, packet(), 0),
            Err("udp-policy-queue-closed")
        );
        assert_eq!(identity.pending[0].load(Ordering::Relaxed), 1);
    }

    #[test]
    fn identity_ready_only_after_old_packets_and_never_inherits_on_reuse() {
        let old = EndpointIdentity::default();
        old.pending[0].store(2, Ordering::Relaxed);
        old.result.set(Ok("steam.exe".to_owned())).unwrap();
        assert_eq!(old.ready(0), None);
        old.pending[0].fetch_sub(1, Ordering::Release);
        assert_eq!(old.ready(0), None);
        let replacement = EndpointIdentity::default();
        old.pending[0].fetch_sub(1, Ordering::Release);
        assert_eq!(old.ready(0), Some(&Ok("steam.exe".to_owned())));
        assert_eq!(replacement.ready(0), None);
        replacement.result.set(Ok("cs2.exe".to_owned())).unwrap();
        assert_eq!(replacement.ready(0), Some(&Ok("cs2.exe".to_owned())));
    }
    use crate::WaitForSingleObject;

    #[test]
    fn console_break_cancels_before_driver_has_a_wake_handle() {
        assert_eq!(console_stop(1), 1);
        let result = check_cancelled();
        STOP.store(false, Ordering::Release);
        assert_eq!(result, Err("native_udp_start_cancelled".into()));
    }

    #[test]
    fn process_exit_grace_is_half_a_second() {
        let now = std::time::Instant::now();
        assert_eq!(
            super::process_exit_deadline(now) - now,
            std::time::Duration::from_millis(500)
        );
    }
    #[test]
    fn queued_signal_before_wait_is_consumed_once() {
        let queue = event(false).unwrap();
        let handle = queue.as_raw_handle();
        assert_ne!(unsafe { SetEvent(handle) }, 0);
        assert_eq!(unsafe { WaitForSingleObject(handle, 0) }, 0);
        assert_eq!(unsafe { WaitForSingleObject(handle, 0) }, 258);
    }

    #[test]
    fn socket_read_event_rearms_after_receive() {
        let tunnel = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.connect(tunnel.local_addr().unwrap()).unwrap();
        tunnel.connect(peer.local_addr().unwrap()).unwrap();
        let events = Events::new(&tunnel).unwrap();
        for payload in [1, 2] {
            peer.send(&[payload]).unwrap();
            assert_eq!(
                unsafe { WaitForSingleObject(events.socket_handle(), 2000) },
                0
            );
            events.clear_socket().unwrap();
            let mut data = [0];
            assert_eq!(tunnel.recv(&mut data).unwrap(), 1);
            assert_eq!(data, [payload]);
        }
    }
}
