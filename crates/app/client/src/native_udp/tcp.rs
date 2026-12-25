use super::{
    LIMIT, ProcessRoute, ProcessScope, SetRulesFn, UdpFlow, UdpPolicyHost, open_binding, wake,
};
use crate::trace::event;
use crate::trace::tcp as trace_tcp;
use crate::{
    CompleteTcpFn, IpPostFn, NF_BLOCK, NF_PEND_CONNECT_REQUEST, NfIpEventHandler, TcpEvent,
    complete_tcp, tcp_address, tcp_rule,
};
use simple_vpn_foundation::udp_policy::Action;
use std::{
    collections::BTreeMap,
    ffi::{c_char, c_void},
    net::{Ipv4Addr, SocketAddrV4},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
        mpsc::{Receiver, SyncSender, TryRecvError, sync_channel},
    },
    thread::JoinHandle,
    time::{Duration, Instant, SystemTime},
};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{
        GetBestRoute2, GetTcpTable, MIB_IPFORWARD_ROW2, MIB_TCP_STATE_DELETE_TCB, MIB_TCPROW_LH,
        MIB_TCPROW_LH_0, SetTcpEntry,
    },
    Networking::WinSock::{AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_INET},
};

const IDLE: Duration = Duration::from_mins(10);
const DRAIN: Duration = Duration::from_mins(5);
const HEADER: usize = 20;
pub(super) static CLOSE_TCP_STATE: AtomicU64 = AtomicU64::new(0);
pub(super) static CLOSE_FAILURE: AtomicU64 = AtomicU64::new(0);
pub(super) static RULE_FAILURE: AtomicU64 = AtomicU64::new(0);
pub(super) static IDLE_RETIRED: AtomicU64 = AtomicU64::new(0);
pub(super) static CONNECT_OVERFLOW: AtomicU64 = AtomicU64::new(0);
pub(super) static PACKET_QUEUE_REJECTED: AtomicU64 = AtomicU64::new(0);
pub(super) static FIN_RETIRED: AtomicU64 = AtomicU64::new(0);
pub(super) static RESET_RETIRED: AtomicU64 = AtomicU64::new(0);

struct Packet {
    source: SocketAddrV4,
    target: SocketAddrV4,
    bytes: Vec<u8>,
    options: [u8; 22],
    inbound: bool,
}
type ConnectJob = (u64, [u8; 67], SystemTime);
type ResolvedIdentity = (String, Option<(Ipv4Addr, u32)>, ProcessRoute);
type Identity = (TcpEvent, Result<ResolvedIdentity, ()>);
struct Senders {
    connect: SyncSender<ConnectJob>,
    closed: SyncSender<u64>,
    packets: SyncSender<Packet>,
}
static SENDERS: RwLock<Option<Senders>> = RwLock::new(None);

pub(super) struct ManagedTcp {
    worker: Option<JoinHandle<()>>,
    identity: Receiver<Identity>,
    closed: Receiver<u64>,
    packets: Receiver<Packet>,
    flows: BTreeMap<UdpFlow, Flow>,
    index: BTreeMap<(SocketAddrV4, SocketAddrV4), UdpFlow>,
    base: Vec<[u8; 83]>,
    complete: CompleteTcpFn,
    replies: TcpReceive,
    set: SetRulesFn,
    counts: [u64; 8],
    durations: (Duration, Duration),
}

struct Flow {
    active: Arc<RwLock<bool>>,
    close: Arc<Mutex<CloseState>>,
    options: Arc<Mutex<[u8; 22]>>,
    endpoint: u64,
    retry_at: Instant,
}

#[derive(Clone)]
pub(super) struct TcpReceive {
    post: IpPostFn,
    flows: Arc<RwLock<BTreeMap<UdpFlow, ReplyFlow>>>,
}

#[derive(Clone)]
struct ReplyFlow {
    active: Arc<RwLock<bool>>,
    options: Arc<Mutex<[u8; 22]>>,
    close: Arc<Mutex<CloseState>>,
}

impl TcpReceive {
    fn new(post: IpPostFn) -> Self {
        Self {
            post,
            flows: Arc::default(),
        }
    }
    pub(super) fn receive(&self, key: UdpFlow, packet: &[u8]) -> Result<(), &'static str> {
        let flows = self.flows.read().map_err(|_| "tcp-reply-state")?;
        let flow = flows.get(&key).ok_or("tcp-flow-closed")?.clone();
        drop(flows);
        let active = flow.active.read().map_err(|_| "tcp-reply-state")?;
        if !*active {
            return Err("tcp-flow-closed");
        }
        let mut options = *flow.options.lock().map_err(|_| "tcp-reply-state")?;
        let length = i32::try_from(packet.len()).map_err(|_| "tcp-reply-size")?;
        // 回投期间不持有流表和连接状态锁，上行仍可发送其他报文。
        let status =
            unsafe { (self.post)(packet.as_ptr().cast(), length, options.as_mut_ptr().cast()) };
        if status != 0 {
            trace_tcp("tcp_reinject", "post_failed", key.0);
            return Err("nf-ip-post-receive");
        }
        super::TUNNEL_TCP_REPLIES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        trace_tcp("tcp_reinject", "posted", key.0);
        flow.close
            .lock()
            .map_err(|_| "tcp-reply-state")?
            .forwarded(packet, Instant::now());
        Ok(())
    }
}

#[derive(Clone)]
struct CloseState {
    last: Instant,
    reason: usize,
}

impl CloseState {
    fn new(now: Instant) -> Self {
        Self {
            last: now,
            reason: 6,
        }
    }

    fn forwarded(&mut self, packet: &[u8], now: Instant) {
        self.forwarded_flags(packet[HEADER + 13], now);
    }

    fn forwarded_flags(&mut self, flags: u8, now: Instant) {
        self.last = self.last.max(now);
        if flags & 4 != 0 {
            self.reason = 4;
        } else if flags & 1 != 0 && self.reason != 4 {
            self.reason = 5;
        }
    }

    fn closed(&mut self, now: Instant) {
        if self.reason == 6 {
            self.reason = 5;
            self.last = now;
        }
    }

    fn expired(&self, now: Instant, idle: Duration, closing: Duration) -> Option<usize> {
        let timeout = if self.reason == 6 { idle } else { closing };
        (now.saturating_duration_since(self.last) >= timeout).then_some(self.reason)
    }
}

// 保留精确捕获规则期间终止本地 IPv4 TCP 控制块。
fn terminate((_, local, remote): UdpFlow) -> Result<(), u32> {
    let row = MIB_TCPROW_LH {
        Anonymous: MIB_TCPROW_LH_0 {
            dwState: MIB_TCP_STATE_DELETE_TCB as u32,
        },
        dwLocalAddr: u32::from_ne_bytes(local.ip().octets()),
        dwLocalPort: u32::from(local.port().to_be()),
        dwRemoteAddr: u32::from_ne_bytes(remote.ip().octets()),
        dwRemotePort: u32::from(remote.port().to_be()),
    };
    // 接口使用网络字节序地址和端口。失败时必须独立确认元组已消失。
    let status = unsafe { SetTcpEntry(&raw const row) };
    if status == 0 {
        return Ok(());
    }
    // 固定容量上限，表读取失败时保留捕获规则。
    let mut table = vec![0_u32; 1 + 16_384 * 5];
    let mut size = 327_684;
    let query = unsafe { GetTcpTable(table.as_mut_ptr().cast(), &raw mut size, 0) };
    if query != 0 {
        return Err(query);
    }
    let count = usize::try_from(table[0]).map_err(|_| status)?;
    let entries = table.get(1..=count * 5).ok_or(status)?;
    let key = [
        row.dwLocalAddr,
        row.dwLocalPort,
        row.dwRemoteAddr,
        row.dwRemotePort,
    ];
    if let Some(entry) = entries.chunks_exact(5).find(|entry| entry[1..] == key) {
        CLOSE_TCP_STATE.store(u64::from(entry[0]), Ordering::Relaxed);
        return Err(status);
    }
    Ok(())
}

unsafe extern "C" fn connect(id: u64, info: *mut c_void) {
    if info.is_null() {
        trace_tcp("tcp_connect_request", "invalid_info", id);
        return;
    }
    let info = info.cast::<[u8; 67]>();
    // 厂商在连接回调期间提供完整、可写的结构。
    let mut bytes = unsafe { info.read() };
    bytes[..4].fill(0);
    if id != 0 && bytes[8..13] == [2, 2, 0, 2, 0] && bytes[39..41] == [2, 0] {
        bytes[0] = NF_PEND_CONNECT_REQUEST;
        unsafe { info.write(bytes) };
        let queued = match SENDERS.try_read() {
            Ok(senders) => match senders.as_ref() {
                Some(tx) => enqueue_connect(&tx.connect, id, bytes),
                None => false,
            },
            Err(_error) => false,
        };
        if queued {
            trace_tcp("tcp_connect_request", "pending", id);
            return;
        }
        CONNECT_OVERFLOW.fetch_add(1, Ordering::Relaxed);
        trace_tcp("tcp_connect_request", "blocked_queue", id);
        bytes[0] = NF_BLOCK;
        unsafe { info.write(bytes) };
        return;
    }
    bytes[0] = 0;
    trace_tcp("tcp_connect_request", "bypass", id);
    unsafe { info.write(bytes) };
}

fn enqueue_connect(sender: &SyncSender<ConnectJob>, id: u64, bytes: [u8; 67]) -> bool {
    sender.try_send((id, bytes, SystemTime::now())).is_ok()
}

unsafe extern "C" fn closed(id: u64, _: *mut c_void) {
    let queued = match SENDERS.try_read() {
        Ok(senders) => match senders.as_ref() {
            Some(tx) => tx.closed.try_send(id).is_ok(),
            None => false,
        },
        Err(_error) => false,
    };
    if queued {
        trace_tcp("tcp_closed", "queued", id);
        wake();
    } else {
        trace_tcp("tcp_closed", "not_queued", id);
    }
}

unsafe extern "C" fn ip_send(data: *const c_char, length: i32, options: *mut c_void) {
    let result = capture(data, length, options, false);
    event("ip_send", result);
    if result == "queued" {
        wake();
    }
}

unsafe extern "C" fn ip_receive(data: *const c_char, length: i32, options: *mut c_void) {
    let result = capture(data, length, options, true);
    event("ip_receive", result);
    if result == "queued" {
        wake();
    }
}

fn capture(data: *const c_char, length: i32, options: *mut c_void, inbound: bool) -> &'static str {
    let Ok(length) = usize::try_from(length) else {
        return "invalid_length";
    };
    if !(40..=1436).contains(&length) || data.is_null() || options.is_null() {
        return "invalid_buffer";
    }
    // 回调参数只在该次调用内有效。队列接收独立副本。
    let packet = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), length) };
    if packet[0] != 0x45 || packet[9] != 6 {
        return "unsupported_packet";
    }
    let source = endpoint(&packet[12..16], &packet[20..22]);
    let target = endpoint(&packet[16..20], &packet[22..24]);
    let metadata = unsafe { options.cast::<[u8; 22]>().read() };
    let accepted = match SENDERS.try_read() {
        Ok(senders) => match senders.as_ref() {
            Some(tx) => tx
                .packets
                .try_send(Packet {
                    source,
                    target,
                    bytes: packet.to_vec(),
                    options: metadata,
                    inbound,
                })
                .is_ok(),
            None => false,
        },
        Err(_error) => false,
    };
    if !accepted {
        PACKET_QUEUE_REJECTED.fetch_add(1, Ordering::Relaxed);
    }
    if accepted { "queued" } else { "not_queued" }
}

fn endpoint(ip: &[u8], port: &[u8]) -> SocketAddrV4 {
    SocketAddrV4::new(
        Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]),
        u16::from_be_bytes([port[0], port[1]]),
    )
}

fn route(local: Ipv4Addr, remote: Ipv4Addr) -> Option<(Ipv4Addr, u32)> {
    fn addr(ip: Ipv4Addr) -> SOCKADDR_INET {
        SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                ..Default::default()
            },
        }
    }
    let mut best = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    let bound = addr(local);
    let bound = if local.is_unspecified() {
        std::ptr::null()
    } else {
        &raw const bound
    };
    let destination = addr(remote);
    // 使用受限身份线程查询 Windows 路由。SDK 不创建临时 socket 或修改路由。
    if unsafe {
        GetBestRoute2(
            std::ptr::null(),
            0,
            bound,
            &raw const destination,
            0,
            &raw mut best,
            &raw mut source,
        )
    } != 0
    {
        return None;
    }
    let source = unsafe { source.Ipv4 };
    if source.sin_family != AF_INET || best.InterfaceIndex == 0 {
        return None;
    }
    let selected = Ipv4Addr::from(unsafe { source.sin_addr.S_un.S_addr }.to_ne_bytes());
    Some((
        if local.is_unspecified() {
            selected
        } else {
            local
        },
        best.InterfaceIndex,
    ))
}

pub(super) fn callbacks(handler: &mut crate::NfEventHandler) -> NfIpEventHandler {
    handler.tcp_connect_request = Some(connect);
    handler.tcp_closed = Some(closed);
    NfIpEventHandler {
        ip_receive: Some(ip_receive),
        ip_send: Some(ip_send),
    }
}

fn resolve_tcp_identity(
    info: &[u8; 67],
    observed: SystemTime,
    scope: Option<&ProcessScope>,
) -> Result<ResolvedIdentity, ()> {
    let pid = u32::from_le_bytes([info[4], info[5], info[6], info[7]]);
    let local = tcp_address(&info[11..39]);
    let remote = tcp_address(&info[39..67]);
    let (name, process_route) = match scope {
        Some(scope) => scope.resolve(pid, observed)?,
        None => match open_binding(pid) {
            Ok((_, name)) => (name, ProcessRoute::Policy),
            Err(_error) => return Err(()),
        },
    };
    Ok((name, route(*local.ip(), *remote.ip()), process_route))
}

impl ManagedTcp {
    pub(super) fn start(
        set: SetRulesFn,
        complete: CompleteTcpFn,
        post: IpPostFn,
        mut base: Vec<[u8; 83]>,
        scope: Option<Arc<ProcessScope>>,
    ) -> Result<Self, String> {
        for counter in [
            &FIN_RETIRED,
            &CLOSE_FAILURE,
            &CLOSE_TCP_STATE,
            &RULE_FAILURE,
            &IDLE_RETIRED,
            &CONNECT_OVERFLOW,
            &PACKET_QUEUE_REJECTED,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
        RESET_RETIRED.store(0, Ordering::Relaxed);
        let (connect, jobs) = sync_channel::<ConnectJob>(LIMIT);
        let (results, identity) = sync_channel(LIMIT);
        let (closed_tx, closed) = sync_channel(LIMIT);
        let (packets_tx, packets) = sync_channel(LIMIT);
        let worker = std::thread::Builder::new()
            .name("tcp-identity".into())
            .spawn(move || {
                while let Ok((id, info, observed)) = jobs.recv() {
                    let identity = resolve_tcp_identity(&info, observed, scope.as_deref());
                    if results.send(((id, Some(info)), identity)).is_err() {
                        break;
                    }
                    wake();
                }
            })
            .map_err(|error| format!("tcp_identity_thread: {error}"))?;
        *SENDERS
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Senders {
            connect,
            closed: closed_tx,
            packets: packets_tx,
        });
        let mut indication = tcp_rule(0, None, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
        indication[63..67].fill(0);
        base.push(indication);
        Ok(Self {
            worker: Some(worker),
            identity,
            closed,
            packets,
            flows: BTreeMap::new(),
            index: BTreeMap::new(),
            base,
            complete,
            replies: TcpReceive::new(post),
            set,
            counts: [0; 8],
            durations: if cfg!(feature = "lab-fixtures")
                && std::env::var_os("SVPN_ISOLATED_TCP_FIXTURE_CLOCK")
                    .is_some_and(|value| value == "1")
            {
                (IDLE, Duration::from_secs(4))
            } else {
                (IDLE, DRAIN)
            },
        })
    }

    pub(super) fn install(&self) -> Result<(), String> {
        self.install_except(&[])
    }

    fn install_except(&self, removed: &[(UdpFlow, usize)]) -> Result<(), String> {
        let mut rules = Vec::with_capacity(self.base.len() + self.flows.len());
        for &key @ (_, local, remote) in self.flows.keys() {
            if removed.iter().any(|(flow, _)| *flow == key) {
                continue;
            }
            let mut exact = tcp_rule(0, Some(local), remote);
            exact[8] = 3;
            rules.push(exact);
        }
        rules.extend_from_slice(&self.base);
        let count = i32::try_from(rules.len()).map_err(|_| "tcp_rules_count")?;
        // NFAPI 在调用返回前复制完整规则表。精确项先于基础连接通知项。
        let status = unsafe { (self.set)(rules.as_mut_ptr(), count) };
        event(
            "driver_rules",
            if status == 0 { "installed" } else { "failed" },
        );
        if status != 0 {
            return Err(format!("managed_tcp_set_rules status={status}"));
        }
        Ok(())
    }

    fn decide(&mut self, host: &UdpPolicyHost, result: Identity) -> Result<(), String> {
        let ((id, Some(info)), identity) = result else {
            return Err("tcp_missing_connect_info".into());
        };
        let remote = tcp_address(&info[39..67]);
        let Ok((name, route, process_route)) = identity else {
            trace_tcp("tcp", "identity_block", id);
            self.counts[2] += 1;
            return complete_tcp(self.complete, id, info, NF_BLOCK);
        };
        let now = Instant::now();
        let mut local = tcp_address(&info[11..39]);
        if let Some((source, _)) = route {
            local.set_ip(source);
        }
        match host.scoped_tcp_flow_action(&name, (id, local, remote), process_route) {
            Action::Direct => {
                trace_tcp("tcp", "direct", id);
                return complete_tcp(self.complete, id, info, 0);
            }
            Action::Block => {
                trace_tcp("tcp", "block", id);
                self.counts[1] += 1;
                return complete_tcp(self.complete, id, info, NF_BLOCK);
            }
            Action::Proxy => trace_tcp("tcp", "proxy", id),
            Action::Redirect => trace_tcp("tcp", "redirect", id),
        }
        let Some((source, interface)) = route else {
            trace_tcp("tcp", "route_block", id);
            self.counts[2] += 1;
            return complete_tcp(self.complete, id, info, NF_BLOCK);
        };
        local.set_ip(source);
        if local.port() == 0
            || source.is_unspecified()
            || self.flows.len() == LIMIT
            || self.index.contains_key(&(local, remote))
        {
            trace_tcp("tcp", "flow_block", id);
            self.counts[2] += 1;
            return complete_tcp(self.complete, id, info, NF_BLOCK);
        }
        let flow = (id, local, remote);
        let mut options = [0; 22];
        options[0] = 2;
        options[2] = 20;
        options[10..14].copy_from_slice(&interface.to_le_bytes());
        let close = Arc::new(Mutex::new(CloseState::new(now)));
        let options = Arc::new(Mutex::new(options));
        let active = Arc::new(RwLock::new(true));
        let reply = ReplyFlow {
            active: Arc::clone(&active),
            options: Arc::clone(&options),
            close: Arc::clone(&close),
        };
        self.flows.insert(
            flow,
            Flow {
                active,
                close,
                options,
                endpoint: id,
                retry_at: now,
            },
        );
        if let Err(error) = self.install() {
            trace_tcp("tcp", "rule_install_block", id);
            self.flows.remove(&flow);
            self.counts[2] += 1;
            return match complete_tcp(self.complete, id, info, NF_BLOCK) {
                Ok(()) => Err(error),
                Err(cleanup) => Err(format!("{error} / {cleanup}")),
            };
        }
        self.replies
            .flows
            .write()
            .map_err(|_| "tcp-reply-state")?
            .insert(flow, reply);
        self.index.insert((local, remote), flow);
        complete_tcp(self.complete, id, info, 0)?;
        self.counts[0] += 1;
        Ok(())
    }

    pub(super) fn tick(&mut self, host: &mut UdpPolicyHost) -> Result<bool, String> {
        let mut work = false;
        match self.identity.try_recv() {
            Ok(result) => {
                self.decide(host, result)?;
                work = true;
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => return Err("tcp_identity_closed".into()),
        }
        if let Ok(id) = self.closed.try_recv() {
            if let Some(flow) = self.flows.values_mut().find(|flow| flow.endpoint == id) {
                flow.close
                    .lock()
                    .map_err(|_| "tcp-reply-state")?
                    .closed(Instant::now());
            }
            work = true;
        }
        if let Ok(packet) = self.packets.try_recv() {
            self.forward_captured_packet(host, packet)?;
            work = true;
        }
        Ok(work)
    }

    fn forward_captured_packet(
        &mut self,
        host: &mut UdpPolicyHost,
        captured: Packet,
    ) -> Result<(), String> {
        // 仅已建立映射的出站段进入隧道。节点下行由 receive 按已恢复的流回投。
        if captured.inbound {
            return Ok(());
        }
        let Some(key) = self.index.get(&(captured.source, captured.target)) else {
            return Ok(());
        };
        let Some(flow) = self.flows.get_mut(key) else {
            return Ok(());
        };
        trace_tcp("ip_send", "flow_matched", key.0);
        let now = Instant::now();
        let parsed = captured.bytes[6] & 0xbf == 0
            && captured.bytes[7] == 0
            && (20..=captured.bytes.len() - HEADER)
                .contains(&(usize::from(captured.bytes[32] >> 4) * 4));
        let flags = if parsed {
            Some(captured.bytes[HEADER + 13])
        } else {
            None
        };
        flow.options.lock().map_err(|_| "tcp-reply-state")?[6..10]
            .copy_from_slice(&captured.options[6..10]);
        match host.send_tcp(*key, captured.bytes) {
            Ok(true) => {
                trace_tcp("tcp", "tunnel_sent", key.0);
                if let Some(flags) = flags {
                    flow.close
                        .lock()
                        .map_err(|_| "tcp-reply-state")?
                        .forwarded_flags(flags, now);
                }
                self.counts[3] += 1;
            }
            Ok(false) => {
                trace_tcp("tcp", "tunnel_deferred", key.0);
                return Err("tcp_send_no_progress".into());
            }
            Err("sequence-exhausted" | "stable-sequence-exhausted") => {
                trace_tcp("tcp", "tunnel_send_failed", key.0);
                return Err("tcp_sequence_exhausted".into());
            }
            Err(_) => {
                trace_tcp("tcp", "tunnel_send_failed", key.0);
                self.counts[7] += 1;
            }
        }
        Ok(())
    }

    pub(super) fn receiver(&self) -> TcpReceive {
        self.replies.clone()
    }

    pub(super) fn retire(&mut self, host: &mut UdpPolicyHost, now: Instant) {
        self.retire_with(now, terminate, |key| host.close_tcp(key));
    }

    fn retire_with(
        &mut self,
        now: Instant,
        mut terminate: impl FnMut(UdpFlow) -> Result<(), u32>,
        mut release_mapping: impl FnMut(UdpFlow),
    ) {
        let mut eligible = Vec::new();
        for (&key, flow) in &mut self.flows {
            if now < flow.retry_at {
                continue;
            }
            // 回投正在使用该实例时留到下一轮回收，上行不等待驱动回调。
            let mut active = match flow.active.try_write() {
                Ok(active) => active,
                Err(std::sync::TryLockError::WouldBlock) => continue,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    super::fail(12);
                    return;
                }
            };
            if let Some(reason) = flow.close.lock().expect("TCP activity").expired(
                now,
                self.durations.0,
                self.durations.1,
            ) {
                match terminate(key) {
                    Ok(()) => {
                        *active = false;
                        eligible.push((key, reason));
                    }
                    Err(status) => {
                        flow.retry_at = now + Duration::from_secs(5);
                        CLOSE_FAILURE.store(u64::from(status), Ordering::Relaxed);
                    }
                }
            }
        }
        if eligible.is_empty() {
            return;
        }
        // 先更新驱动规则。失败时保留所有流和索引，后续重复回收。
        if let Err(error) = self.install_except(&eligible) {
            eprintln!("{error}");
            RULE_FAILURE.fetch_add(1, Ordering::Relaxed);
            for (key, _) in eligible {
                if let Some(flow) = self.flows.get_mut(&key) {
                    flow.retry_at = now + Duration::from_secs(5);
                }
            }
            return;
        }
        for (key, reason) in eligible {
            self.counts[reason] += 1;
            self.replies
                .flows
                .write()
                .expect("TCP replies")
                .remove(&key);
            release_mapping(key);
            self.flows.remove(&key);
            self.index.remove(&(key.1, key.2));
            match reason {
                4 => RESET_RETIRED.fetch_add(1, Ordering::Relaxed),
                5 => FIN_RETIRED.fetch_add(1, Ordering::Relaxed),
                _ => IDLE_RETIRED.fetch_add(1, Ordering::Relaxed),
            };
        }
    }

    pub(super) fn stop(&mut self, host: &mut UdpPolicyHost) -> Result<(), String> {
        // 停止发布新挂起请求，再拒绝尚在身份队列或结果队列中的请求。
        SENDERS
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let mut failure = None;
        while let Ok(((id, info), _identity)) = self.identity.recv() {
            if let Some(info) = info
                && let Err(error) = complete_tcp(self.complete, id, info, NF_BLOCK)
            {
                failure.get_or_insert(error);
            }
        }
        if let Some(worker) = self.worker.take()
            && worker.join().is_err()
        {
            failure.get_or_insert_with(|| "tcp_identity_panicked".into());
        }
        let flows = std::mem::take(&mut self.flows);
        let stopped = flows.len();
        for (flow, _) in flows {
            host.close_tcp(flow);
        }
        self.index.clear();
        let [proxy, blocked, rejected, sent, reset, close, idle, dropped] = self.counts;
        println!(
            "managed_tcp_proxy={proxy} block={blocked} reject={rejected} sent={sent} reset={reset} close={close} idle={idle} stopped={stopped} dropped={dropped} active=0"
        );
        failure.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segment(flags: u8, seq: u32, ack: u32, payload: usize) -> Vec<u8> {
        let mut packet = vec![0; 40 + payload];
        packet[24..28].copy_from_slice(&seq.to_be_bytes());
        packet[28..32].copy_from_slice(&ack.to_be_bytes());
        packet[32] = 5 << 4;
        packet[33] = flags;
        packet
    }

    #[test]
    fn activity_in_either_direction_refreshes_normal_and_half_closed_tcp() {
        let now = Instant::now();
        let mut state = CloseState::new(now);
        let minute = Duration::from_mins(1);
        assert_eq!(state.expired(now + 9 * minute, IDLE, DRAIN), None);
        assert_eq!(state.expired(now + IDLE, IDLE, DRAIN), Some(6));
        state.forwarded(&segment(1, 4, 0, 0), now + 9 * minute);
        state.forwarded(&segment(0x10, 0, 5, 4), now + 13 * minute);
        assert_eq!(state.expired(now + 17 * minute, IDLE, DRAIN), None);
        assert_eq!(state.expired(now + 18 * minute, IDLE, DRAIN), Some(5));
        state.closed(now + 17 * minute);
        assert_eq!(state.expired(now + 18 * minute, IDLE, DRAIN), Some(5));
        state.forwarded(&segment(4, 0, 0, 0), now + 18 * minute);
        assert_eq!(state.expired(now + 22 * minute, IDLE, DRAIN), None);
        assert_eq!(state.expired(now + 23 * minute, IDLE, DRAIN), Some(4));
    }

    #[test]
    fn connect_queue_stays_bounded_and_preserves_pending_order() {
        let (sender, receiver) = sync_channel(1);
        assert!(enqueue_connect(&sender, 11, [0; 67]));
        assert!(!enqueue_connect(&sender, 12, [0; 67]));
        assert_eq!(receiver.try_recv().unwrap().0, 11);
        assert_eq!(receiver.try_recv(), Err(TryRecvError::Empty));
        drop(receiver);
        assert!(!enqueue_connect(&sender, 13, [0; 67]));
    }

    #[test]
    fn retirement_keeps_capture_until_endpoint_and_rule_update_succeed() {
        static SET_FAIL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
        unsafe extern "C" fn set(_: *mut [u8; 83], _: i32) -> i32 {
            i32::from(SET_FAIL.load(Ordering::Relaxed))
        }
        unsafe extern "C" fn complete(_: u64, _: *mut [u8; 67]) -> i32 {
            0
        }
        unsafe extern "C" fn post(_: *const c_char, _: i32, _: *mut c_void) -> i32 {
            0
        }
        let now = Instant::now();
        let local = "192.168.56.1:12345".parse().unwrap();
        let remote = "192.0.2.2:443".parse().unwrap();
        let key = (42, local, remote);
        let flow = Flow {
            active: Arc::new(RwLock::new(true)),
            close: Arc::new(Mutex::new(CloseState::new(now))),
            options: Arc::default(),
            endpoint: 42,
            retry_at: now,
        };
        let mut tcp = ManagedTcp {
            worker: None,
            identity: sync_channel(1).1,
            closed: sync_channel(1).1,
            packets: sync_channel(1).1,
            flows: BTreeMap::from([(key, flow)]),
            index: BTreeMap::from([((local, remote), key)]),
            base: Vec::new(),
            complete,
            replies: TcpReceive::new(post),
            set,
            counts: [0; 8],
            durations: (IDLE, DRAIN),
        };
        let deadline = now + IDLE;
        tcp.retire_with(deadline, |_| Err(317), |_| panic!("live endpoint released"));
        assert_eq!(tcp.index.get(&(local, remote)), Some(&key));
        let retry = Duration::from_secs(5);
        tcp.retire_with(
            deadline + retry,
            |_| Ok(()),
            |_| panic!("failed rule update released"),
        );
        assert_eq!(tcp.index.get(&(local, remote)), Some(&key));
        SET_FAIL.store(false, Ordering::Relaxed);
        let mut released = Vec::new();
        tcp.retire_with(deadline + 2 * retry, |_| Ok(()), |flow| released.push(flow));
        tcp.retire_with(deadline + 3 * retry, |_| Ok(()), |flow| released.push(flow));
        assert_eq!(released, [key]);
        assert!(tcp.index.is_empty());
        assert!(tcp.flows.is_empty());
    }
}
