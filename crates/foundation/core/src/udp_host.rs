//! 处理回调适配器传入的报文字节，管理加密 UDP 隧道的队列、收发和回灌。
#[cfg(test)]
use crate::fixture_proxy_udp;
use crate::tcp_packet::tcp_tuple;
use crate::udp_policy::RuleDomains;
use crate::udp_policy::{Action, UdpFlows, UdpPolicy};
use crate::{EncryptedUdpSession, MAX_UDP_PAYLOAD, UdpFlow};
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{ErrorKind, Read};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, RwLock, TryLockError};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const QUEUE_CAPACITY: usize = 64;
const DNS_REPLY_QUEUE_CAPACITY: usize = 128;
const DNS_CAPACITY: usize = 256;
const DNS_RECORD_LIMIT: usize = 16;
const DNS_PENDING_WINDOW: Duration = Duration::from_secs(10);
type DnsQuestion = (u16, Name, RecordType);
type DnsPendingKey = (bool, UdpFlow, DnsQuestion);
type DnsFamily = (Name, bool);
type DnsPending = (Instant, u64);
type DnsAddressSet = ([u64; 2], Vec<IpAddr>);

type PostMetadata = ([u8; 16], Vec<u8>);
// 有 UDP 回灌元数据的是 UDP 请求，其余是完整 TCP 包。
type Request = (UdpFlow, Option<PostMetadata>, Vec<u8>);

fn udp_send_result(
    result: std::io::Result<usize>,
    expected: usize,
    v02: bool,
) -> Result<bool, &'static str> {
    match result {
        Ok(count) if count == expected => Ok(true),
        _ if !v02 => Err("tunnel-send"),
        Ok(_) => Err("vpn-v02-send-short"),
        Err(error) => match error.kind() {
            ErrorKind::WouldBlock => Err("vpn-v02-send-busy"),
            ErrorKind::NotConnected => Err("vpn-v02-send-not-connected"),
            ErrorKind::ConnectionReset => Err("vpn-v02-send-reset"),
            _ => Err("vpn-v02-send-io"),
        },
    }
}

struct PolicyPacket {
    flow: UdpFlow,
    process: String,
    metadata: PostMetadata,
    payload: Vec<u8>,
    inbound: bool,
    scope: ProcessRoute,
}

/// CLI 在进程身份核验后限定这次会话的转发范围。
#[derive(Clone, Copy, Debug)]
pub enum ProcessRoute {
    Policy,
    Target,
    Other,
    Unknown,
}

impl ProcessRoute {
    pub(crate) fn action(self, base: Action) -> Action {
        match (self, base) {
            (Self::Other, _) => Action::Direct,
            (_, Action::Block) => Action::Block,
            (Self::Target, Action::Direct) => Action::Proxy,
            (Self::Unknown, _) => Action::Direct,
            (Self::Policy | Self::Target, action) => action,
        }
    }
}
type PolicyTrace = fn(&'static str, &'static str, UdpFlow);
type UdpPost<'a> = dyn FnMut(UdpFlow, &[u8; 16], &[u8], &[u8]) -> Result<(), &'static str> + 'a;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpReplyPath {
    Direct,
    DirectDns,
    Tunnel,
}

/// 一个 poll 内的系统边界。实现须在实际投递时复核端点实例。
pub trait PacketDelivery {
    fn live(&self, flow: UdpFlow) -> bool;
    /// # Errors
    /// 原样发送失败。
    fn send_udp(
        &mut self,
        flow: UdpFlow,
        remote: &[u8; 16],
        payload: &[u8],
        options: &[u8],
    ) -> Result<(), &'static str>;
    /// # Errors
    /// UDP 回投失败。
    fn receive_udp(
        &mut self,
        flow: UdpFlow,
        remote: &[u8; 16],
        payload: &[u8],
        options: &[u8],
    ) -> Result<(), &'static str>;
    /// 在驱动接受回投后记录实际下行路径。
    fn record_udp_reply(&mut self, _path: UdpReplyPath) {}
    /// # Errors
    /// TCP 流已关闭或 IP 回投失败。
    fn receive_tcp(&mut self, flow: UdpFlow, packet: &[u8]) -> Result<(), &'static str>;
}

// 兼容原有按函数注入的宿主入口。每轮最多读取一个隧道包。
struct CallbackDelivery<'a, 'b, 'c, L, T> {
    live: L,
    send: &'a mut UdpPost<'b>,
    receive: &'a mut UdpPost<'c>,
    tcp: Option<T>,
}
impl<L, T> PacketDelivery for CallbackDelivery<'_, '_, '_, L, T>
where
    L: Fn(UdpFlow) -> bool,
    T: FnOnce(UdpFlow, &[u8]) -> Result<(), &'static str>,
{
    fn live(&self, flow: UdpFlow) -> bool {
        (self.live)(flow)
    }
    fn send_udp(
        &mut self,
        flow: UdpFlow,
        remote: &[u8; 16],
        payload: &[u8],
        options: &[u8],
    ) -> Result<(), &'static str> {
        (self.send)(flow, remote, payload, options)
    }
    fn receive_udp(
        &mut self,
        flow: UdpFlow,
        remote: &[u8; 16],
        payload: &[u8],
        options: &[u8],
    ) -> Result<(), &'static str> {
        (self.receive)(flow, remote, payload, options)
    }
    fn receive_tcp(&mut self, flow: UdpFlow, packet: &[u8]) -> Result<(), &'static str> {
        let post = self.tcp.take().expect("one tunnel frame per poll");
        post(flow, packet)
    }
}
fn tcp_post_disabled(_: UdpFlow, _: &[u8]) -> Result<(), &'static str> {
    Err("tcp-post-disabled")
}
const FIRST: usize = 0;
const FORWARD: usize = 1;
const FULL_REASONS: [&str; 2] = ["udp-first-queue-full", "udp-forward-queue-full"];

enum TunnelPacket {
    Idle,
    Control,
    Tcp(UdpFlow, Vec<u8>),
    Udp(UdpFlow, Vec<u8>),
}

fn receive_frame(
    socket: &UdpSocket,
    buffer: &mut [u8],
    v02: bool,
) -> Result<Option<usize>, &'static str> {
    let received = socket.recv(buffer);
    let size = match received {
        Ok(size) => size,
        Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(None),
        Err(error) if error.kind() == ErrorKind::InvalidData => return Err("tunnel-frame"),
        Err(error) if v02 && error.raw_os_error() == Some(10040) => {
            return Err("tunnel-frame");
        }
        Err(error) if v02 && crate::vpn_v02::transient_network_error(&error) => {
            return Ok(None);
        }
        Err(_error) => return Err("tunnel-receive"),
    };
    Ok(Some(size))
}

fn decode_tunnel_packet(
    session: &mut EncryptedUdpSession,
    frame: &[u8],
) -> Result<TunnelPacket, &'static str> {
    let (sequence, mut plain, header) = match session.authenticate_ipv4(frame) {
        Err("vpn-v02-control-consumed") => return Ok(TunnelPacket::Control),
        result => result?,
    };
    if plain[header + 9] == 6 {
        let (flow, packet) = session.receive_tcp_packet(sequence, plain.split_off(header))?;
        return Ok(TunnelPacket::Tcp(flow, packet));
    }
    let (flow, payload) = session.receive_udp_packet(sequence, &plain[header..])?;
    Ok(TunnelPacket::Udp(flow, payload))
}

type OrderedPacket = (u64, PolicyPacket, Option<Action>);

/// 下行独占两个直连队列和隧道读取权；驱动回投时释放会话状态。
pub struct UdpDownlink {
    control_received: bool,
    socket: Arc<UdpSocket>,
    buffer: Box<[u8]>,
    v02: bool,
    direct: Receiver<PolicyPacket>,
    dns: Receiver<PolicyPacket>,
    state: Arc<Mutex<UdpHost>>,
}

impl UdpDownlink {
    #[must_use]
    pub fn control_received(&self) -> bool {
        self.control_received
    }

    pub fn poll(&mut self, delivery: &mut impl PacketDelivery) -> [Result<bool, &'static str>; 3] {
        self.control_received = false;
        [
            self.direct_reply(&self.direct, UdpReplyPath::Direct, delivery),
            self.direct_reply(&self.dns, UdpReplyPath::DirectDns, delivery),
            self.tunnel_reply(delivery),
        ]
    }

    fn direct_reply(
        &self,
        queue: &Receiver<PolicyPacket>,
        path: UdpReplyPath,
        delivery: &mut impl PacketDelivery,
    ) -> Result<bool, &'static str> {
        let packet = match queue.try_recv() {
            Ok(packet) => packet,
            Err(TryRecvError::Empty) => return Ok(false),
            Err(TryRecvError::Disconnected) => return Err("udp-policy-queue-closed"),
        };
        if !delivery.live(packet.flow) {
            return Err("udp-endpoint-closed");
        }
        let dns = packet.flow.2.port() == 53;
        let mut learned = false;
        if dns {
            let mut state = self.state.lock().map_err(|_| "udp-policy-queue-closed")?;
            if state.learn_before_post {
                state.observe_direct_dns_reply(packet.flow, &packet.payload, Instant::now());
                learned = true;
            }
        }
        delivery.receive_udp(
            packet.flow,
            &packet.metadata.0,
            &packet.payload,
            &packet.metadata.1,
        )?;
        crate::operations::udp_transfer(packet.flow, true, packet.payload.len());
        delivery.record_udp_reply(path);
        if dns && !learned {
            self.state
                .lock()
                .map_err(|_| "udp-policy-queue-closed")?
                .observe_direct_dns_reply(packet.flow, &packet.payload, Instant::now());
        }
        Ok(true)
    }

    fn tunnel_reply(&mut self, delivery: &mut impl PacketDelivery) -> Result<bool, &'static str> {
        let Some(size) = receive_frame(&self.socket, &mut self.buffer, self.v02)? else {
            return Ok(false);
        };
        let mut state = self.state.lock().map_err(|_| "udp-policy-queue-closed")?;
        match decode_tunnel_packet(&mut state.session, &self.buffer[..size])? {
            TunnelPacket::Idle => Ok(false),
            TunnelPacket::Control => {
                self.control_received = true;
                Ok(true)
            }
            TunnelPacket::Tcp(flow, packet) => {
                drop(state);
                delivery.receive_tcp(flow, &packet)?;
                crate::operations::transfer("TCP", flow, true, packet.len(), "已回投");
                Ok(true)
            }
            TunnelPacket::Udp(flow, payload) => {
                if !delivery.live(flow) {
                    return Err("udp-endpoint-closed");
                }
                let learn_after = !state.learn_before_post && state.is_dns_flow(flow);
                let (remote, options) = state.prepare_udp_reply(flow, &payload)?.clone();
                drop(state);
                delivery.receive_udp(flow, &remote, &payload, &options)?;
                if let Some(original) = socket_addr(&remote) {
                    crate::operations::udp_transfer(
                        (flow.0, flow.1, original),
                        true,
                        payload.len(),
                    );
                }
                delivery.record_udp_reply(UdpReplyPath::Tunnel);
                if learn_after {
                    self.state
                        .lock()
                        .map_err(|_| "udp-policy-queue-closed")?
                        .finish_udp_reply(flow, &payload);
                }
                Ok(true)
            }
        }
    }
}

/// 平台回调向同一数据面提交普通 UDP 或 DNS。
pub struct UdpPolicyAdmission {
    flows: Arc<RwLock<UdpFlows>>,
    ordinary: [SyncSender<OrderedPacket>; 2],
    sequence: AtomicU64,
    dns: SyncSender<PolicyPacket>,
    dns_reply: SyncSender<PolicyPacket>,
    direct_reply: Arc<std::sync::OnceLock<SyncSender<PolicyPacket>>>,
    dropped: AtomicU64,
}

/// 单个数据面所有者持有会话、规则与流裁决，并消费有界的普通和 DNS 收发队列。
pub struct UdpPolicyHost {
    flows: Arc<RwLock<UdpFlows>>,
    ordinary: [Receiver<OrderedPacket>; 2],
    heads: [Option<OrderedPacket>; 2],
    dns: Receiver<PolicyPacket>,
    dns_reply: Receiver<PolicyPacket>,
    direct_reply: Arc<std::sync::OnceLock<SyncSender<PolicyPacket>>>,
    poll_reply_first: bool,
    policy: UdpPolicy,
    pending_decision: Option<(PolicyPacket, Action)>,
    host: Arc<Mutex<UdpHost>>,
    socket: Arc<UdpSocket>,
    tunnel_packets_sent: u64,
    trace: Option<PolicyTrace>,
    forwarding_started: bool,
}

/// # Errors
/// 套接字未连接或无法切换为非阻塞。
pub fn udp_policy_host(
    socket: UdpSocket,
    session: EncryptedUdpSession,
    policy: UdpPolicy,
) -> Result<(UdpPolicyAdmission, UdpPolicyHost), &'static str> {
    // 策略宿主使用自己的有界准入队列。仅旧的直接准入入口需要 request 队列。
    let mut host = UdpHost::from_socket(socket, session, None)?;
    host.learn_before_post = policy.is_remote();
    let socket = Arc::clone(&host.socket);
    let flows = Arc::new(RwLock::new(UdpFlows::new()));
    let (first, first_input) = sync_channel(QUEUE_CAPACITY);
    let (forward, forward_input) = sync_channel(QUEUE_CAPACITY);
    let direct_reply = Arc::default();
    let (reply_sender, dns_reply) = sync_channel(DNS_REPLY_QUEUE_CAPACITY);
    let (resolver, dns) = sync_channel(QUEUE_CAPACITY);
    Ok((
        UdpPolicyAdmission {
            flows: Arc::clone(&flows),
            ordinary: [first, forward],
            sequence: AtomicU64::new(0),
            dns: resolver,
            dns_reply: reply_sender,
            direct_reply: Arc::clone(&direct_reply),
            dropped: AtomicU64::new(0),
        },
        UdpPolicyHost {
            flows,
            ordinary: [first_input, forward_input],
            heads: [None, None],
            dns,
            dns_reply,
            direct_reply,
            poll_reply_first: true,
            policy,
            pending_decision: None,
            host: Arc::new(Mutex::new(host)),
            socket,
            tunnel_packets_sent: 0,
            trace: None,
            forwarding_started: false,
        },
    ))
}

impl UdpPolicyAdmission {
    /// 已知隧道流量立即原样放行。其余报文只验证边界并复制入队。
    ///
    /// # Errors
    /// 回调参数无效、队列已满或关闭，或者原样投递失败。
    pub fn submit(
        &self,
        args: &UdpCallback<'_>,
        post: &mut UdpPost<'_>,
    ) -> Result<(), &'static str> {
        self.submit_scoped(args, ProcessRoute::Policy, post)
    }

    /// # Errors
    /// 参数无效或队列满、关闭时返回既有准入错误。
    pub fn submit_scoped(
        &self,
        args: &UdpCallback<'_>,
        scope: ProcessRoute,
        post: &mut UdpPost<'_>,
    ) -> Result<(), &'static str> {
        self.submit_datagram(args, false, scope, post)
    }

    /// 复制驱动收到的直连回包，由数据面确认投递后再更新 DNS 历史。
    ///
    /// # Errors
    /// 参数无效、队列满或关闭、投递失败。
    pub fn submit_receive(
        &self,
        args: &UdpCallback<'_>,
        post: &mut UdpPost<'_>,
    ) -> Result<(), &'static str> {
        self.submit_datagram(args, true, ProcessRoute::Policy, post)
    }

    fn submit_datagram(
        &self,
        args: &UdpCallback<'_>,
        inbound: bool,
        scope: ProcessRoute,
        post: &mut UdpPost<'_>,
    ) -> Result<(), &'static str> {
        let (flow, remote, payload, options) = udp_callback_parts(args)?;
        if args.tunnel_socket {
            return post(flow, remote, payload, options);
        }
        if args.process.len() > 260 {
            return Err("udp-process-name");
        }
        // 回包沿既有端点投递，只有上行规则匹配需要保留进程名。
        let process = if inbound {
            String::new()
        } else {
            args.process.to_owned()
        };
        let packet = PolicyPacket {
            flow,
            process,
            metadata: (*remote, options.to_vec()),
            payload: payload.to_vec(),
            inbound,
            scope,
        };
        let result = if flow.2.port() == 53 {
            let queue: &SyncSender<PolicyPacket> =
                if inbound { &self.dns_reply } else { &self.dns };
            match queue.try_send(packet) {
                Ok(()) => Ok(()),
                Err(TrySendError::Full(_)) => Err("udp-dns-queue-full"),
                Err(TrySendError::Disconnected(_)) => Err("udp-policy-queue-closed"),
            }
        } else {
            self.submit_ordinary(packet)
        };
        if result.is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    fn submit_ordinary(&self, packet: PolicyPacket) -> Result<(), &'static str> {
        if packet.inbound {
            // 直连回包只需回投，不读取上行裁决。
            if let Some(queue) = self.direct_reply.get() {
                return match queue.try_send(packet) {
                    Ok(()) => Ok(()),
                    Err(TrySendError::Full(_)) => Err("udp-forward-queue-full"),
                    Err(TrySendError::Disconnected(_)) => Err("udp-policy-queue-closed"),
                };
            }
            return self.enqueue_ordinary(FORWARD, packet, None);
        }
        // 读锁持有到入队结束，确保首包先于复用同一裁决的后续包。
        let Ok(flows) = self.flows.read() else {
            return Err("udp-policy-queue-closed");
        };
        let action = flows.action(packet.flow);
        let queue = if action.is_some() { FORWARD } else { FIRST };
        self.enqueue_ordinary(queue, packet, action)
    }

    fn enqueue_ordinary(
        &self,
        queue: usize,
        packet: PolicyPacket,
        action: Option<Action>,
    ) -> Result<(), &'static str> {
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        match self.ordinary[queue].try_send((sequence, packet, action)) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(FULL_REASONS[queue]),
            Err(TrySendError::Disconnected(_)) => Err("udp-policy-queue-closed"),
        }
    }

    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl Drop for UdpPolicyHost {
    fn drop(&mut self) {
        if !self.forwarding_started {
            self.abort_startup();
        }
    }
}

impl UdpPolicyHost {
    /// # Errors
    /// 每个会话只允许把接收权移交给一个下行线程。
    pub fn take_downlink(&mut self) -> Result<UdpDownlink, &'static str> {
        let (sender, direct) = sync_channel(QUEUE_CAPACITY);
        self.direct_reply
            .set(sender)
            .map_err(|_| "downlink-already-started")?;
        let dns = std::mem::replace(&mut self.dns_reply, sync_channel(1).1);
        let buffer = self.core().vpn_v02_receive.take();
        let v02 = buffer.is_some();
        let buffer = match buffer {
            Some(buffer) => buffer,
            None => vec![0; 1473].into_boxed_slice(),
        };
        Ok(UdpDownlink {
            control_received: false,
            socket: Arc::clone(&self.socket),
            buffer,
            v02,
            direct,
            dns,
            state: Arc::clone(&self.host),
        })
    }

    pub fn poll_uplink(
        &mut self,
        delivery: &mut impl PacketDelivery,
    ) -> [Result<bool, &'static str>; 2] {
        self.core().expire_dns(Instant::now());
        let ordinary = self.poll_ordinary(delivery);
        let dns = match self.dns.try_recv() {
            Ok(packet) if delivery.live(packet.flow) => {
                self.dispatch_uplink(packet, None, delivery)
            }
            Ok(_) => Err("udp-endpoint-closed"),
            Err(TryRecvError::Empty) => Ok(false),
            Err(TryRecvError::Disconnected) => Err("udp-policy-queue-closed"),
        };
        [ordinary, dns]
    }
    fn core(&self) -> std::sync::MutexGuard<'_, UdpHost> {
        self.host.lock().expect("udp session state")
    }
    /// 进入数据面循环后，退出时由常规下线路径负责清理。
    pub fn mark_forwarding_started(&mut self) {
        self.forwarding_started = true;
    }

    /// 启动阶段放弃已认证会话。清理结果独立记录，调用方保留原错误。
    pub fn abort_startup(&mut self) {
        self.core().session.abort_v02_startup(&self.socket);
    }

    pub fn logout_v02(&mut self) -> &'static str {
        self.core().session.logout_v02(&self.socket)
    }

    /// 安装由调用方提供的非阻塞诊断观察者。
    pub fn set_trace(&mut self, trace: Option<PolicyTrace>) {
        self.trace = trace;
    }

    #[must_use]
    pub fn control_deadline(&self) -> Option<Instant> {
        self.core().session.vpn_v02.as_ref()?.deadline()
    }
    #[must_use]
    pub fn uses_vpn_v02(&self) -> bool {
        self.core().session.vpn_v02.is_some()
    }

    #[must_use]
    pub fn reauth_observation(&self) -> Option<crate::vpn_v02::ReauthObservation> {
        self.core().session.vpn_v02.as_ref()?.reauth_observation()
    }

    /// # Errors
    /// 保活发送失败，或有效保活已到期。
    pub fn tick_control(&mut self, now: Instant) -> Result<(), &'static str> {
        if let Some(control) = &mut self.core().session.vpn_v02 {
            return control.tick(now, |frame| match self.socket.send(frame) {
                Ok(_) => Ok(()),
                Err(error) if crate::vpn_v02::transient_network_error(&error) => Ok(()),
                Err(_) => Err("vpn-v02-control-send"),
            });
        }
        Ok(())
    }

    /// # Errors
    /// v0.2 下线报文发送失败。
    pub fn logout_control(&mut self) -> Result<(), &'static str> {
        if !self.forwarding_started && self.uses_vpn_v02() {
            self.abort_startup();
            return Ok(());
        }
        if let Some(control) = self.core().session.vpn_v02.take() {
            let frame = control.logout_frame()?;
            let mut failed = false;
            for attempt in 0..3 {
                if attempt != 0 {
                    std::thread::sleep(Duration::from_millis(50));
                }
                failed |= self.socket.send(&frame).is_err();
            }
            return if failed {
                Err("vpn-v02-logout-send")
            } else {
                Ok(())
            };
        }
        Ok(())
    }
    /// 供平台事件适配器注册可读通知。收发仍由宿主独占。
    #[must_use]
    pub fn tunnel_socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// 每轮各消费至多一条普通 UDP、DNS 和隧道回包。
    /// 调用方在每次 post 时复核 endpoint 实例。
    pub fn poll(
        &mut self,
        live: impl Fn(UdpFlow) -> bool,
        direct: &mut UdpPost<'_>,
        receive: &mut UdpPost<'_>,
    ) -> [Result<bool, &'static str>; 3] {
        self.poll_with_tcp(live, direct, receive, tcp_post_disabled)
    }

    /// 消费同一 socket 的 UDP、DNS 和 TCP 下行包。
    pub fn poll_with_tcp(
        &mut self,
        live: impl Fn(UdpFlow) -> bool,
        direct: &mut UdpPost<'_>,
        receive: &mut UdpPost<'_>,
        post_ip: impl FnOnce(UdpFlow, &[u8]) -> Result<(), &'static str>,
    ) -> [Result<bool, &'static str>; 3] {
        let mut delivery = CallbackDelivery {
            live,
            send: direct,
            receive,
            tcp: Some(post_ip),
        };
        self.poll_driver(&mut delivery)
    }

    /// 每轮分别消费普通 UDP、DNS 和隧道回包，返回各方向的结果。
    pub fn poll_driver(
        &mut self,
        delivery: &mut impl PacketDelivery,
    ) -> [Result<bool, &'static str>; 3] {
        self.core().expire_dns(Instant::now());
        [
            self.poll_ordinary(delivery),
            match self.next_dns_packet() {
                Ok(packet) => self.dispatch(packet, None, delivery),
                Err(TryRecvError::Empty) => Ok(false),
                Err(TryRecvError::Disconnected) => Err("udp-policy-queue-closed"),
            },
            self.core().deliver_tunnel_packet(delivery),
        ]
    }

    fn next_dns_packet(&mut self) -> Result<PolicyPacket, TryRecvError> {
        // 每轮 DNS 预算为一个报文，两个方向轮流优先。
        let (first, second) = if self.poll_reply_first {
            (&self.dns_reply, &self.dns)
        } else {
            (&self.dns, &self.dns_reply)
        };
        self.poll_reply_first = !self.poll_reply_first;
        match first.try_recv() {
            Err(TryRecvError::Empty) => second.try_recv(),
            result => result,
        }
    }

    fn poll_ordinary(&mut self, delivery: &mut impl PacketDelivery) -> Result<bool, &'static str> {
        if self.pending_decision.is_none() {
            // 先查看转发队首，再查看首包队首。观察到转发包时，同流的旧包已可见。
            for queue in [FORWARD, FIRST] {
                if self.heads[queue].is_none() {
                    match self.ordinary[queue].try_recv() {
                        Ok(packet) => self.heads[queue] = Some(packet),
                        Err(TryRecvError::Empty) => {}
                        Err(TryRecvError::Disconnected) => return Err("udp-policy-queue-closed"),
                    }
                }
            }
            let queue = match (&self.heads[FIRST], &self.heads[FORWARD]) {
                (Some((first, ..)), Some((forward, ..))) if forward < first => FORWARD,
                (None, _) => FORWARD,
                _ => FIRST,
            };
            let Some((_, packet, mut action)) = self.heads[queue].take() else {
                return Ok(false);
            };
            if !delivery.live(packet.flow) {
                return Err("udp-endpoint-closed");
            }
            if queue == FIRST {
                let Ok(flows) = self.flows.try_read() else {
                    return Err("udp-policy-queue-closed");
                };
                action = flows.action(packet.flow);
            }
            if action.is_some() || packet.inbound {
                return self.dispatch(packet, action, delivery);
            }
            let flow = packet.flow;
            let domains = self.core().cached_domains(IpAddr::V4(*flow.2.ip()));
            let (base, _, index) =
                self.policy
                    .route_with_domains(&packet.process, flow.2, false, None, &domains);
            let action = crate::operations::decide_scoped(
                "UDP",
                flow,
                &packet.process,
                base,
                index,
                packet.scope,
                &domains,
            );
            self.pending_decision = Some((packet, action));
        }
        // 规则计算在锁外。发布受短临界区保护，竞争时保留队首并在下一轮重试。
        let (pending_packet, _) = self
            .pending_decision
            .as_ref()
            .expect("pending UDP decision");
        if !delivery.live(pending_packet.flow) {
            self.pending_decision = None;
            return Err("udp-endpoint-closed");
        }
        let (packet, action) = {
            let mut flows = match self.flows.try_write() {
                Ok(flows) => flows,
                Err(TryLockError::WouldBlock) => return Ok(true),
                Err(TryLockError::Poisoned(_)) => return Err("udp-policy-queue-closed"),
            };
            let (packet, action) = self.pending_decision.take().expect("pending UDP decision");
            let action = flows.decide(packet.flow, action)?;
            (packet, action)
        };
        self.dispatch(packet, Some(action), delivery)
    }

    /// 返回下一笔 DNS 到期时间，供空闲的会话唤醒。
    #[must_use]
    pub fn next_dns_expiry(&self) -> Option<Instant> {
        self.core()
            .pending_expiries
            .first()
            .map(|(sent, _)| *sent + DNS_PENDING_WINDOW)
    }

    /// 使用当前会话的规则和 DNS 历史判定新连接。
    #[must_use]
    pub fn tcp_action(&self, process: &str, remote: SocketAddrV4, _now: Instant) -> Action {
        let domains = self.core().cached_domains(IpAddr::V4(*remote.ip()));
        self.policy.route_tcp(process, remote, &domains)
    }

    #[must_use]
    pub fn tcp_flow_action(&self, process: &str, flow: UdpFlow) -> Action {
        self.scoped_tcp_flow_action(process, flow, ProcessRoute::Policy)
    }

    #[must_use]
    pub fn scoped_tcp_flow_action(
        &self,
        process: &str,
        flow: UdpFlow,
        scope: ProcessRoute,
    ) -> Action {
        let domains = self.core().cached_domains(IpAddr::V4(*flow.2.ip()));
        let (base, index) = self.policy.tcp_decision(process, flow.2, &domains);
        crate::operations::decide_scoped("TCP", flow, process, base, index, scope, &domains)
    }

    /// 在同一会话和 socket 发送已选中的 TCP 包。
    ///
    /// # Errors
    /// 包无效、会话不可用、端口耗尽或发送失败。
    pub fn send_tcp(&mut self, flow: UdpFlow, packet: Vec<u8>) -> Result<bool, &'static str> {
        let bytes = packet.len();
        let (datagram, had_mapping) = self.core().prepare_tcp(flow, packet)?;
        let result = self.socket.send(&datagram);
        if matches!(&result, Ok(count) if *count == datagram.len()) {
            crate::operations::transfer("TCP", flow, false, bytes, "已发送");
            return Ok(true);
        }
        self.core().undo_tcp_send(flow, had_mapping, result);
        Err("tunnel-send")
    }

    /// 撤销 TCP 回包映射。
    pub fn close_tcp(&mut self, flow: UdpFlow) {
        self.core().close_tcp_flow(flow);
    }

    fn dispatch(
        &mut self,
        packet: PolicyPacket,
        action: Option<Action>,
        delivery: &mut impl PacketDelivery,
    ) -> Result<bool, &'static str> {
        if !delivery.live(packet.flow) {
            return Err("udp-endpoint-closed");
        }
        if packet.inbound {
            return self.deliver_direct_reply(&packet, delivery);
        }
        self.dispatch_uplink(packet, action, delivery)
    }

    fn deliver_direct_reply(
        &mut self,
        packet: &PolicyPacket,
        delivery: &mut impl PacketDelivery,
    ) -> Result<bool, &'static str> {
        // 桌面会话先发布 DNS 映射，随后向原端点回投；隔离验证入口保留既有学习时机。
        let dns = packet.flow.2.port() == 53;
        if dns && self.core().learn_before_post {
            self.core()
                .observe_direct_dns_reply(packet.flow, &packet.payload, Instant::now());
        }
        delivery.receive_udp(
            packet.flow,
            &packet.metadata.0,
            &packet.payload,
            &packet.metadata.1,
        )?;
        if dns && !self.core().learn_before_post {
            self.core()
                .observe_direct_dns_reply(packet.flow, &packet.payload, Instant::now());
        }
        Ok(true)
    }

    fn send_proxy_udp(
        &self,
        wire_flow: UdpFlow,
        metadata: PostMetadata,
        payload: &[u8],
    ) -> Result<bool, &'static str> {
        let (datagram, v02) = {
            let mut state = self.core();
            let datagram = state.prepare_udp(wire_flow, metadata, payload)?;
            (datagram, state.session.vpn_v02.is_some())
        };
        let result = self.socket.send(&datagram);
        udp_send_result(result, datagram.len(), v02)
    }

    fn dns_decision(
        &self,
        process: &str,
        flow: UdpFlow,
        payload: &[u8],
        scope: ProcessRoute,
    ) -> (Action, Option<SocketAddrV4>) {
        let query = dns_question(payload);
        let domain = query.as_deref();
        let (base, resolver, index) = self.policy.route_with_domains(
            process,
            flow.2,
            true,
            domain,
            &crate::udp_policy::RuleDomains::Question(domain),
        );
        (
            crate::operations::decide_scoped(
                "DNS",
                flow,
                process,
                base,
                index,
                scope,
                &crate::udp_policy::RuleDomains::Question(domain),
            ),
            resolver,
        )
    }

    fn dispatch_uplink(
        &mut self,
        packet: PolicyPacket,
        action: Option<Action>,
        delivery: &mut impl PacketDelivery,
    ) -> Result<bool, &'static str> {
        let PolicyPacket {
            flow,
            process,
            metadata,
            payload,
            scope,
            ..
        } = packet;
        let dns = flow.2.port() == 53;
        let (action, resolver) = if dns {
            self.dns_decision(&process, flow, &payload, scope)
        } else {
            (action.expect("ordinary UDP decision"), None)
        };
        let stage = if dns { "dns" } else { "udp" };
        if let Some(trace) = self.trace {
            trace(
                stage,
                match action {
                    Action::Block => "block",
                    Action::Direct => "direct",
                    Action::Proxy => "proxy",
                    Action::Redirect => "redirect",
                },
                flow,
            );
        }
        match action {
            Action::Block => return Ok(true),
            Action::Direct => {
                let pending = if dns {
                    self.core()
                        .observe_dns_query(false, flow, &payload, Instant::now())
                } else {
                    None
                };
                let posted = delivery.send_udp(flow, &metadata.0, &payload, &metadata.1);
                if let Some(trace) = self.trace {
                    trace(
                        stage,
                        if posted.is_ok() {
                            "direct_sent"
                        } else {
                            "direct_send_failed"
                        },
                        flow,
                    );
                }
                if let Err(reason) = posted {
                    if let Some(key) = pending {
                        self.core().remove_pending(&key);
                    }
                    return Err(reason);
                }
                crate::operations::udp_transfer(flow, false, payload.len());
                return Ok(true);
            }
            Action::Proxy | Action::Redirect => {}
        }
        if payload.len() > MAX_UDP_PAYLOAD {
            if let Some(trace) = self.trace {
                trace(stage, "mtu_rejected", flow);
            }
            return Err("inner-mtu-exceeded");
        }
        let wire_flow = (flow.0, flow.1, resolver.unwrap_or(flow.2));
        if self
            .core()
            .posts
            .get(&wire_flow)
            .is_some_and(|posted| posted.0 != metadata.0)
        {
            if let Some(trace) = self.trace {
                trace(stage, "resolver_flow_conflict", flow);
            }
            return Err("udp-resolver-flow-conflict");
        }
        let sent = self.send_proxy_udp(wire_flow, metadata, &payload);
        if let Some(trace) = self.trace {
            if let Err(reason) = sent {
                trace("udp_tunnel_error", reason, flow);
            }
            trace(
                stage,
                match sent {
                    Ok(true) => "tunnel_sent",
                    Ok(false) => "tunnel_deferred",
                    Err(_) => "tunnel_send_failed",
                },
                flow,
            );
        }
        let sent = sent?;
        if sent {
            crate::operations::udp_transfer(flow, false, payload.len());
            self.tunnel_packets_sent = self.tunnel_packets_sent.wrapping_add(1);
        }
        Ok(sent)
    }

    /// 本宿主成功交给 UDP 隧道套接字的报文数。
    #[must_use]
    pub fn tunnel_packets_sent(&self) -> u64 {
        self.tunnel_packets_sent
    }

    pub fn close_flow(&mut self, flow: UdpFlow) {
        if self
            .pending_decision
            .as_ref()
            .is_some_and(|(packet, _)| packet.flow == flow)
        {
            self.pending_decision = None;
        }
        self.flows
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .close(flow);
        self.core().close_flow(flow);
    }

    /// 在数据面处理关闭事件。上游应先撤销对此实例的活跃检查。
    ///
    /// # Errors
    /// 裁决表不可用。发生短时竞争时返回 false，请在下一轮重试。
    pub fn close_endpoint(&mut self, endpoint: u64) -> Result<bool, &'static str> {
        match self.flows.try_write() {
            Ok(mut flows) => flows.close_endpoint(endpoint),
            Err(TryLockError::WouldBlock) => return Ok(false),
            Err(TryLockError::Poisoned(_)) => return Err("udp-policy-queue-closed"),
        }
        if self
            .pending_decision
            .as_ref()
            .is_some_and(|(packet, _)| packet.flow.0 == endpoint)
        {
            self.pending_decision = None;
        }
        self.core().close_endpoint(endpoint);
        Ok(true)
    }

    /// 调用方在直连回包成功投递后提供真实流标识和负载。
    pub fn observe_direct_dns_reply(&mut self, flow: UdpFlow, payload: &[u8], now: Instant) {
        self.core().observe_direct_dns_reply(flow, payload, now);
    }

    #[must_use]
    pub fn dns_addresses(&self, name: &str) -> Vec<IpAddr> {
        self.core().dns_addresses(name)
    }
}

/// 回调参数的可读范围由宿主提供，endpoint 为不可复用的实例标识。
pub struct UdpCallback<'a> {
    pub endpoint: u64,
    pub process: &'a str,
    pub tunnel_socket: bool,
    pub connection: &'a [u8],
    pub remote: &'a [u8],
    pub payload: &'a [u8],
    pub length: i32,
    pub options: &'a [u8],
}

/// 回调准入与数据面单一所有者分离。
pub struct UdpAdmission(Mutex<Option<SyncSender<Request>>>);

/// 宿主在数据面线程上轮询，负责 socket、会话和回灌元数据。
pub struct UdpHost {
    socket: Arc<UdpSocket>,
    session: EncryptedUdpSession,
    vpn_v02_receive: Option<Box<[u8]>>,
    queue: Option<Receiver<Request>>,
    posts: BTreeMap<UdpFlow, PostMetadata>,
    dns_pending: BTreeMap<DnsPendingKey, DnsPending>,
    pending_expiries: BTreeSet<(Instant, DnsPendingKey)>,
    pending_families: BTreeMap<DnsFamily, (usize, u64)>,
    cache_order: BTreeSet<(u64, Name)>,
    dns_addresses: BTreeMap<Name, DnsAddressSet>,
    dns_routes: BTreeMap<IpAddr, Arc<Vec<String>>>,
    learn_before_post: bool,
    dns_query_order: u64,
}

/// 从调用方已认证且有读取期限的通道接收一条新签发记录。
/// 预期绑定按协议编码为索引、完整会话和虚拟 IPv4 各四字节。
///
/// # Errors
/// 记录读取失败、绑定不符或会话无效。
pub fn receive_issued_session(
    source: &mut dyn Read,
    expected: [u8; 12],
) -> Result<EncryptedUdpSession, &'static str> {
    let mut record = Zeroizing::new([0; 76]);
    source
        .read_exact(&mut *record)
        .map_err(|_| "issuance-read")?;
    if record[..12] != expected {
        return Err("issuance-binding");
    }
    EncryptedUdpSession::from_fresh_record(record)
}

/// 创建固定容量准入队列。已连接 socket 由宿主独占。
///
/// # Errors
/// socket 未连接到 IPv4 对端，或无法进入非阻塞模式。
pub fn udp_host(
    socket: UdpSocket,
    session: EncryptedUdpSession,
) -> Result<(UdpAdmission, UdpHost), &'static str> {
    let (sender, queue) = sync_channel(QUEUE_CAPACITY);
    let host = UdpHost::from_socket(socket, session, Some(queue))?;
    Ok((UdpAdmission(Mutex::new(Some(sender))), host))
}

impl UdpHost {
    fn from_socket(
        socket: UdpSocket,
        mut session: EncryptedUdpSession,
        queue: Option<Receiver<Request>>,
    ) -> Result<Self, &'static str> {
        let peer = socket.peer_addr().map_err(|_| "tunnel-peer")?;
        if !peer.is_ipv4() {
            return Err("tunnel-peer");
        }
        if let Some(control) = &session.vpn_v02 {
            if peer != control.peer.into() {
                return Err("vpn-v02-peer");
            }
            if !control.admitted() {
                return Err("vpn-v02-not-admitted");
            }
        }
        if socket.set_nonblocking(true).is_err() {
            session.abort_v02_startup(&socket);
            return Err("tunnel-nonblocking");
        }
        let vpn_v02_receive = if session.vpn_v02.is_some() {
            Some(vec![0; crate::vpn_v02::MAX_CIPHERTEXT + 1].into_boxed_slice())
        } else {
            None
        };
        Ok(Self {
            socket: Arc::new(socket),
            session,
            queue,
            vpn_v02_receive,
            posts: BTreeMap::new(),
            dns_pending: BTreeMap::new(),
            pending_expiries: BTreeSet::new(),
            pending_families: BTreeMap::new(),
            cache_order: BTreeSet::new(),
            dns_addresses: BTreeMap::new(),
            dns_routes: BTreeMap::new(),
            learn_before_post: false,
            dns_query_order: 0,
        })
    }
}

impl UdpAdmission {
    /// 接收适配器借出的 UDP 回调字节。原样回灌成功返回 `Ok(false)`。
    /// 代理报文复制入队后返回 `Ok(true)`，构包、加密和发送由宿主随后处理。
    /// 返回错误时由适配器结束原包处理，避免再次提交原包。
    ///
    /// # Errors
    /// 参数非法、post 失败、准入忙、关闭或队列满。
    #[cfg(test)]
    fn on_send(
        &self,
        args: &UdpCallback<'_>,
        post_original: impl FnOnce(u64, &[u8; 16], &[u8], &[u8]) -> Result<(), &'static str>,
    ) -> Result<bool, &'static str> {
        self.on_selected_send(args, fixture_proxy_udp, post_original)
    }

    /// 接入已由调用方选定的 UDP 分流逻辑。
    ///
    /// # Errors
    /// 参数非法、post 失败、准入忙、关闭或队列满。
    pub fn on_selected_send(
        &self,
        args: &UdpCallback<'_>,
        select: impl FnOnce(&str, Option<&str>, bool) -> bool,
        post_original: impl FnOnce(u64, &[u8; 16], &[u8], &[u8]) -> Result<(), &'static str>,
    ) -> Result<bool, &'static str> {
        // 当前用同一把锁串行化本次准入与停止。锁竞争会在直连判定前返回忙。
        let guard = self.0.try_lock().map_err(|_| "udp-admission-busy")?;
        let sender = guard.as_ref().ok_or("udp-closed")?;
        let (flow, remote, payload, options) = udp_callback_parts(args)?;
        let destination = flow.2;
        let query = if destination.port() == 53 {
            dns_question(payload)
        } else {
            None
        };
        if !select(args.process, query.as_deref(), args.tunnel_socket) {
            post_original(args.endpoint, remote, payload, options)?;
            return Ok(false);
        }
        if payload.len() > MAX_UDP_PAYLOAD {
            return Err("inner-mtu-exceeded");
        }
        // 回调结束之前完成复制，队列里没有厂商指针或借用。
        let request = (flow, Some((*remote, options.to_vec())), payload.to_vec());
        Self::enqueue(sender, request)
    }

    /// 从已发布的代理连接表查找捕获的 TCP 包，并把报文复制到隧道队列。
    /// 表的键是本地和远端端点。调用方在撤销驱动规则时同步撤销对应连接。
    ///
    /// # Errors
    /// IPv4 TCP 包非法、没有对应代理连接、准入忙、关闭或队列满。
    #[allow(clippy::question_mark)]
    pub fn on_ip_send(
        &self,
        packet: &[u8],
        proxy_connections: &BTreeMap<(SocketAddrV4, SocketAddrV4), u64>,
    ) -> Result<(), &'static str> {
        // 校验包格式并提取本地和远端端点，再用它们查出活跃连接实例。
        let endpoints = match tcp_tuple(packet) {
            Ok(endpoints) => endpoints,
            Err(error) => return Err(error),
        };
        let Some(&instance) = proxy_connections.get(&endpoints) else {
            return Err("unknown-tcp-flow");
        };
        let guard = match self.0.try_lock() {
            Ok(guard) => guard,
            Err(_error) => return Err("udp-admission-busy"),
        };
        let Some(sender) = guard.as_ref() else {
            return Err("udp-closed");
        };
        let flow = (instance, endpoints.0, endpoints.1);
        // 捕获缓冲区只在回调期间可读，队列接管副本及连接实例。
        match Self::enqueue(sender, (flow, None, packet.to_vec())) {
            Ok(_queued) => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn enqueue(sender: &SyncSender<Request>, request: Request) -> Result<bool, &'static str> {
        match sender.try_send(request) {
            Ok(()) => Ok(true),
            Err(TrySendError::Full(_request)) => Err("udp-queue-full"),
            Err(TrySendError::Disconnected(_request)) => Err("udp-closed"),
        }
    }

    /// 从控制面关闭准入，并等待正在使用准入锁的同步回调退出。
    ///
    /// # Errors
    /// 回调异常退出导致准入状态中毒。
    pub fn stop(&self) -> Result<(), &'static str> {
        let mut guard = self.0.lock().map_err(|_| "udp-admission-poisoned")?;
        *guard = None;
        Ok(())
    }
}

impl UdpHost {
    fn close_endpoint(&mut self, endpoint: u64) {
        // 只在关闭事件扫描有界映射。退役端口在会话结束前不可重新分配。
        self.session.flows.retain(|flow, port| {
            if flow.0 == endpoint {
                self.session.ports.insert(*port, None);
                return false;
            }
            true
        });
        self.posts.retain(|flow, _| flow.0 != endpoint);
        self.remove_pending_for(|flow| flow.0 == endpoint);
    }
    /// 最多消费一个待发包。无包时立即返回 false。
    ///
    /// # Errors
    /// endpoint 已退休、会话错误或网络发送失败。
    pub fn send_next(&mut self, live: impl FnOnce(UdpFlow) -> bool) -> Result<bool, &'static str> {
        self.send_next_with(live, UdpSocket::send)
    }

    fn send_next_with(
        &mut self,
        live: impl FnOnce(UdpFlow) -> bool,
        send: impl FnOnce(&UdpSocket, &[u8]) -> std::io::Result<usize>,
    ) -> Result<bool, &'static str> {
        let Some(queue) = &self.queue else {
            return Ok(false);
        };
        let (flow, metadata, payload) = match queue.try_recv() {
            Ok(request) => request,
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => return Ok(false),
        };
        if !live(flow) {
            if metadata.is_some() {
                self.close_flow(flow);
            } else {
                self.close_tcp_flow(flow);
            }
            return Err("udp-endpoint-closed");
        }
        self.send_request((flow, metadata, payload), send)
    }

    fn send_request(
        &mut self,
        (flow, metadata, payload): Request,
        send: impl FnOnce(&UdpSocket, &[u8]) -> std::io::Result<usize>,
    ) -> Result<bool, &'static str> {
        match metadata {
            Some(metadata) => self.send_udp_datagram(flow, metadata, &payload, send),
            None => self.send_tcp_datagram(flow, payload, send),
        }
    }

    fn send_tcp_datagram(
        &mut self,
        flow: UdpFlow,
        payload: Vec<u8>,
        send: impl FnOnce(&UdpSocket, &[u8]) -> std::io::Result<usize>,
    ) -> Result<bool, &'static str> {
        let (datagram, had_mapping) = self.prepare_tcp(flow, payload)?;
        let result = send(&self.socket, &datagram);
        if matches!(&result, Ok(count) if *count == datagram.len()) {
            return Ok(true);
        }
        self.undo_tcp_send(flow, had_mapping, result);
        Err("tunnel-send")
    }
    fn prepare_tcp(
        &mut self,
        flow: UdpFlow,
        payload: Vec<u8>,
    ) -> Result<(Vec<u8>, bool), &'static str> {
        let had_mapping = self.session.tcp_flows.contains_key(&flow);
        // 会话层改写 TCP 源端点并返回整帧密文，宿主通过已连接的 UDP socket 发送。
        let datagram = self.session.send_selected_tcp(flow, payload)?;
        Ok((datagram, had_mapping))
    }
    fn undo_tcp_send(&mut self, flow: UdpFlow, had_mapping: bool, result: std::io::Result<usize>) {
        if !had_mapping {
            if matches!(result, Err(error) if error.kind() == ErrorKind::WouldBlock) {
                // 本包未进入 socket，撤销新映射，端口可供 SYN 重试。
                if let Some(port) = self.session.tcp_flows.remove(&flow) {
                    self.session.tcp_ports.remove(&port);
                }
            } else {
                self.close_tcp_flow(flow);
            }
        }
    }
    fn send_udp_datagram(
        &mut self,
        flow: UdpFlow,
        metadata: PostMetadata,
        payload: &[u8],
        send: impl FnOnce(&UdpSocket, &[u8]) -> std::io::Result<usize>,
    ) -> Result<bool, &'static str> {
        let datagram = self.prepare_udp(flow, metadata, payload)?;
        let result = send(&self.socket, &datagram);
        udp_send_result(result, datagram.len(), self.session.vpn_v02.is_some())
    }

    fn prepare_udp(
        &mut self,
        flow: UdpFlow,
        metadata: PostMetadata,
        payload: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        let datagram = self.session.send_selected_udp(flow, payload)?;
        // 发送失败后同流继续复用映射，在途 DNS 查询按原窗口过期。
        self.posts.insert(flow, metadata);
        self.observe_dns_query(true, flow, payload, Instant::now());
        Ok(datagram)
    }

    /// 最多接收和回灌一个包。后端须原子确认原 endpoint 实例仍有效。
    ///
    /// # Errors
    /// 网络、会话、帧校验或回灌失败。
    pub fn receive_next(
        &mut self,
        post_receive: impl FnOnce(UdpFlow, &[u8; 16], &[u8], &[u8]) -> Result<(), &'static str>,
    ) -> Result<bool, &'static str> {
        self.receive_next_with_ip(post_receive, tcp_post_disabled)
    }

    /// 认证后按内层协议回灌。TCP 后端在实际投递点确认流实例和入站接口。
    ///
    /// # Errors
    /// Socket、认证、流映射或回灌失败。
    pub fn receive_next_with_ip(
        &mut self,
        post_udp: impl FnOnce(UdpFlow, &[u8; 16], &[u8], &[u8]) -> Result<(), &'static str>,
        post_ip: impl FnOnce(UdpFlow, &[u8]) -> Result<(), &'static str>,
    ) -> Result<bool, &'static str> {
        match self.read_tunnel_packet()? {
            TunnelPacket::Idle => Ok(false),
            TunnelPacket::Control => Ok(true),
            TunnelPacket::Tcp(flow, packet) => {
                post_ip(flow, &packet)?;
                Ok(true)
            }
            TunnelPacket::Udp(flow, payload) => {
                let (remote, options) = self.prepare_udp_reply(flow, &payload)?;
                post_udp(flow, remote, &payload, options)?;
                self.finish_udp_reply(flow, &payload);
                Ok(true)
            }
        }
    }

    fn deliver_tunnel_packet(
        &mut self,
        delivery: &mut impl PacketDelivery,
    ) -> Result<bool, &'static str> {
        match self.read_tunnel_packet()? {
            TunnelPacket::Idle => Ok(false),
            TunnelPacket::Control => Ok(true),
            TunnelPacket::Tcp(flow, packet) => {
                delivery.receive_tcp(flow, &packet)?;
                Ok(true)
            }
            TunnelPacket::Udp(flow, payload) => {
                if !delivery.live(flow) {
                    return Err("udp-endpoint-closed");
                }
                let (remote, options) = self.prepare_udp_reply(flow, &payload)?;
                delivery.receive_udp(flow, remote, &payload, options)?;
                self.finish_udp_reply(flow, &payload);
                Ok(true)
            }
        }
    }

    fn read_tunnel_packet(&mut self) -> Result<TunnelPacket, &'static str> {
        let mut legacy_buffer = [0; 1473];
        let buffer = self
            .vpn_v02_receive
            .as_deref_mut()
            .unwrap_or(&mut legacy_buffer);
        let Some(size) = receive_frame(&self.socket, buffer, self.session.vpn_v02.is_some())?
        else {
            return Ok(TunnelPacket::Idle);
        };
        decode_tunnel_packet(&mut self.session, &buffer[..size])
    }

    fn prepare_udp_reply(
        &mut self,
        flow: UdpFlow,
        payload: &[u8],
    ) -> Result<&PostMetadata, &'static str> {
        // 桌面端先学习 DNS，再按原始远端地址和 NFAPI options 回投。
        if self.learn_before_post {
            self.observe_dns_reply(true, flow, payload, Instant::now());
        }
        self.posts.get(&flow).ok_or("udp-no-post-metadata")
    }

    fn finish_udp_reply(&mut self, flow: UdpFlow, payload: &[u8]) {
        if !self.learn_before_post {
            self.observe_dns_reply(true, flow, payload, Instant::now());
        }
    }

    /// 在数据面撤销映射，仍在队列的旧 endpoint 由 live 检查拒绝。
    pub fn close_flow(&mut self, flow: UdpFlow) {
        self.session.close_udp(flow);
        self.posts.remove(&flow);
        // 生命周期撤销在控制侧发生，清除该实例留下的在途 DNS。
        self.remove_pending_for(|pending| pending == flow);
    }

    /// 由宿主单一所有者撤销 TCP 实例，保留退役端口以拒绝迟到包。
    pub fn close_tcp_flow(&mut self, flow: UdpFlow) {
        self.session.close_tcp(flow);
    }

    /// 直连适配器在成功放行后报告实际发出的 UDP DNS 问题。
    pub fn observe_direct_dns_query(&mut self, flow: UdpFlow, payload: &[u8], now: Instant) {
        self.observe_dns_query(false, flow, payload, now);
    }

    /// 直连适配器在投递后报告观察到的响应，流中的远端必须取自实际源端点。
    pub fn observe_direct_dns_reply(&mut self, flow: UdpFlow, payload: &[u8], now: Instant) {
        self.observe_dns_reply(false, flow, payload, now);
    }

    /// 查询本次宿主生命周期内各地址族最新发起且成功应答的地址。
    /// 返回历史观测，用于诊断和查询。
    #[must_use]
    pub fn dns_addresses(&self, domain: &str) -> Vec<IpAddr> {
        let Ok(mut name) = Name::from_ascii(domain) else {
            return Vec::new();
        };
        name.set_fqdn(true);
        let Some(addresses) = self.dns_addresses.get(&name.to_lowercase()) else {
            return Vec::new();
        };
        addresses.1.clone()
    }

    fn remove_pending_for(&mut self, matches: impl Fn(UdpFlow) -> bool) {
        let keys: Vec<_> = self
            .dns_pending
            .keys()
            .filter(|key| matches(key.1))
            .cloned()
            .collect();
        for key in keys {
            self.remove_pending(&key);
        }
    }

    fn remove_pending(&mut self, key: &DnsPendingKey) {
        if let Some((sent, _)) = self.dns_pending.remove(key) {
            self.pending_expiries.remove(&(sent, key.clone()));
            let family = (key.2.1.clone(), key.2.2 == RecordType::AAAA);
            if let Some((count, _)) = self.pending_families.get_mut(&family) {
                *count -= 1;
                if *count == 0 {
                    self.pending_families.remove(&family);
                }
            }
        }
    }

    fn clear_dns_family(&mut self, family: &DnsFamily) {
        if let Some((orders, cached)) = self.dns_addresses.get_mut(&family.0) {
            let domain = family.0.to_ascii();
            for ip in cached.iter().filter(|ip| ip.is_ipv6() == family.1) {
                if let Some(entries) = self.dns_routes.get_mut(ip) {
                    Arc::make_mut(entries).retain(|name| name != &domain);
                    if entries.is_empty() {
                        self.dns_routes.remove(ip);
                    }
                }
            }
            cached.retain(|ip| ip.is_ipv6() != family.1);
            orders[usize::from(family.1)] = 0;
            if cached.is_empty() {
                self.dns_addresses.remove(&family.0);
            }
        }
    }

    fn expire_dns(&mut self, now: Instant) {
        // 每轮回收有限个超时的在途查询。
        for _ in 0..8 {
            let Some((sent, key)) = self.pending_expiries.first() else {
                break;
            };
            // 索引按时间排序，最早一笔还有效时，本轮清理即可结束。
            if now.saturating_duration_since(*sent) < DNS_PENDING_WINDOW {
                break;
            }
            self.remove_pending(&key.clone());
        }
    }

    fn is_dns_flow(&self, flow: UdpFlow) -> bool {
        if flow.2.port() == 53 {
            return true;
        }
        // DNS 重定向可能发往其他端口；原始远端仍记录在回投元数据里。
        match self.posts.get(&flow) {
            Some((original_remote, _)) => original_remote[2..4] == [0, 53],
            None => false,
        }
    }

    fn observe_dns_query(
        &mut self,
        proxy: bool,
        flow: UdpFlow,
        payload: &[u8],
        now: Instant,
    ) -> Option<DnsPendingKey> {
        if !self.is_dns_flow(flow) {
            return None;
        }
        let (question, _) = observed_dns(payload, MessageType::Query)?;
        self.expire_dns(now);
        let key = (proxy, flow, question);
        if let Some(&(sent, _)) = self.dns_pending.get(&key) {
            // 未过期的同键重发沿用原始窗口及登记顺序。
            if now.saturating_duration_since(sent) < DNS_PENDING_WINDOW {
                return None;
            }
        } else if self.dns_pending.len() == DNS_CAPACITY
            && let Some((_, oldest)) = self.pending_expiries.first()
        {
            self.remove_pending(&oldest.clone());
        }
        self.remove_pending(&key);
        let order = self.dns_query_order.checked_add(1)?;
        self.dns_query_order = order;
        let family = (key.2.1.clone(), key.2.2 == RecordType::AAAA);
        self.pending_families.entry(family).or_default().0 += 1;
        self.pending_expiries.insert((now, key.clone()));
        self.dns_pending.insert(key.clone(), (now, order));
        Some(key)
    }

    fn observe_dns_reply(&mut self, proxy: bool, flow: UdpFlow, payload: &[u8], now: Instant) {
        if !self.is_dns_flow(flow) {
            return;
        }
        let Some((question, message)) = observed_dns(payload, MessageType::Response) else {
            return;
        };
        let key = (proxy, flow, question);
        let Some(&(sent, order)) = self.dns_pending.get(&key) else {
            return;
        };
        if now.saturating_duration_since(sent) >= DNS_PENDING_WINDOW {
            self.remove_pending(&key);
            return;
        }
        let (_, name, kind) = &key.2;
        let Some(addresses) = dns_answer_addresses(message.answers(), name, *kind) else {
            return;
        };
        let family = (name.clone(), *kind == RecordType::AAAA);
        let cached_order = match self.dns_addresses.get(name) {
            Some((orders, _)) => orders[usize::from(family.1)],
            None => 0,
        };
        let newest = match self.pending_families.get(&family) {
            Some((_, latest)) => *latest,
            None => 0,
        };
        if order <= newest.max(cached_order) {
            self.remove_pending(&key);
            return;
        }
        // 水位只保留到同域同地址族的最后一个在途请求离开。
        if let Some((_, latest)) = self.pending_families.get_mut(&family) {
            *latest = order;
        }
        self.remove_pending(&key);
        if !self.learn_before_post {
            if self.dns_addresses.len() < DNS_CAPACITY || self.dns_addresses.contains_key(name) {
                let (orders, cached) = self.dns_addresses.entry(name.clone()).or_default();
                orders[usize::from(family.1)] = order;
                cached.retain(|ip| ip.is_ipv6() != family.1);
                cached.extend(addresses);
            }
            return;
        }
        if let Some((orders, _)) = self.dns_addresses.get(name) {
            self.cache_order
                .remove(&(orders[0].max(orders[1]), name.clone()));
        } else if self.dns_addresses.len() == DNS_CAPACITY
            && let Some((_, oldest)) = self.cache_order.pop_first()
        {
            // 容量耗尽时同时移除最旧域名的两种地址族及反向索引。
            self.clear_dns_family(&(oldest.clone(), false));
            self.clear_dns_family(&(oldest, true));
        }
        self.clear_dns_family(&family);
        let domain = name.to_ascii();
        for ip in &addresses {
            Arc::make_mut(self.dns_routes.entry(*ip).or_default()).push(domain.clone());
        }
        let (orders, cached) = self.dns_addresses.entry(name.clone()).or_default();
        orders[usize::from(family.1)] = order;
        cached.extend(addresses);
        self.cache_order
            .insert((orders[0].max(orders[1]), name.clone()));
    }

    fn cached_domains(&self, ip: IpAddr) -> RuleDomains<'static> {
        RuleDomains::Cached(self.dns_routes.get(&ip).cloned())
    }
}

// 观测使用成熟解码器处理压缩，不改变原有域名分流解析。
fn observed_dns(payload: &[u8], direction: MessageType) -> Option<(DnsQuestion, Message)> {
    if !(12..=4096).contains(&payload.len()) || payload[4..6] != [0, 1] {
        return None;
    }
    for offset in [6, 8, 10] {
        if u16::from_be_bytes([payload[offset], payload[offset + 1]]) > 32 {
            return None;
        }
    }
    let mut decoder = BinDecoder::new(payload);
    let Ok(message) = Message::read(&mut decoder) else {
        return None;
    };
    if decoder.index() != payload.len()
        || message.message_type() != direction
        || message.op_code() != OpCode::Query
        || message.truncated()
        || message.response_code() != ResponseCode::NoError
    {
        return None;
    }
    let query = message.queries().first()?;
    let kind = query.query_type();
    if query.query_class() != DNSClass::IN || !matches!(kind, RecordType::A | RecordType::AAAA) {
        return None;
    }
    Some(((message.id(), query.name().to_lowercase(), kind), message))
}

fn dns_answer_addresses(records: &[Record], name: &Name, kind: RecordType) -> Option<Vec<IpAddr>> {
    let mut owner = name;
    // 每次遍历最多 32 条 answer，最多跟随 8 跳。超限、环或歧义拒绝。
    for _ in 0..=8 {
        let mut alias = None;
        let mut addresses = Vec::new();
        for record in records {
            if record.dns_class() != DNSClass::IN || record.name() != owner {
                continue;
            }
            let ip = match record.data() {
                RData::A(ip) if kind == RecordType::A => IpAddr::from(ip.0),
                RData::AAAA(ip) if kind == RecordType::AAAA => IpAddr::from(ip.0),
                RData::CNAME(target) => {
                    if matches!(alias, Some(current) if current != &target.0) {
                        return None;
                    }
                    alias = Some(&target.0);
                    continue;
                }
                _ => continue,
            };
            addresses.push(ip);
        }
        if let Some(target) = alias {
            if !addresses.is_empty() {
                return None;
            }
            owner = target;
            continue;
        }
        if addresses.is_empty() {
            return None;
        }
        // 同一应答最多有 32 条记录。原地排序和去重，缓存按地址顺序保留前 16 项。
        addresses.sort_unstable();
        addresses.dedup();
        addresses.truncate(DNS_RECORD_LIMIT);
        return Some(addresses);
    }
    None
}

type CallbackParts<'a> = (UdpFlow, &'a [u8; 16], &'a [u8], &'a [u8]);
fn udp_callback_parts<'a>(args: &UdpCallback<'a>) -> Result<CallbackParts<'a>, &'static str> {
    if args.connection.len() != 34 || args.connection[4..6] != [2, 0] {
        return Err("udp-connection");
    }
    // 连接信息前 4 字节是 PID，接着是 2 字节地址族和本地套接字地址。
    let local = socket_addr(&args.connection[6..22]).ok_or("udp-local")?;
    let remote: &[u8; 16] = args
        .remote
        .get(..16)
        .ok_or("udp-remote")?
        .try_into()
        .map_err(|_| "udp-remote")?;
    let destination = socket_addr(remote).ok_or("udp-remote")?;
    let length = usize::try_from(args.length).map_err(|_| "udp-payload")?;
    if length > 65_507 {
        return Err("udp-payload");
    }
    let payload = args.payload.get(..length).ok_or("udp-payload")?;
    let options = original_options(args.options).ok_or("udp-options")?;
    Ok((
        (args.endpoint, local, destination),
        remote,
        payload,
        options,
    ))
}

fn socket_addr(bytes: &[u8]) -> Option<SocketAddrV4> {
    if bytes.get(..2)? != [2, 0] {
        return None;
    }
    let port = u16::from_be_bytes(bytes.get(2..4)?.try_into().ok()?);
    let ip = <[u8; 4]>::try_from(bytes.get(4..8)?).ok()?;
    Some(SocketAddrV4::new(Ipv4Addr::from(ip), port))
}

fn original_options(options: &[u8]) -> Option<&[u8]> {
    // 前 8 字节包含标志及尾部长度，回灌时保留完整的首部和尾部。
    let length = i32::from_le_bytes(options.get(4..8)?.try_into().ok()?);
    if !(0..=1024).contains(&length) {
        return None;
    }
    options.get(..8 + usize::try_from(length).ok()?)
}

// 首版只读一条普通未压缩 IN 问题，范围受 DNS 名称上限约束。
fn dns_question(bytes: &[u8]) -> Option<String> {
    let header = bytes.get(..12)?;
    if header[2] & 0xf8 != 0 || header[4..6] != [0, 1] {
        return None;
    }
    let mut name = String::new();
    let mut rest = &bytes[12..];
    loop {
        let (&length, tail) = rest.split_first()?;
        if length == 0 {
            let fields = tail.get(..4)?;
            if name.is_empty() || fields[2..4] != [0, 1] {
                return None;
            }
            return Some(name);
        }
        let length = usize::from(length);
        let label = tail.get(..length)?;
        if length > 63 || name.len() + length + 1 > 254 {
            return None;
        }
        for &byte in label {
            if !byte.is_ascii_alphanumeric() && byte != b'-' && byte != b'_' {
                return None;
            }
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(label).ok()?);
        rest = &tail[length..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_udp_packet, legacy_ipv4_header, seal_vpn_udp};
    use hickory_proto::op::Query;
    use hickory_proto::rr::rdata::{A, AAAA, CNAME};
    use std::io;
    use std::sync::mpsc::channel;
    use std::time::{Duration, Instant};

    const LOCAL: [u8; 16] = [2, 0, 156, 65, 192, 0, 2, 20, 0, 0, 0, 0, 0, 0, 0, 0];
    const GAME: [u8; 16] = [2, 0, 105, 135, 192, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0];
    const OPTIONS: [u8; 9] = [5, 0, 0, 0, 1, 0, 0, 0, 77];
    const BINDING: [u8; 12] = [1, 2, 3, 4, 0x12, 0x34, 0, 101, 10, 250, 0, 2];

    fn record() -> [u8; 76] {
        let mut record = [0; 76];
        record[..12].copy_from_slice(&BINDING);
        record[12..44].fill(1);
        record[44..].fill(2);
        record
    }

    fn pair() -> (UdpAdmission, UdpHost, UdpSocket) {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(peer.local_addr().unwrap()).unwrap();
        peer.connect(socket.local_addr().unwrap()).unwrap();
        let session = receive_issued_session(&mut &record()[..], BINDING).unwrap();
        let (admission, host) = udp_host(socket, session).unwrap();
        (admission, host, peer)
    }

    fn callback<'a>(connection: &'a [u8], payload: &'a [u8]) -> UdpCallback<'a> {
        UdpCallback {
            endpoint: 99,
            process: "cs2.exe",
            tunnel_socket: false,
            connection,
            remote: &GAME,
            payload,
            length: i32::try_from(payload.len()).unwrap(),
            options: &OPTIONS,
        }
    }

    fn connection() -> [u8; 34] {
        let mut connection = [0; 34];
        connection[4..6].copy_from_slice(&[2, 0]);
        connection[6..22].copy_from_slice(&LOCAL);
        connection
    }

    fn question(domain: &str, kind: RecordType, id: u16) -> Message {
        let mut query = Message::new();
        query.set_id(id);
        query.add_query(Query::query(Name::from_ascii(domain).unwrap(), kind));
        query
    }

    #[test]
    fn learned_domain_is_ip_scoped_and_independent_of_ttl() {
        let (_, mut host, _) = pair();
        host.learn_before_post = true;
        let now = Instant::now();
        let resolver = "192.0.2.53:53".parse().unwrap();
        let local = "192.0.2.10:41000".parse().unwrap();
        let address = [192, 0, 2, 2];
        let ip = IpAddr::from(address);
        let flow = (7, local, resolver);
        let mut response = question("proxy.cs2.test.", RecordType::A, 1);
        host.observe_dns_query(false, flow, &response.to_vec().unwrap(), now);
        response.set_message_type(MessageType::Response);
        response.add_answer(Record::from_rdata(
            Name::from_ascii("proxy.cs2.test.").unwrap(),
            15,
            RData::A(A(address.into())),
        ));
        let wire = response.to_vec().unwrap();
        host.observe_dns_reply(false, (8, local, resolver), &wire, now);
        assert!(!host.cached_domains(ip).matches("proxy.cs2.test"));
        host.observe_dns_reply(false, flow, &wire, now);
        assert!(host.cached_domains(ip).matches("CS2.TEST"));
        assert!(
            !host
                .cached_domains(IpAddr::from([192, 0, 2, 3]))
                .matches("cs2.test")
        );
        assert!(!host.cached_domains(ip).matches("s2.test"));
        host.expire_dns(now + Duration::from_secs(15));
        assert!(host.cached_domains(ip).matches("cs2.test"));

        let mut zero = question("zero.cs2.test.", RecordType::A, 2);
        host.observe_dns_query(false, flow, &zero.to_vec().unwrap(), now);
        zero.set_message_type(MessageType::Response);
        zero.add_answer(Record::from_rdata(
            Name::from_ascii("zero.cs2.test.").unwrap(),
            0,
            RData::A(A(address.into())),
        ));
        host.observe_dns_reply(false, flow, &zero.to_vec().unwrap(), now);
        assert!(host.cached_domains(ip).matches("zero.cs2.test"));
    }

    fn test_policy(game: &str, proxy: bool) -> UdpPolicy {
        let action = if proxy {
            r#""redirect","target":"primary""#
        } else {
            r#""direct""#
        };
        let json = format!(
            r#"{{
            "version":1,
            "scope":{{"game_id":"{game}","platform":3,"game_area":0,"proxy_mode":"process"}},
            "owned_processes":["game.exe"],"dns_default":"direct",
            "rules":[
                {{"id":"ordinary","priority":1,"match":{{"protocols":["UDP"],"processes":["game.exe"]}},"action":{action}}},
                {{"id":"deny","priority":99,"match":{{"protocols":["UDP"],"ports":["27016"]}},"action":"block"}},
                {{"id":"names","priority":1,"match":{{"protocols":["DNS"],"domains":["*.example.test"]}},"action":"proxy"}}
            ]
        }}"#
        );
        UdpPolicy::compile(json.as_bytes()).unwrap()
    }

    #[derive(Default)]
    struct ReplyRecorder {
        paths: Vec<UdpReplyPath>,
        reject: bool,
    }

    impl PacketDelivery for ReplyRecorder {
        fn live(&self, _: UdpFlow) -> bool {
            true
        }

        fn send_udp(
            &mut self,
            _: UdpFlow,
            _: &[u8; 16],
            _: &[u8],
            _: &[u8],
        ) -> Result<(), &'static str> {
            panic!("test expects a tunneled uplink")
        }

        fn receive_udp(
            &mut self,
            _: UdpFlow,
            _: &[u8; 16],
            _: &[u8],
            _: &[u8],
        ) -> Result<(), &'static str> {
            if self.reject {
                return Err("udp-post-failed");
            }
            Ok(())
        }

        fn record_udp_reply(&mut self, path: UdpReplyPath) {
            self.paths.push(path);
        }

        fn receive_tcp(&mut self, _: UdpFlow, _: &[u8]) -> Result<(), &'static str> {
            panic!("test expects UDP")
        }
    }

    fn reject_bypass(_: UdpFlow, _: &[u8; 16], _: &[u8], _: &[u8]) -> Result<(), &'static str> {
        panic!("test expects queued UDP")
    }

    #[test]
    fn downlink_records_each_successful_udp_path() {
        let (_, fixture, peer) = pair();
        let (admission, mut host) = udp_policy_host(
            Arc::try_unwrap(fixture.socket).unwrap(),
            fixture.session,
            test_policy("international", true),
        )
        .unwrap();
        let mut downlink = host.take_downlink().unwrap();
        let local = connection();
        let mut args = callback(&local, b"data");
        args.process = "game.exe";
        let mut delivery = ReplyRecorder::default();

        admission.submit(&args, &mut reject_bypass).unwrap();
        assert_eq!(host.poll_uplink(&mut delivery)[0], Ok(true));
        let mut frame = [0; 1473];
        peer.recv(&mut frame).unwrap();

        admission.submit_receive(&args, &mut reject_bypass).unwrap();
        let resolver = [2, 0, 0, 53, 192, 0, 2, 53, 0, 0, 0, 0, 0, 0, 0, 0];
        args.remote = &resolver;
        admission.submit_receive(&args, &mut reject_bypass).unwrap();
        let remote = socket_addr(&GAME).unwrap();
        let destination = "10.250.0.2:40001".parse().unwrap();
        let packet = build_udp_packet(remote, destination, b"reply").unwrap();
        let header = legacy_ipv4_header(0x1234_0065);
        let plain = [header.as_slice(), &packet].concat();
        let reply = seal_vpn_udp(&[2; 32], 0x0102_0304, 0, &plain).unwrap();
        peer.send(&reply).unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while delivery.paths.len() < 3 {
            for result in downlink.poll(&mut delivery) {
                result.unwrap();
            }
            assert!(
                Instant::now() < deadline,
                "downlink paths: {:?}",
                delivery.paths
            );
            std::thread::yield_now();
        }
        assert_eq!(
            delivery.paths,
            [
                UdpReplyPath::Direct,
                UdpReplyPath::DirectDns,
                UdpReplyPath::Tunnel
            ]
        );

        delivery.reject = true;
        admission.submit_receive(&args, &mut reject_bypass).unwrap();
        assert_eq!(downlink.poll(&mut delivery)[1], Err("udp-post-failed"));
        assert_eq!(delivery.paths.len(), 3);
    }

    #[test]
    fn directions_progress_while_other_delivery_is_paused() {
        let (_, fixture, peer) = pair();
        let (admission, mut host) = udp_policy_host(
            Arc::try_unwrap(fixture.socket).unwrap(),
            fixture.session,
            test_policy("international", true),
        )
        .unwrap();
        let mut downlink = host.take_downlink().unwrap();
        assert!(host.take_downlink().is_err());
        let local = connection();
        let mut args = callback(&local, b"down");
        let mut unexpected = |_, _: &[u8; 16], _: &[u8], _: &[u8]| panic!("unexpected callback");
        admission.submit_receive(&args, &mut unexpected).unwrap();
        args.payload = b"send";
        args.process = "game.exe";
        admission.submit(&args, &mut unexpected).unwrap();
        let deadline = Duration::from_secs(2);
        let (entered, waiting) = channel();
        let (resume, paused) = channel();
        std::thread::scope(|scope| {
            let worker = scope.spawn(move || {
                let mut post = |_, _: &[u8; 16], bytes: &[u8], _: &[u8]| {
                    assert_eq!(bytes, b"down");
                    entered.send(()).unwrap();
                    paused.recv_timeout(deadline).unwrap();
                    Ok(())
                };
                let mut delivery = CallbackDelivery {
                    live: |_| true,
                    send: &mut unexpected,
                    receive: &mut post,
                    tcp: Some(tcp_post_disabled),
                };
                assert_eq!(downlink.poll(&mut delivery)[0], Ok(true));
                downlink
            });
            waiting.recv_timeout(deadline).unwrap();
            let mut reject = unexpected;
            let mut delivery = CallbackDelivery {
                live: |_| true,
                send: &mut unexpected,
                receive: &mut reject,
                tcp: Some(tcp_post_disabled),
            };
            assert_eq!(host.poll_uplink(&mut delivery)[0], Ok(true));
            let mut wire = [0; 1473];
            assert!(peer.recv(&mut wire).unwrap() > 0);
            resume.send(()).unwrap();
            let mut downlink = worker.join().unwrap();

            // 上行停在首包存活检查，另一条流的直连回包仍能送到投递适配器。
            args.endpoint += 1;
            admission.submit(&args, &mut unexpected).unwrap();
            admission.submit_receive(&args, &mut unexpected).unwrap();
            let (entered, waiting) = channel();
            let (resume, paused) = channel();
            let upper = scope.spawn(move || {
                let mut reject = unexpected;
                let first_check = std::cell::Cell::new(true);
                let mut delivery = CallbackDelivery {
                    live: |_| {
                        if first_check.replace(false) {
                            entered.send(()).unwrap();
                            paused.recv_timeout(deadline).unwrap();
                        }
                        true
                    },
                    send: &mut unexpected,
                    receive: &mut reject,
                    tcp: Some(tcp_post_disabled),
                };
                host.poll_uplink(&mut delivery)
            });
            waiting.recv_timeout(deadline).unwrap();
            let mut posted = false;
            let mut post = |_, _: &[u8; 16], bytes: &[u8], _: &[u8]| {
                assert_eq!(bytes, b"send");
                posted = true;
                Ok(())
            };
            let mut delivery = CallbackDelivery {
                live: |_| true,
                send: &mut unexpected,
                receive: &mut post,
                tcp: Some(tcp_post_disabled),
            };
            assert_eq!(downlink.poll(&mut delivery)[0], Ok(true));
            assert!(posted);
            resume.send(()).unwrap();
            assert_eq!(upper.join().unwrap()[0], Ok(true));
        });
    }

    #[test]
    fn scoped_udp_and_dns_route_only_the_target_to_the_tunnel() {
        fn live(_: UdpFlow) -> bool {
            true
        }
        fn reject(_: UdpFlow, _: &[u8; 16], _: &[u8], _: &[u8]) -> Result<(), &'static str> {
            panic!("unexpected direct post")
        }
        fn original(
            _: UdpFlow,
            remote: &[u8; 16],
            payload: &[u8],
            options: &[u8],
        ) -> Result<(), &'static str> {
            if remote == &GAME && payload == b"ordinary" && options == OPTIONS {
                Ok(())
            } else {
                Err("direct post changed")
            }
        }
        fn original_dns(
            _: UdpFlow,
            remote: &[u8; 16],
            payload: &[u8],
            options: &[u8],
        ) -> Result<(), &'static str> {
            let expected = question("x.example.test.", RecordType::A, 2)
                .to_vec()
                .unwrap();
            if remote[2..4] == 53_u16.to_be_bytes() && payload == expected && options == OPTIONS {
                Ok(())
            } else {
                Err("DNS direct post changed")
            }
        }
        let (_, host, peer) = pair();
        let (admission, mut host) = udp_policy_host(
            Arc::try_unwrap(host.socket).unwrap(),
            host.session,
            test_policy("scoped", true),
        )
        .unwrap();
        let conn = connection();
        let mut args = callback(&conn, b"ordinary");
        args.process = "game.exe";
        for scope in [ProcessRoute::Other, ProcessRoute::Unknown] {
            args.endpoint += 1;
            admission.submit_scoped(&args, scope, &mut reject).unwrap();
            assert_eq!(host.poll(live, &mut original, &mut reject)[0], Ok(true));
        }
        let dns = question("x.example.test.", RecordType::A, 2)
            .to_vec()
            .unwrap();
        let mut remote = GAME;
        remote[2..4].copy_from_slice(&53_u16.to_be_bytes());
        let mut direct_dns = callback(&conn, &dns);
        direct_dns.remote = &remote;
        direct_dns.endpoint = 105;
        admission
            .submit_scoped(&direct_dns, ProcessRoute::Other, &mut reject)
            .unwrap();
        assert_eq!(host.poll(live, &mut original_dns, &mut reject)[1], Ok(true));
        for port in [27017_u16, 27018, 53] {
            remote[2..4].copy_from_slice(&port.to_be_bytes());
            let payload = if port == 53 {
                dns.as_slice()
            } else {
                b"ordinary"
            };
            let mut args = callback(&conn, payload);
            args.remote = &remote;
            admission
                .submit_scoped(&args, ProcessRoute::Target, &mut reject)
                .unwrap();
            let outcome = host.poll(live, &mut reject, &mut reject);
            assert_eq!(outcome[usize::from(port == 53)], Ok(true));
            let mut wire = [0; 1472];
            let count = peer.recv(&mut wire).unwrap();
            let plain = crate::open_vpn_udp(&[1; 32], 0x0102_0304, &wire[..count]).unwrap();
            assert_eq!(&plain[30..32], &port.to_be_bytes());
            assert_eq!(&plain[36..], payload);
        }
        peer.set_nonblocking(true).unwrap();
        assert_eq!(
            peer.recv(&mut [0; 1472]).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        let blocked = "192.0.2.2:27016".parse().unwrap();
        let flow = (1, "192.0.2.10:41000".parse().unwrap(), blocked);
        assert_eq!(
            host.scoped_tcp_flow_action("game.exe", flow, ProcessRoute::Target),
            Action::Proxy
        );
        assert_eq!(
            host.scoped_tcp_flow_action("game.exe", flow, ProcessRoute::Other),
            Action::Direct
        );
        assert_eq!(ProcessRoute::Target.action(Action::Block), Action::Block);
        assert_eq!(ProcessRoute::Unknown.action(Action::Block), Action::Block);
    }

    #[test]
    fn edited_rules_only_route_new_flows() {
        use crate::operations::custom::{self, Rule, Rules};
        fn live(_: UdpFlow) -> bool {
            true
        }
        fn reject(_: UdpFlow, _: &[u8; 16], _: &[u8], _: &[u8]) -> Result<(), &'static str> {
            panic!("不应投递")
        }
        static POSTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        fn direct(_: UdpFlow, _: &[u8; 16], payload: &[u8], _: &[u8]) -> Result<(), &'static str> {
            if payload != b"fixture" {
                return Err("payload changed");
            }
            POSTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }
        // 快照属于进程，在独立子进程验证，不影响其他并发测试。
        if std::env::var_os("SDK_TEST_FLOW_EDITS").is_none() {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "udp_host::tests::edited_rules_only_route_new_flows",
                ])
                .env("SDK_TEST_FLOW_EDITS", "1")
                .status()
                .unwrap();
            assert!(result.success());
            return;
        }
        let (_, base, _peer) = pair();
        let (admission, mut host) = udp_policy_host(
            Arc::try_unwrap(base.socket).unwrap(),
            base.session,
            test_policy("test", false),
        )
        .unwrap();
        let local = connection();
        let mut packet = callback(&local, b"fixture");
        packet.process = "game.exe";
        let peer = "192.0.2.9:19083".parse().unwrap();
        let mut rule = Rule {
            process: "game.exe".into(),
            protocol: "UDP".into(),
            remote: Some("192.0.2.2:27015".parse().unwrap()),
            dst_ip: None,
            dst_port: None,
            domain_suffix: None,
            action: Action::Block,
            head: true,
            enabled: true,
        };
        for (endpoint, expected) in [(99, 1), (99, 2), (100, 2), (100, 2), (101, 3)] {
            packet.endpoint = endpoint;
            admission.submit(&packet, &mut reject).unwrap();
            assert_eq!(host.poll(live, &mut direct, &mut reject)[0], Ok(true));
            assert_eq!(POSTS.load(std::sync::atomic::Ordering::Relaxed), expected);
            if expected == 1 {
                custom::publish(Some(
                    Rules::compile(std::slice::from_ref(&rule), peer).unwrap(),
                ));
            }
            if endpoint == 100 {
                custom::publish(None);
            }
        }
        rule.protocol = "TCP".into();
        let flow = (42, "192.0.2.3:1234".parse().unwrap(), rule.remote.unwrap());
        for action in [Action::Block, Action::Proxy, Action::Direct] {
            rule.action = action;
            custom::publish(Some(
                Rules::compile(std::slice::from_ref(&rule), peer).unwrap(),
            ));
            assert_eq!(host.tcp_flow_action("game.exe", flow), action);
            assert_eq!(custom::hits(), [1]);
            assert_eq!(
                host.scoped_tcp_flow_action("game.exe", flow, ProcessRoute::Other),
                Action::Direct
            );
        }
        custom::publish(None);
    }

    #[test]
    fn policy_queues_keep_flow_action_and_classify_each_dns_query() {
        thread_local! {
            static TRACE: std::cell::RefCell<Vec<(&'static str, &'static str, UdpFlow)>> =
                const { std::cell::RefCell::new(Vec::new()) };
        }
        let (_, host, peer) = pair();
        let (admission, mut host) = udp_policy_host(
            Arc::try_unwrap(host.socket).unwrap(),
            host.session,
            test_policy("international", true),
        )
        .unwrap();
        host.set_trace(Some(|stage, result, flow| {
            TRACE.with_borrow_mut(|events| events.push((stage, result, flow)));
        }));
        let conn = connection();
        let mut game = callback(&conn, b"test");
        game.process = "game.exe";
        let mut reject_post = |_, _: &[u8; 16], _: &[u8], _: &[u8]| panic!("意外回灌");
        for _ in 0..QUEUE_CAPACITY {
            admission.submit(&game, &mut reject_post).unwrap();
        }
        assert_eq!(
            admission.submit(&game, &mut reject_post),
            Err("udp-first-queue-full")
        );
        assert_eq!(admission.dropped(), 1);

        let mut dns_remote = GAME;
        dns_remote[2..4].copy_from_slice(&53_u16.to_be_bytes());
        let direct_query = question("unmatched.test.", RecordType::A, 1)
            .to_vec()
            .unwrap();
        let proxy_query = question("x.example.test.", RecordType::A, 2)
            .to_vec()
            .unwrap();
        let mut dns = callback(&conn, &direct_query);
        dns.process = "game.exe";
        dns.remote = &dns_remote;
        admission.submit(&dns, &mut reject_post).unwrap();
        let mut calls = 0;
        let mut direct = |_, _: &[u8; 16], payload: &[u8], _: &[u8]| {
            assert_eq!(payload, direct_query);
            calls += 1;
            Ok(())
        };
        let ready = host.poll(|_| true, &mut direct, &mut reject_post);
        assert_eq!(ready, [Ok(true), Ok(true), Ok(false)]);
        assert_eq!(calls, 1);
        dns.payload = &proxy_query;
        dns.length = i32::try_from(proxy_query.len()).unwrap();
        admission.submit(&dns, &mut reject_post).unwrap();
        assert_eq!(
            host.poll(|_| true, &mut reject_post, &mut |_, _, _, _| Ok(()))[..2],
            [Ok(true), Ok(true)]
        );
        let mut wire = [0; 1472];
        for expected in [&b"test"[..], &b"test"[..], proxy_query.as_slice()] {
            let count = peer.recv(&mut wire).unwrap();
            let plain = crate::open_vpn_udp(&[1; 32], 0x0102_0304, &wire[..count]).unwrap();
            assert_eq!(&plain[36..], expected);
        }
        let events = TRACE.take();
        let wire_flows: Vec<_> = events
            .iter()
            .filter(|(_, result, _)| *result == "tunnel_sent")
            .map(|(stage, _, flow)| (*stage, *flow))
            .collect();
        assert_eq!(wire_flows.len(), 3);
        assert_eq!(wire_flows[0], wire_flows[1]);
        assert_eq!(wire_flows[2].0, "dns");
        assert_eq!(wire_flows[0].1.0, wire_flows[2].1.0);
        assert_ne!(wire_flows[0].1, wire_flows[2].1);
        assert_eq!(wire_flows[2].1.2.port(), 53);
        let domestic = test_policy("domestic", false);
        assert_eq!(
            domestic.decide("game.exe", "192.0.2.2:27015".parse().unwrap(), false, None),
            Action::Direct
        );
        assert_eq!(
            domestic.decide("game.exe", "192.0.2.2:27016".parse().unwrap(), false, None),
            Action::Block
        );
    }

    #[test]
    fn policy_admission_waits_for_writer_then_enqueues() {
        let (_, host, _) = pair();
        let (admission, mut host) = udp_policy_host(
            Arc::try_unwrap(host.socket).unwrap(),
            host.session,
            test_policy("domestic", false),
        )
        .unwrap();
        let conn = connection();
        let mut args = callback(&conn, b"test");
        args.process = "game.exe";
        let writer = admission.flows.write().unwrap();
        std::thread::scope(|scope| {
            let (started, ready) = std::sync::mpsc::channel();
            let (done, result) = std::sync::mpsc::channel();
            let admission = &admission;
            scope.spawn(move || {
                started.send(()).unwrap();
                done.send(admission.submit(&args, &mut |_, _, _, _| panic!("unexpected post")))
                    .unwrap();
            });
            ready.recv_timeout(Duration::from_secs(1)).unwrap();
            let waiting = result.recv_timeout(Duration::from_millis(50));
            drop(writer);
            assert_eq!(waiting, Err(std::sync::mpsc::RecvTimeoutError::Timeout));
            assert_eq!(result.recv_timeout(Duration::from_secs(1)).unwrap(), Ok(()));
        });
        assert_eq!(admission.dropped(), 0);
        let mut delivered = 0;
        assert_eq!(
            host.poll(
                |_| true,
                &mut |_, _, payload, _| {
                    assert_eq!(payload, b"test");
                    delivered += 1;
                    Ok(())
                },
                &mut |_, _, _, _| panic!("unexpected receive")
            )[0],
            Ok(true)
        );
        assert_eq!(delivered, 1);
    }

    #[test]
    fn policy_queue_saturation_is_independent_and_preserves_transition_order() {
        let (_, host, _) = pair();
        let (admission, mut host) = udp_policy_host(
            Arc::try_unwrap(host.socket).unwrap(),
            host.session,
            test_policy("domestic", false),
        )
        .unwrap();
        let conn = connection();
        let mut first = callback(&conn, b"first");
        first.process = "game.exe";
        let mut post = |_, _: &[u8; 16], _: &[u8], _: &[u8]| panic!("意外回灌");
        let mut sent = Vec::new();
        let mut direct = |_, _: &[u8; 16], bytes: &[u8], _: &[u8]| {
            sent.push(bytes.to_vec());
            Ok(())
        };
        admission.submit(&first, &mut post).unwrap();
        admission.submit(&first, &mut post).unwrap();
        assert_eq!(host.poll(|_| true, &mut direct, &mut post)[0], Ok(true));
        let mut cold = callback(&conn, b"cold");
        cold.endpoint += 1;
        for _ in 1..QUEUE_CAPACITY {
            admission.submit(&cold, &mut post).unwrap();
        }
        assert_eq!(
            admission.submit(&cold, &mut post),
            Err("udp-first-queue-full")
        );

        first.payload = b"later";
        for _ in 0..QUEUE_CAPACITY {
            admission.submit(&first, &mut post).unwrap();
        }
        assert_eq!(
            admission.submit(&first, &mut post),
            Err("udp-forward-queue-full")
        );
        let mut remote = GAME;
        remote[2..4].copy_from_slice(&53_u16.to_be_bytes());
        cold.remote = &remote;
        for _ in 0..QUEUE_CAPACITY {
            admission.submit(&cold, &mut post).unwrap();
        }
        assert_eq!(
            admission.submit(&cold, &mut post),
            Err("udp-dns-queue-full")
        );
        for _ in 0..128 {
            admission.submit_receive(&cold, &mut post).unwrap();
        }
        assert_eq!(
            admission.submit_receive(&cold, &mut post),
            Err("udp-dns-queue-full")
        );
        assert_eq!(admission.dropped(), 4);
        let mut received = 0;
        for _ in 0..2 * QUEUE_CAPACITY {
            assert_eq!(
                host.poll(|_| true, &mut direct, &mut |_, _, _, _| {
                    received += 1;
                    Ok(())
                })[0],
                Ok(true)
            );
        }
        assert!(received > 0);
        let ordinary_payloads: Vec<_> = sent
            .iter()
            .filter(|payload| *payload == b"first" || *payload == b"later")
            .map(Vec::as_slice)
            .collect();
        assert_eq!(&ordinary_payloads[..2], &[b"first", b"first"]);
        assert_eq!(ordinary_payloads.len(), QUEUE_CAPACITY + 2);
        assert!(
            ordinary_payloads[2..]
                .iter()
                .all(|payload| *payload == b"later")
        );
        let reader = admission.flows.read().unwrap();
        assert_eq!(host.close_endpoint(first.endpoint), Ok(false));
        drop(reader);
        assert_eq!(host.close_endpoint(first.endpoint), Ok(true));
        assert!(
            admission
                .flows
                .read()
                .unwrap()
                .action(udp_callback_parts(&first).unwrap().0)
                .is_none()
        );
        drop(host);
        assert_eq!(
            admission.submit(&first, &mut post),
            Err("udp-policy-queue-closed")
        );
    }

    #[test]
    fn policy_dns_learns_after_post_and_rejects_retired_instance_reply() {
        let (_, host, peer) = pair();
        let (admission, mut host) = udp_policy_host(
            Arc::try_unwrap(host.socket).unwrap(),
            host.session,
            test_policy("international", true),
        )
        .unwrap();
        let conn = connection();
        let mut remote = GAME;
        remote[2..4].copy_from_slice(&53_u16.to_be_bytes());
        let resolver = socket_addr(&remote).unwrap();
        let virtual_local = "10.250.0.2:40001".parse().unwrap();
        let mut unexpected = |_, _: &[u8; 16], _: &[u8], _: &[u8]| panic!("意外原样投递");
        for (sequence, name) in [
            "one.example.test.",
            "two.example.test.",
            "late.example.test.",
        ]
        .into_iter()
        .enumerate()
        {
            let mut message = question(name, RecordType::A, 1);
            let query = message.to_vec().unwrap();
            let mut args = callback(&conn, &query);
            args.process = "game.exe";
            args.remote = &remote;
            let flow = (args.endpoint, socket_addr(&LOCAL).unwrap(), resolver);
            admission.submit(&args, &mut unexpected).unwrap();
            assert_eq!(
                host.poll(|_| true, &mut unexpected, &mut |_, _, _, _| Ok(()))[1],
                Ok(true)
            );
            let mut wire = [0; 1472];
            peer.recv(&mut wire).unwrap();
            message.set_message_type(MessageType::Response);
            let owner = message.queries()[0].name().clone();
            message.add_answer(Record::from_rdata(
                owner,
                0,
                RData::A(A([192, 0, 2, 7].into())),
            ));
            let body = message.to_vec().unwrap();
            let packet = build_udp_packet(resolver, virtual_local, &body).unwrap();
            let plain = [legacy_ipv4_header(0x1234_0065).as_slice(), &packet].concat();
            let frame = seal_vpn_udp(
                &[2; 32],
                0x0102_0304,
                u64::try_from(sequence).unwrap(),
                &plain,
            )
            .unwrap();
            if sequence == 2 {
                assert_eq!(host.close_endpoint(flow.0), Ok(true));
            }
            peer.send(&frame).unwrap();
            let deadline = Instant::now() + Duration::from_secs(1);
            loop {
                let result = host.poll(
                    |candidate| candidate == flow,
                    &mut unexpected,
                    &mut |mapped, addr, reply, options| {
                        assert_eq!(
                            (mapped, addr, reply, options),
                            (flow, &remote, body.as_slice(), &OPTIONS[..])
                        );
                        match sequence {
                            0 => Err("post-failed"),
                            1 => Ok(()),
                            _ => panic!("已关闭实例不能回灌"),
                        }
                    },
                )[2];
                if result != Ok(false) {
                    assert_eq!(
                        result,
                        [Err("post-failed"), Ok(true), Err("unknown-udp-flow")][sequence]
                    );
                    break;
                }
                assert!(Instant::now() < deadline, "等待 DNS 回包超时");
                std::thread::yield_now();
            }
            assert_eq!(host.dns_addresses(name).len(), usize::from(sequence == 1));
        }
    }

    #[test]
    fn direct_dns_receive_owns_buffers_and_close_preserves_history() {
        let (_, host, _) = pair();
        let (admission, mut host) = udp_policy_host(
            Arc::try_unwrap(host.socket).unwrap(),
            host.session,
            test_policy("direct", false),
        )
        .unwrap();
        let conn = connection();
        let mut remote = GAME;
        remote[2..4].copy_from_slice(&53_u16.to_be_bytes());
        let mut unexpected = |_, _: &[u8; 16], _: &[u8], _: &[u8]| panic!("意外原样投递");

        for (endpoint, name) in [
            (99, "learned.test."),
            (99, "closed.test."),
            (100, "rebound.test."),
        ] {
            let mut message = question(name, RecordType::A, 9);
            let query = message.to_vec().unwrap();
            let mut args = callback(&conn, &query);
            args.endpoint = endpoint;
            args.process = "game.exe";
            args.remote = &remote;
            admission.submit(&args, &mut unexpected).unwrap();
            assert_eq!(
                host.poll(|_| true, &mut |_, _, _, _| Ok(()), &mut unexpected)[1],
                Ok(true)
            );
            message.set_message_type(MessageType::Response);
            let owner = message.queries()[0].name().clone();
            message.add_answer(Record::from_rdata(
                owner,
                0,
                RData::A(A([192, 0, 2, 7].into())),
            ));
            let wire = message.to_vec().unwrap();
            let mut borrowed = wire.clone();
            let mut options = OPTIONS;
            args.payload = &borrowed;
            args.length = i32::try_from(wire.len()).unwrap();
            args.options = &options;
            admission.submit_receive(&args, &mut unexpected).unwrap();
            borrowed.fill(0);
            options.fill(0);
            let closed = name == "closed.test.";
            if closed {
                assert_eq!(host.close_endpoint(endpoint), Ok(true));
            }
            let result = host.poll(
                |flow| !closed && flow.0 == endpoint,
                &mut unexpected,
                &mut |flow, address, payload, copied_options| {
                    assert_eq!(flow.0, endpoint);
                    assert_eq!(address, &remote);
                    assert_eq!(payload, wire);
                    assert_eq!(copied_options, OPTIONS);
                    Ok(())
                },
            );
            assert_eq!(
                result[1],
                if closed {
                    Err("udp-endpoint-closed")
                } else {
                    Ok(true)
                }
            );
            assert_eq!(host.dns_addresses(name).len(), usize::from(!closed));
        }
        assert_eq!(host.dns_addresses("learned.test").len(), 1);
    }

    #[test]
    fn direct_dns_matches_transaction_and_preserves_each_family() {
        let (_, mut host, _) = pair();
        let now = Instant::now();
        let flow = (
            99,
            "192.0.2.20:40001".parse().unwrap(),
            "192.0.2.53:53".parse().unwrap(),
        );
        let query = question("Example.Test.", RecordType::A, 42);
        let mut reply = query.clone();
        reply.set_message_type(MessageType::Response);
        let alias = Name::from_ascii("alias.test.").unwrap();
        reply.add_answer(Record::from_rdata(
            query.queries()[0].name().clone(),
            5,
            RData::CNAME(CNAME(alias.clone())),
        ));
        for (address, ttl) in [([192, 0, 2, 2], 60), ([192, 0, 2, 3], 2)] {
            reply.add_answer(Record::from_rdata(
                alias.clone(),
                ttl,
                RData::A(A(address.into())),
            ));
        }
        reply.add_answer(Record::from_rdata(
            Name::from_ascii("other.test.").unwrap(),
            60,
            RData::A(A([192, 0, 2, 4].into())),
        ));
        let wire = reply.to_vec().unwrap();
        host.observe_direct_dns_reply(flow, &wire, now);
        assert!(host.dns_addresses("example.test").is_empty());
        host.observe_direct_dns_query(flow, &query.to_vec().unwrap(), now);
        for invalid in [
            (100, flow.1, flow.2),
            (99, flow.1, "192.0.2.54:53".parse().unwrap()),
        ] {
            host.observe_direct_dns_reply(invalid, &wire, now);
        }
        let mut wrong_id = reply.clone();
        wrong_id.set_id(43);
        host.observe_direct_dns_reply(flow, &wrong_id.to_vec().unwrap(), now);
        let mut wrong_name = reply.clone();
        wrong_name.queries_mut()[0].set_name(Name::from_ascii("different.test.").unwrap());
        host.observe_direct_dns_reply(flow, &wrong_name.to_vec().unwrap(), now);
        host.observe_dns_reply(true, flow, &wire, now);
        assert!(host.dns_addresses("example.test").is_empty());
        host.observe_direct_dns_reply(flow, &wire, now);
        assert_eq!(
            host.dns_addresses("EXAMPLE.TEST"),
            vec![IpAddr::from([192, 0, 2, 2]), IpAddr::from([192, 0, 2, 3])]
        );

        let mut ipv6 = question("example.test.", RecordType::AAAA, 42);
        host.observe_direct_dns_query(flow, &ipv6.to_vec().unwrap(), now);
        ipv6.set_message_type(MessageType::Response);
        ipv6.add_answer(Record::from_rdata(
            ipv6.queries()[0].name().clone(),
            20,
            RData::AAAA(AAAA("2001:db8::1".parse().unwrap())),
        ));
        host.observe_direct_dns_reply(flow, &ipv6.to_vec().unwrap(), now);
        let later = now + Duration::from_secs(61);
        host.observe_direct_dns_query(flow, &query.to_vec().unwrap(), later);
        let mut empty = query.clone();
        empty.set_message_type(MessageType::Response);
        host.observe_direct_dns_reply(flow, &empty.to_vec().unwrap(), later);
        empty.set_response_code(ResponseCode::ServFail);
        host.observe_direct_dns_reply(flow, &empty.to_vec().unwrap(), later);
        host.observe_direct_dns_reply(flow, &wire, later + Duration::from_secs(10));
        assert_eq!(
            host.dns_addresses("example.test."),
            vec![
                IpAddr::from([192, 0, 2, 2]),
                IpAddr::from([192, 0, 2, 3]),
                "2001:db8::1".parse::<IpAddr>().unwrap(),
            ]
        );
        assert!(host.dns_addresses("other.test").is_empty());

        host.observe_direct_dns_query(flow, &query.to_vec().unwrap(), later);
        let mut replacement = query.clone();
        replacement.set_message_type(MessageType::Response);
        replacement.add_answer(Record::from_rdata(
            query.queries()[0].name().clone(),
            0,
            RData::A(A([192, 0, 2, 9].into())),
        ));
        host.observe_direct_dns_reply(flow, &replacement.to_vec().unwrap(), later);
        assert_eq!(
            host.dns_addresses("example.test"),
            vec![
                "2001:db8::1".parse::<IpAddr>().unwrap(),
                IpAddr::from([192, 0, 2, 9]),
            ]
        );
    }

    #[test]
    fn dns_observation_is_bounded_and_rejects_late_or_malformed_reply() {
        let (_, mut host, _) = pair();
        let now = Instant::now();
        let flow = (
            99,
            "192.0.2.20:40001".parse().unwrap(),
            "192.0.2.53:53".parse().unwrap(),
        );
        for id in 0..300 {
            let query = question(&format!("test{id}.example."), RecordType::A, id);
            host.observe_direct_dns_query(flow, &query.to_vec().unwrap(), now);
        }
        assert_eq!(host.dns_pending.len(), DNS_CAPACITY);
        let mut reply = question("test299.example.", RecordType::A, 299);
        reply.set_message_type(MessageType::Response);
        let name = reply.queries()[0].name().clone();
        reply.add_answer(Record::from_rdata(
            name,
            60,
            RData::A(A([192, 0, 2, 2].into())),
        ));
        let mut wire = reply.to_vec().unwrap();
        wire.push(0);
        host.observe_direct_dns_reply(flow, &wire, now);
        let retry = question("test299.example.", RecordType::A, 299);
        host.observe_direct_dns_query(flow, &retry.to_vec().unwrap(), now + Duration::from_secs(9));
        host.observe_direct_dns_reply(flow, &wire[..wire.len() - 1], now + Duration::from_secs(10));
        assert!(host.dns_addresses("test299.example").is_empty());
    }

    #[test]
    fn dns_older_query_cannot_overwrite_newer_answer_across_paths() {
        let (_, mut host, _) = pair();
        let now = Instant::now();
        let direct = (
            99,
            "192.0.2.20:40001".parse().unwrap(),
            "192.0.2.53:53".parse().unwrap(),
        );
        let proxy = (99, direct.1, "192.0.2.54:53".parse().unwrap());
        let query = question("order.example.", RecordType::A, 7);
        let name = query.queries()[0].name().clone();
        let wire = query.to_vec().unwrap();
        host.observe_dns_query(false, direct, &wire, now);
        host.observe_dns_query(true, proxy, &wire, now);
        for (path, flow, octet) in [(true, proxy, 2), (false, direct, 1)] {
            let mut reply = query.clone();
            reply.set_message_type(MessageType::Response);
            reply.add_answer(Record::from_rdata(
                name.clone(),
                1,
                RData::A(A([192, 0, 2, octet].into())),
            ));
            host.observe_dns_reply(path, flow, &reply.to_vec().unwrap(), now);
        }
        assert_eq!(
            host.dns_addresses("order.example"),
            ["192.0.2.2".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn remote_dns_evicts_oldest_domain_and_expires_pending_query() {
        let (_, mut host, _) = pair();
        host.learn_before_post = true;
        let now = Instant::now();
        let flow = (
            99,
            "192.0.2.20:40001".parse().unwrap(),
            "192.0.2.53:53".parse().unwrap(),
        );
        for index in 0..DNS_CAPACITY {
            learn_dns(&mut host, flow, &format!("host{index}.test."), 1, now);
        }
        assert_eq!(host.dns_addresses.len(), DNS_CAPACITY);
        for _ in 0..DNS_CAPACITY / 8 {
            host.expire_dns(now + Duration::from_secs(1));
        }
        assert_eq!(host.dns_addresses.len(), DNS_CAPACITY);
        learn_dns(
            &mut host,
            flow,
            "new.test.",
            15,
            now + Duration::from_secs(1),
        );
        assert!(
            host.cached_domains(IpAddr::from([192, 0, 2, 2]))
                .matches("new.test")
        );
        assert!(host.dns_addresses("host0.test").is_empty());
        assert_eq!(host.cache_order.len(), DNS_CAPACITY);
        let pending = question("pending.test.", RecordType::A, 1)
            .to_vec()
            .unwrap();
        host.observe_direct_dns_query(flow, &pending, now);
        host.expire_dns(now + DNS_PENDING_WINDOW);
        assert!(host.dns_pending.is_empty());
        assert!(host.pending_families.is_empty());
    }

    fn learn_dns(host: &mut UdpHost, flow: UdpFlow, domain: &str, ttl: u32, now: Instant) {
        let mut message = question(domain, RecordType::A, 42);
        host.observe_direct_dns_query(flow, &message.to_vec().unwrap(), now);
        message.set_message_type(MessageType::Response);
        message.add_answer(Record::from_rdata(
            message.queries()[0].name().clone(),
            ttl,
            RData::A(A([192, 0, 2, 2].into())),
        ));
        host.observe_direct_dns_reply(flow, &message.to_vec().unwrap(), now);
    }

    #[test]
    fn shared_ip_keeps_rule_order_with_zero_ttl() {
        let (_, mut host, _) = pair();
        host.learn_before_post = true;
        let now = Instant::now();
        let flow = (
            99,
            "192.0.2.20:40001".parse().unwrap(),
            "192.0.2.53:53".parse().unwrap(),
        );
        let ip = IpAddr::from([192, 0, 2, 2]);
        learn_dns(&mut host, flow, "one.test.", 15, now);
        learn_dns(&mut host, flow, "two.test.", 15, now);
        for (one, two, expected) in [
            ("proxy", "block", Action::Proxy),
            ("block", "proxy", Action::Block),
        ] {
            let policy =
                UdpPolicy::from_game_snapshot(serde_json::json!({"game":"fixture","rules":[
                    {"protocol":"tcp","domain_suffix":"one.test","action":one},
                    {"protocol":"tcp","domain_suffix":"two.test","action":two}
                ]}))
                .unwrap();
            assert_eq!(
                policy.route_tcp(
                    "cs2.exe",
                    "192.0.2.2:443".parse().unwrap(),
                    &host.cached_domains(ip)
                ),
                expected
            );
        }
        learn_dns(&mut host, flow, "one.test.", 0, now);
        assert!(host.cached_domains(ip).matches("one.test"));
        assert!(host.cached_domains(ip).matches("two.test"));
    }

    #[test]
    fn dns_address_capacity_preserves_existing_domains() {
        let (_, mut host, _) = pair();
        let now = Instant::now();
        let flow = (
            99,
            "192.0.2.20:40001".parse().unwrap(),
            "192.0.2.53:53".parse().unwrap(),
        );
        for (index, octet) in (0..=DNS_CAPACITY).map(|index| (index, 2)).chain([(0, 9)]) {
            let mut message = question(&format!("host{index:03}.test."), RecordType::A, 42);
            host.observe_direct_dns_query(flow, &message.to_vec().unwrap(), now);
            message.set_message_type(MessageType::Response);
            message.add_answer(Record::from_rdata(
                message.queries()[0].name().clone(),
                1,
                RData::A(A([192, 0, 2, octet].into())),
            ));
            host.observe_direct_dns_reply(flow, &message.to_vec().unwrap(), now);
            if index == DNS_CAPACITY {
                assert_eq!(
                    host.dns_addresses("host000.test"),
                    vec![IpAddr::from([192, 0, 2, 2])]
                );
            }
        }
        assert_eq!(host.dns_addresses.len(), DNS_CAPACITY);
        assert_eq!(
            host.dns_addresses("host000.test"),
            vec![IpAddr::from([192, 0, 2, 9])]
        );
        assert!(
            host.dns_addresses(&format!("host{DNS_CAPACITY:03}.test"))
                .is_empty()
        );
        host.close_flow(flow);
        assert_eq!(
            host.dns_addresses("host000.test"),
            vec![IpAddr::from([192, 0, 2, 9])]
        );
    }

    #[test]
    fn issuance_checks_binding_and_length() {
        assert_eq!(
            receive_issued_session(&mut &record()[..75], BINDING).err(),
            Some("issuance-read")
        );
        assert_eq!(
            receive_issued_session(&mut &record()[..], [0; 12]).err(),
            Some("issuance-binding")
        );
    }

    #[test]
    fn direct_posts_original_once_and_dns_uses_the_wire_question() {
        let (admission, mut host, peer) = pair();
        let conn = connection();
        let mut args = callback(&conn, b"abc");
        args.process = "other.exe";
        let mut count = 0;
        assert_eq!(
            admission.on_send(&args, |id, remote, bytes, options| {
                assert_eq!(
                    (id, remote, bytes, options),
                    (99, &GAME, &b"abc"[..], &OPTIONS[..])
                );
                count += 1;
                Ok(())
            }),
            Ok(false)
        );
        assert_eq!(count, 1);
        assert_eq!(host.send_next(|_| panic!("直连不能入队")), Ok(false));
        let mut remote = GAME;
        remote[2..4].copy_from_slice(&53_u16.to_be_bytes());
        let question = b"\xc5\x02\x01\0\0\x01\0\0\0\0\0\0\x01a\x0bsteamserver\x03net\0\0\x01\0\x01";
        let mut args = callback(&conn, question);
        args.process = "svchost.exe";
        args.remote = &remote;
        assert_eq!(
            admission.on_send(&args, |_, _, _, _| panic!("代理不回发原包")),
            Ok(true)
        );
        assert_eq!(host.send_next(|_| true), Ok(true));
        let mut reply = Message::from_vec(question).unwrap();
        reply.set_message_type(MessageType::Response);
        reply.add_answer(Record::from_rdata(
            reply.queries()[0].name().clone(),
            60,
            RData::A(A([192, 0, 2, 10].into())),
        ));
        let packet = build_udp_packet(
            socket_addr(&remote).unwrap(),
            "10.250.0.2:40001".parse().unwrap(),
            &reply.to_vec().unwrap(),
        )
        .unwrap();
        let plain = [legacy_ipv4_header(0x1234_0065).as_slice(), &packet].concat();
        peer.send(&seal_vpn_udp(&[2; 32], 0x0102_0304, 0, &plain).unwrap())
            .unwrap();
        assert_eq!(receive(&mut host, |_, _, _, _| {}), Ok(true));
        assert_eq!(
            host.dns_addresses("A.SteamServer.NET."),
            vec![IpAddr::from([192, 0, 2, 10])]
        );
    }

    #[test]
    fn bounded_queue_closes_and_drains_through_network_failure() {
        let (admission, mut host, _peer) = pair();
        let conn = connection();
        let args = callback(&conn, b"ping");
        for _ in 0..QUEUE_CAPACITY {
            assert_eq!(
                admission.on_send(&args, |_, _, _, _| panic!("代理不回发原包")),
                Ok(true)
            );
        }
        assert_eq!(
            admission.on_send(&args, |_, _, _, _| panic!("队列满不能旁路")),
            Err("udp-queue-full")
        );
        std::thread::scope(|scope| {
            let (ready, wait) = channel();
            let closer = &admission;
            scope.spawn(move || {
                closer.stop().unwrap();
                ready.send(()).unwrap();
            });
            wait.recv_timeout(Duration::from_secs(1)).unwrap();
            assert_eq!(
                admission.on_send(&args, |_, _, _, _| panic!("关闭不能旁路")),
                Err("udp-closed")
            );
        });
        assert_eq!(
            host.send_next_with(|_| true, |_, _| Err(io::Error::from(ErrorKind::WouldBlock))),
            Err("tunnel-send")
        );
        let flow = (
            args.endpoint,
            socket_addr(&LOCAL).unwrap(),
            socket_addr(&GAME).unwrap(),
        );
        let port = host.session.flows[&flow];
        assert_eq!(host.session.ports.get(&port), Some(&Some(flow)));
        assert!(host.posts.contains_key(&flow));
        let mut count = 1;
        while host.send_next(|_| true).unwrap() {
            count += 1;
        }
        assert_eq!(count, QUEUE_CAPACITY);
        assert_eq!(host.session.flows[&flow], port);
    }

    #[test]
    fn tcp_syn_retries_original_port_after_would_block() {
        let (admission, mut host, _peer) = pair();
        let local = socket_addr(&LOCAL).unwrap();
        let remote = socket_addr(&GAME).unwrap();
        let flow = (99, local, remote);
        let mut syn = [0; 40];
        syn[0] = 0x45;
        syn[3] = 40;
        syn[9] = 6;
        syn[12..16].copy_from_slice(&local.ip().octets());
        syn[16..20].copy_from_slice(&remote.ip().octets());
        syn[20..22].copy_from_slice(&local.port().to_be_bytes());
        syn[22..24].copy_from_slice(&remote.port().to_be_bytes());
        syn[32] = 0x50;
        syn[33] = 2;
        for sequence in 0_u64..2 {
            let connections = BTreeMap::from([((local, remote), flow.0)]);
            assert_eq!(admission.on_ip_send(&syn, &connections), Ok(()));
            let sent = host.send_next_with(
                |_| true,
                |_, frame| {
                    assert_eq!(frame[4..12], sequence.to_be_bytes());
                    let plain = crate::open_vpn_udp(&[1; 32], 0x0102_0304, frame).unwrap();
                    assert_eq!(plain[28..30], local.port().to_be_bytes());
                    if sequence == 0 {
                        return Err(io::Error::from(ErrorKind::WouldBlock));
                    }
                    Ok(frame.len())
                },
            );
            if sequence == 0 {
                assert_eq!(sent, Err("tunnel-send"));
                assert!(host.session.tcp_ports.is_empty());
            } else {
                assert_eq!(sent, Ok(true));
                assert_eq!(host.session.tcp_flows.get(&flow), Some(&local.port()));
            }
        }
    }

    #[test]
    fn stop_waits_for_inflight_direct_post() {
        let (admission, mut host, _peer) = pair();
        let conn = connection();
        let mut args = callback(&conn, b"direct");
        args.process = "other.exe";
        let timeout = Duration::from_secs(2);
        std::thread::scope(|scope| {
            let (entered, posting) = channel();
            let (release, resume) = channel();
            let (closing, started) = channel();
            let (closed, finished) = channel();
            let admission = &admission;
            let inflight = &args;
            let callback = scope.spawn(move || {
                admission.on_send(inflight, |_, _, _, _| {
                    entered.send(()).unwrap();
                    resume.recv_timeout(timeout).unwrap();
                    Err("fake-post-send")
                })
            });
            posting.recv_timeout(timeout).unwrap();
            scope.spawn(move || {
                closing.send(()).unwrap();
                closed.send(admission.stop()).unwrap();
            });
            started.recv_timeout(timeout).unwrap();
            assert_eq!(finished.try_recv(), Err(TryRecvError::Empty));
            assert_eq!(
                admission.on_send(&args, |_, _, _, _| panic!("争用时不能回发")),
                Err("udp-admission-busy")
            );
            release.send(()).unwrap();
            assert_eq!(callback.join().unwrap(), Err("fake-post-send"));
            assert_eq!(finished.recv_timeout(timeout).unwrap(), Ok(()));
            assert_eq!(
                admission.on_send(&args, |_, _, _, _| panic!("关闭后不能回发")),
                Err("udp-closed")
            );
        });
        assert_eq!(host.send_next(|_| panic!("直连不能入队")), Ok(false));
    }

    fn echo_frame(port: u16, sequence: u64) -> Vec<u8> {
        let source = socket_addr(&GAME).unwrap();
        let destination = SocketAddrV4::new([10, 250, 0, 2].into(), port);
        let packet = build_udp_packet(source, destination, b"pong").unwrap();
        let plain = [legacy_ipv4_header(0x1234_0065).as_slice(), &packet].concat();
        seal_vpn_udp(&[2; 32], 0x0102_0304, sequence, &plain).unwrap()
    }

    fn receive(
        host: &mut UdpHost,
        mut post: impl FnMut(UdpFlow, &[u8; 16], &[u8], &[u8]),
    ) -> Result<bool, &'static str> {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match host.receive_next(|flow, remote, payload, options| {
                post(flow, remote, payload, options);
                Ok(())
            }) {
                Ok(false) if Instant::now() < deadline => std::thread::yield_now(),
                result => return result,
            }
        }
    }

    #[test]
    fn svx1_loopback_authenticates_before_posting_to_original_endpoint() {
        let (_, host, peer) = pair();
        let (admission, mut host) = udp_policy_host(
            Arc::try_unwrap(host.socket).unwrap(),
            host.session.with_svx1(None).unwrap(),
            test_policy("international", true),
        )
        .unwrap();
        let conn = connection();
        let mut args = callback(&conn, b"ping");
        args.process = "game.exe";
        let mut bypass = |_, _: &[u8; 16], _: &[u8], _: &[u8]| panic!("代理不回发原包");
        admission.submit(&args, &mut bypass).unwrap();
        assert_eq!(
            host.poll(|_| true, &mut bypass, &mut |_, _, _, _| Ok(()))[0],
            Ok(true)
        );
        let mut frame = [0; 1473];
        let size = peer.recv(&mut frame).unwrap();
        let plain = crate::open_svx1(&[1; 32], 0x0102_0304, &frame[..size]).unwrap();
        assert_eq!(&plain[36..], b"ping");
        let remote = socket_addr(&GAME).unwrap();
        let packet =
            build_udp_packet(remote, "10.250.0.2:40001".parse().unwrap(), b"pong").unwrap();
        let plain = [legacy_ipv4_header(0x1234_0065).as_slice(), &packet].concat();
        let reply = crate::seal_svx1(&[2; 32], 0x0102_0304, &[4; 24], &plain).unwrap();
        let mut corrupted = reply.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        peer.send(&corrupted).unwrap();
        assert_eq!(
            receive(&mut host.core(), |_, _, _, _| panic!("认证失败不可回灌")),
            Err("authentication-failed")
        );
        peer.send(&reply).unwrap();
        assert_eq!(
            receive(&mut host.core(), |flow, source, payload, options| {
                assert_eq!(flow, (args.endpoint, socket_addr(&LOCAL).unwrap(), remote));
                assert_eq!(
                    (source, payload, options),
                    (&GAME, &b"pong"[..], &OPTIONS[..])
                );
            }),
            Ok(true)
        );
    }

    #[test]
    fn encrypted_reply_posts_only_to_original_live_endpoint() {
        let (admission, mut host, peer) = pair();
        let mut conn = connection();
        let mut bytes = *b"ping";
        let mut options = OPTIONS;
        let mut args = callback(&conn, &bytes);
        args.options = &options;
        assert_eq!(
            admission.on_send(&args, |_, _, _, _| panic!("代理不回发原包")),
            Ok(true)
        );
        bytes.fill(0);
        conn.fill(0);
        options.fill(0);
        assert_eq!(host.send_next(|_| true), Ok(true));
        let mut frame = [0; 1473];
        let size = peer.recv(&mut frame).unwrap();
        let plain = crate::open_vpn_udp(&[1; 32], 0x0102_0304, &frame[..size]).unwrap();
        assert_eq!(&plain[36..], b"ping");
        let reply = echo_frame(40001, 0);
        peer.send(&reply).unwrap();
        let expected = (
            99,
            socket_addr(&LOCAL).unwrap(),
            socket_addr(&GAME).unwrap(),
        );
        let mut calls = 0;
        assert_eq!(
            receive(&mut host, |flow, remote, payload, options| {
                calls += 1;
                assert_eq!(
                    (flow, remote, payload, options),
                    (expected, &GAME, &b"pong"[..], &OPTIONS[..])
                );
            }),
            Ok(true)
        );
        assert_eq!(calls, 1);
        peer.send(&reply).unwrap();
        assert_eq!(
            receive(&mut host, |_, _, _, _| panic!("重放不能回灌")),
            Err("sequence-replayed")
        );
        // 后端在实际投递点检查 endpoint，关闭与回灌竞争时返回拒绝。
        let rejected = echo_frame(40001, 1);
        peer.send(&rejected).unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match host.receive_next(|flow, _, _, _| {
                assert_eq!(flow, expected);
                Err("fake-endpoint-closed")
            }) {
                Ok(false) if Instant::now() < deadline => std::thread::yield_now(),
                result => {
                    assert_eq!(result, Err("fake-endpoint-closed"));
                    break;
                }
            }
        }
        host.close_flow(expected);
        peer.send(&echo_frame(40001, 2)).unwrap();
        assert_eq!(
            receive(&mut host, |_, _, _, _| panic!("旧端点不能回灌")),
            Err("unknown-udp-flow")
        );
    }
}
