//! VPN 客户端的共享纯逻辑。

#![forbid(unsafe_code)]

pub mod operations;
mod tcp_packet;
pub mod udp_host;
pub mod udp_policy;
pub mod vpn_v02;

use chacha20poly1305::aead::rand_core::{OsRng, RngCore};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// 加密会话独占一次签发的密钥、计数器、接收窗口和 TCP/UDP 流映射。
pub struct EncryptedUdpSession {
    record: Zeroizing<[u8; 76]>,
    index: u32,
    session: u32,
    virtual_ip: [u8; 4],
    next_send: u64,
    highest: u64,
    received: u64,
    svx1_mtu: Option<usize>,
    stable_end: Option<u64>,
    vpn_v02: Option<vpn_v02::ClientControl>,
    ports: std::collections::BTreeMap<u16, Option<UdpFlow>>,
    flows: std::collections::BTreeMap<UdpFlow, u16>,
    tcp_ports: std::collections::BTreeMap<u16, Option<UdpFlow>>,
    tcp_flows: std::collections::BTreeMap<UdpFlow, u16>,
}

impl EncryptedUdpSession {
    /// 接管经认证、只交付一次的新记录。签发方负责跨会话密钥唯一性。
    ///
    /// # Errors
    /// 记录中的虚拟地址或方向密钥无效。
    pub fn from_fresh_record(record: Zeroizing<[u8; 76]>) -> Result<Self, &'static str> {
        if record[12..44] == record[44..76]
            || record[12..44] == [0; 32]
            || record[44..76] == [0; 32]
            || record[8..12] == [0; 4]
        {
            return Err("invalid-binding");
        }
        let session = u32::from_be_bytes([record[4], record[5], record[6], record[7]]);
        let virtual_ip = [record[8], record[9], record[10], record[11]];
        Ok(Self::new(record, session, virtual_ip, None))
    }

    #[must_use]
    pub fn from_vpn_v02(_sid: u64, vip: [u8; 4], control: vpn_v02::ClientControl) -> Self {
        Self::new(Zeroizing::new([0; 76]), 0, vip, Some(control))
    }

    /// 放弃尚未转交数据面的已认证会话。节点仍按协议超时回收。
    pub fn abort_v02_startup(&mut self, socket: &std::net::UdpSocket) {
        use std::io::Write as _;

        let Some(control) = self.vpn_v02.take() else {
            return;
        };
        if !control.admitted()
            || !socket
                .peer_addr()
                .is_ok_and(|peer| peer == control.peer.into())
        {
            return;
        }
        let result = send_logout_burst(&control, socket);
        // 诊断输出失败时仍保留调用方的原始启动错误。
        drop(writeln!(
            std::io::stderr(),
            "vpn_v02_startup_logout={result}"
        ));
    }

    #[must_use]
    pub fn logout_v02(&self, socket: &std::net::UdpSocket) -> &'static str {
        match &self.vpn_v02 {
            Some(control) => send_logout_burst(control, socket),
            None => "not_v02",
        }
    }

    fn new(
        record: Zeroizing<[u8; 76]>,
        session: u32,
        virtual_ip: [u8; 4],
        vpn_v02: Option<vpn_v02::ClientControl>,
    ) -> Self {
        Self {
            index: u32::from_be_bytes([record[0], record[1], record[2], record[3]]),
            session,
            virtual_ip,
            record,
            next_send: 0,
            highest: 0,
            received: 0,
            svx1_mtu: None,
            stable_end: None,
            vpn_v02,
            ports: std::collections::BTreeMap::new(),
            flows: std::collections::BTreeMap::new(),
            tcp_ports: std::collections::BTreeMap::new(),
            tcp_flows: std::collections::BTreeMap::new(),
        }
    }

    /// 选择显式 SVX1 封装。仅在新会话交给数据面前调用。
    ///
    /// # Errors
    /// 内层 MTU 超出 IPv4 最小值与 SVX1 上限。
    pub fn with_svx1(mut self, inner_mtu: Option<usize>) -> Result<Self, &'static str> {
        let limit = inner_mtu.unwrap_or(SVX1_MAX_INNER_IPV4);
        if !(68..=SVX1_MAX_INNER_IPV4).contains(&limit) {
            return Err("invalid-svx1-inner-mtu");
        }
        self.svx1_mtu = Some(limit);
        Ok(self)
    }

    /// 启动时先持久预留上行序号段。预留方按上行密钥标识维护唯一状态。
    ///
    /// # Errors
    /// 序号预留失败或区间不合法。
    pub fn with_stable_chacha(
        mut self,
        reserve: impl FnOnce([u8; 32]) -> Result<std::ops::Range<u64>, String>,
    ) -> Result<Self, String> {
        if self.next_send != 0 || self.stable_end.is_some() || self.svx1_mtu.is_some() {
            return Err("stable-session-already-in-use".into());
        }
        let fingerprint = Sha256::digest(&self.record[12..44]).into();
        let range = reserve(fingerprint)?;
        if range.is_empty() {
            return Err("stable-invalid-sequence-range".into());
        }
        self.next_send = range.start;
        self.stable_end = Some(range.end);
        Ok(self)
    }

    fn seal(&mut self, packet: &[u8]) -> Result<Vec<u8>, &'static str> {
        if let Some(control) = &mut self.vpn_v02 {
            control.note_uplink(std::time::Instant::now());
            return control.encode_data(&packet[8..]);
        }
        let key = <&[u8; 32]>::try_from(&self.record[12..44]).map_err(|_| "invalid-key")?;
        if let Some(mtu) = self.svx1_mtu {
            if packet.len() > mtu + 8 {
                return Err("inner-mtu-exceeded");
            }
            let mut nonce = [0; 24];
            OsRng
                .try_fill_bytes(&mut nonce)
                .map_err(|_| "svx1-nonce-rng")?;
            return seal_svx1(key, self.index, &nonce, packet);
        }
        let sequence = self.next_send;
        if self.stable_end.is_some_and(|end| sequence >= end) {
            return Err("stable-sequence-exhausted");
        }
        // 即使发送或加密失败，已领取的序号也不再使用。
        self.next_send = sequence.checked_add(1).ok_or("sequence-exhausted")?;
        seal_vpn_udp(key, self.index, sequence, packet)
    }

    fn authenticate(&self, frame: &[u8]) -> Result<(u64, Vec<u8>), &'static str> {
        let key = <&[u8; 32]>::try_from(&self.record[44..76]).map_err(|_| "invalid-key")?;
        if let Some(mtu) = self.svx1_mtu {
            if frame.len() > mtu + 56 {
                return Err("inner-mtu-exceeded");
            }
            return open_svx1(key, self.index, frame).map(|plain| (0, plain));
        }
        let plain = open_vpn_udp(key, self.index, frame)?;
        let sequence = <[u8; 8]>::try_from(&frame[4..12]).map_err(|_| "invalid-sequence")?;
        Ok((u64::from_be_bytes(sequence), plain))
    }

    fn accept_sequence(&mut self, sequence: u64) -> Result<(), &'static str> {
        if self.svx1_mtu.is_some() || self.stable_end.is_some() || self.vpn_v02.is_some() {
            return Ok(());
        }
        if sequence > self.highest {
            let distance = sequence - self.highest;
            // 跨过整个窗口时，所有旧位都过期。
            self.received = if distance >= 64 {
                1
            } else {
                (self.received << distance) | 1
            };
            self.highest = sequence;
            return Ok(());
        }
        let distance = self.highest - sequence;
        if distance >= 64 {
            return Err("sequence-too-old");
        }
        let bit = 1 << distance;
        if self.received & bit != 0 {
            return Err("sequence-replayed");
        }
        self.received |= bit;
        Ok(())
    }
}

fn send_logout_burst(
    control: &vpn_v02::ClientControl,
    socket: &std::net::UdpSocket,
) -> &'static str {
    let Ok(frame) = control.logout_frame() else {
        return "encode_failed";
    };
    let mut result = "sent";
    for attempt in 0..3 {
        match socket.send(&frame) {
            Ok(count) if count == frame.len() => {}
            Ok(_) | Err(_) => result = "send_failed",
        }
        if attempt < 2 {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    result
}

// 完整明文包含 8 字节 VPN 头和一个 IPv4 包。
const VPN_PLAINTEXT_LENGTH: std::ops::RangeInclusive<usize> = 28..=1444;
const SVX1_MAX_INNER_IPV4: usize = 1416;
const SVX1_MAX_PLAIN: usize = SVX1_MAX_INNER_IPV4 + 8;

fn svx1_prefix(index: u32) -> [u8; 8] {
    let mut prefix = *b"SVX1\0\0\0\0";
    prefix[4..].copy_from_slice(&index.to_be_bytes());
    prefix
}

fn seal_svx1(
    key: &[u8; 32],
    index: u32,
    nonce: &[u8; 24],
    plaintext: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if !(28..=SVX1_MAX_PLAIN).contains(&plaintext.len()) {
        return Err("inner-mtu-exceeded");
    }
    let prefix = svx1_prefix(index);
    let ciphertext = XChaCha20Poly1305::new(key.into())
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad: &prefix,
            },
        )
        .map_err(|_| "encrypt-failed")?;
    Ok([prefix.as_slice(), nonce, &ciphertext].concat())
}

fn open_svx1(key: &[u8; 32], index: u32, frame: &[u8]) -> Result<Vec<u8>, &'static str> {
    if !(76..=SVX1_MAX_PLAIN + 48).contains(&frame.len()) {
        return Err("invalid-frame-length");
    }
    if frame[..8] != svx1_prefix(index) {
        return Err("invalid-svx1-prefix");
    }
    let nonce = <&[u8; 24]>::try_from(&frame[8..32]).map_err(|_| "invalid-svx1-nonce")?;
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            nonce.into(),
            Payload {
                msg: &frame[32..],
                aad: &frame[..8],
            },
        )
        .map_err(|_| "authentication-failed")
}

/// 使用指定方向密钥。调用方必须保证每个密钥下的序号唯一。
///
/// # Errors
/// 明文超出长度范围、序号耗尽或加密失败时返回错误。
pub fn seal_vpn_udp(
    key: &[u8; 32],
    index: u32,
    sequence: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if !VPN_PLAINTEXT_LENGTH.contains(&plaintext.len()) || sequence == u64::MAX {
        return Err("invalid-length-or-sequence");
    }
    let mut prefix = [0; 12];
    prefix[..4].copy_from_slice(&index.to_be_bytes());
    prefix[4..].copy_from_slice(&sequence.to_be_bytes());
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&prefix[4..]);
    let cipher = ChaCha20Poly1305::new(key.into());
    let payload = Payload {
        msg: plaintext,
        aad: &prefix,
    };
    match cipher.encrypt((&nonce).into(), payload) {
        Ok(encrypted) => Ok([prefix.as_slice(), encrypted.as_slice()].concat()),
        Err(_error) => Err("encrypt-failed"),
    }
}

/// 认证并解密一帧。会话层负责核对内层包和防重放状态。
///
/// # Errors
/// 帧长度、密钥索引、序号或认证标签不合法时返回错误。
pub fn open_vpn_udp(key: &[u8; 32], index: u32, frame: &[u8]) -> Result<Vec<u8>, &'static str> {
    if !(56..=1472).contains(&frame.len()) {
        return Err("invalid-frame-length");
    }
    let (prefix, encrypted) = frame.split_at(12);
    if prefix[..4] != index.to_be_bytes() || prefix[4..] == u64::MAX.to_be_bytes() {
        return Err("invalid-index-or-sequence");
    }
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&prefix[4..]);
    let cipher = ChaCha20Poly1305::new(key.into());
    let payload = Payload {
        msg: encrypted,
        aad: prefix,
    };
    match cipher.decrypt((&nonce).into(), payload) {
        Ok(plaintext) => Ok(plaintext),
        Err(_error) => Err("authentication-failed"),
    }
}

/// 已启用的 CS2 国际服会话传入可信进程和已校验的 UDP/53 查询名。
#[cfg(test)]
fn fixture_proxy_udp(process: &str, query: Option<&str>, tunnel_socket: bool) -> bool {
    if tunnel_socket {
        return false;
    }
    let basename = process.rsplit(['\\', '/']).next().unwrap_or("");
    if basename.eq_ignore_ascii_case("cs2.exe") {
        return true;
    }
    let Some(query) = query else { return false };
    let query = query.strip_suffix('.').unwrap_or(query);
    // 从右侧取两个标签，要求通配符至少匹配一个子域名标签。
    let mut labels = query.rsplitn(3, '.');
    matches!((labels.next(), labels.next(), labels.next()), (Some(tld), Some(site), Some(_))
        if !query.split('.').any(str::is_empty) && [("com", "steamstatic"), ("net", "steamserver"), ("com", "steampowered"),
            ("com", "steamcommunity")].iter().any(|(a, b)| tld.eq_ignore_ascii_case(a) && site.eq_ignore_ascii_case(b)))
}
/// 生成标准 8 字节头，调用方提供已组合的会话字段。
#[must_use]
pub fn legacy_ipv4_header(session: u32) -> [u8; 8] {
    let mut header = [0x90, 1, 0, 0, 0, 0, 0, 0];
    header[4..].copy_from_slice(&session.to_be_bytes());
    header
}
// 原型只接收无选项、无分片的完整 IPv4 UDP 数据报。
fn ipv4_udp(packet: &[u8]) -> bool {
    packet.len() >= 28
        && packet[0] == 0x45
        && packet[6] & 0xbf == 0
        && packet[7] == 0
        && packet[9] == 17
        && usize::from(u16::from_be_bytes([packet[2], packet[3]])) == packet.len()
        && usize::from(u16::from_be_bytes([packet[24], packet[25]])) == packet.len() - 20
}

const MAX_INNER_IPV4: usize = 1436;
/// 原应用 endpoint 实例、本地地址与远端地址。
pub type UdpFlow = (u64, std::net::SocketAddrV4, std::net::SocketAddrV4);

impl EncryptedUdpSession {
    /// 直连返回空，代理返回可由宿主 UDP socket 发送的密文。
    ///
    /// # Errors
    /// 超出 MTU、端口容量不足或加密失败。
    #[cfg(test)]
    fn send_udp(
        &mut self,
        flow: UdpFlow,
        process: &str,
        query: Option<&str>,
        tunnel_socket: bool,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, &'static str> {
        let query = if flow.2.port() == 53 { query } else { None };
        if !fixture_proxy_udp(process, query, tunnel_socket) {
            return Ok(None);
        }
        self.send_selected_udp(flow, payload).map(Some)
    }

    /// 封装由规则选定的 UDP 流。
    ///
    /// # Errors
    /// 包长、端口分配或加密失败。
    fn send_selected_udp(
        &mut self,
        flow: UdpFlow,
        payload: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        if matches!(self.svx1_mtu, Some(mtu) if payload.len() > mtu - 28) {
            return Err("inner-mtu-exceeded");
        }
        // 隧道里的源地址由会话分配，回包通过虚拟端口找到原应用流。
        let port = self.choose_port(flow)?;
        let source = std::net::SocketAddrV4::new(self.virtual_ip.into(), port);
        let packet = build_udp_packet(source, flow.2, payload)?;
        let plain = [legacy_ipv4_header(self.session).as_slice(), &packet].concat();
        let frame = self.seal(&plain)?;
        // 构包和加密成功后才建立双向映射，实际发送失败由宿主处理。
        self.flows.insert(flow, port);
        self.ports.insert(port, Some(flow));
        Ok(frame)
    }

    fn choose_port(&self, flow: UdpFlow) -> Result<u16, &'static str> {
        Self::choose_protocol_port(&self.flows, &self.ports, flow)
    }

    fn choose_protocol_port(
        flows: &std::collections::BTreeMap<UdpFlow, u16>,
        ports: &std::collections::BTreeMap<u16, Option<UdpFlow>>,
        flow: UdpFlow,
    ) -> Result<u16, &'static str> {
        if let Some(&port) = flows.get(&flow) {
            return Ok(port);
        }
        if ports.len() >= 16_384 {
            return Err("port-capacity");
        }
        let port = flow.1.port();
        if port != 0 && !ports.contains_key(&port) {
            return Ok(port);
        }
        let mut random = [0; 2];
        OsRng.try_fill_bytes(&mut random).map_err(|_| "port-rng")?;
        let start = u16::from_ne_bytes(random);
        for offset in 0..64 {
            let candidate = 0xc000 | (start.wrapping_add(offset) & 0x3fff);
            if !ports.contains_key(&candidate) {
                return Ok(candidate);
            }
        }
        Err("port-unavailable")
    }

    /// 回收应用投递权，同一会话保留该虚拟端口以隔离迟到包。
    pub fn close_udp(&mut self, flow: UdpFlow) {
        if let Some(port) = self.flows.remove(&flow) {
            self.ports.insert(port, None);
        }
    }

    /// 从已连接的隧道 socket 接收一帧，返回原流及 UDP 载荷。
    ///
    /// # Errors
    /// 鉴权、VPN session、目的地址、校验和、端口映射或防重放检查失败。
    pub fn receive_udp(&mut self, frame: &[u8]) -> Result<(UdpFlow, Vec<u8>), &'static str> {
        let (sequence, plain, header) = self.authenticate_ipv4(frame)?;
        self.receive_udp_packet(sequence, &plain[header..])
    }

    fn authenticate_ipv4(&mut self, frame: &[u8]) -> Result<(u64, Vec<u8>, usize), &'static str> {
        if let Some(control) = &mut self.vpn_v02 {
            let (kind, mut plain) = control.decode(frame)?;
            control.note_downlink(std::time::Instant::now());
            let packet = &plain[16..];
            if kind != vpn_v02::DATA {
                control.on_control(kind, packet, std::time::Instant::now())?;
                return Err("vpn-v02-control-consumed");
            }
            if !control.admitted()
                || packet.len() < 20
                || packet[0] >> 4 != 4
                || packet[16..20] != self.virtual_ip
            {
                return Err("invalid-downlink-binding");
            }
            return Ok((0, std::mem::take(&mut *plain), 16));
        }
        let (sequence, plain) = self.authenticate(frame)?;
        let packet = &plain[8..];
        if plain[0] & 0xf0 != 0x90
            || plain[1] != 1
            || plain[4..8] != self.session.to_be_bytes()
            || packet.len() < 20
            || packet[16..20] != self.virtual_ip
        {
            return Err("invalid-downlink-binding");
        }
        Ok((sequence, plain, 8))
    }

    fn receive_udp_packet(
        &mut self,
        sequence: u64,
        packet: &[u8],
    ) -> Result<(UdpFlow, Vec<u8>), &'static str> {
        if !valid_udp_packet(packet) {
            return Err("invalid-downlink-binding");
        }
        // 按内层目的端口还原本地流，再核对回包源地址与上行远端一致。
        let virtual_port = u16::from_be_bytes([packet[22], packet[23]]);
        let Some(Some(flow)) = self.ports.get(&virtual_port).copied() else {
            return Err("unknown-udp-flow");
        };
        if packet[12..16] != flow.2.ip().octets() || packet[20..22] != flow.2.port().to_be_bytes() {
            return Err("invalid-udp-peer");
        }
        self.accept_sequence(sequence)?;
        Ok((flow, packet[28..].to_vec()))
    }
}
const MAX_UDP_PAYLOAD: usize = MAX_INNER_IPV4 - 28;

// IPv4 和 UDP 伪首部均按网络字节序累加，奇数字节补零。
fn internet_checksum(bytes: &[u8], mut sum: u32) -> u16 {
    for word in bytes.chunks(2) {
        sum += u32::from(u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(u16::MAX)
}

// UDP 校验和覆盖源和目的 IPv4、协议、UDP 长度，再覆盖 UDP 首部和载荷。
fn udp_checksum(packet: &[u8]) -> u16 {
    let sum = u32::from(!internet_checksum(&packet[12..20], 0));
    let length = u16::from_be_bytes([packet[24], packet[25]]);
    internet_checksum(&packet[20..], sum + 17 + u32::from(length))
}

// 借用原 UDP 载荷，返回自有的 IPv4 首部、UDP 首部和原样载荷。
// 超出内层包的长度上限时，在分配缓冲区前返回错误。
fn build_udp_packet(
    source: std::net::SocketAddrV4,
    destination: std::net::SocketAddrV4,
    payload: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if payload.len() > MAX_UDP_PAYLOAD {
        return Err("inner-mtu-exceeded");
    }
    let total = u16::try_from(28 + payload.len()).map_err(|_| "inner-mtu-exceeded")?;
    let mut packet = vec![0; usize::from(total)];
    // 固定 20 字节 IPv4 首部，标记禁止分片，协议号 17 表示 UDP。
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&total.to_be_bytes());
    packet[6] = 0x40;
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source.ip().octets());
    packet[16..20].copy_from_slice(&destination.ip().octets());
    // UDP 长度包含 8 字节 UDP 首部，IPv4 总长度还包含 IP 首部。
    packet[20..22].copy_from_slice(&source.port().to_be_bytes());
    packet[22..24].copy_from_slice(&destination.port().to_be_bytes());
    packet[24..26].copy_from_slice(&(total - 20).to_be_bytes());
    packet[28..].copy_from_slice(payload);
    let ip_sum = internet_checksum(&packet[..20], 0);
    packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    // IPv4 UDP 用线上值 0 表示省略校验和，因此计算结果为 0 时写入全 1。
    let udp_sum = match udp_checksum(&packet) {
        0 => u16::MAX,
        sum => sum,
    };
    packet[26..28].copy_from_slice(&udp_sum.to_be_bytes());
    Ok(packet)
}

fn valid_udp_packet(packet: &[u8]) -> bool {
    packet.len() <= MAX_INNER_IPV4
        && ipv4_udp(packet)
        && internet_checksum(&packet[..20], 0) == 0
        // IPv4 允许对端省略 UDP 校验和。
        && (packet[26..28] == [0; 2] || udp_checksum(packet) == 0)
}
/// 按一笔在途请求核对回包，成功时借用原始内层包。
#[must_use]
pub fn legacy_udp_reply<'a>(
    request: &[u8],
    datagram: &'a [u8],
    from: std::net::SocketAddr,
    peer: std::net::SocketAddr,
    session: u32,
) -> Option<&'a [u8]> {
    let reply = datagram.get(8..)?;
    if from != peer
        || datagram[0] & 0xf0 != 0x90
        || datagram[1] != 1
        || datagram[4..8] != session.to_be_bytes()
        || !ipv4_udp(request)
        || !ipv4_udp(reply)
        || request[12..16] != reply[16..20]
        || request[16..20] != reply[12..16]
        || request[20..22] != reply[22..24]
        || request[22..24] != reply[20..22]
    {
        return None;
    }
    if request[22..24] == [0, 53]
        && (request.get(28..40)?[..2] != reply.get(28..40)?[..2]
            || (request[30] & 0x80, reply[30] & 0x80) != (0, 0x80))
    {
        return None;
    }
    Some(reply)
}

#[cfg(test)]
mod tests {
    #[test]
    fn stable_chacha_matches_linux_vectors_in_both_directions() {
        use super::{open_vpn_udp, seal_vpn_udp};

        // Linux stable-chacha-vector.json 中的公开合成测试数据。
        let decode = |hex: &str| {
            hex.as_bytes()
                .chunks_exact(2)
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let vectors = [
            (
                0,
                17,
                "9001000012340065450000201234400040115b9b0afa0002c00002029c416987000c818753565831",
                "0102030400000000000000112347b4e1b1f228aea51fef8ac4975bab4d786f6855cdcc5b0d618bdb15331720ab3ee0ab68bc47bb6ff60b17d9a72781d0f8ed7aacdc171f",
            ),
            (
                32,
                10_737_418_240,
                "9001000012340065450000201234400040115b9bc00002020afa000269879c41000c818753565831",
                "010203040000000280000000058e5ad0d59b58dde4a3b0ed8231b96cff1a4297000a6c8b27d2970a86edb1a47bcf1cf4767472209c36a7527f6f3c3c565fd4d935056295",
            ),
        ];
        for (offset, sequence, plain, wire) in vectors {
            let key = std::array::from_fn(|i| offset + u8::try_from(i).unwrap());
            let plain = decode(plain);
            let wire = decode(wire);
            assert_eq!(
                seal_vpn_udp(&key, 0x0102_0304, sequence, &plain),
                Ok(wire.clone())
            );
            assert_eq!(open_vpn_udp(&key, 0x0102_0304, &wire), Ok(plain));
        }
    }

    #[test]
    fn stable_chacha_uses_legacy_frames_with_a_reserved_sequence_range() {
        use super::{
            EncryptedUdpSession, build_udp_packet, legacy_ipv4_header, open_vpn_udp, seal_vpn_udp,
        };
        use zeroize::Zeroizing;

        let mut record = Zeroizing::new([2; 76]);
        record[..12].copy_from_slice(&[1, 2, 3, 4, 0x12, 0x34, 0, 101, 100, 64, 0, 4]);
        record[12..44].fill(1);
        let mut client = EncryptedUdpSession::from_fresh_record(record)
            .unwrap()
            .with_stable_chacha(|_| Ok(9000..9002))
            .unwrap();
        let flow = (
            1,
            "192.0.2.1:40001".parse().unwrap(),
            "192.0.2.2:27015".parse().unwrap(),
        );
        for sequence in [9000_u64, 9001] {
            let frame = client.send_selected_udp(flow, b"ping").unwrap();
            assert_eq!(&frame[4..12], &sequence.to_be_bytes());
            let plain = open_vpn_udp(&[1; 32], client.index, &frame).unwrap();
            assert_eq!(&plain[20..24], &[100, 64, 0, 4]);
            assert_eq!(&plain[36..], b"ping");
        }
        assert_eq!(
            client.send_selected_udp(flow, b"ping"),
            Err("stable-sequence-exhausted")
        );

        let packet =
            build_udp_packet(flow.2, "100.64.0.4:40001".parse().unwrap(), b"pong").unwrap();
        let plain = [legacy_ipv4_header(client.session).as_slice(), &packet].concat();
        for sequence in [9999, 2, 9999] {
            let frame = seal_vpn_udp(&[2; 32], client.index, sequence, &plain).unwrap();
            assert_eq!(client.receive_udp(&frame), Ok((flow, b"pong".to_vec())));
        }
        let wrong_binding = [legacy_ipv4_header(client.session ^ 1).as_slice(), &packet].concat();
        let frame = seal_vpn_udp(&[2; 32], client.index, 3, &wrong_binding).unwrap();
        assert_eq!(client.receive_udp(&frame), Err("invalid-downlink-binding"));
        let mut frame = seal_vpn_udp(&[2; 32], client.index, 4, &plain).unwrap();
        *frame.last_mut().unwrap() ^= 1;
        assert_eq!(client.receive_udp(&frame), Err("authentication-failed"));
    }

    #[test]
    fn svx1_matches_libsodium_vector() {
        use super::{open_svx1, seal_svx1};

        let key = std::array::from_fn(|i| u8::try_from(i).unwrap());
        let nonce = std::array::from_fn(|i| u8::try_from(i).unwrap());
        let decode = |hex: &str| {
            hex.as_bytes()
                .chunks_exact(2)
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let plain =
            decode("90010000123400654500001c00004000401100000a0000010afa000204d2003500080000");
        let expected = decode(concat!(
            "5356583101020304000102030405060708090a0b0c0d0e0f1011121314151617",
            "0ec30f7f82e68dcb764426d2cb52e8e80b5628a5f7d61dea75e03fb4397ff56c5e0eb6e4a977426f896dac0b3d8d9e5e33ba2122"
        ));
        let index = 0x0102_0304;
        assert_eq!(seal_svx1(&key, index, &nonce, &plain), Ok(expected.clone()));
        assert_eq!(open_svx1(&key, index, &expected), Ok(plain));
        for offset in [0, 7, 8, 31, 32, expected.len() - 1] {
            let mut changed = expected.clone();
            changed[offset] ^= 1;
            assert!(open_svx1(&key, index, &changed).is_err(), "offset {offset}");
        }
    }

    #[test]
    fn svx1_session_checks_binding_mtu_and_accepts_authenticated_duplicates() {
        use super::{
            EncryptedUdpSession, build_udp_packet, legacy_ipv4_header, seal_svx1, seal_vpn_udp,
        };
        use zeroize::Zeroizing;

        let mut record = Zeroizing::new([2; 76]);
        record[..12].copy_from_slice(&[1, 2, 3, 4, 0x12, 0x34, 0, 101, 10, 250, 0, 2]);
        record[12..44].fill(1);
        let fresh = |mtu| {
            EncryptedUdpSession::from_fresh_record(record.clone())
                .unwrap()
                .with_svx1(mtu)
        };
        let mut client = fresh(None).unwrap();
        let flow = (
            1,
            "192.0.2.1:40001".parse().unwrap(),
            "192.0.2.2:27015".parse().unwrap(),
        );
        let payload = [7; 1388];
        let first = client.send_selected_udp(flow, &payload).unwrap();
        let second = client.send_selected_udp(flow, &payload).unwrap();
        assert_eq!(first.len(), 1472);
        assert_ne!(&first[8..32], &second[8..32]);
        assert_eq!(client.next_send, 0);
        assert_eq!(
            client.send_selected_udp(flow, &[0; 1389]),
            Err("inner-mtu-exceeded")
        );
        let make_reply = |session, source, destination, data: &[u8]| {
            [
                legacy_ipv4_header(session).as_slice(),
                &build_udp_packet(source, destination, data).unwrap(),
            ]
            .concat()
        };
        let destination = "10.250.0.2:40001".parse().unwrap();
        let plain = make_reply(client.session, flow.2, destination, &payload);
        for invalid in [
            make_reply(client.session ^ 1, flow.2, destination, &payload),
            make_reply(
                client.session,
                flow.2,
                "10.250.0.3:40001".parse().unwrap(),
                &payload,
            ),
            make_reply(
                client.session,
                "192.0.2.3:27015".parse().unwrap(),
                destination,
                &payload,
            ),
        ] {
            let frame = seal_svx1(&[2; 32], client.index, &[3; 24], &invalid).unwrap();
            assert!(client.receive_udp(&frame).is_err());
        }
        let frame = seal_svx1(&[2; 32], client.index, &[4; 24], &plain).unwrap();
        assert!(client.receive_udp(&plain).is_err());
        assert!(
            client
                .receive_udp(&seal_vpn_udp(&[2; 32], client.index, 0, &plain).unwrap())
                .is_err()
        );
        assert!(
            client
                .receive_udp(&seal_svx1(&[1; 32], client.index, &[5; 24], &plain).unwrap())
                .is_err()
        );
        for _ in 0..2 {
            assert_eq!(client.receive_udp(&frame), Ok((flow, payload.to_vec())));
        }
        assert_eq!(client.received, 0);
        client.close_udp(flow);
        assert_eq!(client.receive_udp(&frame), Err("unknown-udp-flow"));

        let mut smaller = fresh(Some(1400)).unwrap();
        assert_eq!(
            smaller.send_selected_udp(flow, &[0; 1372]).unwrap().len(),
            1456
        );
        assert_eq!(
            smaller.send_selected_udp(flow, &[0; 1373]),
            Err("inner-mtu-exceeded")
        );
        assert_eq!(smaller.receive_udp(&frame), Err("inner-mtu-exceeded"));
        assert!(fresh(Some(1417)).is_err());
    }
    #[test]
    fn encrypted_udp_roundtrip_and_replay() {
        use super::{
            EncryptedUdpSession, build_udp_packet, legacy_ipv4_header, seal_vpn_udp,
            valid_udp_packet,
        };
        use std::net::{SocketAddrV4, UdpSocket};
        use std::time::Duration;
        use zeroize::Zeroizing;

        let mut record = Zeroizing::new([0; 76]);
        record[..12].copy_from_slice(&[1, 2, 3, 4, 0x12, 0x34, 0, 101, 10, 250, 0, 2]);
        record[12..44].fill(1);
        record[44..].fill(2);
        let mut sdk = EncryptedUdpSession::from_fresh_record(record).expect("绑定");
        let local = SocketAddrV4::new([192, 0, 2, 20].into(), 40001);
        let game = SocketAddrV4::new([192, 0, 2, 2].into(), 27015);
        let dns = SocketAddrV4::new([192, 0, 2, 53].into(), 53);
        let dns_local = SocketAddrV4::new(*local.ip(), 40002);
        let flow = (1, local, game);
        let collision = (2, local, game);
        assert!(
            sdk.send_udp(flow, "cs2.exe", None, true, b"ping")
                .unwrap()
                .is_none()
        );
        assert!(
            sdk.send_udp(flow, "mycs2.exe", None, false, b"ping")
                .unwrap()
                .is_none()
        );
        assert!(
            sdk.send_udp(
                (3, dns_local, dns),
                "svchost.exe",
                Some("cs2.test"),
                false,
                b"query"
            )
            .unwrap()
            .is_none()
        );
        assert!(
            sdk.send_udp(
                (3, dns_local, dns),
                "svchost.exe",
                Some("a.steamserver.net"),
                false,
                b"query"
            )
            .unwrap()
            .is_some()
        );
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        for socket in [&client, &server] {
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
        }
        client.connect(server.local_addr().unwrap()).unwrap();
        server.connect(client.local_addr().unwrap()).unwrap();

        let mut ports = Vec::new();
        for (sequence, original) in (1_u64..).zip([flow, collision, collision]) {
            let frame = sdk
                .send_udp(original, "CS2.EXE", None, false, b"ping!")
                .unwrap()
                .unwrap();
            assert_eq!(frame[4..12], sequence.to_be_bytes());
            assert_eq!(client.send(&frame).unwrap(), frame.len());
            let mut buffer = [0; 1473];
            let count = server.recv(&mut buffer).unwrap();
            let plain = super::open_vpn_udp(&[1; 32], sdk.index, &buffer[..count]).unwrap();
            assert!(valid_udp_packet(&plain[8..]));
            assert_eq!(plain[20..24], [10, 250, 0, 2]);
            let port = u16::from_be_bytes([plain[28], plain[29]]);
            ports.push(port);
            let packet = build_udp_packet(
                game,
                SocketAddrV4::new(sdk.virtual_ip.into(), port),
                b"ping!",
            )
            .unwrap();
            let plain = [legacy_ipv4_header(sdk.session).as_slice(), &packet].concat();
            let reply = seal_vpn_udp(&[2; 32], sdk.index, sequence, &plain).unwrap();
            server.send(&reply).unwrap();
            let count = client.recv(&mut buffer).unwrap();
            assert_eq!(
                sdk.receive_udp(&buffer[..count]).unwrap(),
                (original, b"ping!".to_vec())
            );
            assert_eq!(sdk.receive_udp(&reply), Err("sequence-replayed"));
            assert!(sdk.receive_udp(&plain).is_err());
        }
        assert_eq!(ports[0], 40001);
        assert!(ports[1] >= 49152);
        assert_eq!(ports[1], ports[2]);
        check_replay_and_close(sdk, flow, collision);
    }

    // 复用同一个会话，核对已经接收数据后的窗口和关闭行为。
    fn check_replay_and_close(
        mut sdk: super::EncryptedUdpSession,
        flow: super::UdpFlow,
        collision: super::UdpFlow,
    ) {
        use super::{build_udp_packet, legacy_ipv4_header, seal_vpn_udp};
        use std::net::SocketAddrV4;
        let game = flow.2;
        let packet = build_udp_packet(
            game,
            SocketAddrV4::new(sdk.virtual_ip.into(), 40001),
            b"reply",
        )
        .unwrap();
        let plain = [legacy_ipv4_header(sdk.session).as_slice(), &packet].concat();
        let mut wrong = plain.clone();
        wrong[7] ^= 1;
        let wrong_frame = seal_vpn_udp(&[2; 32], sdk.index, 999, &wrong).unwrap();
        assert_eq!(
            sdk.receive_udp(&wrong_frame),
            Err("invalid-downlink-binding")
        );
        for (sequence, accepted) in [(68, true), (5, true), (4, false), (5, false)] {
            let frame = seal_vpn_udp(&[2; 32], sdk.index, sequence, &plain).unwrap();
            assert_eq!(sdk.receive_udp(&frame).is_ok(), accepted);
        }
        sdk.close_udp(flow);
        let late = seal_vpn_udp(&[2; 32], sdk.index, 69, &plain).unwrap();
        assert_eq!(sdk.receive_udp(&late), Err("unknown-udp-flow"));
        sdk.next_send = u64::MAX;
        assert_eq!(
            sdk.send_udp(collision, "cs2.exe", None, false, b"ping"),
            Err("sequence-exhausted")
        );
    }
    #[test]
    fn vpn_udp_aead_vector_and_direction_keys() {
        use super::{open_vpn_udp, seal_vpn_udp};
        use chacha20poly1305::ChaCha20Poly1305;
        use chacha20poly1305::aead::{KeyInit, OsRng};

        let key = std::array::from_fn(|index| u8::try_from(index).expect("32 字节"));
        let index = 0x0102_0304;
        let frame = b"\x01\x02\x03\x04\x00\x00\x00\x00\x00\x00\x00\x00\x88\xb9\x42\x31\xbf\xd2\xa6\xb4\x56\x61\x5c\x41\xaf\x43\x4e\x27\xb8\xa0\x5d\x3f\xeb\x57\x5b\x5e\x2c\xf8\xfe\x10\xb6\x74\x1c\xdb\x72\x04\x08\x6d\xa1\x87\x52\x3a\x9d\x59\xc9\xef\xb4\x42\x2f\xe8\x65\xe9\x6e\x9d\xb6\x7f\x21\x83";
        let vector_plaintext = b"\x90\x01\x00\x00\x12\x34\x00\x65\x45\x00\x00\x20\x00\x00\x00\x00\x40\x11\xae\xca\x0a\xfa\x00\x02\xc0\x00\x02\x02\x9c\x41\x69\x87\x00\x0c\x00\x00\x70\x69\x6e\x67";
        assert_eq!(
            seal_vpn_udp(&key, index, 0, vector_plaintext).unwrap(),
            frame
        );
        assert_eq!(open_vpn_udp(&key, index, frame).unwrap(), vector_plaintext);
        assert!(open_vpn_udp(&key, index + 1, frame).is_err());
        assert!(open_vpn_udp(&key, index, &frame[..55]).is_err());

        // 修正参考向量的 IPv4 校验和，作为独立的合法包样本。
        let mut packet = *vector_plaintext;
        packet[18..20].copy_from_slice(&[0xad, 0xcf]);
        let uplink: [u8; 32] = ChaCha20Poly1305::generate_key(&mut OsRng).into();
        let downlink: [u8; 32] = ChaCha20Poly1305::generate_key(&mut OsRng).into();
        for (send_key, wrong_key) in [(&uplink, &downlink), (&downlink, &uplink)] {
            let mut frame = seal_vpn_udp(send_key, index, 0, &packet).unwrap();
            assert_eq!(open_vpn_udp(send_key, index, &frame).unwrap(), packet);
            assert!(open_vpn_udp(wrong_key, index, &frame).is_err());
            frame[11] ^= 1;
            assert!(open_vpn_udp(send_key, index, &frame).is_err());
            frame[11] ^= 1;
            frame[67] ^= 1;
            assert!(open_vpn_udp(send_key, index, &frame).is_err());
        }
        assert!(seal_vpn_udp(&key, index, u64::MAX, &packet).is_err());
        assert!(seal_vpn_udp(&key, index, 0, &[0; 1445]).is_err());
    }

    use super::{fixture_proxy_udp, legacy_ipv4_header, legacy_udp_reply};

    #[test]
    fn mock_udp_callbacks() {
        let session = 0x1234_0065;
        let peer = std::net::SocketAddr::from(([192, 0, 2, 1], 8000));
        let dns = b"\x45\0\0\x36\0\0\0\0\x40\x11\0\0\x0a\xfa\0\x02\xc0\0\x02\x35\x9c\x42\0\x35\0\x22\0\0\xc5\x02\x01\0\0\x01\0\0\0\0\0\0\x03cs2\x04test\0\0\x01\0\x01";
        let game = b"\x45\0\0\x24\0\0\0\0\x40\x11\0\0\x0a\xfa\0\x02\xc0\0\x02\x02\x9c\x41\x69\x87\0\x10\0\0CS2\0\x01\x02\xfe\xff";
        let header = legacy_ipv4_header(session);
        assert_eq!(header, *b"\x90\x01\0\0\x12\x34\0\x65");
        assert!(fixture_proxy_udp(r"C:\Game\CS2.EXE", None, false));
        assert!(!fixture_proxy_udp("cs2.exe", None, true));
        let dns_route = |query| fixture_proxy_udp("svchost.exe", Some(query), false);
        assert!(dns_route("A.STEAMSERVER.NET."));
        assert!(!dns_route("cs2.test") && !dns_route("x.notsteamserver.net"));
        assert!(!fixture_proxy_udp("mycs2.exe", None, false));
        for packet in [&game[..], &dns[..]] {
            let mut wire = [&header, packet].concat();
            wire[20..28].rotate_left(4);
            wire[28..32].rotate_left(2);
            if packet.len() == dns.len() {
                wire[38] |= 0x80;
            }
            assert!(legacy_udp_reply(packet, &wire, peer, peer, session).is_some());
            let other = std::net::SocketAddr::new(peer.ip(), 8001);
            assert!(legacy_udp_reply(packet, &wire, other, peer, session).is_none());
            assert!(legacy_udp_reply(packet, &wire, peer, peer, session + 1).is_none());
            wire[31] ^= 1;
            assert!(legacy_udp_reply(packet, &wire, peer, peer, session).is_none());
        }
    }

    #[test]
    fn workspace_test_harness_is_active() {
        assert_eq!(env!("CARGO_PKG_NAME"), "simple-vpn-foundation");
        assert_eq!(env!("CARGO_PKG_VERSION"), "0.1.0");
    }
}
