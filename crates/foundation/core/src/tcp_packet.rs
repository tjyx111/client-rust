//! 完整 IPv4 TCP 包的验证与端口转换。
use crate::{EncryptedUdpSession, MAX_INNER_IPV4, UdpFlow, internet_checksum, legacy_ipv4_header};
use std::net::SocketAddrV4;

type Tuple = (SocketAddrV4, SocketAddrV4);
const TUNNEL_TCP_MSS: [u8; 2] = 1396_u16.to_be_bytes();
const _: () = assert!(1396 + 40 == MAX_INNER_IPV4);

// 仅接受完整、无 IP 选项的 IPv4 包，保留 TCP 选项。
pub(super) fn tcp_tuple(packet: &[u8]) -> Result<Tuple, &'static str> {
    if !(40..=MAX_INNER_IPV4).contains(&packet.len())
        || packet[0] >> 4 != 4
        || packet[9] != 6
        || packet[6] & 0xbf != 0
        || packet[7] != 0
        || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
    {
        return Err("invalid-ipv4-tcp");
    }
    let ip_header = usize::from(packet[0] & 15) * 4;
    if ip_header != 20 {
        return Err("invalid-ipv4-tcp");
    }
    let tcp = &packet[ip_header..];
    let tcp_header = usize::from(tcp[12] >> 4) * 4;
    if !(20..=tcp.len()).contains(&tcp_header) {
        return Err("invalid-tcp-header");
    }
    let source = SocketAddrV4::new(
        [packet[12], packet[13], packet[14], packet[15]].into(),
        u16::from_be_bytes([tcp[0], tcp[1]]),
    );
    let destination = SocketAddrV4::new(
        [packet[16], packet[17], packet[18], packet[19]].into(),
        u16::from_be_bytes([tcp[2], tcp[3]]),
    );
    if source.port() == 0 || destination.port() == 0 {
        return Err("invalid-tcp-port");
    }
    Ok((source, destination))
}

fn tcp_checksum(packet: &[u8], ip_header: usize) -> u16 {
    let addresses = u32::from(!internet_checksum(&packet[12..20], 0));
    let tcp_len = u32::from(u16::from_be_bytes([packet[2], packet[3]])) - 20;
    internet_checksum(&packet[ip_header..], addresses + 6 + tcp_len)
}

// SYN 和 SYN-ACK 都限制对端的发送段大小。无 MSS 时保留 IPv4 的默认 536。
fn clamp_syn_mss(packet: &mut [u8]) -> Result<(), &'static str> {
    let tcp = &mut packet[20..];
    if tcp[13] & 2 == 0 {
        return Ok(());
    }
    let header_len = usize::from(tcp[12] >> 4) * 4;
    let mut options = &mut tcp[20..header_len];
    let mut seen_mss = false;
    while let Some(&kind) = options.first() {
        match kind {
            0 => break,
            1 => options = &mut options[1..],
            _ => {
                let length = options.get(1).copied().map_or(0, usize::from);
                if !(2..=options.len()).contains(&length) {
                    return Err("invalid-tcp-option");
                }
                if kind == 2 {
                    if length != 4 || seen_mss || options[2..4] == [0, 0] {
                        return Err("invalid-tcp-mss");
                    }
                    if options[2..4] > TUNNEL_TCP_MSS[..] {
                        options[2..4].copy_from_slice(&TUNNEL_TCP_MSS);
                    }
                    seen_mss = true;
                }
                options = &mut options[length..];
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum TcpAddressField {
    Source,
    Destination,
}

fn rewrite(packet: &mut [u8], address: SocketAddrV4, field: TcpAddressField) {
    let ip_header = usize::from(packet[0] & 15) * 4;
    let (ip, port) = match field {
        TcpAddressField::Source => (12, 0),
        TcpAddressField::Destination => (16, 2),
    };
    packet[ip..ip + 4].copy_from_slice(&address.ip().octets());
    packet[ip_header + port..ip_header + port + 2].copy_from_slice(&address.port().to_be_bytes());
    packet[10..12].fill(0);
    let ip_sum = internet_checksum(&packet[..ip_header], 0);
    packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    packet[ip_header + 16..ip_header + 18].fill(0);
    let tcp_sum = tcp_checksum(packet, ip_header);
    packet[ip_header + 16..ip_header + 18].copy_from_slice(&tcp_sum.to_be_bytes());
}

impl EncryptedUdpSession {
    pub(super) fn send_selected_tcp(
        &mut self,
        flow: UdpFlow,
        mut packet: Vec<u8>,
    ) -> Result<Vec<u8>, &'static str> {
        if tcp_tuple(&packet)? != (flow.1, flow.2) {
            return Err("tcp-flow-mismatch");
        }
        let ip_header = usize::from(packet[0] & 15) * 4;
        let flags = packet[ip_header + 13];
        // 只让初始 SYN 建表。FIN 允许半关闭，回收由连接所有者通知。
        if !self.tcp_flows.contains_key(&flow) && flags & 0x17 != 0x02 {
            return Err("unknown-tcp-flow");
        }
        clamp_syn_mss(&mut packet)?;
        // 为这条连接复用或分配虚拟源端口，改写时同步更新 IPv4 和 TCP 校验和。
        let port = Self::choose_protocol_port(&self.tcp_flows, &self.tcp_ports, flow)?;
        rewrite(
            &mut packet,
            SocketAddrV4::new(self.virtual_ip.into(), port),
            TcpAddressField::Source,
        );
        // 把 VPN 头和改写后的 IP 包一起加密，成功后再保存双向映射。
        let plain = [legacy_ipv4_header(self.session).as_slice(), &packet].concat();
        let frame = self.seal(&plain)?;
        self.tcp_flows.insert(flow, port);
        self.tcp_ports.insert(port, Some(flow));
        Ok(frame)
    }

    pub(super) fn receive_tcp_packet(
        &mut self,
        sequence: u64,
        mut packet: Vec<u8>,
    ) -> Result<(UdpFlow, Vec<u8>), &'static str> {
        let (remote, local) = tcp_tuple(&packet)?;
        let ip_header = usize::from(packet[0] & 15) * 4;
        if internet_checksum(&packet[..ip_header], 0) != 0 || tcp_checksum(&packet, ip_header) != 0
        {
            return Err("invalid-tcp-checksum");
        }
        let Some(Some(flow)) = self.tcp_ports.get(&local.port()).copied() else {
            return Err("unknown-tcp-flow");
        };
        if remote != flow.2 {
            return Err("invalid-tcp-peer");
        }
        clamp_syn_mss(&mut packet)?;
        self.accept_sequence(sequence)?;
        rewrite(&mut packet, flow.1, TcpAddressField::Destination);
        Ok((flow, packet))
    }

    pub(super) fn close_tcp(&mut self, flow: UdpFlow) {
        if let Some(port) = self.tcp_flows.remove(&flow) {
            self.tcp_ports.insert(port, None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::udp_host::udp_host;
    use crate::{open_vpn_udp, seal_vpn_udp};
    use std::collections::BTreeMap;
    use std::net::UdpSocket;
    use std::time::{Duration, Instant};
    use zeroize::Zeroizing;

    // 固定 IPv4/TCP 头。三字节奇数负载覆盖校验和补零。
    fn packet(source: SocketAddrV4, destination: SocketAddrV4, flags: u8) -> Vec<u8> {
        let mut packet = vec![0; 43];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&43_u16.to_be_bytes());
        packet[6] = 0x40;
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&source.ip().octets());
        packet[20..22].copy_from_slice(&source.port().to_be_bytes());
        packet[32] = 0x50;
        packet[33] = flags;
        packet[40..].copy_from_slice(b"tcp");
        rewrite(&mut packet, destination, TcpAddressField::Destination);
        packet
    }

    fn resize_tcp(packet: &mut Vec<u8>, size: usize, options: &[u8], destination: SocketAddrV4) {
        packet.splice(40..40, options.iter().copied());
        packet.resize(size, 0x5a);
        packet[2..4].copy_from_slice(&u16::try_from(size).unwrap().to_be_bytes());
        packet[32] = u8::try_from((20 + options.len()) / 4).unwrap() << 4;
        rewrite(packet, destination, TcpAddressField::Destination);
    }

    #[test]
    fn mss_rejects_malformed_options_and_preserves_lower_or_absent_mss() {
        let local = "192.0.2.20:40001".parse().unwrap();
        let remote = "192.0.2.2:27015".parse().unwrap();
        for options in [&[][..], &[1, 2, 4, 4, 0, 0, 0, 0]] {
            let mut syn = packet(local, remote, 2);
            resize_tcp(&mut syn, 43 + options.len(), options, remote);
            let before = syn.clone();
            assert_eq!(clamp_syn_mss(&mut syn), Ok(()));
            assert_eq!(syn, before);
        }
        for (options, error) in [
            (&[2, 3, 5, 0][..], "invalid-tcp-mss"),
            (&[3, 5, 0, 0][..], "invalid-tcp-option"),
            (&[2, 4, 5, 0, 2, 4, 5, 0][..], "invalid-tcp-mss"),
        ] {
            let mut syn = packet(local, remote, 2);
            resize_tcp(&mut syn, 43 + options.len(), options, remote);
            assert_eq!(clamp_syn_mss(&mut syn), Err(error));
        }
    }

    fn full_size_roundtrip_packet(source: SocketAddrV4, dest: SocketAddrV4, flags: u8) -> Vec<u8> {
        let mut packet = packet(source, dest, flags);
        if flags & 2 != 0 {
            resize_tcp(&mut packet, 47, &[2, 4, 5, 180], dest);
        } else if flags == 0x18 {
            resize_tcp(&mut packet, MAX_INNER_IPV4, &[], dest);
        }
        packet
    }

    fn assert_forwarded_payload(packet: &[u8], original: &[u8], flags: u8) {
        assert_eq!(packet.len(), original.len());
        if flags & 2 != 0 {
            assert_eq!(&packet[42..44], &TUNNEL_TCP_MSS);
        } else {
            assert_eq!(&packet[40..], &original[40..]);
        }
        assert_eq!(internet_checksum(&packet[..20], 0), 0);
        assert_eq!(tcp_checksum(packet, 20), 0);
    }

    fn assert_admission(
        admission: &crate::udp_host::UdpAdmission,
        host: &mut crate::udp_host::UdpHost,
        connections: &BTreeMap<Tuple, u64>,
        syn: &[u8],
    ) {
        assert_eq!(
            admission.on_ip_send(syn, &BTreeMap::new()),
            Err("unknown-tcp-flow")
        );
        let mut different_destination = syn.to_vec();
        different_destination[23] ^= 1;
        assert_eq!(
            admission.on_ip_send(&different_destination, connections),
            Err("unknown-tcp-flow")
        );
        let mut fragment = syn.to_vec();
        fragment[6] = 0x20;
        assert_eq!(
            admission.on_ip_send(&fragment, connections),
            Err("invalid-ipv4-tcp")
        );
        assert_eq!(
            host.send_next(|_| panic!("拒绝的 TCP 包不能入队")),
            Ok(false)
        );
    }

    fn assert_retired(
        admission: &crate::udp_host::UdpAdmission,
        host: &mut crate::udp_host::UdpHost,
        peer: &UdpSocket,
        flow: UdpFlow,
        virtual_local: SocketAddrV4,
    ) {
        let remote = flow.2;
        host.close_tcp_flow(flow);
        let late = packet(remote, virtual_local, 0x10);
        let plain = [legacy_ipv4_header(0x1234_0065).as_slice(), &late].concat();
        // 迟到包使用独立序号，避免与后续活跃连接的回包重复。
        peer.send(&seal_vpn_udp(&[2; 32], 0x0102_0304, 42, &plain).unwrap())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let result = host.receive_next_with_ip(
                |_, _, _, _| panic!("迟到 TCP 不能回灌 UDP"),
                |_, _| panic!("已关闭实例不能回灌"),
            );
            if result != Ok(false) {
                assert_eq!(result, Err("unknown-tcp-flow"));
                break;
            }
            assert!(Instant::now() < deadline, "迟到包未到达");
            std::thread::yield_now();
        }
        // 模拟关闭之前已被回调读到的索引，验证宿主仍拒绝无映射的旧数据。
        let old_connections = BTreeMap::from([((flow.1, remote), flow.0)]);
        assert_eq!(
            admission.on_ip_send(&packet(flow.1, remote, 0x10), &old_connections),
            Ok(())
        );
        assert_eq!(host.send_next(|_| true), Err("unknown-tcp-flow"));
    }

    #[test]
    fn tcp_ip_host_roundtrip_and_retirement() {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        peer.connect(client.local_addr().unwrap()).unwrap();
        client.connect(peer.local_addr().unwrap()).unwrap();
        let mut record = Zeroizing::new([0; 76]);
        record[..12].copy_from_slice(&[1, 2, 3, 4, 0x12, 0x34, 0, 101, 10, 250, 0, 2]);
        record[12..44].fill(1);
        record[44..].fill(2);
        let (admission, mut host) = udp_host(
            client,
            EncryptedUdpSession::from_fresh_record(record).unwrap(),
        )
        .unwrap();
        let local = "192.0.2.20:40001".parse().unwrap();
        let remote = "192.0.2.2:27015".parse().unwrap();
        let flow = (7, local, remote);
        let other = (8, "192.0.2.21:40001".parse().unwrap(), remote);
        let syn = packet(local, remote, 2);
        let mut connections =
            BTreeMap::from([((local, remote), flow.0), ((other.1, remote), other.0)]);
        assert_admission(&admission, &mut host, &connections, &syn);
        let mut virtual_local = None;
        let packets = [
            (flow, 2),
            (other, 2),
            (flow, 0x18),
            (flow, 0x11),
            (flow, 4),
            (other, 0x18),
        ];
        for (sequence, (owner, flags)) in (0_u64..).zip(packets) {
            let original = full_size_roundtrip_packet(owner.1, remote, flags);
            assert_eq!(admission.on_ip_send(&original, &connections), Ok(()));
            assert_eq!(host.send_next(|current| current == owner), Ok(true));
            let mut buffer = [0; 1473];
            let count = peer.recv(&mut buffer).unwrap();
            let plain = open_vpn_udp(&[1; 32], 0x0102_0304, &buffer[..count]).unwrap();
            assert_eq!(&plain[..8], &legacy_ipv4_header(0x1234_0065));
            let sent = &plain[8..];
            let (translated, destination) = tcp_tuple(sent).unwrap();
            assert_eq!(destination, remote);
            assert_eq!(translated.ip().octets(), [10, 250, 0, 2]);
            assert_eq!(sent[33], flags);
            assert_forwarded_payload(sent, &original, flags);
            if owner == other {
                assert_ne!(translated.port(), local.port());
            } else if let Some(previous) = virtual_local {
                assert_eq!(translated, previous);
            } else {
                assert_eq!(translated.port(), local.port());
                virtual_local = Some(translated);
            }
            let reply = full_size_roundtrip_packet(
                remote,
                translated,
                if flags == 2 { 0x12 } else { flags },
            );
            let plain = [legacy_ipv4_header(0x1234_0065).as_slice(), &reply].concat();
            let frame = seal_vpn_udp(&[2; 32], 0x0102_0304, sequence, &plain).unwrap();
            peer.send(&frame).unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let posted = host.receive_next_with_ip(
                    |_, _, _, _| panic!("TCP 不能回灌到 UDP"),
                    |original, packet| {
                        assert_eq!(original, owner);
                        assert_eq!(tcp_tuple(packet), Ok((remote, owner.1)));
                        assert_forwarded_payload(packet, &reply, flags);
                        Ok(())
                    },
                );
                if posted != Ok(false) {
                    assert_eq!(posted, Ok(true));
                    break;
                }
                assert!(Instant::now() < deadline, "回灌超时");
                std::thread::yield_now();
            }
            if flags == 4 {
                // 第一条连接的 RST 往返后模拟关闭事件，下一轮验证第二条连接。
                assert_eq!(connections.remove(&(local, remote)), Some(flow.0));
                assert_retired(&admission, &mut host, &peer, flow, virtual_local.unwrap());
                assert_eq!(
                    admission.on_ip_send(&syn, &connections),
                    Err("unknown-tcp-flow")
                );
            }
        }
        admission.stop().unwrap();
        let other_syn = packet(other.1, remote, 2);
        assert_eq!(
            admission.on_ip_send(&other_syn, &connections),
            Err("udp-closed")
        );
        assert_eq!(host.send_next(|_| panic!("队列已排空")), Ok(false));
    }
}
