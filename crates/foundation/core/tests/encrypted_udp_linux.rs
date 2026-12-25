//! 测试通过 SSH 管道连接已有 Linux 隔离夹具。
use simple_vpn_foundation::udp_host::{
    UdpAdmission, UdpCallback, UdpHost, receive_issued_session, udp_host,
};
use std::io::{Read, Write};
use std::net::{SocketAddrV4, UdpSocket};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn sockaddr(address: SocketAddrV4) -> [u8; 16] {
    let mut bytes = [0; 16];
    bytes[0] = 2;
    bytes[2..4].copy_from_slice(&address.port().to_be_bytes());
    bytes[4..8].copy_from_slice(&address.ip().octets());
    bytes
}

fn relay_frame(
    relay: &UdpSocket,
    input: &mut impl Write,
    output: &mut impl Read,
    send: bool,
    receive: bool,
) {
    let mut datagram = [0; 1473];
    let size = if send {
        relay.recv(&mut datagram).unwrap()
    } else {
        0
    };
    let mut command = u16::try_from(size).unwrap();
    if !receive {
        command |= 0x8000;
    }
    input.write_all(&command.to_be_bytes()).unwrap();
    input.write_all(&datagram[..size]).unwrap();
    if !receive {
        return;
    }
    let mut length = [0; 2];
    output.read_exact(&mut length).unwrap();
    let size = usize::from(u16::from_be_bytes(length));
    assert!(size <= 1472);
    output.read_exact(&mut datagram[..size]).unwrap();
    relay.send(&datagram[..size]).unwrap();
}

#[test]
#[ignore = "需要获授权的 Linux 隔离夹具"]
fn windows_sdk_to_linux_tun() {
    let command = std::env::var("SVPN_LINUX_BRIDGE_COMMAND").expect("隔离桥命令");
    let mut bridge = Command::new("ssh")
        .args([
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ConnectTimeout=5",
            "root@192.168.56.103",
        ])
        .arg(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("SSH");
    let mut input = bridge.stdin.take().expect("SSH 写端");
    let mut output = bridge.stdout.take().expect("SSH 读端");
    let binding = [1, 2, 3, 4, 0x12, 0x34, 0, 101, 10, 250, 0, 2];
    let session = receive_issued_session(&mut output, binding).expect("接管一次性签发记录");

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
    for socket in [&client, &relay] {
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
    }
    client.connect(relay.local_addr().unwrap()).unwrap();
    relay.connect(client.local_addr().unwrap()).unwrap();
    let (admission, mut host) = udp_host(client, session).unwrap();
    let game = SocketAddrV4::new([192, 0, 2, 2].into(), 27015);
    let dns = SocketAddrV4::new([192, 0, 2, 53].into(), 53);
    let local = SocketAddrV4::new([192, 0, 2, 20].into(), 40001);
    let dns_local = SocketAddrV4::new(*local.ip(), 40002);
    let game_payload = b"CS2\0\x01\x02\xfe\xff";
    let dns_payload = b"\xc5\x02\x01\0\0\x01\0\0\0\0\0\0\x03cs2\x04test\0\0\x01\0\x01";
    let mut exchange = |send, receive| relay_frame(&relay, &mut input, &mut output, send, receive);
    for (flow, payload) in [
        ((1, local, game), &game_payload[..]),
        ((2, local, game), &game_payload[..]),
        ((3, dns_local, dns), &dns_payload[..]),
    ] {
        let mut connection = [0; 34];
        connection[4] = 2;
        connection[6..22].copy_from_slice(&sockaddr(flow.1));
        let remote = sockaddr(flow.2);
        let args = UdpCallback {
            endpoint: flow.0,
            process: "cs2.exe",
            tunnel_socket: false,
            connection: &connection,
            remote: &remote,
            payload,
            length: i32::try_from(payload.len()).unwrap(),
            options: &[0; 8],
        };
        let admitted = admission.on_selected_send(&args, |_, _, tunnel| !tunnel, unexpected_post);
        assert_eq!(admitted, Ok(true));
        assert_eq!(host.send_next(|candidate| candidate == flow), Ok(true));
        exchange(true, true);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let posted = host
                .receive_next(|mapped, address, response, options| {
                    assert_eq!((mapped, address, options), (flow, &remote, &[0; 8][..]));
                    if flow.2 == dns {
                        assert_eq!(&response[..2], b"\xc5\x02");
                        assert_eq!(&response[response.len() - 4..], &[192, 0, 2, 2]);
                    } else {
                        assert_eq!(response, payload);
                    }
                    Ok(())
                })
                .unwrap();
            if posted {
                break;
            }
            assert!(Instant::now() < deadline, "回灌超时");
            std::thread::yield_now();
        }
        if flow.2 == dns {
            let cached = host.dns_addresses("CS2.TEST.");
            assert_eq!(cached, vec![std::net::IpAddr::from([192, 0, 2, 2])]);
            println!("isolated_dns_cache domain=cs2.test address={}", cached[0]);
        }
    }
    exchange_tcp(
        &admission,
        &mut host,
        local,
        SocketAddrV4::new(*game.ip(), 27016),
        &mut exchange,
    );
    admission.stop().unwrap();
    assert_eq!(host.send_next(|_| panic!("关闭后队列已排空")), Ok(false));
    drop(input);
    assert!(bridge.wait().unwrap().success());
}

fn unexpected_post(_: u64, _: &[u8; 16], _: &[u8], _: &[u8]) -> Result<(), &'static str> {
    panic!("代理不回发原包")
}

fn exchange_tcp(
    admission: &UdpAdmission,
    host: &mut UdpHost,
    local: SocketAddrV4,
    tcp_remote: SocketAddrV4,
    exchange: &mut impl FnMut(bool, bool),
) {
    let flow = (4, local, tcp_remote);
    send_tcp(admission, host, flow, (100, 0, 2), b"");
    exchange(true, false);
    let (server_seq, ack, _) = read_tcp(host, flow, exchange, 0x12, false);
    assert_eq!(ack, 101);
    let server_next = server_seq.wrapping_add(1);
    let payload = b"tcp-echo";
    send_tcp(admission, host, flow, (101, server_next, 0x18), payload);
    exchange(true, false);
    let (seq, ack, echo) = read_tcp(host, flow, exchange, 0x10, true);
    assert_eq!(
        (seq, ack, echo.as_slice()),
        (server_next, 109, &payload[..])
    );
    send_tcp(
        admission,
        host,
        flow,
        (109, server_next.wrapping_add(8), 0x11),
        b"",
    );
    exchange(true, false);
    let (seq, ack, fin_payload) = read_tcp(host, flow, exchange, 0x11, false);
    assert_eq!((seq, ack), (server_next.wrapping_add(8), 110));
    assert!(fin_payload.is_empty());
    send_tcp(admission, host, flow, (110, seq.wrapping_add(1), 0x10), b"");
    exchange(true, false);
    host.close_tcp_flow(flow);
    println!("TCP SYN/SYN-ACK, ACK+payload echo, FIN/FIN-ACK and final ACK passed");
}

fn send_tcp(
    admission: &UdpAdmission,
    host: &mut UdpHost,
    flow: simple_vpn_foundation::UdpFlow,
    (seq, ack, flags): (u32, u32, u8),
    payload: &[u8],
) {
    let mut packet = vec![0; 40 + payload.len()];
    let length = u16::try_from(packet.len()).unwrap();
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&length.to_be_bytes());
    packet[6] = 0x40;
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&flow.1.ip().octets());
    packet[16..20].copy_from_slice(&flow.2.ip().octets());
    packet[20..22].copy_from_slice(&flow.1.port().to_be_bytes());
    packet[22..24].copy_from_slice(&flow.2.port().to_be_bytes());
    packet[24..28].copy_from_slice(&seq.to_be_bytes());
    packet[28..32].copy_from_slice(&ack.to_be_bytes());
    packet[32] = 0x50;
    packet[33] = flags;
    packet[34..36].copy_from_slice(&4096_u16.to_be_bytes());
    packet[40..].copy_from_slice(payload);
    let connections = std::collections::BTreeMap::from([((flow.1, flow.2), flow.0)]);
    assert_eq!(admission.on_ip_send(&packet, &connections), Ok(()));
    assert_eq!(host.send_next(|candidate| candidate == flow), Ok(true));
}

fn read_tcp(
    host: &mut UdpHost,
    flow: simple_vpn_foundation::UdpFlow,
    exchange: &mut impl FnMut(bool, bool),
    flags: u8,
    require_payload: bool,
) -> (u32, u32, Vec<u8>) {
    // Linux 可能先发送独立 ACK，再发送带数据或 FIN 的报文。
    for _ in 0..4 {
        exchange(false, true);
        if let Some(reply) = read_tcp_packet(host, flow, flags, require_payload) {
            return reply;
        }
    }
    panic!("未收到预期 TCP 报文，flags={flags:#x}");
}

fn read_tcp_packet(
    host: &mut UdpHost,
    flow: simple_vpn_foundation::UdpFlow,
    flags: u8,
    require_payload: bool,
) -> Option<(u32, u32, Vec<u8>)> {
    let mut reply = None;
    let deadline = Instant::now() + Duration::from_secs(2);
    while !host
        .receive_next_with_ip(
            |_, _, _, _| panic!("TCP 应答不能回灌到 UDP"),
            |mapped, packet| {
                assert_eq!(mapped, flow);
                assert_eq!(&packet[12..16], &flow.2.ip().octets());
                assert_eq!(&packet[16..20], &flow.1.ip().octets());
                let tcp = &packet[usize::from(packet[0] & 15) * 4..];
                assert_eq!(&tcp[..2], &flow.2.port().to_be_bytes());
                assert_eq!(&tcp[2..4], &flow.1.port().to_be_bytes());
                assert_eq!(tcp[13] & 4, 0, "Linux 意外重置 TCP");
                let payload = &tcp[usize::from(tcp[12] >> 4) * 4..];
                if tcp[13] & flags == flags && (!require_payload || !payload.is_empty()) {
                    let seq = u32::from_be_bytes(tcp[4..8].try_into().unwrap());
                    let ack = u32::from_be_bytes(tcp[8..12].try_into().unwrap());
                    reply = Some((seq, ack, payload.to_vec()));
                }
                Ok(())
            },
        )
        .unwrap()
    {
        assert!(Instant::now() < deadline, "TCP 回灌超时");
        std::thread::yield_now();
    }
    reply
}
