//! 独立 Windows UDP 目标进程，由 NFAPI 夹具启动。
use std::io::ErrorKind;
use std::io::Write;
use std::net::UdpSocket;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

#[path = "support/tcp_queue_probe.rs"]
mod tcp_queue_probe;

#[cfg(windows)]
#[path = "../tests/support/status_pipe.rs"]
mod status_pipe;

fn run_tcp_queue_probe(args: &[std::ffi::OsString]) -> Result<bool, Box<dyn std::error::Error>> {
    if let [mode] = args {
        if mode == "--tcp-queue-proxy-server" {
            tcp_queue_probe::server(true)?;
            return Ok(true);
        }
        if mode == "--tcp-queue-direct-server" {
            tcp_queue_probe::server(false)?;
            return Ok(true);
        }
    }
    if let [mode, group, count, interval, start] = args
        && mode == "--tcp-queue-client"
    {
        tcp_queue_probe::client(
            group.to_str().ok_or("group")?,
            count.to_str().ok_or("count")?.parse()?,
            interval.to_str().ok_or("interval")?.parse()?,
            start.to_str().ok_or("start")?.parse()?,
        )?;
        return Ok(true);
    }
    Ok(false)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if run_tcp_queue_probe(&args)? {
        return Ok(());
    }
    let mut gui_probe = false;
    #[cfg(windows)]
    let mut args = args;
    #[cfg(not(windows))]
    let gui_probe = std::mem::take(&mut gui_probe);
    #[cfg(windows)]
    if args.is_empty() {
        let executable = std::env::current_exe()?;
        if executable
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("cs2.exe"))
        {
            gui_probe = true;
            args.extend([
                executable.with_file_name("gui-test-go").into_os_string(),
                "24".into(),
                "100".into(),
            ]);
        }
    }
    #[cfg(windows)]
    if let [mode, pid] = args.as_slice()
        && mode == "--status"
    {
        println!(
            "{}",
            status_pipe::read(pid.to_str().ok_or("invalid PID")?.parse()?)?
        );
        return Ok(());
    }
    if args.len() == 1 && args[0] == "--udp-flow-burst" {
        return udp_flow_burst();
    }
    if args.len() == 1 && args[0] == "--echo" {
        return echo("192.168.56.103:29472");
    }
    if args.len() == 1 && args[0] == "--echo-game-port" {
        return echo("192.0.2.2:29473");
    }
    if let [mode, app, sdk, errors] = args.as_slice()
        && mode == "--verify"
    {
        return verify(Path::new(app), Path::new(sdk), Path::new(errors));
    }
    if args.len() == 1 && args[0] == "--echo-tcp" {
        return echo_tcp();
    }
    if args.len() == 1 && args[0] == "--echo-tcp-direct" {
        return echo_tcp_direct();
    }
    if args.len() == 1 && args[0] == "--unmatched" {
        let socket = UdpSocket::bind("192.168.56.1:0")?;
        check_udp(&socket, "192.0.2.2:29474", false, 901)?;
        println!(r#"{{"unmatched_process":"no_proxy_reply"}}"#);
        return Ok(());
    }
    let [ready, count, interval] = args.as_slice() else {
        return Err("expected READY_FILE COUNT INTERVAL_MS".into());
    };
    let count: u32 = count.to_str().ok_or("invalid count")?.parse()?;
    let interval = Duration::from_millis(interval.to_str().ok_or("invalid interval")?.parse()?);
    if !(1..=1000).contains(&count)
        || !(Duration::from_millis(5)..=Duration::from_secs(1)).contains(&interval)
    {
        return Err("probe bounds".into());
    }
    let ready_deadline = Instant::now() + Duration::from_secs(18);
    while !Path::new(ready).exists() {
        if Instant::now() >= ready_deadline {
            return Err("SDK readiness timeout".into());
        }
        thread::sleep(Duration::from_millis(10));
    }
    let socket = UdpSocket::bind("192.168.56.1:0")?;
    let result = prepare_gui_probe(Path::new(ready), gui_probe);
    if let Err(error) = &result
        && gui_probe
    {
        std::fs::write(
            Path::new(ready).with_file_name("gui-tcp-error"),
            error.to_string(),
        )?;
    }
    let matrix = result?;
    if !matrix {
        socket.connect(if gui_probe {
            "192.0.2.2:29473"
        } else {
            "192.168.56.103:29472"
        })?;
    }
    run_udp_probe(&socket, Path::new(ready), count, interval, matrix)?;
    if gui_probe {
        finish_gui_probe(Path::new(ready))?;
    }
    Ok(())
}

fn verify_gui_dns() -> Result<(), Box<dyn std::error::Error>> {
    let executable = std::env::current_exe()?;
    let ttl: u32 = std::fs::read_to_string(executable.with_file_name("gui-dns-ttl"))?.parse()?;
    let socket = UdpSocket::bind("192.168.56.1:0")?;
    socket.connect("192.168.56.103:53")?;
    socket.set_read_timeout(Some(Duration::from_millis(700)))?;
    for (label, expected) in [
        ("direct", Some([192, 168, 56, 103])),
        ("proxy", Some([192, 0, 2, 2])),
        ("block", None),
    ] {
        let mut query = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0".to_vec();
        query.push(u8::try_from(label.len())?);
        query.extend(label.as_bytes());
        query.extend(b"\x03cs2\x04test\0\0\x01\0\x01");
        socket.send(&query)?;
        let mut answer = [0; 512];
        match (socket.recv(&mut answer), expected) {
            (Ok(size), Some(ip))
                if size >= 16
                    && answer[..2] == query[..2]
                    && answer[size - 4..size] == ip
                    && answer[size - 10..size - 6] == ttl.to_be_bytes() => {}
            (Err(error), None)
                if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {}
            (result, _) => return Err(format!("isolated DNS {label}: {result:?}").into()),
        }
    }
    std::fs::write(executable.with_file_name("gui-dns-ok"), ttl.to_string())?;
    Ok(())
}

fn exchange(
    socket: &UdpSocket,
    count: u32,
    interval: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    let mut packet = [0; 64];
    for seq in 1..=count {
        let scheduled = start + interval * (seq - 1);
        thread::sleep(scheduled.saturating_duration_since(Instant::now()));
        socket.send(&seq.to_be_bytes())?;
        println!("send seq={seq}");
        let end = scheduled + interval;
        loop {
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            socket.set_read_timeout(Some(remaining.max(Duration::from_millis(1))))?;
            match socket.recv(&mut packet) {
                Ok(4) => {
                    let received = u32::from_be_bytes(packet[..4].try_into()?);
                    println!("recv seq={received}");
                    if received == seq {
                        break;
                    }
                }
                Ok(_) => return Err("unexpected UDP echo length".into()),
                // 规则撤销后，直连隔离目标可能返回 ICMP 端口不可达。
                Err(error)
                    if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
                        || cfg!(windows) && error.raw_os_error() == Some(10054) =>
                {
                    break;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(())
}

fn verify(app: &Path, sdk: &Path, errors: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let app = std::fs::read_to_string(app)?;
    let sdk = std::fs::read_to_string(sdk)?;
    let errors = std::fs::read_to_string(errors)?;
    let sequences: Vec<u32> = app
        .lines()
        .filter_map(|line| line.strip_prefix("recv seq="))
        .map(str::parse)
        .collect::<Result<_, _>>()?;
    let count = u32::try_from(sequences.len())?;
    if !(180..250).contains(&count)
        || sequences.iter().copied().ne(1..=count)
        || app
            .lines()
            .filter(|line| line.starts_with("send seq="))
            .count()
            != 360
    {
        return Err("unexpected UDP cancellation boundary".into());
    }
    let counters = format!("post_accepted={count} rejected=0 workers_after_free=0");
    if !sdk.lines().any(|line| {
        matches!(line.split_once(" post_accepted="), Some((prefix, _))
            if matches!(prefix, "native_udp_created=1 closed=0" | "native_udp_created=1 closed=1"))
            && line.ends_with(&counters)
    }) || !sdk
        .lines()
        .any(|line| line == "native_udp_session_stopped=control_plane_rejected")
        || !sdk
            .lines()
            .any(|line| line == "native_udp_module_released=1")
        || sdk
            .lines()
            .filter(|line| *line == "sdk_heartbeat_ok active=true")
            .count()
            != 2
        || !errors
            .lines()
            .any(|line| line == "sdk_heartbeat_failed=http_status status=409")
    {
        return Err("unexpected NFAPI or heartbeat evidence".into());
    }
    println!("windows_echo_received={count} last_seq={count} sent=360");
    Ok(())
}

fn echo(address: &str) -> Result<(), Box<dyn std::error::Error>> {
    let socket = UdpSocket::bind(address)?;
    let mut seen = std::fs::File::create("target-sequences")?;
    std::fs::File::create("echo-ready")?;
    let mut packet = [0; 64];
    loop {
        let (count, source) = socket.recv_from(&mut packet)?;
        if !matches!(count, 4 | 16) || source.ip() != std::net::Ipv4Addr::new(192, 0, 2, 1) {
            return Err("unexpected UDP target packet or SNAT address".into());
        }
        if count == 4 {
            let seq = u32::from_be_bytes(packet[..4].try_into()?);
            writeln!(seen, "{seq}")?;
        } else if count != 16 || &packet[..8] != b"udpbench" {
            eprintln!("recovery_echo_received=1");
        }
        socket.send_to(&packet[..count], source)?;
    }
}

fn verify_gui_tcp() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Read;
    use std::net::{Shutdown, TcpStream};
    let deadline = Duration::from_secs(4);
    let ttl = std::fs::read_to_string(std::env::current_exe()?.with_file_name("gui-dns-ttl"))?;
    let connection = TcpStream::connect_timeout(&"192.0.2.2:29473".parse()?, deadline);
    if ttl == "0" {
        if connection.is_ok() {
            return Err("zero TTL unexpectedly reached TCP target".into());
        }
        return Ok(());
    }
    let mut stream = connection?;
    stream.set_read_timeout(Some(deadline))?;
    stream.set_write_timeout(Some(deadline))?;
    let payload = [0x5a; 4096];
    stream.write_all(&payload)?;
    let windows_fin_first = std::env::current_exe()?
        .with_file_name("gui-tcp-stop-guard")
        .exists();
    if windows_fin_first {
        stream.shutdown(Shutdown::Write)?;
    }
    let mut echo = [0; 4096];
    stream.read_exact(&mut echo)?;
    if echo != payload || stream.read(&mut [0])? != 0 {
        return Err("TCP response or FIN mismatch".into());
    }
    if !windows_fin_first {
        stream.write_all(b"ack")?;
        stream.shutdown(Shutdown::Write)?;
    }
    let blocked = TcpStream::connect_timeout(&"192.0.2.2:29475".parse()?, deadline)
        .expect_err("TCP block must reject connect");
    if blocked.raw_os_error() != Some(10049) {
        return Err(format!("unexpected blocked TCP error: {blocked}").into());
    }
    let refused = TcpStream::connect_timeout(&"192.0.2.2:29476".parse()?, deadline)
        .expect_err("TCP closed Linux port must refuse connect");
    if refused.raw_os_error() != Some(10061) {
        return Err(format!("unexpected refused TCP error: {refused}").into());
    }
    if std::env::current_exe()?
        .with_file_name("gui-tcp-direct")
        .exists()
    {
        for port in [29477, 29478] {
            let remote = std::net::SocketAddr::from(([192, 168, 56, 103], port));
            let mut direct = TcpStream::connect_timeout(&remote, deadline)?;
            direct.set_read_timeout(Some(deadline))?;
            let mut marker = [0; 1];
            direct.read_exact(&mut marker)?;
            if marker != [0x5a] {
                return Err(format!("unexpected direct TCP reply on {port}").into());
            }
        }
    }
    Ok(())
}

fn echo_tcp_direct() -> Result<(), Box<dyn std::error::Error>> {
    let explicit = std::net::TcpListener::bind("192.168.56.103:29477")?;
    let unmatched = std::net::TcpListener::bind("192.168.56.103:29478")?;
    std::fs::File::create("tcp-direct-ready")?;
    for listener in [explicit, unmatched] {
        let (mut stream, source) = listener.accept()?;
        if source.ip() != std::net::Ipv4Addr::new(192, 168, 56, 1) {
            return Err("unexpected direct TCP source address".into());
        }
        stream.write_all(&[0x5a])?;
    }
    std::fs::File::create("tcp-direct-verified")?;
    Ok(())
}

fn echo_tcp() -> Result<(), Box<dyn std::error::Error>> {
    let listener = std::net::TcpListener::bind("192.0.2.2:29473")?;
    std::fs::File::create("tcp-echo-ready")?;
    let rounds = if std::env::var_os("SVPN_GUI_RULE_REOPEN").is_some() {
        2
    } else {
        1
    };
    for _ in 0..rounds {
        echo_tcp_connection(&listener)?;
    }
    std::fs::File::create("tcp-echo-verified")?;
    loop {
        thread::park();
    }
}

fn echo_tcp_connection(listener: &std::net::TcpListener) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Read;
    use std::net::Shutdown;
    let (mut stream, source) = listener.accept()?;
    if source.ip().to_string() != "192.0.2.1" {
        return Err("unexpected TCP source".into());
    }
    let timeout = Duration::from_secs(5);
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let mut payload = [0; 4096];
    stream.read_exact(&mut payload)?;
    if payload != [0x5a; 4096] {
        return Err("TCP request or FIN mismatch".into());
    }
    let windows_fin_first = std::env::var_os("SVPN_GUI_TCP_STOP_GUARD").is_some();
    if windows_fin_first && stream.read(&mut [0])? != 0 {
        return Err("expected Windows FIN".into());
    }
    stream.write_all(&payload)?;
    stream.shutdown(Shutdown::Write)?;
    if !windows_fin_first {
        let mut tail = [0; 3];
        stream.read_exact(&mut tail)?;
        if &tail != b"ack" || stream.read(&mut [0])? != 0 {
            return Err("TCP data after server FIN mismatch".into());
        }
    }
    Ok(())
}

fn check_udp(
    socket: &UdpSocket,
    peer: &str,
    echo: bool,
    marker: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    socket.set_read_timeout(Some(Duration::from_millis(if echo { 800 } else { 130 })))?;
    socket.send_to(&marker.to_be_bytes(), peer)?;
    let mut packet = [0; 64];
    match socket.recv_from(&mut packet) {
        Ok((4, source))
            if echo && source == peer.parse()? && packet[..4] == marker.to_be_bytes() =>
        {
            Ok(())
        }
        Err(error)
            if !echo
                && (matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
                    || error.raw_os_error() == Some(10054)) =>
        {
            Ok(())
        }
        result => Err(format!(
            "UDP marker={marker} peer={peer} expected_echo={echo} got={result:?}"
        )
        .into()),
    }
}

fn udp_flow_burst() -> Result<(), Box<dyn std::error::Error>> {
    const WIDTH: usize = 16;
    const ROUNDS: usize = 12;
    let socket = || -> std::io::Result<UdpSocket> {
        let socket = UdpSocket::bind("192.168.56.1:0")?;
        socket.connect("192.0.2.2:29473")?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    };
    let hot = socket()?;
    let mut packet = *b"udpbench\0\0\0\0\0\0\0\0";
    hot.send(&packet)?;
    hot.set_nonblocking(false)?;
    hot.set_read_timeout(Some(Duration::from_secs(1)))?;
    let mut reply = [0; 16];
    if hot.recv(&mut reply)? != 16 || reply != packet {
        return Err("UDP burst warmup reply mismatch".into());
    }
    hot.set_nonblocking(true)?;
    for (phase, (mode, cold_count)) in [("hot", 0), ("cold", WIDTH), ("mixed", WIDTH / 2)]
        .into_iter()
        .enumerate()
    {
        let started = Instant::now();
        let mut latency = Vec::with_capacity(ROUNDS * WIDTH);
        let mut send_failed = 0;
        let mut receive_errors = 0;
        let mut unmatched = 0;
        for round in 0..ROUNDS {
            let cold = (0..cold_count)
                .map(|_| socket())
                .collect::<Result<Vec<_>, _>>()?;
            let mut pending = [None; WIDTH];
            let sequence = |index| (1 + (phase * ROUNDS + round) * WIDTH + index) as u64;
            for (index, sent) in pending.iter_mut().enumerate() {
                packet[8..].copy_from_slice(&sequence(index).to_be_bytes());
                let socket = cold.get(index).unwrap_or(&hot);
                let now = Instant::now();
                match socket.send(&packet) {
                    Ok(16) => *sent = Some(now),
                    _ => send_failed += 1,
                }
            }
            let deadline = Instant::now() + Duration::from_millis(100);
            while pending.iter().any(Option::is_some) && Instant::now() < deadline {
                for (index, socket) in cold.iter().chain(std::iter::once(&hot)).enumerate() {
                    match socket.recv(&mut reply) {
                        Ok(16) if &reply[..8] == b"udpbench" => {
                            let seq = u64::from_be_bytes(reply[8..].try_into()?);
                            let first = sequence(0);
                            if (first..first + WIDTH as u64).contains(&seq) {
                                let slot = usize::try_from(seq - first)?;
                                if (slot == index || (index == cold_count && slot >= cold_count))
                                    && let Some(sent) = pending[slot].take()
                                {
                                    latency.push(sent.elapsed().as_micros());
                                    continue;
                                }
                            }
                            unmatched += 1;
                        }
                        Ok(_) => unmatched += 1,
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                        Err(_) => receive_errors += 1,
                    }
                }
                thread::yield_now();
            }
        }
        let elapsed = started.elapsed();
        latency.sort_unstable();
        let percentile = |p: usize| {
            latency
                .get((latency.len() * p).div_ceil(100).saturating_sub(1))
                .map_or_else(|| "null".to_owned(), u128::to_string)
        };
        let attempted = ROUNDS * WIDTH;
        let received = latency.len();
        println!(
            r#"{{"mode":"{mode}","attempted":{attempted},"received":{received},"send_failed":{send_failed},"timeout":{},"receive_errors":{receive_errors},"unmatched":{unmatched},"elapsed_us":{},"reply_pps":{:.1},"p50_us":{},"p95_us":{},"p99_us":{}}}"#,
            attempted - received - send_failed,
            elapsed.as_micros(),
            f64::from(u32::try_from(received)?) / elapsed.as_secs_f64(),
            percentile(50),
            percentile(95),
            percentile(99),
        );
    }
    Ok(())
}

fn prepare_gui_probe(ready: &Path, gui_probe: bool) -> Result<bool, Box<dyn std::error::Error>> {
    let order_path = ready.with_file_name("gui-rule-order");
    let matrix = gui_probe && order_path.exists();
    if gui_probe {
        let source_port = if ready.with_file_name("gui-rule-reopen").exists() {
            29479
        } else {
            0
        };
        let existing = UdpSocket::bind(("192.168.56.1", source_port))?;
        if matrix {
            check_udp(&existing, "192.0.2.2:29473", false, 801)?;
        }
        verify_gui_dns()?;
        if matrix {
            let order = std::fs::read_to_string(order_path)?;
            check_udp(&existing, "192.0.2.2:29473", false, 802)?;
            check_udp(&existing, "192.168.56.103:29473", true, 803)?;
            check_udp(&existing, "192.0.2.2:29474", order == "ProxyFirst", 804)?;
            std::fs::write(
                ready.with_file_name("udp-rule-result.json"),
                format!(
                    r#"{{"sticky_direct":true,"different_remote_direct":true,"order":"{order}"}}"#
                ),
            )?;
        }
    }
    Ok(matrix)
}

fn finish_gui_probe(ready: &Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::write(ready.with_file_name("gui-udp-done"), b"1")?;
    if ready.with_file_name("gui-tcp-enabled").exists() {
        if let Err(error) = verify_gui_tcp() {
            std::fs::write(ready.with_file_name("gui-tcp-error"), error.to_string())?;
            return Err(error);
        }
        std::fs::write(ready.with_file_name("gui-tcp-done"), b"1")?;
    }
    let stop = ready.with_file_name("gui-test-exit");
    let deadline = Instant::now() + Duration::from_secs(20);
    while !stop.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(25));
    }
    Ok(())
}

fn run_udp_probe(
    socket: &UdpSocket,
    ready: &Path,
    count: u32,
    interval: Duration,
    matrix: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if matrix {
        let positive = std::fs::read_to_string(ready.with_file_name("gui-dns-ttl"))? == "15";
        for seq in 1..=count {
            if let Err(error) = check_udp(socket, "192.0.2.2:29473", positive, seq) {
                std::fs::write(ready.with_file_name("gui-tcp-error"), error.to_string())?;
                return Err(error);
            }
        }
    } else {
        exchange(socket, count, interval)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_peer_delivers_before_application_resumes_sending() -> std::io::Result<()> {
        let application = UdpSocket::bind("127.0.0.1:0")?;
        let peer = UdpSocket::bind("127.0.0.1:0")?;
        application.connect(peer.local_addr()?)?;
        peer.connect(application.local_addr()?)?;
        application.set_read_timeout(Some(Duration::from_secs(2)))?;
        peer.set_read_timeout(Some(Duration::from_secs(2)))?;

        application.send(b"before-pause")?;
        let mut buffer = [0; 64];
        let count = peer.recv(&mut buffer)?;
        assert_eq!(&buffer[..count], b"before-pause");

        // 应用暂停发送，先验证接收，再允许下一次业务发送。
        peer.set_nonblocking(true)?;
        assert_eq!(
            peer.recv(&mut buffer).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        peer.set_nonblocking(false)?;
        peer.send(b"peer-ready")?;
        let count = application.recv(&mut buffer)?;
        assert_eq!(&buffer[..count], b"peer-ready");

        application.send(b"after-resume")?;
        let count = peer.recv(&mut buffer)?;
        assert_eq!(&buffer[..count], b"after-resume");
        peer.send(&buffer[..count])?;
        let count = application.recv(&mut buffer)?;
        assert_eq!(&buffer[..count], b"after-resume");
        Ok(())
    }
}
