use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Barrier;
use std::time::{Duration, Instant};

pub fn server(proxy: bool) -> io::Result<()> {
    let (address, expected, ready) = if proxy {
        ("192.0.2.2:29479", [192, 0, 2, 1], "tcp-queue-proxy-ready")
    } else {
        (
            "192.168.56.103:29480",
            [192, 168, 56, 1],
            "tcp-queue-direct-ready",
        )
    };
    let listener = TcpListener::bind(address)?;
    std::fs::write(ready, b"1")?;
    for incoming in listener.incoming() {
        let mut stream = incoming?;
        if stream.peer_addr()?.ip() != Ipv4Addr::from(expected) {
            return Err(io::Error::other("unexpected TCP queue probe source"));
        }
        if let Err(error) = stream
            .write_all(b"Q")
            .and_then(|()| stream.shutdown(Shutdown::Write))
        {
            eprintln!("tcp_queue_fixture_fin_failed={error}");
        }
    }
    Ok(())
}

fn attempt(address: SocketAddr, sample: usize) -> String {
    let began = Instant::now();
    let result = TcpStream::connect_timeout(&address, Duration::from_secs(2));
    let elapsed = began.elapsed().as_micros();
    match result {
        Ok(mut stream) => {
            let result = stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .and_then(|()| {
                    let mut marker = [0];
                    stream.read_exact(&mut marker)?;
                    if marker == *b"Q" {
                        Ok(())
                    } else {
                        Err(io::Error::other("marker"))
                    }
                });
            let delivered = result.is_ok();
            let error = result.err().and_then(|e| e.raw_os_error()).unwrap_or(0);
            format!("{sample},{elapsed},1,{},{}", u8::from(delivered), error)
        }
        Err(error) => format!(
            "{sample},{elapsed},0,0,{}",
            error.raw_os_error().unwrap_or(0)
        ),
    }
}

pub fn client(group: &str, count: usize, interval_ms: u64, start: u128) -> io::Result<()> {
    use std::time::{SystemTime, UNIX_EPOCH};
    if !(1..=96).contains(&count) || !matches!(interval_ms, 0 | 250) {
        return Err(io::Error::other("TCP probe bounds"));
    }
    let address = match group {
        "proxy" => SocketAddr::from(([192, 0, 2, 2], 29479)),
        "unrelated" => SocketAddr::from(([192, 168, 56, 103], 29480)),
        _ => return Err(io::Error::other("TCP probe group")),
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_millis();
    let delay = start.saturating_sub(now);
    if delay > 5000 {
        return Err(io::Error::other("TCP probe start exceeds five seconds"));
    }
    std::thread::sleep(Duration::from_millis(
        u64::try_from(delay).map_err(io::Error::other)?,
    ));
    let began = Instant::now();
    println!("sample,connect_us,connected,marker,error");
    if interval_ms == 0 {
        let gate = Barrier::new(count);
        std::thread::scope(|scope| {
            for sample in 0..count {
                let gate = &gate;
                scope.spawn(move || {
                    gate.wait();
                    println!("{}", attempt(address, sample));
                });
            }
        });
    } else {
        for sample in 0..count {
            let due = began
                + Duration::from_millis(interval_ms)
                    * u32::try_from(sample).map_err(io::Error::other)?;
            std::thread::sleep(due.saturating_duration_since(Instant::now()));
            println!("{}", attempt(address, sample));
        }
    }
    eprintln!("elapsed_ms={}", began.elapsed().as_millis());
    Ok(())
}
