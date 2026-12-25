//! 程序启动时绑定本机运维端口，网页使用本机配给口令或随机令牌认证。
use sha2::{Digest, Sha256};
use simple_vpn_foundation::operations;
use std::{
    fmt::Write as _,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const PASSWORD: [u8; 32] = [
    233, 82, 26, 144, 139, 162, 157, 119, 182, 174, 40, 202, 244, 230, 62, 14, 40, 227, 74, 20, 8,
    232, 79, 54, 189, 43, 56, 112, 174, 226, 162, 1,
];
#[cfg(local_ops_password)]
const OPERATIONS_PASSWORD: Option<&str> =
    Some(include_str!("../../../../vpn-config/sdk/ops-password.txt"));
#[cfg(not(local_ops_password))]
const OPERATIONS_PASSWORD: Option<&str> = None;
pub(super) struct Server {
    address: SocketAddr,
    token: Zeroizing<String>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<io::Result<()>>>,
}
const DEFAULT_ADDRESS: (&str, u16) = ("127.0.0.1", 18080);

// 本机可选配给固定访问口令。未配给时只允许本次启动生成的随机令牌。
fn default_token(provisioned: Option<&str>) -> io::Result<Zeroizing<String>> {
    let Some(raw) = provisioned else {
        return random_token();
    };
    let value = raw.trim_end_matches(['\r', '\n']);
    if value.is_empty() || value.len() > 256 || !value.bytes().all(is_visible_ascii) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "运维口令格式错误",
        ));
    }
    Ok(Zeroizing::new(value.to_owned()))
}
fn is_visible_ascii(byte: u8) -> bool {
    byte.is_ascii_graphic()
}
fn random_token() -> io::Result<Zeroizing<String>> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    let mut token = Zeroizing::new(String::with_capacity(64));
    for byte in bytes {
        write!(token, "{byte:02x}").expect("string");
    }
    Ok(token)
}
impl Server {
    pub fn start_default(started: Instant) -> io::Result<Self> {
        let token = default_token(OPERATIONS_PASSWORD)?;
        Self::start_with_listener_and_token(started, DEFAULT_ADDRESS, token)
    }

    pub fn login(user: &str, password: &str, started: Instant) -> io::Result<Self> {
        let mut hash = Sha256::new();
        hash.update(b"simple-vpn:ops:v1:");
        hash.update(password.as_bytes());
        if user != "admin" || hash.finalize()[..] != PASSWORD {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "用户名或密码错误",
            ));
        }
        Self::start_authenticated(started)
    }
    fn start_authenticated(started: Instant) -> io::Result<Self> {
        Self::start_with_listener_and_token(started, ("127.0.0.1", 0), random_token()?)
    }

    fn start_with_listener_and_token(
        started: Instant,
        address: (&str, u16),
        token: Zeroizing<String>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let service = Service {
            failed_requests: std::sync::atomic::AtomicU64::new(0),
            listener,
            host: address.to_string(),
            localhost: format!("localhost:{}", address.port()),
            token: token.clone(),
            stop: Arc::clone(&stop),
            started,
        };
        let mut pending = STARTING.lock().map_err(start_error)?;
        if pending.is_some() {
            return Err(io::Error::other("运维接口正在启动"));
        }
        *pending = Some(service);
        let worker = match std::thread::Builder::new()
            .name("sdk-ops".into())
            .spawn(run_service)
        {
            Ok(worker) => worker,
            Err(error) => {
                *pending = None;
                return Err(error);
            }
        };
        drop(pending);
        operations::enable(true);
        Ok(Self {
            address,
            token,
            stop,
            worker: Some(worker),
        })
    }
    pub fn url(&self) -> String {
        format!("http://{}/#{}", self.address, self.token.as_str())
    }
    pub fn close(&mut self) -> io::Result<()> {
        self.stop.store(true, Ordering::Release);
        operations::enable(false);
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            worker.join().map_err(worker_panic)??;
        }
        Ok(())
    }
}
fn worker_panic(_: Box<dyn std::any::Any + Send>) -> io::Error {
    io::Error::other("运维线程异常退出")
}
impl Drop for Server {
    fn drop(&mut self) {
        if let Err(error) = self.close() {
            eprintln!("ops_shutdown: {error}");
        }
    }
}
// GUI 串行拥有 Server。该槽仅在创建线程时把监听器和凭据移交给具名入口。
static STARTING: std::sync::Mutex<Option<Service>> = std::sync::Mutex::new(None);
fn start_error<T>(_: std::sync::PoisonError<T>) -> io::Error {
    io::Error::other("运维启动状态异常")
}
fn run_service() -> io::Result<()> {
    let service = STARTING
        .lock()
        .map_err(start_error)?
        .take()
        .ok_or_else(missing_service)?;
    service.run()
}
fn missing_service() -> io::Error {
    io::Error::other("缺少运维监听器")
}
struct Service {
    failed_requests: std::sync::atomic::AtomicU64,
    listener: TcpListener,
    host: String,
    localhost: String,
    token: Zeroizing<String>,
    stop: Arc<AtomicBool>,
    started: Instant,
}
impl Service {
    fn run(self) -> io::Result<()> {
        loop {
            if self.stop.load(Ordering::Acquire) {
                return Ok(());
            }
            let (mut stream, _) = match self.listener.accept() {
                Ok(pair) => pair,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::park_timeout(Duration::from_millis(40));
                    continue;
                }
                Err(error) => return Err(error),
            };
            stream.set_nonblocking(false)?;
            // 浏览器取消刷新只结束该连接，继续接受下一次查询。
            if self.serve(&mut stream).is_err() {
                self.failed_requests.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    fn serve(&self, stream: &mut TcpStream) -> io::Result<()> {
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut buf = vec![0; 8192 + 32768];
        let mut n = 0;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if self.stop.load(Ordering::Acquire) || left.is_zero() || n == buf.len() {
                return Ok(());
            }
            // 浏览器可预建空连接。每 500 ms 检查关闭事件，正常请求仍遵守原来的总时限。
            stream.set_read_timeout(Some(left.min(Duration::from_millis(500))))?;
            let read = match stream.read(&mut buf[n..]) {
                Ok(count) => count,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    if Instant::now() >= deadline {
                        return Err(error);
                    }
                    continue;
                }
                Err(error) => return Err(error),
            };
            if read == 0 {
                return Ok(());
            }
            n += read;
            if let Some(pos) = buf[..n].windows(4).position(is_header_end) {
                let header = pos + 4;
                if header > 8192 {
                    return response(stream, 413, "text/plain", "Headers too large");
                }
                let Some(size) = body_size(&buf[..header]) else {
                    return response(stream, 400, "text/plain", "Bad content length");
                };
                if n >= header + size {
                    break;
                }
            } else if n >= 8192 {
                return response(stream, 413, "text/plain", "Headers too large");
            }
        }
        self.respond(&buf[..n], stream)
    }

    fn respond(&self, request: &[u8], stream: &mut impl Write) -> io::Result<()> {
        let mut fields = [httparse::EMPTY_HEADER; 32];
        let mut req = httparse::Request::new(&mut fields);
        let Ok(httparse::Status::Complete(offset)) = req.parse(request) else {
            return response(stream, 400, "text/plain", "Bad request");
        };
        let mut host_seen = false;
        let mut authorized = false;
        for header in req.headers.iter() {
            if header.name.eq_ignore_ascii_case("Host") {
                // 只接受当前监听端口的本机地址，拒绝重复 Host 和其他站点的请求。
                if host_seen
                    || (header.value != self.host.as_bytes()
                        && !header.value.eq_ignore_ascii_case(self.localhost.as_bytes()))
                {
                    return response(stream, 403, "text/plain", "Forbidden");
                }
                host_seen = true;
            }
            if header.name.eq_ignore_ascii_case("Authorization") {
                authorized = header.value.strip_prefix(b"Bearer ") == Some(self.token.as_bytes());
            }
        }
        if !host_seen {
            return response(stream, 403, "text/plain", "Forbidden");
        }
        let path = req.path.unwrap_or("");
        if req.method == Some("GET") && path == "/" {
            return response(stream, 200, "text/html", include_str!("ops.html"));
        }
        if !authorized {
            return response(stream, 401, "text/plain", "Unauthorized");
        }
        if req.method == Some("GET") && path == "/api/status" {
            let mut sample = crate::status::operations_snapshot(self.started)?;
            sample["metrics"]["ops_http_io_error_total"] =
                self.failed_requests.load(Ordering::Relaxed).into();
            sample["traffic"] = operations::snapshot();
            sample["game_rules"] = crate::rule_store::snapshot();
            sample["control_diagnostics"] = crate::control_plane::diagnostics::snapshot();
            return response(stream, 200, "application/json", &sample.to_string());
        }
        if req.method == Some("POST") && path == "/api/game-rules" {
            let body = &request[offset..];
            if body_size(&request[..offset]) != Some(body.len()) || body.is_empty() {
                return response(stream, 400, "text/plain", "规则请求不完整");
            }
            return match crate::rule_store::save(body) {
                Ok(view) => response(stream, 200, "application/json", &view.to_string()),
                Err(reason) => response(stream, 409, "text/plain", reason),
            };
        }
        if req.method == Some("POST")
            && let Some(key) = path.strip_prefix("/api/proxy/")
            && let Some((generation, id)) = key.split_once('/')
            && let (Ok(generation), Ok(id)) = (generation.parse(), id.parse())
        {
            return match operations::proxy_rule(generation, id) {
                Ok(()) => response(stream, 200, "text/plain", "规则已加入本次会话"),
                Err(reason) => response(stream, 409, "text/plain", reason),
            };
        }
        response(stream, 404, "text/plain", "Not found")
    }
}

// 只接受单个有界长度，拒绝分块及重复长度，避免截断或拼接请求。
fn body_size(header: &[u8]) -> Option<usize> {
    let mut fields = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut fields);
    if !matches!(req.parse(header), Ok(httparse::Status::Complete(_))) {
        return None;
    }
    let mut size = None;
    for field in req.headers.iter() {
        if field.name.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
        if field.name.eq_ignore_ascii_case("content-length") {
            if size.is_some() || !field.value.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let Ok(text) = std::str::from_utf8(field.value) else {
                return None;
            };
            let Ok(length) = text.parse::<usize>() else {
                return None;
            };
            if length > 32768 {
                return None;
            }
            size = Some(length);
        }
    }
    Some(size.unwrap_or(0))
}
fn is_header_end(bytes: &[u8]) -> bool {
    bytes == b"\r\n\r\n"
}
fn response(stream: &mut impl Write, code: u16, kind: &str, body: &str) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {code} Result\r\nContent-Type: {kind}; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_token_is_optional_and_rejects_invalid_input() {
        let sample = default_token(Some("fixture\r\n")).unwrap();
        assert_eq!(sample.as_str(), "fixture");
        assert!(default_token(Some("")).is_err());
        assert!(default_token(Some("a\nb")).is_err());
        assert!(default_token(Some(&"x".repeat(257))).is_err());
        let first = default_token(None).unwrap();
        assert_eq!(first.len(), 64);
        let reused = first == default_token(None).unwrap();
        assert!(!reused, "random token was reused");
    }
    #[test]
    fn console_accepts_only_its_loopback_host_and_port() {
        assert_eq!(DEFAULT_ADDRESS, ("127.0.0.1", 18080));
        // 将完整字节送入生产解析入口，避免系统网络过滤器合并重复 Host。
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let service = Service {
            failed_requests: std::sync::atomic::AtomicU64::new(0),
            listener,
            host: address.to_string(),
            localhost: format!("localhost:{}", address.port()),
            token: Zeroizing::new("fixture".to_owned()),
            stop: Arc::new(AtomicBool::new(false)),
            started: Instant::now(),
        };
        for (host, expected) in [
            (format!("Host: {address}\r\n"), 200),
            (format!("Host: localhost:{}\r\n", address.port()), 200),
            (format!("Host: example.invalid:{}\r\n", address.port()), 403),
            ("Host: localhost:1\r\n".to_owned(), 403),
            (format!("Host: {address}\r\nHost: {address}\r\n"), 403),
            (String::new(), 403),
        ] {
            let request = format!("GET / HTTP/1.1\r\n{host}\r\n");
            let mut output = Vec::new();
            service.respond(request.as_bytes(), &mut output).unwrap();
            let reply = String::from_utf8(output).unwrap();
            assert!(
                reply.starts_with(&format!("HTTP/1.1 {expected} ")),
                "Host={host:?}, expected={expected}, actual={:?}",
                reply.lines().next()
            );
        }
    }
    #[test]
    fn edit_request_limits() {
        for (fields, size) in [
            ("Content-Length: 32768", Some(32768)),
            ("Content-Length: 32769", None),
            ("Content-Length: 1\r\nContent-Length: 2", None),
            ("Transfer-Encoding: chunked", None),
            ("Content-Length: -1", None),
        ] {
            let header = format!("POST /api/game-rules HTTP/1.1\r\n{fields}\r\n\r\n");
            assert_eq!(body_size(header.as_bytes()), size);
        }
    }
    #[test]
    fn loopback_requires_browser_token_and_revokes_it_on_stop() {
        assert!(
            matches!(Server::login("admin","wrong",Instant::now()),Err(error) if error.kind()==io::ErrorKind::PermissionDenied)
        );
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let mut server = Server::start_authenticated(Instant::now()).unwrap();
        let url = format!("http://{}/api/status", server.address);
        assert!(server.address.ip().is_loopback());
        assert_eq!(client.get(&url).send().unwrap().status(), 401);
        let rules = format!("http://{}/api/game-rules", server.address);
        assert_eq!(client.post(&rules).body("{}").send().unwrap().status(), 401);
        assert_eq!(
            client
                .post(&rules)
                .bearer_auth(server.token.as_str())
                .body("{}")
                .send()
                .unwrap()
                .status(),
            409
        );
        let response = client
            .get(&url)
            .bearer_auth(server.token.as_str())
            .send()
            .unwrap();
        assert_eq!(response.status(), 200);
        let sample: serde_json::Value = serde_json::from_str(&response.text().unwrap()).unwrap();
        assert_eq!(sample["schema_version"], 1);
        assert!(sample["traffic"]["rows"].is_array());
        assert_eq!(sample["control_diagnostics"]["schema_version"], 1);
        assert_eq!(sample["control_diagnostics"]["capacity"], 128);
        assert!(sample["control_diagnostics"]["records"].is_array());
        let old = server.token.clone();
        server.close().unwrap();
        assert!(client.get(&url).send().is_err());
        let mut next = Server::start_authenticated(Instant::now()).unwrap();
        let url = format!("http://{}/api/status", next.address);
        assert_eq!(
            client
                .get(url)
                .bearer_auth(old.as_str())
                .send()
                .unwrap()
                .status(),
            401
        );
        next.close().unwrap();
    }
}
