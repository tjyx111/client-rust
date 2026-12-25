//! 使用本机 TLS 和实际 SDK 进程验证登录、心跳节拍及退出。
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn heartbeat_body() -> Value {
    json!({"role":"sdk", "session_id": null})
}

struct Fixture {
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    dir: PathBuf,
}

impl Fixture {
    fn new(name: &str, tls: Arc<ServerConfig>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "sdk-{name}-{}-{}",
            std::process::id(),
            address.port()
        ));
        std::fs::create_dir(&dir).unwrap();
        let config = json!({ "version":1, "control_plane":format!("https://{address}") });
        std::fs::write(dir.join("config.json"), config.to_string()).unwrap();
        Self { listener, tls, dir }
    }

    fn sdk(&self, build: &gui_login::FixtureBuild) -> Running {
        self.sdk_mode("--login-standby", build)
    }

    fn sdk_mode(&self, mode: &str, build: &gui_login::FixtureBuild) -> Running {
        let mut child = Command::new(build.0.join("release/simple-vpn-client.exe"))
            .env("LOCALAPPDATA", self.dir.join("local-app-data"))
            .arg("--status-pipe")
            .arg(mode)
            .arg(self.dir.join("config.json"))
            .args(if mode == "--connect" {
                vec![
                    PathBuf::from("cs2"),
                    PathBuf::from("hk"),
                    std::env::current_exe().unwrap(),
                ]
            } else {
                Vec::new()
            })
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.as_mut().unwrap();
        // 固定字符串仅用于本机合成协议夹具。
        for field in [b"fixture".as_slice(), b"fixture-password"] {
            input
                .write_all(&u16::try_from(field.len()).unwrap().to_be_bytes())
                .unwrap();
            input.write_all(field).unwrap();
        }
        Running(child)
    }

    fn request(
        &self,
        path: &str,
        body: &Value,
        bearer: Option<&str>,
    ) -> StreamOwned<ServerConnection, TcpStream> {
        let deadline = Instant::now() + Duration::from_secs(15);
        let stream = loop {
            match self.listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("fixture accept: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let mut stream = StreamOwned::new(ServerConnection::new(self.tls.clone()).unwrap(), stream);
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let method = if body.is_null() { "GET" } else { "POST" };
        assert_eq!(line.trim_end(), format!("{method} {path} HTTP/1.1"));
        let mut length = None;
        let mut authorization = None;
        let mut json_content = false;
        loop {
            line.clear();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            let header = line.trim_end().to_ascii_lowercase();
            if header.is_empty() {
                break;
            }
            if let Some(value) = header.strip_prefix("content-length: ") {
                length = Some(value.parse::<usize>().unwrap());
            }
            if let Some(value) = header.strip_prefix("authorization: bearer ") {
                assert!(authorization.replace(value.to_owned()).is_none());
            }
            if path == "/v1/sdk/heartbeat" && header.starts_with("content-type:") {
                json_content = header == "content-type: application/json";
            }
        }
        assert_eq!(authorization.as_deref(), bearer);
        if path == "/v1/sdk/heartbeat" {
            assert!(json_content);
        }
        if body.is_null() {
            assert_eq!(length.unwrap_or(0), 0);
            return stream;
        }
        let mut bytes = vec![0; length.unwrap()];
        reader.read_exact(&mut bytes).unwrap();
        let actual = serde_json::from_slice::<Value>(&bytes).unwrap();
        if path == "/v1/sdk/heartbeat" {
            assert_eq!(actual["role"], "sdk");
            assert!(actual["session_id"].is_null() || actual["session_id"].is_string());
        } else if path == "/v1/login" {
            assert_eq!(actual["username"], "fixture");
            assert_eq!(actual["password"], "fixture-password");
            assert_eq!(actual["platform"], "windows");
            assert!(actual["device_id"].is_string());
        } else {
            assert!(actual == *body, "fixture request body differs");
        }
        stream
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let app_data = self.dir.join("local-app-data");
        let login = app_data.join("SimpleVpnClient").join("login");
        if login.is_dir() {
            for entry in std::fs::read_dir(&login).unwrap() {
                let entry = entry.unwrap();
                assert!(entry.file_type().unwrap().is_file());
                std::fs::remove_file(entry.path()).unwrap();
            }
            std::fs::remove_dir(&login).unwrap();
        }
        let root = app_data.join("SimpleVpnClient");
        let rules = root.join("rules");
        if rules.is_dir() {
            // 只清理当前夹具生成的规则文件，意外子目录或临时文件仍会使测试失败。
            for entry in std::fs::read_dir(&rules).unwrap() {
                let entry = entry.unwrap();
                assert!(entry.file_type().unwrap().is_file());
                let path = entry.path();
                assert_eq!(path.extension().unwrap(), "json");
                let stem = path.file_stem().unwrap().to_str().unwrap();
                assert_eq!(stem.len(), 64);
                assert!(stem.as_bytes().iter().all(u8::is_ascii_hexdigit));
                std::fs::remove_file(path).unwrap();
            }
            std::fs::remove_dir(rules).unwrap();
        }
        let logs = root.join("logs");
        if logs.is_dir() {
            for name in ["control.jsonl", "control.1.jsonl"] {
                let file = logs.join(name);
                if file.exists() {
                    std::fs::remove_file(file).unwrap();
                }
            }
            std::fs::remove_dir(logs).unwrap();
        }
        if root.is_dir() {
            std::fs::remove_dir(root).unwrap();
        }
        if app_data.is_dir() {
            std::fs::remove_dir(app_data).unwrap();
        }
        for file in [
            "simple-vpn-client.exe",
            "sdk-client.exe",
            "gui-exit.jsonl",
            "sdk-client.json",
            "config.json",
        ] {
            match std::fs::remove_file(self.dir.join(file)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => panic!("fixture cleanup: {error}"),
            }
        }
        std::fs::remove_dir(&self.dir).unwrap();
    }
}

struct Running(Child);

impl Running {
    fn finish(&mut self, quit: bool, expected: i32) -> (String, String) {
        if quit {
            self.0.stdin.take().unwrap().write_all(b"Q").unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "SDK exit deadline");
            thread::sleep(Duration::from_millis(10));
        };
        let mut stdout = String::new();
        let mut stderr = String::new();
        self.0
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut stdout)
            .unwrap();
        self.0
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert_eq!(status.code(), Some(expected), "{stderr}");
        (stdout, stderr)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            self.0.kill().expect("终止残留 SDK");
            self.0.wait().expect("回收残留 SDK");
        }
    }
}

fn reply(mut stream: StreamOwned<ServerConnection, TcpStream>, status: &str, body: &str) {
    let message = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    // 客户端收到完整的 204 后即可关闭。一次发送响应和 TLS 关闭通知。
    stream.conn.writer().write_all(message.as_bytes()).unwrap();
    stream.conn.send_close_notify();
    let mut records = Vec::new();
    while stream.conn.wants_write() {
        stream.conn.write_tls(&mut records).unwrap();
    }
    stream.sock.write_all(&records).unwrap();
}

fn login(fixture: &Fixture) -> StreamOwned<ServerConnection, TcpStream> {
    fixture.request(
        "/v1/login",
        &json!({"username":"fixture","password":"fixture-password"}),
        None,
    )
}

#[path = "support/gui_login.rs"]
mod gui_login;
#[path = "support/internal_standby.rs"]
mod internal_standby;
#[path = "support/status_pipe.rs"]
mod status_pipe;

#[test]
fn fetches_frozen_game_rules_over_https_and_rejects_denial() {
    let (build, tls) = gui_login::synthetic_sdk("game-rules");
    let unavailable = Fixture::new("area-unavailable", Arc::clone(&tls));
    let config_path = unavailable.dir.join("config.json");
    let mut config: Value = serde_json::from_slice(&std::fs::read(&config_path).unwrap()).unwrap();
    config["nfapi_dll"] = json!("unused.dll");
    config["driver_sys"] = json!("unused.sys");
    config["game_udp_targets"] = json!([]);
    std::fs::write(config_path, config.to_string()).unwrap();
    let mut sdk = unavailable.sdk_mode("--connect", &build);
    reply(
        login(&unavailable),
        "200 OK",
        r#"{"access_token":"fixture-token","expires_at":4000000000}"#,
    );
    let catalog = unavailable.request("/v1/areas?game=cs2", &Value::Null, Some("fixture-token"));
    reply(catalog, "200 OK", r#"{"areas":[]}"#);
    let (_, error) = sdk.finish(false, 1);
    assert!(
        error.contains("sdk_connect_failed=control_plane_area_unavailable"),
        "{error}"
    );
    let sample = include_str!("../../../../fixtures/cs2-west.game-rules.json");
    let legacy = r#"{"game":"cs2","area":"west","revision":"old","schema_version":1,"rules":[]}"#;
    let rejection = r#"{"code":"bad_request","message":"unsupported parameter: area","request_id":"01234567-89ab-4cde-8abc-012345678901","detail":"fixture-private"}"#;
    for (status, body, expected, diagnostic) in [
        ("200 OK", sample, 0, ""),
        ("200 OK", legacy, 1, "game_rules_schema"),
        (
            "400 Bad Request",
            rejection,
            1,
            "control_code=bad_request;http_status=400;request_id=01234567-89ab-4cde-8abc-012345678901;stage=game_rules",
        ),
        ("403 Forbidden", "", 1, "http_status=403"),
    ] {
        let fixture = Fixture::new("game-rules", Arc::clone(&tls));
        let mut sdk = fixture.sdk_mode("--check-game-rules", &build);
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 60;
        let token = json!({"access_token":"fixture-token","expires_at":expires});
        reply(login(&fixture), "200 OK", &token.to_string());
        let request = fixture.request(
            "/v1/game-rules?game=cs2",
            &Value::Null,
            Some("fixture-token"),
        );
        reply(request, status, body);
        let (out, err) = sdk.finish(false, expected);
        let file = fixture
            .dir
            .join("local-app-data/SimpleVpnClient/logs/control.jsonl");
        let log = std::fs::read_to_string(file).unwrap();
        for secret in [
            "fixture-password",
            "fixture-token",
            "fixture-private",
            "device_id",
            "Authorization",
        ] {
            assert!(!log.contains(secret));
        }
        let mut records = log.lines();
        let login: Value = serde_json::from_str(records.next().unwrap()).unwrap();
        assert_eq!(login["stage"], "login");
        assert_eq!(login["result"], "ok");
        let row: Value = serde_json::from_str(records.next().unwrap()).unwrap();
        assert!(records.next().is_none());
        assert_eq!(row["stage"], "game_rules");
        assert_eq!(row["game"], "cs2");
        assert!(row["area"].is_null());
        assert_eq!(row["path"], "/v1/game-rules");
        assert_eq!(row["request_id"].as_str().unwrap().len(), 36);
        if status == "400 Bad Request" {
            assert_eq!(row["http_status"], 400);
            assert_eq!(row["control_code"], "bad_request");
            assert_eq!(
                row["response_request_id"],
                "01234567-89ab-4cde-8abc-012345678901"
            );
            assert_eq!(row["reason"], "不支持的请求参数 area");
        } else if body == legacy {
            assert_eq!(row["result"], "invalid_response");
            assert_eq!(row["reason"], "game_rules_schema");
        }
        if expected == 0 {
            assert!(out.contains("sdk_game_rules_validated=1 count=7 rule_version=10001"));
        } else {
            assert!(out.is_empty() && err.contains(diagnostic), "{err}");
        }
    }
}

#[test]
fn rejects_login_denial_and_malformed_credentials() {
    let (build, tls) = gui_login::synthetic_sdk("login");
    for (status, body, diagnostic) in [
        ("401 Unauthorized", "", "http_status=401"),
        (
            "200 OK",
            r#"{"access_token":"","expires_at":1}"#,
            "login_response_invalid_or_expired",
        ),
    ] {
        let fixture = Fixture::new("login", Arc::clone(&tls));
        let mut sdk = fixture.sdk(&build);
        reply(login(&fixture), status, body);
        let (out, err) = sdk.finish(false, 1);
        assert!(out.is_empty());
        assert!(err.contains(diagnostic), "{err}");
        assert!(fixture.listener.accept().is_err());
    }
}

#[test]
fn reports_immediately_then_every_ten_seconds_across_disconnect_and_stop() {
    let (build, tls) = gui_login::synthetic_sdk("heartbeat");
    let fixture = Fixture::new("heartbeat", Arc::clone(&tls));
    let mut sdk = fixture.sdk(&build);
    let pid = sdk.0.id();
    // 以早已过去的首次到期时间验证 204 后仍按原节奏发送同一 Bearer。
    let expires = 1;
    let login_response = login(&fixture);
    let before = status_pipe::read(pid).unwrap();
    assert_eq!(before["state"]["login"], "pending");
    assert_eq!(before["metrics"]["heartbeat_success_total"], 0);
    let denied = std::fs::OpenOptions::new()
        .write(true)
        .open(status_pipe::path(pid))
        .unwrap_err();
    assert_eq!(denied.raw_os_error(), Some(5));
    let start = Instant::now();
    reply(
        login_response,
        "200 OK",
        &json!({"access_token":"fixture-token","expires_at":expires}).to_string(),
    );
    let mut times = Vec::new();
    for round in 0..5 {
        let stream = fixture.request(
            "/v1/sdk/heartbeat",
            &heartbeat_body(),
            Some("fixture-token"),
        );
        times.push(Instant::now());
        match round {
            1 => {
                drop(stream);
                let deadline = Instant::now() + Duration::from_secs(4);
                loop {
                    let after = status_pipe::read(pid).unwrap();
                    assert_eq!(after["state"]["login"], "ready");
                    assert_eq!(after["state"]["driver"], "inactive");
                    assert!(after["uptime_ms"].as_u64() > before["uptime_ms"].as_u64());
                    if after["metrics"]["heartbeat_failure_total"] == 1 {
                        assert_eq!(after["metrics"]["heartbeat_success_total"], 1);
                        assert_eq!(after["state"]["heartbeat_error"], "transport");
                        assert!(
                            after["state"]["heartbeat_last_completed_unix_ms"].as_u64() > Some(0)
                        );
                        println!(
                            "status_schema=1 login=ready heartbeat_error=transport heartbeat_failure_total=1 write_access_denied=5"
                        );
                        break;
                    }
                    assert!(Instant::now() < deadline, "heartbeat status deadline");
                }
            }
            3 => reply(stream, "204 No Content", "unexpected"),
            4 => {
                let stop = Instant::now();
                let (out, err) = sdk.finish(true, 0);
                assert_eq!(out.matches("sdk_heartbeat_ok active=false").count(), 2);
                assert!(err.contains("sdk_heartbeat_failed=response_body"), "{err}");
                assert!(err.contains("sdk_heartbeat_failed=transport"), "{err}");
                assert!(err.contains("sdk_heartbeat_failed=timeout"), "{err}");
                assert!(stop.elapsed() < Duration::from_secs(5));
                assert_eq!(
                    std::fs::File::open(status_pipe::path(pid))
                        .unwrap_err()
                        .raw_os_error(),
                    Some(2)
                );
                println!("stop_inflight_ms={}", stop.elapsed().as_millis());
                drop(stream);
            }
            _ => reply(stream, "204 No Content", ""),
        }
    }
    assert!(times[0] - start < Duration::from_secs(2));
    let intervals: Vec<_> = times
        .windows(2)
        .map(|pair| (pair[1] - pair[0]).as_millis())
        .collect();
    assert!(
        intervals.iter().all(|ms| (9500..=10500).contains(ms)),
        "{intervals:?}"
    );
    assert!(fixture.listener.accept().is_err());
    println!(
        "first_ms={} intervals_ms={intervals:?}",
        (times[0] - start).as_millis()
    );
}
