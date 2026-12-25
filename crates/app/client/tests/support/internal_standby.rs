use super::{Fixture, Running, gui_login, heartbeat_body, login, reply, status_pipe};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
use zeroize::Zeroizing;

const ORIGIN: &str = "https://192.168.56.103:19889";
const PASSWORD: &str = "vpn-config/windows-client/sdktest.password";
const ECHO_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 75, 240);
const EXPECTED_EGRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 75, 225);
const ECHO_TIMEOUT: Duration = Duration::from_secs(3);

fn password_text(bytes: &[u8]) -> Option<&[u8]> {
    let mut end = bytes.len();
    while end > 0 && matches!(bytes[end - 1], b'\r' | b'\n') {
        end -= 1;
    }
    let value = &bytes[..end];
    if value.len() == 6 && value.iter().all(u8::is_ascii_digit) {
        Some(value)
    } else {
        None
    }
}

fn start(exe: &Path, config: &Path, user: &[u8], password: &[u8]) -> Running {
    let mut sdk = Running(
        Command::new(exe)
            .args(["--status-pipe", "--login-standby"])
            .arg(config)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("SDK standby start"),
    );
    write_credentials(&mut sdk.0, user, password);
    sdk
}

fn write_credentials(sdk: &mut Child, user: &[u8], password: &[u8]) {
    // 先登记子进程所有权，写入失败时也由测试回收。
    let input = sdk.stdin.as_mut().expect("SDK stdin pipe");
    for field in [user, password] {
        let size = u16::try_from(field.len()).expect("SDK input frame bound");
        input
            .write_all(&size.to_be_bytes())
            .expect("SDK frame header");
        input.write_all(field).expect("SDK frame payload");
    }
}

fn utc_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .expect("UTC milliseconds")
}

fn safe_uuid(value: Option<&str>) -> Option<&str> {
    let value = value?;
    if value.len() != 36 {
        return None;
    }
    for (index, byte) in value.bytes().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if byte != b'-' {
                return None;
            }
        } else if !byte.is_ascii_hexdigit() {
            return None;
        }
    }
    Some(value)
}

fn failure_record(
    (stage, reason): (&'static str, &'static str),
    status: Option<u16>,
    request_id: Option<&str>,
) -> Value {
    json!({
        "stage": stage, "reason": reason, "http_status": status,
        "response_request_id": safe_uuid(request_id)
    })
}

fn http_status(value: &str) -> Option<u16> {
    if value.len() != 3 || !value.as_bytes().iter().all(u8::is_ascii_digit) {
        return None;
    }
    let status = value.parse().ok()?;
    if (100..=599).contains(&status) {
        Some(status)
    } else {
        None
    }
}

fn control_failure(error: &str) -> Option<Value> {
    // 只按控制面输出的字段顺序取证，服务端错误文本不进入报告。
    let mut fields = error.split(';');
    let code = fields.next()?.strip_prefix("control_code=")?;
    let status = fields.next()?.strip_prefix("http_status=")?;
    let request_id = fields.next()?.strip_prefix("request_id=")?;
    let stage = match fields.next()?.strip_prefix("stage=")? {
        "login" => "login",
        "lines" => "lines",
        "game_rules" => "game_rules",
        "sessions" => "sessions",
        _ => return None,
    };
    if let Some(retry) = fields.next() {
        retry.strip_prefix("retry_after=")?.parse::<u64>().ok()?;
    }
    if fields.next().is_some() {
        return None;
    }
    let reason = match (stage, code) {
        ("login", "login_rejected") => "login_rejected",
        _ => "control_http",
    };
    Some(failure_record(
        (stage, reason),
        http_status(status),
        Some(request_id),
    ))
}

fn failure_line(line: &[u8]) -> Option<Value> {
    let line = std::str::from_utf8(line).ok()?;
    let line = line.strip_suffix('\r').unwrap_or(line);
    let error = if let Some(error) = line.strip_prefix("login_standby_failed=") {
        error
    } else if let Some(error) = line.strip_prefix("sdk_connect_failed=") {
        error
    } else if line.starts_with("sdk_status_start_failed=") {
        return Some(failure_record(("startup", "status_pipe"), None, None));
    } else if let Some(status) = line.strip_prefix("sdk_heartbeat_failed=http_status status=") {
        return Some(failure_record(
            ("heartbeat", "control_http"),
            http_status(status),
            None,
        ));
    } else {
        line
    };
    if error != line && error.starts_with("control_code=") {
        return control_failure(error);
    }
    let kind = match error {
        "login_transport" => ("login", "transport"),
        "lines_transport" => ("lines", "transport"),
        "game_rules_transport" => ("game_rules", "transport"),
        "control_plane_transport" => ("sessions", "transport"),
        "control_plane_timeout" => ("sessions", "timeout"),
        "control_plane_response_read" => ("sessions", "response_read"),
        "control_plane_response_size" => ("sessions", "response_size"),
        "control_plane_response_schema" => ("sessions", "response_schema"),
        "vpn-v02-token" => ("admission", "ticket_format"),
        "vpn-v02-issue-address" => ("sessions", "address"),
        "control_plane_area_unavailable" => ("lines", "area_unavailable"),
        "managed_startup_pipe" | "managed_startup_length" => ("startup", "credential_input"),
        "control_plane_config" | "control_plane_url" | "control_plane_scope" => {
            ("startup", "config")
        }
        "game_process_path" | "sdk_executable_path" => ("startup", "executable_path"),
        "driver_access_denied" => ("driver", "access_denied"),
        "native_udp_assets_unverified" => ("driver", "assets_unverified"),
        "vpn-v02-auth-timeout" => ("admission", "timeout"),
        "vpn-v02-dial-socket" => ("admission", "socket"),
        "vpn-v02-read-timeout" | "vpn-v02-write-timeout" => ("admission", "socket_timeout"),
        "vpn-v02-request-id" => ("admission", "request_id"),
        "vpn-v02-cancelled" | "native_udp_start_cancelled" => ("admission", "cancelled"),
        "vpn-v02-dial-connect" | "vpn-v02-auth-send" | "vpn-v02-auth-receive" => {
            ("admission", "transport")
        }
        "sdk_heartbeat_failed=timeout" => ("heartbeat", "timeout"),
        "sdk_heartbeat_failed=transport" => ("heartbeat", "transport"),
        "sdk_heartbeat_failed=response_body" => ("heartbeat", "response_body"),
        _ if error.starts_with("driver_scm_open_failed: ") => ("driver", "scm_open"),
        _ if error.starts_with("driver_scm_close_failed: ") => ("driver", "scm_close"),
        _ if error.starts_with("native_udp_console_handler: ") => ("startup", "console_handler"),
        _ => return None,
    };
    Some(failure_record(kind, None, None))
}

fn first_sdk_failure(mut stderr: impl Read) -> Option<Value> {
    // 扫描整个输出直至首个可识别错误。超长行整行跳过，避免把截断内容当作诊断。
    let mut chunk = Zeroizing::new([0; 4096]);
    let mut line = Zeroizing::new([0; 4096]);
    let mut length = 0;
    let mut oversized = false;
    loop {
        let count = match stderr.read(&mut chunk[..]) {
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        if count == 0 {
            return if oversized {
                None
            } else {
                failure_line(&line[..length])
            };
        }
        for &byte in &chunk[..count] {
            if byte == b'\n' {
                if !oversized && let Some(failure) = failure_line(&line[..length]) {
                    return Some(failure);
                }
                length = 0;
                oversized = false;
            } else if length == line.len() {
                oversized = true;
            } else {
                line[length] = byte;
                length += 1;
            }
        }
    }
}

fn sdk_failure(sdk: &mut Child, exit: Option<i32>) -> Value {
    let failure = match sdk.stderr.take() {
        Some(stream) => first_sdk_failure(stream),
        None => None,
    };
    sdk_failure_report(failure, exit)
}

fn sdk_failure_report(failure: Option<Value>, exit: Option<i32>) -> Value {
    let mut record = match failure {
        Some(record) => record,
        None => failure_record(("unknown", "unknown"), None, None),
    };
    record["result"] = json!("failed");
    record["observed_unix_ms"] = json!(utc_ms());
    record["exit_code"] = json!(exit);
    record
}

fn sample(sdk: &mut Child) -> Value {
    let pid = sdk.id();
    let sample = status_pipe::read(pid);
    if let Some(exit) = sdk.try_wait().expect("SDK status") {
        println!("{}", sdk_failure(sdk, exit.code()));
        panic!("SDK exited before acceptance completed");
    }
    sample.expect("read SDK status")
}

#[test]
fn failure_diagnostics_find_cli_errors_after_unrecognized_output() {
    const ID: &str = "01234567-89ab-4cde-8abc-012345678901";
    // 超长行的后半段即使像真实错误也必须跳过，下一行仍可作为证据。
    let mut stderr = vec![b'x'; 9000];
    stderr.extend_from_slice(b"sdk_connect_failed=driver_access_denied\r\n\xff\n");
    stderr.extend_from_slice(
        format!("login_standby_failed=control_code=login_rejected;http_status=401;request_id={ID};stage=login\r\n").as_bytes(),
    );
    stderr.extend_from_slice(b"driver_scm_close_failed: synthetic cleanup detail\n");
    let failure = sdk_failure_report(first_sdk_failure(stderr.as_slice()), Some(1));
    assert_eq!(failure["stage"], "login");
    assert_eq!(failure["reason"], "login_rejected");
    assert_eq!(failure["http_status"], 401);
    assert_eq!(failure["response_request_id"], ID);
    assert_eq!(failure["exit_code"], 1);
    assert_eq!(failure["result"], "failed");
    assert!(failure["observed_unix_ms"].as_u64().is_some());

    let stderr = format!(
        "sdk_connect_failed=control_code=synthetic-private-code;http_status=429;request_id={ID};stage=sessions;retry_after=10"
    );
    let failure = first_sdk_failure(stderr.as_bytes()).expect("connect HTTP evidence");
    assert_eq!(
        failure,
        json!({"stage":"sessions","reason":"control_http","http_status":429,"response_request_id":ID})
    );
}

#[test]
fn failure_diagnostics_redact_local_and_unknown_errors() {
    for (stderr, stage, reason) in [
        ("driver_access_denied", "driver", "access_denied"),
        ("vpn-v02-token", "admission", "ticket_format"),
        (
            "control_plane_response_schema",
            "sessions",
            "response_schema",
        ),
        ("vpn-v02-token synthetic-raw-ticket", "unknown", "unknown"),
        (
            "driver_scm_open_failed: synthetic-account",
            "driver",
            "scm_open",
        ),
        (
            "sdk_connect_failed=game_process_path",
            "startup",
            "executable_path",
        ),
        (
            "sdk_status_start_failed=synthetic-path",
            "startup",
            "status_pipe",
        ),
        (
            "native_udp_console_handler: synthetic-system-detail",
            "startup",
            "console_handler",
        ),
        (
            "login_standby_failed=managed_startup_pipe",
            "startup",
            "credential_input",
        ),
        (
            "sdk_connect_failed=synthetic-password",
            "unknown",
            "unknown",
        ),
        ("", "unknown", "unknown"),
    ] {
        let failure = sdk_failure_report(first_sdk_failure(stderr.as_bytes()), Some(1));
        assert_eq!(failure["stage"], stage);
        assert_eq!(failure["reason"], reason);
        assert!(failure["http_status"].is_null());
        assert!(failure["response_request_id"].is_null());
        assert!(!failure.to_string().contains("synthetic-"));
    }
}

#[test]
fn failure_diagnostics_validate_http_fields_without_mixing_lines() {
    let stderr = b"sdk_connect_failed=control_code=synthetic-code;http_status=600;request_id=synthetic-identity;stage=game_rules\nhttp_status=401;request_id=01234567-89ab-4cde-8abc-012345678901";
    let failure = first_sdk_failure(stderr.as_slice()).expect("known HTTP stage");
    assert_eq!(
        failure,
        json!({"stage":"game_rules","reason":"control_http","http_status":null,"response_request_id":null})
    );
    let stderr = b"login_standby_failed=control_code=fake;http_status=401;request_id=01234567-89ab-4cde-8abc-012345678901;stage=login_private";
    assert!(first_sdk_failure(stderr.as_slice()).is_none());
    let stderr = b"sdk_connect_failed=control_code=fake;http_status=401;request_id=01234567-89ab-4cde-8abc-012345678901;stage=login;unexpected=private";
    assert!(first_sdk_failure(stderr.as_slice()).is_none());
}

fn wait_for_heartbeat(sdk: &mut Running, expected: u64, previous: &mut String) {
    let deadline = Instant::now() + Duration::from_secs(25);
    let mut observed_login = expected > 1;
    while Instant::now() < deadline {
        let value = sample(&mut sdk.0);
        let state = &value["state"];
        assert_eq!(state["driver"], "inactive");
        if !observed_login && state["login"] == "ready" {
            observed_login = true;
            println!(
                "{}",
                json!({"stage":"login", "result":"ready", "observed_unix_ms":utc_ms()})
            );
        }
        let ok = value["metrics"]["heartbeat_success_total"]
            .as_u64()
            .expect("heartbeat success counter");
        let failed = value["metrics"]["heartbeat_failure_total"]
            .as_u64()
            .expect("heartbeat failure counter");
        if failed > 0 || ok >= expected {
            let id = safe_uuid(state["heartbeat_request_id"].as_str());
            let echoed = safe_uuid(state["heartbeat_response_request_id"].as_str());
            println!(
                "{}",
                json!({
                    "stage":"heartbeat", "completed_unix_ms":state["heartbeat_last_completed_unix_ms"].as_u64(),
                    "http_status":state["heartbeat_http_status"].as_u64(),
                    "local_request_id":id, "response_request_id":echoed, "success_total":ok,
                    "failure_total":failed, "driver":"inactive"
                })
            );
            assert_eq!(failed, 0, "SDK heartbeat failed");
            assert_eq!(state["heartbeat_http_status"], 204);
            assert_eq!(ok, expected, "heartbeat observation gap");
            assert!(state["heartbeat_last_completed_unix_ms"].as_u64() > Some(0));
            assert!(observed_login);
            let id = id.expect("heartbeat local UUID");
            assert!(id != previous.as_str(), "heartbeat UUID reused");
            id.clone_into(previous);
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    println!(
        "{}",
        json!({"stage":"heartbeat", "result":"deadline", "observed_unix_ms":utc_ms()})
    );
    panic!("SDK heartbeat acceptance deadline");
}

fn stop(sdk: &mut Running) {
    let pid = sdk.0.id();
    sdk.0
        .stdin
        .take()
        .expect("SDK stdin pipe")
        .write_all(b"Q")
        .expect("SDK standby quit");
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        if let Some(exit) = sdk.0.try_wait().expect("SDK exit status") {
            if !exit.success() {
                println!("{}", sdk_failure(&mut sdk.0, exit.code()));
            }
            let pipe_removed = matches!(File::open(status_pipe::path(pid)), Err(error) if error.raw_os_error() == Some(2));
            println!(
                "{}",
                json!({"stage":"exit", "observed_unix_ms":utc_ms(), "exit_code":exit.code(), "pipe_removed":pipe_removed})
            );
            assert!(exit.success() && pipe_removed, "SDK standby cleanup");
            return;
        }
        assert!(Instant::now() < deadline, "SDK standby exit deadline");
        std::thread::sleep(Duration::from_millis(15));
    }
}

struct ConfigFile(PathBuf);

impl Drop for ConfigFile {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_file(&self.0) {
            if std::thread::panicking() {
                eprintln!(
                    "standby_config_cleanup_failed os_error={:?}",
                    error.raw_os_error()
                );
            } else {
                panic!("remove standby temporary config: {error}");
            }
        }
    }
}

#[test]
#[ignore = "requires authorized internal deployment and provisioned local Windows test credential"]
fn internal_release_login_and_two_heartbeats() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let (exe, binary) = approved_binary(&root);
    let config = write_config(&json!({"version":1, "control_plane":ORIGIN}));
    let secret = provisioned_password(&root);
    let mut sdk = start(
        &exe,
        &config.0,
        b"sdktest",
        password_text(&secret).expect("invalid provisioned SDK password"),
    );
    drop(binary);
    drop(secret);
    let mut previous = String::new();
    wait_for_heartbeat(&mut sdk, 1, &mut previous);
    wait_for_heartbeat(&mut sdk, 2, &mut previous);
    stop(&mut sdk);
    let config_path = config.0.clone();
    drop(config);
    assert!(!config_path.exists(), "standby config still present");
}

fn approved_binary(root: &Path) -> (PathBuf, File) {
    let expected_sha256 =
        std::env::var("SVPN_STANDBY_EXPECTED_SHA256").expect("set the approved SDK SHA-256");
    assert!(
        expected_sha256.len() == 64 && expected_sha256.as_bytes().iter().all(u8::is_ascii_hexdigit),
        "invalid approved SDK SHA-256"
    );
    let exe = root.join("target/release/simple-vpn-client.exe");
    // 先确认批准的工件，防止 Cargo 重建后误用其他二进制发起联调。
    let mut binary = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&exe)
        .expect("open approved SDK artifact");
    let mut digest = Sha256::new();
    std::io::copy(&mut binary, &mut digest).expect("hash approved SDK artifact");
    assert!(
        format!("{:x}", digest.finalize()).eq_ignore_ascii_case(&expected_sha256),
        "SDK artifact mismatch"
    );
    (exe, binary)
}

fn write_config(value: &Value) -> ConfigFile {
    let mut nonce = [0; 8];
    getrandom::fill(&mut nonce).expect("standby config nonce");
    let path = std::env::temp_dir().join(format!(
        "sdk-internal-{:016x}.json",
        u64::from_ne_bytes(nonce)
    ));
    let mut output = File::create_new(&path).expect("create standby config");
    let config = ConfigFile(path);
    writeln!(output, "{value}").expect("write SDK config");
    config
}

fn provisioned_password(root: &Path) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::new());
    File::open(root.join(PASSWORD))
        .expect("open provisioned SDK password")
        .take(64)
        .read_to_end(&mut bytes)
        .expect("read provisioned SDK password");
    assert!(bytes.len() < 64, "invalid provisioned SDK password");
    bytes
}

// 独立进程组接收 Ctrl+Break，避免对工作台或其他进程广播。
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetConsoleProcessList(processes: *mut u32, capacity: u32) -> u32;
    fn GenerateConsoleCtrlEvent(event: u32, group: u32) -> i32;
}

struct ConnectRun(Child);

impl ConnectRun {
    fn stop(&mut self) -> std::process::ExitStatus {
        let child = &mut self.0;
        if let Some(exit) = child.try_wait().expect("SDK connection process state") {
            return exit;
        }
        // 子进程组号为启动时的 PID，正常入口用 Ctrl+Break 执行下线和驱动回收。
        let sent = unsafe { GenerateConsoleCtrlEvent(1, child.id()) };
        assert_ne!(sent, 0, "send SDK Ctrl+Break");
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if let Some(exit) = child.try_wait().expect("SDK connection exit state") {
                return exit;
            }
            assert!(Instant::now() < deadline, "SDK connection exit deadline");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for ConnectRun {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            // 让 SDK 自行清理驱动。退出无法确认时保留进程和现场供排查。
            let sent = unsafe { GenerateConsoleCtrlEvent(1, self.0.id()) };
            if sent == 0 {
                eprintln!("connect_cleanup_signal_failed");
                return;
            }
            let deadline = Instant::now() + Duration::from_secs(8);
            while Instant::now() < deadline {
                match self.0.try_wait() {
                    Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                    Ok(Some(_)) => return,
                    Err(_) => break,
                }
            }
            eprintln!("connect_cleanup_exit_unconfirmed");
        }
    }
}

fn wait_for_connect(sdk: &mut Child) -> Value {
    let deadline = Instant::now() + Duration::from_secs(28);
    while Instant::now() < deadline {
        let sample = sample(sdk);
        let state = &sample["state"];
        assert_eq!(sample["metrics"]["heartbeat_failure_total"], 0);
        if state["admission"] == "ready"
            && state["session"] == "ready"
            && state["driver"] == "ready"
            && state["worker"] == "ready"
            && state["heartbeat_http_status"] == 204
        {
            return sample;
        }
        assert_ne!(state["driver"], "failed");
        assert_ne!(state["admission"], "failed");
        std::thread::sleep(Duration::from_millis(40));
    }
    panic!("SDK connection readiness deadline");
}

fn hex_id(value: &Value, width: usize) -> Option<&str> {
    let id = value.as_str()?;
    if id.len() == width && id.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        Some(id)
    } else {
        None
    }
}

fn report_connect(sample: &Value) {
    let state = &sample["state"];
    let operation = &state["operation"];
    let operation_id = hex_id(&operation["operation_id"], 32).expect("SDK operation ID");
    let auth_id = hex_id(&operation["udp_auth_request_id"], 16).expect("SDK UDP auth ID");
    let request_ids = operation["http_request_ids"]
        .as_array()
        .expect("SDK operation requests");
    let mut safe_ids = Vec::with_capacity(request_ids.len());
    for request in request_ids {
        safe_ids.push(safe_uuid(request.as_str()).expect("SDK operation HTTP UUID"));
    }
    println!(
        "{}",
        json!({
            "stage":"connect_ready", "observed_unix_ms":utc_ms(),
            "operation_id":operation_id, "http_request_ids":safe_ids, "udp_auth_request_id":auth_id,
            "driver":"ready", "worker":"ready", "heartbeat_http_status":204,
            "heartbeat_completed_unix_ms":state["heartbeat_last_completed_unix_ms"].as_u64(),
            "heartbeat_request_id":safe_uuid(state["heartbeat_request_id"].as_str()),
            "heartbeat_response_request_id":safe_uuid(state["heartbeat_response_request_id"].as_str())
        })
    );
}

struct EchoListener {
    tcp: TcpListener,
    udp: UdpSocket,
}

impl EchoListener {
    fn bind() -> std::io::Result<Self> {
        // 独占绑定指定地址和端口。任一绑定失败即释放已打开的监听。
        let tcp = TcpListener::bind((ECHO_ADDRESS, 39171))?;
        tcp.set_nonblocking(true)?;
        let udp = UdpSocket::bind((ECHO_ADDRESS, 39172))?;
        udp.set_read_timeout(Some(ECHO_TIMEOUT))?;
        udp.set_write_timeout(Some(ECHO_TIMEOUT))?;
        Ok(Self { tcp, udp })
    }

    fn receive_udp(&self, target: bool, expected: &[u8; 16]) -> std::io::Result<()> {
        let mut bytes = [0; 64];
        let (size, source) = self.udp.recv_from(&mut bytes)?;
        check_echo("UDP", source, target, &bytes[..size], expected)?;
        if self.udp.send_to(expected, source)? != expected.len() {
            return Err(std::io::Error::other("short UDP echo"));
        }
        Ok(())
    }

    fn receive_tcp(&self, target: bool, expected: &[u8; 16]) -> std::io::Result<()> {
        let deadline = Instant::now() + ECHO_TIMEOUT;
        let (mut stream, source) = loop {
            match self.tcp.accept() {
                Ok(connection) => break connection,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(error) => return Err(error),
            }
        };
        stream.set_read_timeout(Some(ECHO_TIMEOUT))?;
        stream.set_write_timeout(Some(ECHO_TIMEOUT))?;
        let mut bytes = [0; 16];
        stream.read_exact(&mut bytes)?;
        check_echo("TCP", source, target, &bytes, expected)?;
        stream.write_all(expected)
    }
}

fn check_echo(
    protocol: &str,
    source: SocketAddr,
    target: bool,
    bytes: &[u8],
    expected: &[u8; 16],
) -> std::io::Result<()> {
    let via_node = source.ip() == EXPECTED_EGRESS && (41000..=41127).contains(&source.port());
    let valid_source = if target {
        via_node
    } else {
        source.ip() == ECHO_ADDRESS
    };
    println!(
        "{}",
        json!({
            "stage":"echo", "observed_unix_ms":utc_ms(), "protocol":protocol,
            "target_process":target, "source":source.to_string(), "expected_source":valid_source
        })
    );
    if bytes != expected || !valid_source {
        return Err(std::io::Error::other("echo payload or source mismatch"));
    }
    Ok(())
}

fn observe_echo(listener: &EchoListener, exe: &Path, target: bool) -> std::io::Result<()> {
    let mut token = [0; 16];
    getrandom::fill(&mut token).map_err(|_| std::io::Error::other("echo token"))?;
    let child = Command::new(exe)
        .args([
            "internal_standby::internal_connect_echo_sender",
            "--ignored",
            "--exact",
        ])
        .env(
            "SVPN_INTERNAL_ECHO_CHILD",
            format!("{:032x}", u128::from_be_bytes(token)),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let mut sender = Running(child);
    listener.receive_udp(target, &token)?;
    listener.receive_tcp(target, &token)?;
    let deadline = Instant::now() + ECHO_TIMEOUT;
    loop {
        if let Some(exit) = sender.0.try_wait()? {
            return if exit.success() {
                Ok(())
            } else {
                Err(std::io::Error::other("echo sender failed"))
            };
        }
        if Instant::now() >= deadline {
            return Err(std::io::Error::other("echo sender exit deadline"));
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

#[test]
#[ignore = "helper for the explicitly authorized internal echo acceptance"]
fn internal_connect_echo_sender() {
    let token = std::env::var("SVPN_INTERNAL_ECHO_CHILD").expect("echo test token");
    assert_eq!(token.len(), 32);
    let payload = u128::from_str_radix(&token, 16)
        .expect("echo token format")
        .to_be_bytes();
    let udp = UdpSocket::bind((ECHO_ADDRESS, 0)).unwrap();
    udp.set_read_timeout(Some(ECHO_TIMEOUT)).unwrap();
    udp.set_write_timeout(Some(ECHO_TIMEOUT)).unwrap();
    udp.connect((ECHO_ADDRESS, 39172)).unwrap();
    assert_eq!(udp.send(&payload).unwrap(), payload.len());
    let mut bytes = [0; 64];
    let size = udp.recv(&mut bytes).unwrap();
    assert_eq!(bytes[..size], payload);
    let address = SocketAddr::from((ECHO_ADDRESS, 39171));
    let mut tcp = TcpStream::connect_timeout(&address, ECHO_TIMEOUT).unwrap();
    tcp.set_read_timeout(Some(ECHO_TIMEOUT)).unwrap();
    tcp.set_write_timeout(Some(ECHO_TIMEOUT)).unwrap();
    tcp.write_all(&payload).unwrap();
    let mut bytes = [0; 16];
    tcp.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, payload);
}

#[test]
#[ignore = "requires authorized internal deployment and approved Windows driver"]
fn internal_release_connect_testgame() {
    let mut console_process = 0;
    // 没有可用于定向 Ctrl+Break 的控制台时，在读取凭据和联网前失败。
    assert_ne!(
        unsafe { GetConsoleProcessList(&raw mut console_process, 1) },
        0,
        "SDK test requires a shared console"
    );
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let (exe, binary) = approved_binary(&root);
    let assets = Path::new("C:/Users/admin/Desktop/rustclient");
    let target = std::env::current_exe().expect("test process path");
    let listener = match EchoListener::bind() {
        Ok(listener) => Some(listener),
        Err(error) => {
            println!(
                "{}",
                json!({"stage":"echo","result":"not_run","os_error":error.raw_os_error()})
            );
            None
        }
    };
    let config = write_config(&json!({
        "control_plane":ORIGIN,
        "nfapi_dll":assets.join("nfapi.dll"),
        "driver_sys":assets.join("netfilter2.sys")
    }));
    let secret = provisioned_password(&root);
    let child = Command::new(exe)
        .args(["--status-pipe", "--connect"])
        .arg(&config.0)
        .args(["testgame", "testhk"])
        .arg(&target)
        .creation_flags(0x0000_0200)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start SDK connect");
    let mut session = ConnectRun(child);
    drop(binary);
    write_credentials(
        &mut session.0,
        b"sdktest",
        password_text(&secret).expect("invalid provisioned SDK password"),
    );
    drop(secret);
    let ready = wait_for_connect(&mut session.0);
    report_connect(&ready);
    // 目标进程保持到两种回显完成。第二次启动产生独立 PID，使用相同目标作直连对照。
    let echo_result = match listener {
        Some(listener) => match observe_echo(&listener, &target, true) {
            Ok(()) => observe_echo(&listener, &target, false),
            Err(error) => Err(error),
        },
        None => Ok(()),
    };
    let exit = session.stop();
    if !exit.success() {
        println!("{}", sdk_failure(&mut session.0, exit.code()));
    }
    let pid = session.0.id();
    let pipe_removed =
        matches!(File::open(status_pipe::path(pid)), Err(error) if error.raw_os_error() == Some(2));
    println!(
        "{}",
        json!({"stage":"connect_exit","observed_unix_ms":utc_ms(),"exit_code":exit.code(),"pipe_removed":pipe_removed})
    );
    assert!(exit.success() && pipe_removed, "SDK connect exit");
    echo_result.expect("bounded internal echo verification");
}

#[test]
fn internal_standby_helpers_with_synthetic_tls() {
    const REQUEST_ID: &str = "01234567-89ab-4cde-8abc-012345678901";
    assert_eq!(password_text(b"000042\r\n"), Some(b"000042".as_slice()));
    assert!(password_text(b"123\n456").is_none());
    assert!(password_text(b"1234567").is_none());
    assert!(safe_uuid(Some("01234567-89ab-4cde-8abc-01234567890")).is_none());
    let (build, tls) = gui_login::synthetic_sdk("internal-standby");
    let fixture = Fixture::new("internal-standby", tls);
    let exe = build.0.join("release/simple-vpn-client.exe");
    let mut sdk = start(
        &exe,
        &fixture.dir.join("config.json"),
        b"fixture",
        b"fixture-password",
    );
    let login_response = login(&fixture);
    reply(
        login_response,
        "200 OK",
        &json!({"access_token":"fixture-token","expires_at":utc_ms() / 1000 + 120}).to_string(),
    );
    let mut previous = String::new();
    for count in 1..=2 {
        reply(
            fixture.request(
                "/v1/sdk/heartbeat",
                &heartbeat_body(),
                Some("fixture-token"),
            ),
            "204 No Content",
            "",
        );
        // 等待 SDK 消费每次响应再推进用例。
        wait_for_heartbeat(&mut sdk, count, &mut previous);
    }
    stop(&mut sdk);
    let mut denied = start(
        &exe,
        &fixture.dir.join("config.json"),
        b"fixture",
        b"fixture-password",
    );
    reply(
        login(&fixture),
        "401 Unauthorized",
        &json!({"code":"unauthenticated", "request_id":REQUEST_ID}).to_string(),
    );
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        if let Some(exit) = denied.0.try_wait().expect("synthetic denial exit") {
            assert_eq!(exit.code(), Some(1));
            let failure = sdk_failure(&mut denied.0, exit.code());
            assert_eq!(failure["http_status"], 401);
            assert_eq!(failure["response_request_id"], REQUEST_ID);
            println!("{failure}");
            return;
        }
        assert!(Instant::now() < deadline, "synthetic denial deadline");
        std::thread::sleep(Duration::from_millis(15));
    }
}
