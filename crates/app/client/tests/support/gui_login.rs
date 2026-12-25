use super::{Fixture, Running, login, reply, status_pipe};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use rustls::{
    RootCertStore, ServerConfig, pki_types::PrivatePkcs8KeyDer, server::WebPkiClientVerifier,
};
use serde_json::{Value, json};
use std::{
    os::windows::io::AsRawHandle,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr::null_mut,
    sync::Arc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, WAIT_OBJECT_0, WPARAM},
    System::Threading::WaitForSingleObject,
    UI::WindowsAndMessaging::{
        CB_GETCOUNT, CB_GETCURSEL, CB_SETCURSEL, FindWindowExW, GetDlgItem,
        GetWindowThreadProcessId, SMTO_ABORTIFHUNG, SMTO_BLOCK, SendMessageTimeoutW, WM_CLOSE,
        WM_COMMAND, WM_GETTEXTLENGTH, WM_SETTEXT,
    },
};

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}

fn window(pid: u32) -> HWND {
    let class = wide("SimpleVpnAccelerator");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut handle = null_mut();
        loop {
            handle = unsafe { FindWindowExW(null_mut(), handle, class.as_ptr(), null_mut()) };
            if handle.is_null() {
                break;
            }
            let mut owner = 0;
            unsafe { GetWindowThreadProcessId(handle, &raw mut owner) };
            if owner == pid && !unsafe { GetDlgItem(handle, 113) }.is_null() {
                return handle;
            }
        }
        assert!(
            Instant::now() < deadline,
            "GUI window and controls deadline"
        );
        thread::park_timeout(Duration::from_millis(15));
    }
}

fn control(owner: HWND, pid: u32, id: i32) -> HWND {
    let handle = unsafe { GetDlgItem(owner, id) };
    assert!(!handle.is_null(), "GUI control {id}");
    let mut actual = 0;
    unsafe { GetWindowThreadProcessId(handle, &raw mut actual) };
    assert_eq!(actual, pid, "GUI control {id} owner PID");
    handle
}

fn send(handle: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> usize {
    let mut result = 0;
    let delivered = unsafe {
        SendMessageTimeoutW(
            handle,
            message,
            wparam,
            lparam,
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            2000,
            &raw mut result,
        )
    };
    assert_ne!(delivered, 0, "GUI message delivery {message:#x}");
    result
}

fn set_input(handle: HWND, value: &str) {
    let value = wide(value);
    assert_ne!(send(handle, WM_SETTEXT, 0, value.as_ptr() as LPARAM), 0);
}

fn wait_for_result(pid: u32) -> Value {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let sample = status_pipe::read(pid).unwrap();
        assert_eq!(sample["state"]["driver"], "inactive");
        let stages = &sample["state"]["gui"];
        if matches!(stages["result"]["state"].as_str(), Some("ready" | "failed")) {
            return stages.clone();
        }
        assert!(Instant::now() < deadline, "GUI result deadline: {stages}");
    }
}

fn assert_clean_close(owner: HWND, pid: u32, sdk: &mut Running, already_closing: bool) -> Value {
    if !already_closing {
        send(owner, WM_CLOSE, 0, 0);
    }
    let (_, stderr) = sdk.finish(false, 0);
    // 本机固定运维端口可能已有其他 SDK 占用，诊断行可与关闭事件共存。
    let mut closed = None;
    for line in stderr.lines() {
        if line.starts_with("sdk_ops_start_failed=") && line.contains("10048") {
            continue;
        }
        let event: Value = match serde_json::from_str(line) {
            Ok(event) => event,
            Err(error) => panic!("unexpected GUI stderr: {error}: {line}"),
        };
        assert_eq!(event["event"], "sdk_gui_closed");
        assert!(closed.replace(event).is_none(), "duplicate close event");
    }
    let closed = closed.expect("GUI close event");
    assert_eq!(closed["event"], "sdk_gui_closed");
    assert_eq!(closed["gui"]["close"]["state"], "ready");
    for (_, stage) in closed["gui"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(_, value)| !value.is_null())
    {
        let start = stage["started_at_unix_ms"].as_u64().unwrap();
        let end = stage["completed_at_unix_ms"].as_u64().unwrap();
        assert!(end >= start && start > 0);
    }
    assert_eq!(
        std::fs::File::open(status_pipe::path(pid))
            .unwrap_err()
            .raw_os_error(),
        Some(2)
    );
    closed
}

fn start_gui(fixture: &Fixture, trace: Option<bool>, binary: &Path) -> Running {
    let exe = fixture.dir.join("simple-vpn-client.exe");
    std::fs::copy(binary, &exe).unwrap();
    let mut config = json!({
        "control_plane": format!("https://{}", fixture.listener.local_addr().unwrap()),
        "nfapi_dll": "unused.dll",
        "driver_sys": "unused.sys"
    });
    if let Some(trace) = trace {
        config["trace"] = json!(trace);
    }
    std::fs::write(fixture.dir.join("sdk-client.json"), config.to_string()).unwrap();
    Running(
        Command::new(&exe)
            .env("LOCALAPPDATA", fixture.dir.join("local-app-data"))
            .args(if trace == Some(true) {
                &["--gui"][..]
            } else {
                &["--status-pipe", "--gui"][..]
            })
            .creation_flags(0x0800_0000)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    )
}

#[test]
fn real_gui_trace_is_opt_in_and_cleans_up_status_pipe() {
    let (_build, tls) = synthetic_sdk("trace");
    for trace in [None, Some(false), Some(true)] {
        let fixture = Fixture::new("gui-trace", Arc::clone(&tls));
        let mut sdk = start_gui(
            &fixture,
            trace,
            Path::new(env!("CARGO_BIN_EXE_simple-vpn-client")),
        );
        let pid = sdk.0.id();
        let owner = window(pid);
        let sample = status_pipe::read(pid).unwrap();
        let trace_sample = sample["metrics"].get("trace");
        if trace == Some(true) {
            let observed = trace_sample.unwrap();
            assert_eq!(observed["events"].as_array().unwrap().len(), 1);
            let event = &observed["events"][0];
            assert_eq!(event["stage"], "gui");
            assert_eq!(event["result"], "started");
            assert!(event["endpoint_id"].is_null() && event["flow_id"].is_null());
            assert!(event["elapsed_us"].as_u64().is_some());
            assert!(observed["started_at_unix_ms"].as_u64().is_some());
            assert_eq!(observed["pending"], 0);
            assert_eq!(observed["dropped_total"], 0);
            let next = status_pipe::read(pid).unwrap();
            assert_eq!(next["metrics"]["trace"]["events"], json!([]));
            println!("{observed}");
        } else {
            assert!(trace_sample.is_none());
        }
        assert_clean_close(owner, pid, &mut sdk, false);
    }
}

pub(super) struct FixtureBuild(pub(super) PathBuf);

impl Drop for FixtureBuild {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0) {
            assert!(
                std::thread::panicking(),
                "清理合成 SDK 构建目录失败: {error}"
            );
            eprintln!("清理合成 SDK 构建目录失败: {error}");
        }
    }
}

pub(super) fn synthetic_sdk(label: &str) -> (FixtureBuild, Arc<ServerConfig>) {
    synthetic_sdk_with(label, keep_sources)
}

fn keep_sources(_: &Path) {}

fn synthetic_sdk_with(
    label: &str,
    prepare: impl FnOnce(&Path),
) -> (FixtureBuild, Arc<ServerConfig>) {
    let (build, tls) = provision_and_build(label, prepare);
    std::fs::remove_file(build.0.join("workspace/vpn-config/sdk/sdk-identity.pem")).unwrap();
    (build, tls)
}

fn provision_and_build(
    label: &str,
    prepare: impl FnOnce(&Path),
) -> (FixtureBuild, Arc<ServerConfig>) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);

    let server_key = KeyPair::generate().unwrap();
    let mut server_params = CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();
    let client_key = KeyPair::generate().unwrap();
    let mut client_params = CertificateParams::default();
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let client_cert = client_params.signed_by(&client_key, &issuer).unwrap();

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .unwrap();
    let tls = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server_cert.der().clone()],
            PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
        )
        .unwrap();

    // 每次测试生成新身份。子 Cargo 使用独占目录，避免等待外层测试的构建锁。
    let directory =
        std::env::temp_dir().join(format!("vpn-gui-mtls-{label}-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let build = FixtureBuild(directory);
    let private_pem = zeroize::Zeroizing::new(client_key.serialize_pem());
    let identity = zeroize::Zeroizing::new(client_cert.pem() + private_pem.as_str());
    // 独立工作区沿用正式文件名，测试凭据只写入该临时目录。
    let workspace = build.0.join("workspace");
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../fixtures/stage-sdk-workspace.ps1");
    let staged = Command::new("powershell.exe")
        .args(["-NoProfile", "-File"])
        .arg(script)
        .arg(&workspace)
        .status()
        .unwrap();
    assert!(staged.success(), "准备回环测试工作区失败");
    prepare(&workspace);
    let certificates = workspace.join("vpn-config");
    let identity_file = certificates.join("sdk/sdk-identity.pem");
    std::fs::write(certificates.join("ca/ca.pem"), ca.pem()).unwrap();
    std::fs::write(&identity_file, identity.as_bytes()).unwrap();
    build_fixture(&build, &workspace, true);
    (build, Arc::new(tls))
}

fn build_fixture(build: &FixtureBuild, workspace: &Path, expect_success: bool) {
    let mut child = Command::new(env!("CARGO"))
        .current_dir(workspace)
        .args([
            "build",
            "--locked",
            "--offline",
            "--release",
            "--package",
            "simple-vpn-client",
            "--bins",
        ])
        .env("CARGO_TARGET_DIR", &build.0)
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(build.0.join("cargo.log")).unwrap())
        .spawn()
        .unwrap();
    // 等待构建进程退出。超时同时结束其编译子进程，再清理临时身份。
    if unsafe { WaitForSingleObject(child.as_raw_handle(), 300_000) } != WAIT_OBJECT_0 {
        let killed = Command::new("taskkill.exe")
            .args(["/F", "/T", "/PID", &child.id().to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !killed.is_ok_and(|status| status.success()) {
            eprintln!("合成 SDK 构建进程树清理失败");
            if let Err(error) = child.kill() {
                eprintln!("合成 SDK 构建进程清理失败: {error}");
            }
        }
        panic!("合成 SDK 构建未在 300 秒内退出");
    }
    let result = child.wait().unwrap();
    let log = std::fs::read_to_string(build.0.join("cargo.log")).unwrap();
    assert_eq!(
        result.success(),
        expect_success,
        "合成构建退出码 {result}: {log}"
    );
    if !expect_success {
        assert!(log.contains("udp32.bin"), "未定位到 UDP 构建输入: {log}");
    }
}

#[test]
fn embeds_only_the_provisioned_udp_key_and_rebuilds_on_rotation() {
    let (build, _tls) = provision_and_build("udp-key", keep_sources);
    let workspace = build.0.join("workspace");
    let key = workspace.join("vpn-config/vpn-keys/udp32.bin");
    let original = std::fs::read(&key).unwrap();
    let binary = build.0.join("release/simple-vpn-client.exe");
    assert_eq!(original.len(), 32);
    assert!(contains_key(&std::fs::read(&binary).unwrap(), &original));
    // 仅替换密钥，确认 Cargo 感知换钥并丢弃旧值。
    let mut rotated = original.clone();
    rotated[0] ^= 1;
    std::fs::write(&key, &rotated).unwrap();
    build_fixture(&build, &workspace, true);
    let updated = std::fs::read(binary).unwrap();
    assert!(contains_key(&updated, &rotated));
    assert!(!contains_key(&updated, &original));
    // 缺失或长度有误时，即使已经成功构建过也必须失败。
    std::fs::remove_file(&key).unwrap();
    build_fixture(&build, &workspace, false);
    for size in [0, 31, 33] {
        std::fs::write(&key, vec![0; size]).unwrap();
        build_fixture(&build, &workspace, false);
    }
}

fn contains_key(binary: &[u8], key: &[u8]) -> bool {
    for window in binary.windows(key.len()) {
        if window == key {
            return true;
        }
    }
    false
}

fn login_expiry() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 60
}

fn control_text(handle: HWND) -> String {
    use windows_sys::Win32::UI::WindowsAndMessaging::WM_GETTEXT;
    let mut text = [0_u16; 4096];
    let count = send(handle, WM_GETTEXT, text.len(), text.as_mut_ptr() as LPARAM);
    String::from_utf16(&text[..count]).unwrap()
}

fn visible_text(owner: HWND, pid: u32, id: i32, expected: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::IsWindowVisible;
    let handle = control(owner, pid, id);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let actual = control_text(handle);
        if actual.contains(expected) && unsafe { IsWindowVisible(handle) } != 0 {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "control {id} expected {expected:?}, got {actual:?}"
        );
        thread::yield_now();
    }
}

fn choose_game(owner: HWND, pid: u32, index: usize) {
    let game = control(owner, pid, 114);
    assert_eq!(send(game, CB_SETCURSEL, index, 0), index);
    send(owner, WM_COMMAND, (1 << 16) | 0x0072, game as LPARAM);
}

fn click(owner: HWND, pid: u32, id: i32) {
    send(
        owner,
        WM_COMMAND,
        usize::try_from(id).unwrap(),
        control(owner, pid, id) as LPARAM,
    );
}

fn is_enabled(owner: HWND, pid: u32, id: i32) -> bool {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;
    unsafe { IsWindowEnabled(control(owner, pid, id)) != 0 }
}

fn report_gui(case: &str, owner: HWND, pid: u32) {
    let snapshot = status_pipe::read(pid).unwrap();
    assert_eq!(snapshot["state"]["driver"], "inactive");
    let state = &snapshot["state"]["gui"];
    println!(
        "UI_EVIDENCE {}",
        json!({
            "case": case,
            "account": control_text(control(owner, pid, 119)),
            "status": control_text(control(owner, pid, 113)),
            "log": control_text(control(owner, pid, 120)),
            "accelerate_enabled": is_enabled(owner, pid, 102),
            "authentication": state["http_login"],
            "directory": state["lines"],
            "result": state["result"],
            "driver": snapshot["state"]["driver"],
        })
    );
}

#[test]
fn observes_real_gui_login_lines_failures_and_close() {
    let (build, tls) = synthetic_sdk("gui");
    let binary = build.0.join("release/simple-vpn-client.exe");
    let desktop = EvidenceDesktop::enter();
    for scenario in [
        "success",
        "invalid-restore",
        "invalid-heartbeat",
        "wrong-password",
        "unavailable",
        "non-member",
        "empty",
    ] {
        let fixture = Fixture::new(scenario, Arc::clone(&tls));
        let heartbeat = Fixture::new("gui-account-heartbeat", Arc::clone(&tls));
        let sdk = EvidenceGui::start(&fixture, &binary, &desktop, &heartbeat);
        let pid = sdk.pid;
        let owner = window(pid);
        let password = control(owner, pid, 111);
        set_input(control(owner, pid, 110), "fixture");
        set_input(password, "fixture-password");
        click(owner, pid, 101);
        let request = login(&fixture);
        assert_eq!(send(password, WM_GETTEXTLENGTH, 0, 0), 0);
        assert!(!is_enabled(owner, pid, 101));
        if scenario == "wrong-password" {
            reply(
                request,
                "401 Unauthorized",
                r#"{"code":"login_rejected","request_id":"01234567-89ab-4cde-8abc-012345678901"}"#,
            );
            visible_text(owner, pid, 113, "账号或密码不正确");
            visible_text(owner, pid, 120, "账号或密码不正确");
            visible_text(owner, pid, 120, "登录 HTTP 401 · login_rejected");
            assert_eq!(wait_for_result(pid)["http_login"]["http_status"], 401);
            report_gui(scenario, owner, pid);
            sdk.close(owner);
            continue;
        }
        // 本地过期时间已过，控制面仍可接受此令牌。
        reply(
            request,
            "200 OK",
            r#"{"access_token":"fixture-token","expires_at":1}"#,
        );
        let games = fixture.request("/v1/games", &Value::Null, Some("fixture-token"));
        let beat = heartbeat.request(
            "/v1/sdk/heartbeat",
            &super::heartbeat_body(),
            Some("fixture-token"),
        );
        reply(beat, "204 No Content", "");
        visible_text(owner, pid, 119, "已登录");
        visible_text(owner, pid, 113, "正在加载游戏");
        visible_text(owner, pid, 120, "登录成功");
        assert!(!is_enabled(owner, pid, 102));
        assert_eq!(wait_for_result(pid)["http_login"]["http_status"], 200);
        report_gui("authenticated-directory-pending", owner, pid);
        let two_games = r#"{"games":[{"game":"first","label":"First"},{"game":"second","label":"Second"}],"next_after":null}"#;
        if matches!(scenario, "invalid-restore" | "invalid-heartbeat") {
            reply(games, "200 OK", two_games);
            visible_text(owner, pid, 113, "请选择游戏");
            sdk.close(owner);
            verify_invalid_session(&fixture, &heartbeat, &binary, &desktop, scenario);
            continue;
        }
        if scenario == "unavailable" {
            reply(games, "503 Service Unavailable", "");
            visible_text(owner, pid, 113, "服务暂不可用");
            visible_text(owner, pid, 119, "已登录");
            report_gui(scenario, owner, pid);
            click(owner, pid, 108);
            let retry = fixture.request("/v1/games", &Value::Null, Some("fixture-token"));
            reply(retry, "200 OK", two_games);
            visible_text(owner, pid, 113, "请选择游戏");
        } else if scenario == "empty" {
            reply(games, "200 OK", r#"{"games":[],"next_after":null}"#);
            visible_text(owner, pid, 113, "暂无开放游戏");
            assert!(!is_enabled(owner, pid, 102));
            report_gui(scenario, owner, pid);
        } else {
            reply(games, "200 OK", two_games);
            visible_text(owner, pid, 113, "请选择游戏");
            choose_game(owner, pid, 0);
            let first =
                fixture.request("/v1/areas?game=first", &Value::Null, Some("fixture-token"));
            if scenario == "non-member" {
                reply(first, "403 Forbidden", "");
                visible_text(owner, pid, 113, "权限不足");
                visible_text(owner, pid, 119, "已登录");
                assert!(!is_enabled(owner, pid, 102));
                report_gui(scenario, owner, pid);
            } else {
                verify_game_change(&fixture, owner, pid, first);
            }
        }
        sdk.close(owner);
        if scenario == "success" {
            verify_restored_login(&fixture, &heartbeat, &binary, &desktop);
        }
    }
}

#[test]
fn observes_retry_after_and_paged_games() {
    use std::io::Write;
    let (build, tls) = synthetic_sdk_with("games-paged", substitute_driver_asset_validation);
    let desktop = EvidenceDesktop::enter();
    let fixture = Fixture::new("games-paged", Arc::clone(&tls));
    let heartbeat = Fixture::new("games-paged-heartbeat", tls);
    let sdk = EvidenceGui::start(
        &fixture,
        &build.0.join("release/simple-vpn-client.exe"),
        &desktop,
        &heartbeat,
    );
    let pid = sdk.pid;
    let owner = window(pid);
    set_input(control(owner, pid, 110), "fixture");
    set_input(control(owner, pid, 111), "fixture-password");
    click(owner, pid, 101);
    let auth = login(&fixture);
    reply(
        auth,
        "200 OK",
        &json!({"access_token":"fixture-token","expires_at":login_expiry()}).to_string(),
    );
    let mut games = fixture.request("/v1/games", &Value::Null, Some("fixture-token"));
    reply(
        heartbeat.request(
            "/v1/sdk/heartbeat",
            &super::heartbeat_body(),
            Some("fixture-token"),
        ),
        "204 No Content",
        "",
    );
    games.write_all(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
    games.flush().unwrap();
    visible_text(owner, pid, 113, "请求过多，请在 2 秒后重试");
    assert!(!is_enabled(owner, pid, 108));
    click(owner, pid, 108);
    assert!(fixture.listener.accept().is_err());
    report_gui("retry-after", owner, pid);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !is_enabled(owner, pid, 108) {
        assert!(Instant::now() < deadline, "Retry-After deadline");
        thread::yield_now();
    }
    click(owner, pid, 108);
    let first = fixture.request("/v1/games", &Value::Null, Some("fixture-token"));
    let entries: Vec<_> = (0..31)
        .map(|id| format!("0-{id:02}"))
        .chain(["A:B".to_owned()])
        .map(|id| json!({"game":id,"label":id}))
        .collect();
    reply(
        first,
        "200 OK",
        &json!({"games":entries,"next_after":"A:B"}).to_string(),
    );
    let second = fixture.request("/v1/games?after=A%3AB", &Value::Null, Some("fixture-token"));
    let ids = ["Demo", "Game", "demo", "game"];
    let entries: Vec<_> = ids.iter().map(|id| json!({"game":id,"label":id})).collect();
    reply(
        second,
        "200 OK",
        &json!({"games":entries,"next_after":null}).to_string(),
    );
    visible_text(owner, pid, 113, "请选择游戏");
    assert_eq!(send(control(owner, pid, 114), CB_GETCOUNT, 0, 0), 36);
    for (index, game) in std::iter::once("A:B").chain(ids).enumerate() {
        verify_original_game_id(&fixture, owner, pid, index + 31, game);
    }
    sdk.close(owner);
    // 在签票失败的情况下，仍应保留五个校验通过且区分大小写的游戏缓存。
    let mut cached = Vec::new();
    for entry in
        std::fs::read_dir(fixture.dir.join("local-app-data/SimpleVpnClient/rules")).unwrap()
    {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        let file: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(file["source"]["rule_version"], 10001);
        assert_eq!(file["users"], json!([]));
        cached.push(file["source"]["game"].as_str().unwrap().to_owned());
    }
    cached.sort();
    assert_eq!(cached, ["A:B", "Demo", "Game", "demo", "game"]);
}

fn substitute_driver_asset_validation(workspace: &Path) {
    // 模拟驱动资产校验成功，真实 HTTP 请求在签票 503 后退出。
    let path = workspace.join("crates/app/client/src/native_udp.rs");
    let source = std::fs::read_to_string(&path).unwrap();
    let check = "check_desktop_driver(assets.0, assets.1)?;";
    assert_eq!(source.matches(check).count(), 1);
    std::fs::write(path, source.replace(check, "let _assets = assets;")).unwrap();
}

fn verify_original_game_id(fixture: &Fixture, owner: HWND, pid: u32, index: usize, game: &str) {
    let query_id = if game == "A:B" { "A%3AB" } else { game };
    choose_game(owner, pid, index);
    reply(
        fixture.request(
            &format!("/v1/areas?game={query_id}"),
            &Value::Null,
            Some("fixture-token"),
        ),
        "200 OK",
        r#"{"areas":[{"area":"west","label":"West"}]}"#,
    );
    visible_text(owner, pid, 113, "请选择区服");
    assert!(is_enabled(owner, pid, 102));
    click(owner, pid, 102);
    let rules = fixture.request(
        &format!("/v1/game-rules?game={query_id}"),
        &Value::Null,
        Some("fixture-token"),
    );
    reply(
        rules,
        "200 OK",
        &json!({"game":game,"rule_version":10001,"schema_version":1,"rules":[]}).to_string(),
    );
    let session = fixture.request(
        "/v1/sessions",
        &json!({"game":game,"area":"west"}),
        Some("fixture-token"),
    );
    reply(session, "503 Service Unavailable", "");
    visible_text(owner, pid, 113, "服务暂不可用");
    report_gui(&format!("raw-game-id-{game}"), owner, pid);
}

const INVALID_SESSION: &str = r#"{"code":"session_invalid","message":"expired"}"#;

fn verify_invalid_session(
    fixture: &Fixture,
    heartbeat: &Fixture,
    binary: &Path,
    desktop: &EvidenceDesktop,
    scenario: &str,
) {
    let restored = EvidenceGui::start(fixture, binary, desktop, heartbeat);
    let pid = restored.pid;
    let owner = window(pid);
    let games = fixture.request("/v1/games", &Value::Null, Some("fixture-token"));
    assert!(heartbeat.listener.accept().is_err());
    if scenario == "invalid-restore" {
        reply(games, "401 Unauthorized", INVALID_SESSION);
    } else {
        reply(games, "200 OK", r#"{"games":[],"next_after":null}"#);
        let beat = heartbeat.request(
            "/v1/sdk/heartbeat",
            &super::heartbeat_body(),
            Some("fixture-token"),
        );
        reply(beat, "401 Unauthorized", INVALID_SESSION);
    }
    visible_text(owner, pid, 113, "登录已过期");
    visible_text(owner, pid, 120, "session_invalid");
    assert_eq!(control_text(control(owner, pid, 119)), "");
    assert_eq!(
        std::fs::read_dir(fixture.dir.join("local-app-data/SimpleVpnClient/login"))
            .unwrap()
            .count(),
        0
    );
    assert!(heartbeat.listener.accept().is_err());
    restored.close(owner);
}

fn verify_restored_login(
    fixture: &Fixture,
    heartbeat: &Fixture,
    binary: &Path,
    desktop: &EvidenceDesktop,
) {
    let restored = EvidenceGui::start(fixture, binary, desktop, heartbeat);
    let pid = restored.pid;
    let owner = window(pid);
    let games = fixture.request("/v1/games", &Value::Null, Some("fixture-token"));
    visible_text(owner, pid, 113, "正在验证本地登录");
    assert_eq!(control_text(control(owner, pid, 119)), "");
    drop(games);
    visible_text(owner, pid, 120, "保留本地登录");
    assert!(heartbeat.listener.accept().is_err());
    click(owner, pid, 101);
    let games = fixture.request("/v1/games", &Value::Null, Some("fixture-token"));
    reply(games, "401 Unauthorized", r#"{"code":"unauthenticated"}"#);
    visible_text(owner, pid, 113, "验证失败");
    assert!(heartbeat.listener.accept().is_err());
    click(owner, pid, 101);
    let games = fixture.request("/v1/games", &Value::Null, Some("fixture-token"));
    reply(games, "503 Service Unavailable", "");
    visible_text(owner, pid, 113, "服务暂不可用");
    assert_eq!(control_text(control(owner, pid, 119)), "");
    click(owner, pid, 101);
    let games = fixture.request("/v1/games", &Value::Null, Some("fixture-token"));
    reply(
        games,
        "200 OK",
        r#"{"games":[{"game":"first","label":"First"}],"next_after":null}"#,
    );
    let beat = heartbeat.request(
        "/v1/sdk/heartbeat",
        &super::heartbeat_body(),
        Some("fixture-token"),
    );
    reply(beat, "204 No Content", "");
    visible_text(owner, pid, 120, "已恢复登录");
    assert!(status_pipe::read(pid).unwrap()["state"]["gui"]["http_login"].is_null());
    choose_game(owner, pid, 0);
    let areas = fixture.request("/v1/areas?game=first", &Value::Null, Some("fixture-token"));
    reply(areas, "401 Unauthorized", INVALID_SESSION);
    visible_text(owner, pid, 113, "登录已过期");
    visible_text(owner, pid, 120, "会话过期");
    report_gui("restore-expired", owner, pid);
    restored.close(owner);
}

fn verify_game_change(
    fixture: &Fixture,
    owner: HWND,
    pid: u32,
    first: super::StreamOwned<super::ServerConnection, super::TcpStream>,
) {
    choose_game(owner, pid, 1);
    let list = control(owner, pid, 112);
    assert_eq!(send(list, CB_GETCOUNT, 0, 0), 0);
    reply(
        first,
        "200 OK",
        r#"{"areas":[{"area":"old","label":"Old"}]}"#,
    );
    let second = fixture.request("/v1/areas?game=second", &Value::Null, Some("fixture-token"));
    assert_eq!(send(list, CB_GETCOUNT, 0, 0), 0);
    reply(
        second,
        "200 OK",
        r#"{"areas":[{"area":"west","label":"West"}]}"#,
    );
    visible_text(owner, pid, 113, "请选择区服");
    assert_eq!(send(list, CB_GETCOUNT, 0, 0), 1);
    assert_eq!(send(list, CB_GETCURSEL, 0, 0), 0);
    assert!(is_enabled(owner, pid, 102));
    report_gui("game-change-late-reply", owner, pid);
    // 缺失的测试驱动资产使启动在安装和节点连接之前结束。
    click(owner, pid, 102);
    visible_text(owner, pid, 113, "加速失败");
    visible_text(owner, pid, 120, "启动或清理失败：无法读取驱动文件");
    report_gui("start-failure", owner, pid);
}

struct EvidenceDesktop {
    name: Vec<u16>,
    original: windows_sys::Win32::System::StationsAndDesktops::HDESK,
    isolated: windows_sys::Win32::System::StationsAndDesktops::HDESK,
}
impl EvidenceDesktop {
    fn enter() -> Self {
        use std::sync::atomic::{AtomicU32, Ordering};
        use windows_sys::Win32::System::{
            StationsAndDesktops::{CreateDesktopW, GetThreadDesktop, SetThreadDesktop},
            Threading::GetCurrentThreadId,
        };
        static NEXT_DESKTOP: AtomicU32 = AtomicU32::new(0);
        let sequence = NEXT_DESKTOP.fetch_add(1, Ordering::Relaxed);
        let name = wide(&format!("VpnUiEvidence-{}-{sequence}", std::process::id()));
        let original = unsafe { GetThreadDesktop(GetCurrentThreadId()) };
        assert!(!original.is_null());
        let isolated =
            unsafe { CreateDesktopW(name.as_ptr(), null_mut(), null_mut(), 0, 0x1ff, null_mut()) };
        assert!(
            !isolated.is_null(),
            "CreateDesktopW: {}",
            std::io::Error::last_os_error()
        );
        let desktop = Self {
            name,
            original,
            isolated,
        };
        assert_ne!(
            unsafe { SetThreadDesktop(isolated) },
            0,
            "SetThreadDesktop: {}",
            std::io::Error::last_os_error()
        );
        desktop
    }
}
impl Drop for EvidenceDesktop {
    fn drop(&mut self) {
        use windows_sys::Win32::System::StationsAndDesktops::{CloseDesktop, SetThreadDesktop};
        assert_ne!(unsafe { SetThreadDesktop(self.original) }, 0);
        assert_ne!(unsafe { CloseDesktop(self.isolated) }, 0);
    }
}

struct EvidenceGui {
    process: windows_sys::Win32::Foundation::HANDLE,
    pid: u32,
    worker: Option<std::os::windows::io::OwnedHandle>,
}
impl EvidenceGui {
    fn start(
        fixture: &Fixture,
        binary: &Path,
        desktop: &EvidenceDesktop,
        heartbeat: &Fixture,
    ) -> Self {
        Self::spawn(fixture, binary, desktop, heartbeat, false, "127.0.0.1")
    }

    fn spawn(
        fixture: &Fixture,
        binary: &Path,
        desktop: &EvidenceDesktop,
        heartbeat: &Fixture,
        launcher: bool,
        host: &str,
    ) -> Self {
        use std::os::windows::{ffi::OsStrExt, io::FromRawHandle};
        use windows_sys::Win32::{
            Foundation::{CloseHandle, HANDLE_FLAG_INHERIT, SetHandleInformation},
            System::Threading::{
                CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, PROCESS_INFORMATION,
                STARTF_USESTDHANDLES, STARTUPINFOW,
            },
        };
        let exe = fixture.dir.join("simple-vpn-client.exe");
        std::fs::copy(binary, &exe).unwrap();
        let config = json!({
            "control_plane": format!("https://{host}:{}", fixture.listener.local_addr().unwrap().port()),
            "heartbeat_control_plane": format!("https://{}", heartbeat.listener.local_addr().unwrap()),
            "nfapi_dll": "unused.dll",
            "driver_sys": "unused.sys"
        });
        std::fs::write(fixture.dir.join("sdk-client.json"), config.to_string()).unwrap();
        let (image_path, args) = if launcher {
            let launcher_path = fixture.dir.join("sdk-client.exe");
            std::fs::copy(binary.with_file_name("sdk-client.exe"), &launcher_path).unwrap();
            (launcher_path, "")
        } else {
            (exe, " --status-pipe --gui")
        };
        let image: Vec<u16> = image_path.as_os_str().encode_wide().chain([0]).collect();
        let mut command = wide(&format!("\"{}\"{args}", image_path.display()));
        let output = std::fs::File::create(fixture.dir.join("gui-exit.jsonl")).unwrap();
        let input = std::fs::File::open("NUL").unwrap();
        for handle in [input.as_raw_handle(), output.as_raw_handle()] {
            assert_ne!(
                unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) },
                0
            );
        }
        let mut vars: Vec<_> = std::env::vars_os()
            .filter(|(name, _)| !name.to_string_lossy().eq_ignore_ascii_case("LOCALAPPDATA"))
            .collect();
        vars.push((
            "LOCALAPPDATA".into(),
            fixture.dir.join("local-app-data").into_os_string(),
        ));
        vars.sort_by_key(|(name, _)| name.to_string_lossy().to_ascii_uppercase());
        let environment: Vec<u16> = vars
            .iter()
            .flat_map(|(name, value)| {
                name.encode_wide()
                    .chain([u16::from(b'=')])
                    .chain(value.encode_wide())
                    .chain([0])
            })
            .chain([0])
            .collect();
        let mut name = desktop.name.clone();
        let startup = STARTUPINFOW {
            cb: u32::try_from(std::mem::size_of::<STARTUPINFOW>()).unwrap(),
            lpDesktop: name.as_mut_ptr(),
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: input.as_raw_handle(),
            hStdOutput: output.as_raw_handle(),
            hStdError: output.as_raw_handle(),
            ..Default::default()
        };
        let mut child = PROCESS_INFORMATION::default();
        assert_ne!(
            unsafe {
                CreateProcessW(
                    image.as_ptr(),
                    command.as_mut_ptr(),
                    null_mut(),
                    null_mut(),
                    1,
                    CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                    environment.as_ptr().cast(),
                    null_mut(),
                    &raw const startup,
                    &raw mut child,
                )
            },
            0,
            "CreateProcessW: {}",
            std::io::Error::last_os_error()
        );
        unsafe { CloseHandle(child.hThread) };
        let mut process = Self {
            process: child.hProcess,
            pid: child.dwProcessId,
            worker: None,
        };
        if launcher {
            let (pid, handle) = launcher_child(child.dwProcessId);
            process.pid = pid;
            process.worker =
                Some(unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(handle) });
        }
        process
    }
    fn close(&self, window: HWND) {
        send(window, WM_CLOSE, 0, 0);
        self.wait_closed();
    }

    fn wait_closed(&self) {
        use windows_sys::Win32::System::Threading::GetExitCodeProcess;
        assert_eq!(
            unsafe { WaitForSingleObject(self.process, 5000) },
            WAIT_OBJECT_0
        );
        if let Some(worker) = &self.worker {
            assert_eq!(
                unsafe { WaitForSingleObject(worker.as_raw_handle(), 5000) },
                WAIT_OBJECT_0
            );
        }
        let mut code = u32::MAX;
        assert_ne!(
            unsafe { GetExitCodeProcess(self.process, &raw mut code) },
            0
        );
        assert_eq!(code, 0);
        assert_eq!(
            std::fs::File::open(status_pipe::path(self.pid))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );
    }
}
impl Drop for EvidenceGui {
    fn drop(&mut self) {
        use windows_sys::Win32::{Foundation::CloseHandle, System::Threading::TerminateProcess};
        let processes = self
            .worker
            .iter()
            .map(AsRawHandle::as_raw_handle)
            .chain([self.process]);
        for process in processes {
            if unsafe { WaitForSingleObject(process, 0) } != WAIT_OBJECT_0 {
                unsafe {
                    TerminateProcess(process, 1);
                    WaitForSingleObject(process, 5000);
                }
            }
        }
        unsafe { CloseHandle(self.process) };
    }
}

fn substitute_session_runtime(workspace: &Path) {
    let file = workspace.join("crates/app/client/src/gui.rs");
    let mut source = std::fs::read_to_string(&file).unwrap();
    let before = source.find("fn start_session(").unwrap();
    let brace = source[before..].find('{').unwrap() + before;
    let fake = r#"
    if selection.game == "first" {
        let scenario = selection.area.as_str();
        if scenario == "denied" {
            record_session_error("driver_access_denied");
            record_session_error("fixture_cleanup_failed");
            return ExitCode::FAILURE;
        }
        let until = std::time::Instant::now() + std::time::Duration::from_secs(8);
        let markers = std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
        let mut captured = false;
        loop {
            if stopping() && markers.join(format!("release-{scenario}")).is_file() {
                return ExitCode::SUCCESS;
            }
            if !stopping() && !captured && markers.join(format!("ready-{scenario}")).is_file() {
                publish_phase(Phase::CaptureReady);
                captured = true;
            }
            if std::time::Instant::now() >= until {
                record_session_error("fixture_session_deadline");
                return ExitCode::FAILURE;
            }
            std::thread::park_timeout(std::time::Duration::from_millis(5));
        }
    }
"#;
    source.insert_str(brace + 1, fake);
    std::fs::write(file, source).unwrap();
}

#[test]
fn observes_session_cancel_ready_and_cleanup() {
    let (build, tls) = synthetic_sdk_with("gui-session", substitute_session_runtime);
    let desktop = EvidenceDesktop::enter();
    let fixture = Fixture::new("gui-session", Arc::clone(&tls));
    let heartbeat = Fixture::new("gui-session-beat", tls);
    let sdk = EvidenceGui::start(
        &fixture,
        &build.0.join("release/simple-vpn-client.exe"),
        &desktop,
        &heartbeat,
    );
    let pid = sdk.pid;
    let owner = window(pid);
    set_input(control(owner, pid, 110), "fixture");
    set_input(control(owner, pid, 111), "fixture-password");
    click(owner, pid, 101);
    reply(
        login(&fixture),
        "200 OK",
        &json!({"access_token":"fixture-token","expires_at":login_expiry()}).to_string(),
    );
    reply(
        fixture.request("/v1/games", &Value::Null, Some("fixture-token")),
        "200 OK",
        r#"{"games":[{"game":"first","label":"First"}],"next_after":null}"#,
    );
    reply(
        heartbeat.request(
            "/v1/sdk/heartbeat",
            &super::heartbeat_body(),
            Some("fixture-token"),
        ),
        "204 No Content",
        "",
    );
    visible_text(owner, pid, 113, "请选择游戏");
    choose_game(owner, pid, 0);
    reply(
        fixture.request("/v1/areas?game=first", &Value::Null, Some("fixture-token")),
        "200 OK",
        r#"{"areas":[{"area":"cancel","label":"Cancel"},{"area":"ready","label":"Ready"},{"area":"denied","label":"Denied"}]}"#,
    );
    visible_text(owner, pid, 113, "请选择区服");
    click(owner, pid, 102);
    visible_text(owner, pid, 102, "取消加速");
    assert!(!is_enabled(owner, pid, 114));
    click(owner, pid, 102);
    visible_text(owner, pid, 102, "正在停止");
    assert!(!is_enabled(owner, pid, 102));
    report_gui("cancel-cleanup-pending", owner, pid);
    let cache = fixture.dir.join("local-app-data");
    let cancel_path = cache.join("release-cancel");
    std::fs::write(&cancel_path, "").unwrap();
    visible_text(owner, pid, 113, "已停止加速");
    std::fs::remove_file(cancel_path).unwrap();

    assert_eq!(send(control(owner, pid, 112), CB_SETCURSEL, 1, 0), 1);
    click(owner, pid, 102);
    visible_text(owner, pid, 102, "取消加速");
    let ready_path = cache.join("ready-ready");
    std::fs::write(&ready_path, "").unwrap();
    visible_text(owner, pid, 113, "加速中");
    visible_text(owner, pid, 102, "停止加速");
    report_gui("substitute-capture-ready", owner, pid);
    click(owner, pid, 102);
    visible_text(owner, pid, 102, "正在停止");
    assert!(!is_enabled(owner, pid, 102));
    report_gui("stop-cleanup-pending", owner, pid);
    let stop_path = cache.join("release-ready");
    std::fs::write(&stop_path, "").unwrap();
    visible_text(owner, pid, 113, "已停止加速");
    visible_text(owner, pid, 120, "已停止");
    assert!(is_enabled(owner, pid, 102));
    report_gui("stop-cleanup-complete", owner, pid);
    std::fs::remove_file(ready_path).unwrap();
    std::fs::remove_file(stop_path).unwrap();
    assert_eq!(send(control(owner, pid, 112), CB_SETCURSEL, 2, 0), 2);
    click(owner, pid, 102);
    visible_text(owner, pid, 113, "驱动注册权限不足");
    visible_text(owner, pid, 120, "以管理员身份运行 sdk-client.exe");
    assert!(is_enabled(owner, pid, 102));
    assert!(fixture.listener.accept().is_err(), "拒绝访问后不得签票");
    sdk.close(owner);
}

fn launcher_child(parent: u32) -> (u32, std::os::windows::io::RawHandle) {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                TH32CS_SNAPPROCESS,
            },
            Threading::{OpenProcess, PROCESS_TERMINATE},
        },
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        assert_ne!(snapshot, INVALID_HANDLE_VALUE);
        let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
        let mut entry = PROCESSENTRY32W {
            dwSize: u32::try_from(std::mem::size_of::<PROCESSENTRY32W>()).unwrap(),
            ..Default::default()
        };
        let mut more = unsafe { Process32FirstW(snapshot.as_raw_handle(), &raw mut entry) };
        while more != 0 {
            if entry.th32ParentProcessID == parent {
                let handle =
                    unsafe { OpenProcess(PROCESS_TERMINATE | 0x0010_0000, 0, entry.th32ProcessID) };
                assert!(!handle.is_null());
                return (entry.th32ProcessID, handle);
            }
            more = unsafe { Process32NextW(snapshot.as_raw_handle(), &raw mut entry) };
        }
        assert!(Instant::now() < deadline, "launcher child deadline");
        thread::park_timeout(Duration::from_millis(15));
    }
}

fn launch_and_submit(
    fixture: &Fixture,
    binary: &Path,
    desktop: &EvidenceDesktop,
    heartbeat: &Fixture,
    host: &str,
) -> (EvidenceGui, HWND) {
    let sdk = EvidenceGui::spawn(fixture, binary, desktop, heartbeat, true, host);
    let owner = window(sdk.pid);
    set_input(control(owner, sdk.pid, 110), "fixture");
    set_input(control(owner, sdk.pid, 111), "fixture-password");
    click(owner, sdk.pid, 101);
    (sdk, owner)
}

fn verify_cancelled_restore(
    fixture: &Fixture,
    binary: &Path,
    desktop: &EvidenceDesktop,
    heartbeat: &Fixture,
) {
    let (sdk, owner) = launch_and_submit(fixture, binary, desktop, heartbeat, "127.0.0.1");
    reply(
        login(fixture),
        "200 OK",
        &json!({"access_token":"fixture-token","expires_at":login_expiry()}).to_string(),
    );
    let games = fixture.request("/v1/games", &Value::Null, Some("fixture-token"));
    reply(games, "200 OK", r#"{"games":[],"next_after":null}"#);
    reply(
        heartbeat.request(
            "/v1/sdk/heartbeat",
            &super::heartbeat_body(),
            Some("fixture-token"),
        ),
        "204 No Content",
        "",
    );
    visible_text(owner, sdk.pid, 119, "已登录");
    visible_text(owner, sdk.pid, 113, "暂无开放游戏");
    sdk.close(owner);

    let restored = EvidenceGui::spawn(fixture, binary, desktop, heartbeat, true, "127.0.0.1");
    let owner = window(restored.pid);
    let late = fixture.request("/v1/games", &Value::Null, Some("fixture-token"));
    visible_text(owner, restored.pid, 113, "正在验证本地登录");
    let before = status_pipe::read(restored.pid).unwrap();
    assert_eq!(before["state"]["gui"]["result"]["state"], "pending");
    send(owner, WM_CLOSE, 0, 0);
    let after = status_pipe::read(restored.pid).unwrap();
    let stages = &after["state"]["gui"];
    assert_eq!(stages["close"]["state"], "pending");
    assert_eq!(stages["lines"]["state"], "pending");
    assert_eq!(stages["result"]["state"], "failed");
    assert_eq!(stages["result"]["reason"], "restore_cancelled");
    assert!(stages["result"]["completed_at_unix_ms"].is_number());
    assert_eq!(control_text(control(owner, restored.pid, 119)), "");
    visible_text(owner, restored.pid, 113, "正在退出");
    report_gui("restore-cancelled-in-flight", owner, restored.pid);
    reply(
        late,
        "200 OK",
        r#"{"games":[{"game":"cs2","label":"cs2"}],"next_after":null}"#,
    );
    restored.wait_closed();
    assert!(
        heartbeat.listener.accept().is_err(),
        "cancelled restore restarted heartbeat"
    );
    let output = std::fs::read_to_string(fixture.dir.join("gui-exit.jsonl")).unwrap();
    let final_snapshot = output
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|event| event["event"] == "sdk_gui_closed")
        .expect("launcher child final status");
    assert_eq!(final_snapshot["gui"]["close"]["state"], "ready");
    assert_eq!(final_snapshot["gui"]["lines"]["http_status"], 200);
    assert_eq!(final_snapshot["gui"]["result"], stages["result"]);
    println!(
        "UI_EVIDENCE {}",
        json!({"case":"restore-close-final","status":final_snapshot,"heartbeat_restarted":false,"status_pipe_released":true})
    );
}

#[test]
fn launcher_observes_restore_cancellation_tls_and_timeout() {
    let (build, tls) = synthetic_sdk("close-errors");
    let binary = build.0.join("release/simple-vpn-client.exe");
    let desktop = EvidenceDesktop::enter();
    let heartbeat = Fixture::new("close-errors-beat", Arc::clone(&tls));
    let fixture = Fixture::new("restore-cancel", Arc::clone(&tls));
    verify_cancelled_restore(&fixture, &binary, &desktop, &heartbeat);

    for (host, reason, message) in [
        ("localhost", "tls", "TLS 验证失败"),
        ("127.0.0.1", "timeout", "连接超时"),
    ] {
        let fixture = Fixture::new(reason, Arc::clone(&tls));
        let (sdk, owner) = launch_and_submit(&fixture, &binary, &desktop, &heartbeat, host);
        let request = if reason == "timeout" {
            Some(login(&fixture))
        } else {
            complete_rejected_tls_handshake(&fixture);
            None
        };
        let stages = wait_for_login_failure(sdk.pid);
        let login_stage = &stages["http_login"];
        assert_eq!(login_stage["reason"], reason);
        assert!(login_stage["http_status"].is_null());
        if request.is_some() {
            let elapsed = login_stage["completed_at_unix_ms"].as_u64().unwrap()
                - login_stage["started_at_unix_ms"].as_u64().unwrap();
            assert!(elapsed >= 9_900, "production timeout elapsed {elapsed}ms");
        }
        visible_text(owner, sdk.pid, 113, message);
        visible_text(owner, sdk.pid, 120, message);
        report_gui(reason, owner, sdk.pid);
        sdk.close(owner);
    }
}

fn wait_for_login_failure(pid: u32) -> Value {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let stages = status_pipe::read(pid).unwrap()["state"]["gui"].clone();
        if stages["result"]["state"] == "failed" {
            return stages;
        }
        assert!(
            Instant::now() < deadline,
            "login failure deadline: {stages}"
        );
        thread::park_timeout(Duration::from_millis(15));
    }
}

fn complete_rejected_tls_handshake(fixture: &Fixture) {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut socket = loop {
        match fixture.listener.accept() {
            Ok((socket, _)) => break socket,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::park_timeout(Duration::from_millis(15));
            }
            Err(error) => panic!("TLS fixture accept: {error}"),
        }
    };
    socket.set_nonblocking(false).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut connection = super::ServerConnection::new(fixture.tls.clone()).unwrap();
    assert!(
        connection.complete_io(&mut socket).is_err(),
        "hostname mismatch must fail TLS"
    );
}
