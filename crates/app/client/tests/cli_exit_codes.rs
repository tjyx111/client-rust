//! 验证 CLI 参数/加载失败的退出码；不注册驱动。

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_simple-vpn-client");
static DRIVER_STARTUP: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn only_desktop_launcher_requests_elevation() {
    let mut launcher = std::fs::read(env!("CARGO_BIN_EXE_sdk-client")).unwrap();
    let sdk = std::fs::read(BIN).unwrap();
    // 链接器和 mt.exe 对同一 XML 属性分别使用单引号和双引号。
    for byte in &mut launcher {
        if *byte == b'\'' {
            *byte = b'"';
        }
    }
    let manifest = br#"requestedExecutionLevel level="requireAdministrator" uiAccess="false""#;
    assert!(contains_manifest(&launcher, manifest));
    assert!(!contains_manifest(&sdk, b"requireAdministrator"));
}

fn contains_manifest(binary: &[u8], field: &[u8]) -> bool {
    for part in binary.windows(field.len()) {
        if part == field {
            return true;
        }
    }
    false
}

#[test]
fn old_managed_config_is_rejected_before_driver_access() {
    let _startup = DRIVER_STARTUP.lock().unwrap();
    let rules = std::env::temp_dir().join(format!("retired-admission-{}.json", std::process::id()));
    std::fs::write(&rules, r#"{"control_plane":"https://fixture.invalid"}"#).unwrap();
    let output = Command::new(BIN)
        .arg(r"C:\missing.dll")
        .arg(r"C:\missing.sys")
        .arg(&rules)
        .output();
    std::fs::remove_file(rules).unwrap();
    let output = output.unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("legacy_managed_admission_retired")
    );
}

#[test]
fn normal_startup_rejects_unverified_rule_before_driver_access() {
    let _startup = DRIVER_STARTUP.lock().unwrap();
    let directory = std::env::temp_dir().join(format!("simple-vpn-startup-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let rules = directory.join("session.conf");
    let config = "version=1\nvpn_peer=192.0.2.5:12345\nproxy_target=192.0.2.2:27015\ninterface=3\nbinding=01020304123400650afa0002\npid=1\nsource_ipv4=192.0.2.20\n";
    std::fs::write(&rules, config).unwrap();
    let output = Command::new(BIN)
        .arg(directory.join("missing.dll"))
        .arg(directory.join("missing.sys"))
        .arg(&rules)
        .output();
    std::fs::remove_file(rules).unwrap();
    std::fs::remove_dir(directory).unwrap();
    let output = output.unwrap();
    assert_eq!(output.status.code(), Some(1));
    let diagnostic = String::from_utf8(output.stderr).unwrap();
    assert!(diagnostic.contains(
        "session_start_failed=native_tcp_unavailable reason=unverified_flow_close_ip_post_and_bidirectional_mtu"
    ), "{diagnostic}");
}

#[test]
fn normal_startup_validates_udp_rules_before_driver_access() {
    let _startup = DRIVER_STARTUP.lock().unwrap();
    let directory =
        std::env::temp_dir().join(format!("simple-vpn-udp-policy-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let rules = directory.join("session.json");
    let example = include_str!("../../../../fixtures/design-freeze/udp-policy-cs2.json");
    let mut diagnostics = Vec::new();
    for input in [
        example.to_owned(),
        example.replace("\"version\": 1", "\"version\": 2"),
    ] {
        std::fs::write(&rules, input).unwrap();
        let output = Command::new(BIN)
            .arg(directory.join("missing.dll"))
            .arg(directory.join("missing.sys"))
            .arg(&rules)
            .output();
        diagnostics.push(output);
    }
    std::fs::remove_file(rules).unwrap();
    std::fs::remove_dir(directory).unwrap();
    for (output, reason) in diagnostics.into_iter().zip([
        "native_udp_unavailable reason=unverified_endpoint_post_lifetime",
        "udp-policy-scope",
    ]) {
        let output = output.unwrap();
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(reason), "{stderr}");
    }
}

// 参数缺失或相对路径 -> 2。
#[test]
fn usage_errors_exit_2() {
    let no_args = Command::new(BIN).output().expect("运行 CLI");
    assert_eq!(no_args.status.code(), Some(2));
    assert!(!no_args.stderr.is_empty());

    let relative = Command::new(BIN)
        .args(["nfapi.dll", "netfilter2.sys"])
        .output()
        .expect("运行 CLI");
    assert_eq!(relative.status.code(), Some(2));

    // 前两个参数为绝对路径，第三个参数仍须是绝对规则路径。
    let unknown = Command::new(BIN)
        .args([r"C:\missing.dll", r"C:\missing.sys", "--unknown-option"])
        .output()
        .expect("运行 CLI");
    assert_eq!(unknown.status.code(), Some(2));
}

// 绝对路径但 DLL 不存在 -> 1，不触碰驱动。
#[test]
fn missing_dll_exits_1() {
    let _startup = DRIVER_STARTUP.lock().unwrap();
    let root = std::env::var_os("SystemRoot").expect("SystemRoot 必须存在");
    let sys = std::path::Path::new(&root).join("System32/drivers/tcpip.sys");
    let output = Command::new(BIN)
        .arg(r"C:\simple-vpn-missing-4f3c\nfapi.dll")
        .arg(sys)
        .output()
        .expect("运行 CLI");
    assert_eq!(output.status.code(), Some(1));
    assert!(!output.stderr.is_empty());
}
