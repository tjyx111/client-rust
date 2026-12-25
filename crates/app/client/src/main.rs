//! Windows 驱动启停与隔离 UDP 转发的开发验证入口。
//!
//! TCP 原型等待真实驱动生命周期和双向 MTU 契约验收。
//! 双路径启动用于驱动启停验证，按 Enter 清理。
//! `--lab-nfapi-udp` 由独立 C 探针捕获一条测试报文，验证加密转发和回灌。

use std::collections::BTreeMap;
use std::env;
use std::ffi::{CStr, c_char, c_void};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use simple_vpn_foundation::UdpFlow;
use simple_vpn_foundation::udp_host::{UdpAdmission, UdpHost, receive_issued_session, udp_host};
use simple_vpn_native_library::NativeLibrary;

mod control_plane;
mod gui;
mod login_cache;
mod native_udp;
mod ops;
mod rule_store;
mod status;
mod trace;

const USAGE: &str =
    "用法: simple-vpn-client <nfapi.dll 绝对路径> <netfilter2.sys 绝对路径> [会话规则文件绝对路径]";
const DRIVER_MUTEX: &str = r"Global\SimpleVpnClient.NetFilter2";
const WAIT_OBJECT_0: u32 = 0;
const WAIT_ABANDONED: u32 = 0x80;
const WAIT_TIMEOUT: u32 = 0x102;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateMutexW(attributes: *const c_void, initial_owner: i32, name: *const u16)
    -> *mut c_void;
    fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn ReleaseMutex(handle: *mut c_void) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn PeekNamedPipe(
        handle: *mut c_void,
        buffer: *mut c_void,
        size: u32,
        read: *mut u32,
        available: *mut u32,
        left: *mut u32,
    ) -> i32;
    fn SetConsoleCtrlHandler(handler: Option<extern "system" fn(u32) -> i32>, add: i32) -> i32;
    fn SetFileInformationByHandle(
        file: *mut c_void,
        class: i32,
        information: *const c_void,
        size: u32,
    ) -> i32;
}

fn main() -> ExitCode {
    let started = std::time::Instant::now();
    status::set_started(started);
    // 跳过程序名，只收集后面的参数。
    let mut arguments: Vec<PathBuf> = env::args_os().skip(1).map(PathBuf::from).collect();
    if arguments == [PathBuf::from("--gui")] {
        return gui::run(started, false);
    }
    let _status = if arguments.first().is_some_and(|arg| arg == "--status-pipe") {
        arguments.remove(0);
        if arguments == [PathBuf::from("--gui")] {
            return gui::run(started, true);
        }
        match status::Server::start(started) {
            Ok(server) => Some(server),
            Err(error) => {
                eprintln!("sdk_status_start_failed={error}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    run_entry(&arguments)
}

fn run_entry(arguments: &[PathBuf]) -> ExitCode {
    if let [mode, config, game, area, path] = arguments
        && mode == "--connect"
    {
        let (Some(game), Some(area)) = (game.to_str(), area.to_str()) else {
            return ExitCode::from(2);
        };
        return gui::connect_cli(config, game, area, path);
    }
    if let [mode, config] = arguments
        && mode == "--check-game-rules"
    {
        return match control_plane::check_game_rules(config) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("game_rules_check_failed={error}");
                ExitCode::FAILURE
            }
        };
    }
    if let [mode, config] = arguments
        && mode == "--login-standby"
    {
        return match control_plane::standby(config) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("login_standby_failed={error}");
                ExitCode::FAILURE
            }
        };
    }
    if arguments
        .first()
        .is_some_and(|arg| arg == "--lab-nfapi-udp")
    {
        return match lab_nfapi_udp(&arguments[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("nfapi_udp_lab_failed={error}");
                ExitCode::FAILURE
            }
        };
    }
    let (assets, session_rules) = match arguments {
        [_, _, rules] if rules.is_absolute() => (&arguments[..2], Some(rules.as_path())),
        _ => (arguments, None),
    };
    // 先校验两个驱动路径，参数错误在启动驱动前返回退出码 2。
    let (nfapi_dll, driver_sys) = match validate_arguments(assets) {
        Ok(paths) => paths,
        Err(error) => {
            eprintln!("{error}");
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    // 独占驱动生命周期，避免其他进程同时安装或卸载同名驱动。
    let mutex = match acquire_mutex(DRIVER_MUTEX) {
        Ok(handle) => handle,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };
    // 主线程持锁执行整个驱动流程，包括各条失败路径的清理。
    let result = start_client(&nfapi_dll, &driver_sys, session_rules);
    // 驱动流程返回后再释放进程间互斥锁。
    let released = release_mutex(mutex);
    if result == ExitCode::SUCCESS && !released {
        return ExitCode::from(1);
    }
    result
}

fn start_client(nfapi_dll: &Path, driver_sys: &Path, session_rules: Option<&Path>) -> ExitCode {
    let source = match session_rules
        .map(|path| read_bounded_rules(path, 64 * 1024))
        .transpose()
    {
        Ok(source) => source,
        Err(error) => return report_driver_result(Err(error), Ok(())),
    };
    if let Some(source) = source
        .as_deref()
        .filter(|text| text.trim_start().starts_with('{'))
    {
        return native_udp::with_console_stop(|| {
            match native_udp::prepare(source, nfapi_dll, driver_sys) {
                Ok(session) => {
                    status::set(&status::DRIVER, status::PENDING);
                    status::set(&status::WORKER, status::PENDING);
                    let result = run_driver(nfapi_dll, driver_sys, None, Some(session));
                    status::finish_native_session(result == ExitCode::SUCCESS);
                    result
                }
                Err(error) => {
                    report_driver_result(Err(format!("session_start_failed={error}")), Ok(()))
                }
            }
        });
    }
    // TCP 模式先接收签发记录并建立 UDP 隧道宿主，准备失败就停止启动。
    let tcp = match source {
        Some(source) => match start_session(&source) {
            Ok(session) => Some(session),
            Err(error) => {
                eprintln!("session_start_failed={error}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    // 把准备好的 TCP 会话交给驱动流程。双路径启动传入 None。
    run_driver(nfapi_dll, driver_sys, tcp, None)
}

fn start_session(source: &str) -> Result<TcpStartup, String> {
    let arguments = read_session_rules(source)?;
    prepare_tcp_proxy(&arguments, validate_native_tcp_contract)
}

fn validate_native_tcp_contract() -> Result<(), String> {
    // 固定驱动的 IP 模式未交付逐流关闭通知，真实异步回灌和包长合同也待验收。
    Err("native_tcp_unavailable reason=unverified_flow_close_ip_post_and_bidirectional_mtu".into())
}

fn read_bounded_rules(path: &Path, maximum: u64) -> Result<String, String> {
    let mut source = String::new();
    File::open(path)
        .and_then(|file| file.take(maximum + 1).read_to_string(&mut source))
        .map_err(|error| format!("读取会话规则失败: {error}"))?;
    if source.len() as u64 > maximum {
        return Err("会话规则超过读取上限".into());
    }
    Ok(source)
}

fn read_session_rules(source: &str) -> Result<Vec<PathBuf>, String> {
    if source.len() > 4096 {
        return Err("会话规则超过 4096 字节".into());
    }
    let mut fields = BTreeMap::new();
    for line in source
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let (key, value) = line.split_once('=').ok_or("会话规则应为 key=value")?;
        if value.trim().is_empty() || fields.insert(key.trim(), value.trim()).is_some() {
            return Err("会话规则字段为空或重复".into());
        }
    }
    if fields.remove("version") != Some("1") {
        return Err("会话规则版本无效".into());
    }
    let mut arguments = Vec::new();
    for key in [
        "vpn_peer",
        "proxy_target",
        "interface",
        "binding",
        "pid",
        "source_ipv4",
    ] {
        let value = fields
            .remove(key)
            .ok_or_else(|| format!("会话规则缺少 {key}"))?;
        arguments.push(PathBuf::from(value));
    }
    if let Some(value) = fields.remove("block_target") {
        arguments.push(PathBuf::from(value));
    }
    if !fields.is_empty() {
        return Err("会话规则含未知字段".into());
    }
    Ok(arguments)
}

// 实验夹具独占临时服务。此入口只接受一个合成 UDP 请求并转发到隔离 TUN。
fn lab_nfapi_udp(arguments: &[PathBuf]) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::{Command, Stdio};

    let [probe, dll, ssh_target, local_ip, capture_ip, echo_target] = arguments else {
        return Err("需要探针和固定 DLL 的绝对路径".into());
    };
    if !probe.is_absolute() || !dll.is_absolute() {
        return Err("探针和 DLL 必须为绝对路径".into());
    }
    let command = env::var("SVPN_LINUX_BRIDGE_COMMAND")?;
    let local_ip: std::net::Ipv4Addr = local_ip.to_str().ok_or("lab local IP")?.parse()?;
    let echo_target: SocketAddrV4 = echo_target.to_str().ok_or("lab echo target")?.parse()?;
    let mut bridge = Command::new("ssh.exe")
        .args([
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ConnectTimeout=5",
        ])
        .arg(ssh_target)
        .arg(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        let mut input = bridge.stdin.take().ok_or("隔离桥无输入")?;
        let mut output = bridge.stdout.take().ok_or("隔离桥无输出")?;
        let binding = [1, 2, 3, 4, 0x12, 0x34, 0, 101, 10, 250, 0, 2];
        let session =
            simple_vpn_foundation::udp_host::receive_issued_session(&mut output, binding)?;
        let mut data_plane = LabUdpPolicy::new(session, echo_target)?;
        let mut probe_child = Command::new(probe)
            .arg(dll)
            .arg("udp-child-tunnel")
            .arg(local_ip.to_string())
            .arg(capture_ip)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let exchange = (|| -> Result<(), Box<dyn std::error::Error>> {
            let lines = BufReader::new(probe_child.stdout.take().ok_or("探针无输出")?);
            let mut forwarded = false;
            for line in lines.lines().take(16) {
                let line = line?;
                println!("{line}");
                let Some(capture) = line.strip_prefix("tun_capture=") else {
                    continue;
                };
                let (id, rest) = capture.split_once(':').ok_or("捕获字段无效")?;
                let (port, bytes) = rest.split_once(':').ok_or("捕获字段无效")?;
                let port: u16 = port.parse()?;
                if forwarded || port == 0 || bytes != "echo" {
                    return Err("实验入口只接收一份 echo 测试数据".into());
                }
                // 使用固定的实验映射。NFAPI 探针保留并恢复应用实际看到的目的地址。
                let flow = (id.parse()?, SocketAddrV4::new(local_ip, port), echo_target);
                let packet = data_plane.send(flow, bytes.as_bytes())?;
                input.write_all(&u16::try_from(packet.len())?.to_be_bytes())?;
                input.write_all(&packet)?;
                let mut len = [0; 2];
                output.read_exact(&mut len)?;
                let len = usize::from(u16::from_be_bytes(len));
                if !(56..=1472).contains(&len) {
                    return Err("隔离桥响应长度越界".into());
                }
                let mut frame = [0; 1472];
                output.read_exact(&mut frame[..len])?;
                let payload = data_plane.receive(flow, &frame[..len])?;
                if payload != b"echo" {
                    return Err("隔离 TUN 响应不匹配".into());
                }
                probe_child
                    .stdin
                    .take()
                    .ok_or("探针无输入")?
                    .write_all(&payload)?;
                forwarded = true;
            }
            if !probe_child.wait()?.success() || !forwarded {
                return Err("原应用回灌未通过".into());
            }
            Ok(())
        })();
        // 关闭控制管道，使失败路径上的探针也能执行正常清理。
        drop(probe_child.stdin.take());
        if !probe_child.wait()?.success() && exchange.is_ok() {
            return Err("探针退出失败".into());
        }
        exchange
    })();
    if !bridge.wait()?.success() && result.is_ok() {
        return Err("Linux 靶机计数或退出检查失败".into());
    }
    result
}

// 保留现有隔离桥的标准流协议。回环 socket 让实验使用与策略宿主相同的收发逻辑。
struct LabUdpPolicy {
    admission: simple_vpn_foundation::udp_host::UdpPolicyAdmission,
    host: simple_vpn_foundation::udp_host::UdpPolicyHost,
    relay: UdpSocket,
}

impl LabUdpPolicy {
    fn new(
        session: simple_vpn_foundation::EncryptedUdpSession,
        target: SocketAddrV4,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        use simple_vpn_foundation::{udp_host::udp_policy_host, udp_policy::UdpPolicy};
        let rules = serde_json::json!({
          "version":1,"scope":{"game_id":"nfapi-echo","platform":3,"game_area":0,"proxy_mode":"process"},
          "owned_processes":["probe.exe"],"dns_default":"direct","rules":[
            {"id":"echo","priority":0,"match":{"protocols":["UDP"],"ips":[target.ip().to_string()],"ports":[target.port().to_string()]},"action":"proxy"}
          ]
        });
        let policy = UdpPolicy::compile(&serde_json::to_vec(&rules)?)?;
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let relay = UdpSocket::bind("127.0.0.1:0")?;
        relay.set_read_timeout(Some(Duration::from_secs(1)))?;
        socket.connect(relay.local_addr()?)?;
        relay.connect(socket.local_addr()?)?;
        let (admission, host) = udp_policy_host(socket, session, policy)?;
        Ok(Self {
            admission,
            host,
            relay,
        })
    }

    fn send(
        &mut self,
        flow: UdpFlow,
        payload: &[u8],
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        use simple_vpn_foundation::udp_host::UdpCallback;
        fn address(addr: SocketAddrV4) -> [u8; 16] {
            let mut bytes = [0; 16];
            bytes[0] = 2;
            bytes[2..4].copy_from_slice(&addr.port().to_be_bytes());
            bytes[4..8].copy_from_slice(&addr.ip().octets());
            bytes
        }
        let mut connection = [0; 34];
        connection[4] = 2;
        connection[6..22].copy_from_slice(&address(flow.1));
        let args = UdpCallback {
            endpoint: flow.0,
            process: "probe.exe",
            tunnel_socket: false,
            connection: &connection,
            remote: &address(flow.2),
            payload,
            length: i32::try_from(payload.len())?,
            options: &[0; 8],
        };
        self.admission
            .submit(&args, &mut |_, _, _, _| Err("lab-unexpected-direct"))?;
        let [udp, dns, returned] = self.host.poll(
            |candidate| candidate == flow,
            &mut |_, _, _, _| Err("lab-unexpected-direct"),
            &mut |_, _, _, _| Err("lab-unexpected-receive"),
        );
        if !udp? || dns? || returned? {
            return Err("规则未转发实验报文".into());
        }
        let mut frame = [0; 1472];
        let len = self.relay.recv(&mut frame)?;
        Ok(frame[..len].to_vec())
    }

    fn receive(
        &mut self,
        flow: UdpFlow,
        frame: &[u8],
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        if self.relay.send(frame)? != frame.len() {
            return Err("实验回包写入不完整".into());
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let mut payload = Vec::new();
            let [udp, dns, posted] = self.host.poll(
                |candidate| candidate == flow,
                &mut |_, _, _, _| Err("lab-unexpected-direct"),
                &mut |_, _, bytes, _| {
                    payload.extend_from_slice(bytes);
                    Ok(())
                },
            );
            udp?;
            dns?;
            if posted? {
                return Ok(payload);
            }
            if Instant::now() >= deadline {
                return Err("等待策略宿主回包超时".into());
            }
            std::thread::yield_now();
        }
    }
}

fn acquire_mutex(name: &str) -> Result<*mut c_void, String> {
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    wide.push(0);
    // 安全前提：名称以零结尾且调用期间有效，使用默认安全属性。
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) };
    if handle.is_null() {
        return Err(format!(
            "打开驱动 Mutex 失败: {}",
            std::io::Error::last_os_error()
        ));
    }
    // 安全前提：handle 由 CreateMutexW 返回，当前线程以零等待尝试取得所有权。
    let wait = unsafe { WaitForSingleObject(handle, 0) };
    let error = match wait {
        // 弃置也授予所有权，驱动流程仍会重新执行资源预检。
        WAIT_OBJECT_0 | WAIT_ABANDONED => return Ok(handle),
        WAIT_TIMEOUT => "另一个实例正在运行，请先在旧实例按 Enter".to_owned(),
        _ => format!("等待驱动 Mutex 失败: {}", std::io::Error::last_os_error()),
    };
    // 安全前提：等待未取得所有权，只关闭当前调用打开的句柄。
    if unsafe { CloseHandle(handle) } == 0 {
        eprintln!(
            "关闭驱动 Mutex 句柄失败: {}",
            std::io::Error::last_os_error()
        );
    }
    Err(error)
}

fn release_mutex(handle: *mut c_void) -> bool {
    // 安全前提：由拥有 Mutex 的线程调用，句柄仍有效。
    let released = unsafe { ReleaseMutex(handle) } != 0;
    if !released {
        eprintln!("释放驱动 Mutex 失败: {}", std::io::Error::last_os_error());
    }
    // 安全前提：每次获取所打开的句柄在这里关闭一次。
    let closed = unsafe { CloseHandle(handle) } != 0;
    if !closed {
        eprintln!(
            "关闭驱动 Mutex 句柄失败: {}",
            std::io::Error::last_os_error()
        );
    }
    released && closed
}

#[allow(clippy::too_many_lines)]
fn run_driver(
    nfapi_dll: &Path,
    driver_sys: &Path,
    tcp: Option<TcpStartup>,
    udp: Option<native_udp::Startup>,
) -> ExitCode {
    if udp.is_some()
        && let Err(error) = native_udp::check_cancelled()
    {
        return report_driver_result(Err(error), Ok(()));
    }
    // 源文件检查也在锁内，保留参数错误的退出码。
    if !driver_sys.is_file() {
        gui::record_session_error("驱动文件不存在");
        eprintln!("netfilter2.sys 不存在或不是文件: {}", driver_sys.display());
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    // 加载 nfapi.dll；失败返回退出码 1。
    let library = match NativeLibrary::load_exact(nfapi_dll) {
        Ok(library) => library,
        Err(error) => {
            gui::record_session_error("NFAPI DLL 加载失败");
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };
    // 解析 5 个导出；失败返回退出码 1。
    let functions = match load_functions(&library) {
        Ok(functions) => functions,
        Err(error) => {
            gui::record_session_error("驱动 DLL 导出函数校验失败");
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };
    let udp_api = match udp
        .as_ref()
        .map(|_| native_udp::Api::load(&library))
        .transpose()
    {
        Ok(api) => api,
        Err(error) => return report_driver_result(Err(error), Ok(())),
    };
    // 仅 TCP 模式解析规则装撤、连接完成和 IP 回灌所需的额外 NFAPI 导出。
    // 缺失任一导出就返回失败，此时还没有注册驱动。
    let tcp_functions = if tcp.is_some() {
        match load_tcp_functions(&library) {
            Ok(functions) => Some(functions),
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    // 根据服务名计算驱动文件在系统目录中的目标路径。
    let destination = match driver_destination() {
        Ok(path) => path,
        Err(error) => {
            gui::record_session_error("系统驱动路径不可用");
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };
    // 准备系统目录中的驱动文件，保留本次创建文件的句柄供退出时清理。
    let created_file = match copy_driver("netfilter2", driver_sys, &destination) {
        Ok(file) => file,
        Err(error) => {
            gui::record_session_error(&error);
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };
    // 主线程持有新建文件的原始句柄，关闭清单只需要记录是否创建过。
    let copied = created_file.is_some();
    // 注册驱动；失败时删除本次复制的文件。
    if let Err(error) = register_driver(functions.0, c"netfilter2") {
        gui::record_session_error(&error);
        eprintln!("{error}");
        if let Err(cleanup) = delete_driver(created_file) {
            eprintln!("注册失败后的文件清理失败: {cleanup}");
            native_udp::mark_cleanup_incomplete();
        }
        shutdown_checklist(driver_sys, &destination, copied);
        return ExitCode::from(1);
    }
    // 等待服务进入 RUNNING；失败时停止并注销。
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    if let Err(error) = wait_until_running("netfilter2", deadline) {
        gui::record_session_error(&error);
        match cleanup_driver(created_file, functions.4, functions.3, false) {
            Ok(()) => eprintln!("{error}"),
            Err(cleanup) => {
                eprintln!("{error}; 清理失败: {cleanup}");
                native_udp::mark_cleanup_incomplete();
            }
        }
        shutdown_checklist(driver_sys, &destination, copied);
        return ExitCode::from(1);
    }
    if let (Some(startup), Some(api)) = (udp, udp_api) {
        status::set(&status::DRIVER, status::READY);
        startup_checklist(driver_sys, &destination, nfapi_dll);
        let (mut result, quiescent) = native_udp::run(startup, &api, functions);
        let cleanup = cleanup_driver(created_file, functions.4, functions.3, false);
        if !quiescent || cleanup.is_err() {
            native_udp::mark_cleanup_incomplete();
        }
        shutdown_checklist(driver_sys, &destination, copied);
        if quiescent {
            drop(library);
            if native_udp::module_absent() {
                println!("native_udp_module_released=1");
            } else {
                native_udp::mark_cleanup_incomplete();
                result = Err(match result {
                    Ok(()) => "native_udp_module_still_loaded".into(),
                    Err(error) => format!("{error} / native_udp_module_still_loaded"),
                });
            }
        } else {
            std::mem::forget(library);
        }
        return report_driver_result(result, cleanup);
    }
    // 这个开发入口每个进程只初始化一次。没有静止证明时保留 DLL 和两张回调表。
    // 普通事件表包含 TCP 连接请求和关闭槽位，IP 事件表包含发送包回调。
    let event_handler = Box::leak(Box::new(driver_event_handler(tcp_functions)));
    let ip_event_handler = Box::leak(Box::new(tcp_ip_event_handler()));
    std::mem::forget(library);
    eprintln!("native_udp=disabled reason=unverified_vendor_ownership");
    // nf_init 接收普通事件回调表，成功后再注册独立的 IP 回调表。
    if let Err(error) = init_driver(functions.1, c"netfilter2", event_handler) {
        // 初始化失败时跳过 nf_free，仍按停止、注销、删除的顺序清理。
        match cleanup_driver(created_file, functions.4, functions.3, false) {
            Ok(()) => eprintln!("{error}"),
            Err(cleanup) => eprintln!("{error}; 清理失败: {cleanup}"),
        }
        shutdown_checklist(driver_sys, &destination, copied);
        return ExitCode::from(1);
    }
    let initialized = true;
    let ip_ptr = std::ptr::from_mut(ip_event_handler).cast::<c_void>();
    unsafe {
        // 调用 nf_setIPEventHandler。ip_ptr 指向保留到进程退出的回调表。
        (functions.2)(ip_ptr);
    }
    startup_checklist(driver_sys, &destination, nfapi_dll);
    // 到这里驱动与回调已就绪。tcp 保存启动阶段准备的会话和隧道，
    // tcp_functions 保存从 DLL 解析出的 TCP 接口。match 同时检查这两项。
    let run_result = match (tcp, tcp_functions) {
        // 两项都存在时，把它们交给 TCP 代理循环，退出或出错后才返回。
        (Some(startup), Some(api)) => run_tcp_proxy(startup, api),
        // 双路径启动时两项都为空，只等待 Enter，供驱动启停验证。
        _ => wait_for_enter(),
    };
    // 保留运行结果，清理驱动会话、服务和本次创建的文件后一起汇报。
    let cleanup_result = cleanup_driver(created_file, functions.4, functions.3, initialized);
    shutdown_checklist(driver_sys, &destination, copied);
    report_driver_result(run_result, cleanup_result)
}

fn report_driver_result(
    run_result: Result<(), String>,
    cleanup_result: Result<(), String>,
) -> ExitCode {
    let rejected = TCP_IP_REJECTED.load(Ordering::Relaxed);
    if rejected != 0 {
        eprintln!("native_tcp_ip_rejected={rejected}");
    }
    if let Err(error) = run_result {
        gui::record_session_error(&error);
        eprintln!("{error}");
        if let Err(cleanup) = cleanup_result {
            eprintln!("清理失败: {cleanup}");
        }
        return ExitCode::FAILURE;
    }
    if let Err(cleanup) = cleanup_result {
        gui::record_session_error(&cleanup);
        eprintln!("清理失败: {cleanup}");
        return ExitCode::FAILURE;
    }
    println!("驱动已卸载");
    ExitCode::SUCCESS
}

// 服务运行后等待 Enter；错误返回给 main 触发清理。
fn wait_for_enter() -> Result<(), String> {
    println!("驱动已加载，按 Enter 卸载");
    let mut line = String::new();
    match std::io::stdin().read_line(&mut line) {
        Ok(_) => Ok(()),
        Err(error) => Err(format!("读取输入失败: {error}")),
    }
}

// 解析恰好两个绝对路径，文件检查由持锁的驱动流程完成。
fn validate_arguments(arguments: &[PathBuf]) -> Result<(PathBuf, PathBuf), String> {
    if arguments.len() != 2 {
        return Err("需要恰好两个参数".to_owned());
    }
    let nfapi_dll = arguments[0].clone();
    if !nfapi_dll.is_absolute() {
        return Err(format!("nfapi.dll 不是绝对路径: {}", nfapi_dll.display()));
    }
    let driver_sys = arguments[1].clone();
    if !driver_sys.is_absolute() {
        return Err(format!(
            "netfilter2.sys 不是绝对路径: {}",
            driver_sys.display()
        ));
    }
    Ok((nfapi_dll, driver_sys))
}

// Win32 服务控制 API；本轮只查询，不启动、停止或删除服务。
const SC_MANAGER_CONNECT: u32 = 0x0001;
const SC_MANAGER_CREATE_SERVICE: u32 = 0x0002;
const SERVICE_QUERY_STATUS: u32 = 0x0004;
const SERVICE_QUERY_CONFIG: u32 = 0x0001;
const MAX_SERVICE_CONFIG_BYTES: u32 = 64 * 1024;
const SC_MANAGER_ENUMERATE_SERVICE: u32 = 0x0004;
const SERVICE_DRIVER: u32 = 0x000B;
const SERVICE_STATE_ALL: u32 = 0x0003;
const ERROR_MORE_DATA: i32 = 234;
// EnumServicesStatusExW 接收的最大缓冲区为 256 KiB。
const MAX_ENUM_BYTES: u32 = 256 * 1024;
const SERVICE_STOP: u32 = 0x0020;
const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
const SERVICE_STOPPED: u32 = 0x0000_0001;
const SERVICE_RUNNING: u32 = 0x0000_0004;
const SERVICE_SYSTEM_START: u32 = 0x0000_0001;
const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;

// SERVICE_STATUS 是 Win32 ABI 结构；字段必须完整保留。
#[repr(C)]
#[derive(Default)]
#[allow(dead_code)]
struct ServiceStatus {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
}

// QUERY_SERVICE_CONFIGW 是 Win32 ABI 结构；字段必须完整保留。
#[repr(C)]
#[allow(dead_code)]
struct QueryServiceConfig {
    service_type: u32,
    start_type: u32,
    error_control: u32,
    binary_path_name: *mut u16,
    load_order_group: *mut u16,
    tag_id: u32,
    dependencies: *mut u16,
    service_start_name: *mut u16,
    display_name: *mut u16,
}

// 编译期确认 x64 ABI 大小。
const _: [(); 64] = [(); std::mem::size_of::<QueryServiceConfig>()];

#[repr(C)]
#[allow(dead_code)]
struct ServiceStatusProcess {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
    process_id: u32,
    service_flags: u32,
}

#[repr(C)]
#[allow(dead_code)]
struct EnumServiceStatusProcess {
    service_name: *mut u16,
    display_name: *mut u16,
    status: ServiceStatusProcess,
}

// 编译期确认 x64 ABI 大小。
const _: [(); 56] = [(); std::mem::size_of::<EnumServiceStatusProcess>()];

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> *mut c_void;
    fn OpenServiceW(manager: *mut c_void, name: *const u16, access: u32) -> *mut c_void;
    fn QueryServiceStatus(service: *mut c_void, status: *mut ServiceStatus) -> i32;
    fn QueryServiceConfigW(
        service: *mut c_void,
        config: *mut QueryServiceConfig,
        buffer_size: u32,
        bytes_needed: *mut u32,
    ) -> i32;
    fn EnumServicesStatusExW(
        manager: *mut c_void,
        info_level: i32,
        service_type: u32,
        service_state: u32,
        services: *mut u8,
        buffer_size: u32,
        bytes_needed: *mut u32,
        services_returned: *mut u32,
        resume_handle: *mut u32,
        group_name: *const u16,
    ) -> i32;
    fn ControlService(service: *mut c_void, control: u32, status: *mut ServiceStatus) -> i32;
    fn CloseServiceHandle(handle: *mut c_void) -> i32;
}

// 关闭服务句柄；失败只记录，不覆盖主流程错误。
fn close_handle(handle: *mut c_void) {
    if unsafe { CloseServiceHandle(handle) } == 0 {
        eprintln!("关闭服务句柄失败: {}", std::io::Error::last_os_error());
    }
}

// 只检查本机驱动注册所需的权限，不创建服务。失败时不申请节点票据。
fn check_driver_access() -> Result<(), String> {
    check_driver_access_with(OpenSCManagerW, CloseServiceHandle)
}

fn check_driver_access_with(
    open: unsafe extern "system" fn(*const u16, *const u16, u32) -> *mut c_void,
    close: unsafe extern "system" fn(*mut c_void) -> i32,
) -> Result<(), String> {
    // 两个空指针选择本机默认服务数据库，成功的句柄只归本次检查所有。
    let manager = unsafe {
        open(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_CREATE_SERVICE,
        )
    };
    if manager.is_null() {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            return Err("driver_access_denied".into());
        }
        return Err(format!("driver_scm_open_failed: {error}"));
    }
    // 检查结束即释放句柄，关闭失败也不继续启动驱动。
    if unsafe { close(manager) } == 0 {
        return Err(format!(
            "driver_scm_close_failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn driver_preflight_checks_create_access_and_propagates_close_failure() {
    use windows_sys::Win32::Foundation::SetLastError;
    unsafe extern "system" fn allow(
        machine: *const u16,
        db: *const u16,
        access: u32,
    ) -> *mut c_void {
        if !machine.is_null() || !db.is_null() || access != 2 {
            return std::ptr::null_mut();
        }
        std::ptr::dangling_mut()
    }
    unsafe extern "system" fn denied(_: *const u16, _: *const u16, _: u32) -> *mut c_void {
        unsafe { SetLastError(5) };
        std::ptr::null_mut()
    }
    unsafe extern "system" fn unavailable(_: *const u16, _: *const u16, _: u32) -> *mut c_void {
        unsafe { SetLastError(1722) };
        std::ptr::null_mut()
    }
    unsafe extern "system" fn release(handle: *mut c_void) -> i32 {
        i32::from(handle == std::ptr::dangling_mut())
    }
    unsafe extern "system" fn failed_close(_: *mut c_void) -> i32 {
        unsafe { SetLastError(6) };
        0
    }
    assert_eq!(check_driver_access_with(allow, release), Ok(()));
    assert_eq!(
        check_driver_access_with(denied, release).unwrap_err(),
        "driver_access_denied"
    );
    assert!(
        check_driver_access_with(unavailable, release)
            .unwrap_err()
            .starts_with("driver_scm_open_failed:")
    );
    assert!(
        check_driver_access_with(allow, failed_close)
            .unwrap_err()
            .starts_with("driver_scm_close_failed:")
    );
}

// 查询服务状态码；服务不存在或无权访问时返回错误字符串。
fn query_service_state(name: &str) -> Result<u32, String> {
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    wide.push(0);
    let manager = unsafe {
        // 安全前提：机器名和数据库名为空，access 为合法常量。
        OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT)
    };
    if manager.is_null() {
        let error = std::io::Error::last_os_error();
        return Err(format!("打开 SCM 失败: {error}"));
    }
    let service = unsafe {
        // 安全前提：manager 有效，wide 以 0 结尾。
        OpenServiceW(manager, wide.as_ptr(), SERVICE_QUERY_STATUS)
    };
    if service.is_null() {
        let error = std::io::Error::last_os_error();
        close_handle(manager);
        return Err(format!("打开服务 {name} 失败: {error}"));
    }
    let mut status = ServiceStatus::default();
    let ok = unsafe {
        // 安全前提：service 有效，status 指针有效。
        QueryServiceStatus(service, &raw mut status)
    };
    let error = std::io::Error::last_os_error();
    close_handle(service);
    close_handle(manager);
    if ok == 0 {
        return Err(format!("查询服务 {name} 失败: {error}"));
    }
    Ok(status.current_state)
}

// 查询服务是否已注册；不存在返回 false，其他错误返回 Err。
fn service_exists(name: &str) -> Result<bool, String> {
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    wide.push(0);
    let manager = unsafe {
        // 安全前提：机器名和数据库名为空，access 为合法常量。
        OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT)
    };
    if manager.is_null() {
        let error = std::io::Error::last_os_error();
        return Err(format!("打开 SCM 失败: {error}"));
    }
    let service = unsafe {
        // 安全前提：manager 有效，wide 以 0 结尾。
        OpenServiceW(manager, wide.as_ptr(), SERVICE_QUERY_STATUS)
    };
    if service.is_null() {
        let error = std::io::Error::last_os_error();
        close_handle(manager);
        if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) {
            return Ok(false);
        }
        return Err(format!("打开服务 {name} 失败: {error}"));
    }
    close_handle(service);
    close_handle(manager);
    Ok(true)
}

// 读取服务配置，返回启动类型和 ImagePath。
fn query_service_config(name: &str) -> Result<(u32, String), String> {
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    wide.push(0);
    let manager = unsafe {
        // 安全前提：机器名和数据库名为空，access 为合法常量。
        OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT)
    };
    if manager.is_null() {
        let error = std::io::Error::last_os_error();
        return Err(format!("打开 SCM 失败: {error}"));
    }
    let service = unsafe {
        // 安全前提：manager 有效，wide 以 0 结尾。
        OpenServiceW(manager, wide.as_ptr(), SERVICE_QUERY_CONFIG)
    };
    if service.is_null() {
        let error = std::io::Error::last_os_error();
        close_handle(manager);
        return Err(format!("打开服务 {name} 失败: {error}"));
    }
    let mut needed: u32 = 0;
    unsafe {
        // 第一次调用只取所需缓冲区大小，预期返回失败并写入 needed。
        QueryServiceConfigW(service, std::ptr::null_mut(), 0, &raw mut needed);
    }
    if needed == 0 || needed > MAX_SERVICE_CONFIG_BYTES {
        close_handle(service);
        close_handle(manager);
        return Err(format!("查询服务 {name} 配置大小无效: {needed}"));
    }
    let mut buffer: Vec<u64> = vec![0; (needed as usize).div_ceil(8)];
    let config = buffer.as_mut_ptr().cast::<QueryServiceConfig>();
    let ok = unsafe {
        // 安全前提：service 有效，config 指向足够大且 8 字节对齐的缓冲区。
        QueryServiceConfigW(service, config, needed, &raw mut needed)
    };
    let error = std::io::Error::last_os_error();
    if ok == 0 {
        close_handle(service);
        close_handle(manager);
        return Err(format!("查询服务 {name} 配置失败: {error}"));
    }
    let start_type = unsafe { (*config).start_type };
    let path_ptr = unsafe { (*config).binary_path_name };
    let mut path = String::new();
    if !path_ptr.is_null() {
        let max_units = (needed as usize) / 2;
        let mut length = 0;
        while length < max_units && unsafe { *path_ptr.add(length) } != 0 {
            length += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(path_ptr, length) };
        path = String::from_utf16_lossy(slice);
    }
    close_handle(service);
    close_handle(manager);
    Ok((start_type, path))
}

// 读取文件并计算 SHA-256，返回 64 位小写十六进制字符串。
fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => return Err(format!("读取文件失败: {}: {error}", path.display())),
    };
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let part = format!("{byte:02x}");
        hex.push_str(&part);
    }
    Ok(hex)
}

// 把源 `.sys` 复制到目标；内容相同则跳过，返回是否本次复制。
// 冲突检测后复制驱动；服务已存在或目标哈希不同则拒绝。
// 项目门禁要求显式 match，不使用 `?`。
#[allow(clippy::question_mark)]
fn copy_driver(
    service_name: &str,
    source: &Path,
    destination: &Path,
) -> Result<Option<File>, String> {
    let exists = match service_exists(service_name) {
        Ok(exists) => exists,
        Err(error) => return Err(error),
    };
    if exists {
        return Err(format!("服务 {service_name} 已存在，拒绝覆盖驱动"));
    }
    let source_hash = match sha256_file(source) {
        Ok(hash) => hash,
        Err(error) => return Err(error),
    };
    let destination_exists = match std::fs::metadata(destination) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(format!(
                "读取目标驱动信息失败: {}: {error}",
                destination.display()
            ));
        }
    };
    if destination_exists {
        let destination_hash = match sha256_file(destination) {
            Ok(hash) => hash,
            Err(error) => return Err(error),
        };
        if source_hash == destination_hash {
            return Ok(None);
        }
        return Err(format!(
            "目标驱动已存在且 SHA-256 不同，拒绝覆盖: {}",
            destination.display()
        ));
    }
    match copy_file(source, destination) {
        Ok(file) => Ok(Some(file)),
        Err(error) => Err(error),
    }
}

// 独占创建成功才拥有目标文件，创建失败时保留现场。
fn copy_file(source: &Path, destination: &Path) -> Result<File, String> {
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const DELETE: u32 = 0x0001_0000;
    // 在 CLI 持有句柄期间只共享读取，阻止其他句柄改写或移走目标。
    const FILE_SHARE_READ: u32 = 1;
    let mut input = match File::open(source) {
        Ok(file) => file,
        Err(error) => return Err(format!("打开源驱动失败: {}: {error}", source.display())),
    };
    let mut output = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .access_mode(GENERIC_WRITE | DELETE)
        .share_mode(FILE_SHARE_READ)
        .open(destination)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(format!(
                "目标驱动已被创建，拒绝覆盖: {}",
                destination.display()
            ));
        }
        Err(error) => {
            return Err(format!(
                "创建目标驱动失败: {}: {error}",
                destination.display()
            ));
        }
    };
    if let Err(error) = std::io::copy(&mut input, &mut output) {
        let message = format!(
            "复制驱动失败: {} -> {}: {error}",
            source.display(),
            destination.display()
        );
        if let Err(cleanup) = mark_created_file_for_deletion(&output) {
            return Err(format!("{message}，清理部分文件失败: {cleanup}"));
        }
        return Err(message);
    }
    Ok(output)
}

// 在原始句柄上标记删除，关闭句柄后由 Windows 完成清理。
fn mark_created_file_for_deletion(file: &File) -> Result<(), std::io::Error> {
    const FILE_DISPOSITION_INFO: i32 = 4;
    let delete_file = 1_u8;
    // 安全前提：句柄仍有效且具有 DELETE 权限，标记对应一个 BOOLEAN。
    let marked = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FILE_DISPOSITION_INFO,
            std::ptr::from_ref(&delete_file).cast(),
            1,
        )
    };
    if marked == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

// 只有本次新建的文件有句柄，按句柄标记删除并在返回前关闭。
fn delete_driver(created_file: Option<File>) -> Result<(), String> {
    if let Some(file) = created_file
        && let Err(error) = mark_created_file_for_deletion(&file)
    {
        return Err(format!("删除本次创建的驱动文件失败: {error}"));
    }
    Ok(())
}

// 停止服务并等待 STOPPED；未安装返回错误，已停止视为成功。
fn stop_service(name: &str) -> Result<(), String> {
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    wide.push(0);
    let manager = unsafe {
        // 安全前提：机器名和数据库名为空，access 为合法常量。
        OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT)
    };
    if manager.is_null() {
        let error = std::io::Error::last_os_error();
        return Err(format!("打开 SCM 失败: {error}"));
    }
    let service = unsafe {
        // 安全前提：manager 有效，wide 以 0 结尾。
        OpenServiceW(manager, wide.as_ptr(), SERVICE_STOP | SERVICE_QUERY_STATUS)
    };
    if service.is_null() {
        let error = std::io::Error::last_os_error();
        close_handle(manager);
        return Err(format!("打开服务 {name} 失败: {error}"));
    }
    let mut status = ServiceStatus::default();
    let controlled = unsafe {
        // 安全前提：service 有效，status 指针有效。
        ControlService(service, SERVICE_CONTROL_STOP, &raw mut status)
    };
    if controlled == 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_SERVICE_NOT_ACTIVE) {
            close_handle(service);
            close_handle(manager);
            return Err(format!("停止服务 {name} 失败: {error}"));
        }
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let result = loop {
        let queried = unsafe {
            // 安全前提：service 有效，status 指针有效。
            QueryServiceStatus(service, &raw mut status)
        };
        let error = std::io::Error::last_os_error();
        if queried == 0 {
            break Err(format!("查询服务 {name} 状态失败: {error}"));
        }
        if status.current_state == SERVICE_STOPPED {
            break Ok(());
        }
        if std::time::Instant::now() >= deadline {
            break Err(format!("等待服务 {name} 停止超时"));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    close_handle(service);
    close_handle(manager);
    result
}

// 调用 nf_unRegisterDriver；非零状态返回错误字符串。
fn unregister_driver(unregister: UnregisterDriverFn, name: &CStr) -> Result<(), String> {
    let status = unsafe {
        // 安全前提：函数指针来自已加载的 nfapi.dll，name 以 0 结尾。
        unregister(name.as_ptr())
    };
    let error = std::io::Error::last_os_error();
    if status != 0 {
        return Err(format!(
            "nf_unRegisterDriver 失败: status={status}, error={error}"
        ));
    }
    Ok(())
}

fn driver_destination() -> Result<PathBuf, String> {
    let Some(system_root) = std::env::var_os("SystemRoot") else {
        return Err("环境变量 SystemRoot 不存在".to_owned());
    };
    Ok(Path::new(&system_root)
        .join("System32")
        .join("drivers")
        .join("netfilter2.sys"))
}

fn register_driver(register: RegisterDriverFn, name: &CStr) -> Result<(), String> {
    let status = unsafe {
        // 安全前提：函数指针来自已加载的 nfapi.dll，name 以 0 结尾。
        register(name.as_ptr())
    };
    let error = std::io::Error::last_os_error();
    if status != 0 {
        return Err(format!(
            "nf_registerDriver 失败: status={status}, error={error}"
        ));
    }
    Ok(())
}

fn init_driver(init: InitFn, name: &CStr, handler: &mut NfEventHandler) -> Result<(), String> {
    let status = unsafe {
        // 安全前提：init 来自已加载 nfapi.dll，handler 指向稳定的 callback 表。
        init(name.as_ptr(), std::ptr::from_mut(handler))
    };
    let error = std::io::Error::last_os_error();
    if status != 0 {
        return Err(format!("nf_init 失败: status={status}, error={error}"));
    }
    Ok(())
}

// 项目门禁要求显式 match，不使用 `?`。
type ServiceStateFn = fn(&str) -> Result<u32, String>;

// 生产路径：使用真实 query_service_state。
fn wait_until_running(name: &str, deadline: std::time::Instant) -> Result<(), String> {
    wait_until_running_with(query_service_state, name, deadline)
}

// 可注入状态查询的等待实现；测试用 fake 覆盖迁移、超时和查询错误。
#[allow(clippy::question_mark)]
fn wait_until_running_with(
    state_fn: ServiceStateFn,
    name: &str,
    deadline: std::time::Instant,
) -> Result<(), String> {
    loop {
        let state = match state_fn(name) {
            Ok(state) => state,
            Err(error) => return Err(error),
        };
        if state == SERVICE_RUNNING {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!("等待服务 {name} 启动超时"));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

// 停止服务、注销驱动、删除本次复制的文件；停止失败不注销，注销失败不删除。
type StopDriverFn = fn() -> Result<(), String>;

// 停止 netfilter2 服务；抽成函数便于测试注入。
fn stop_netfilter2() -> Result<(), String> {
    stop_service("netfilter2")
}

// 生产路径：使用真实 stop_netfilter2。
fn cleanup_driver(
    created_file: Option<File>,
    unregister: UnregisterDriverFn,
    free: FreeFn,
    initialized: bool,
) -> Result<(), String> {
    cleanup_driver_with(stop_netfilter2, created_file, unregister, free, initialized)
}

// 可注入停止/free 的清理实现；测试不得触碰真实服务。
fn cleanup_driver_with(
    stop: StopDriverFn,
    created_file: Option<File>,
    unregister: UnregisterDriverFn,
    free: FreeFn,
    initialized: bool,
) -> Result<(), String> {
    if initialized {
        unsafe {
            // 安全前提：free 来自已加载 nfapi.dll，且 nf_init 已成功。
            free();
        }
    }
    let mut failures: Vec<String> = Vec::new();
    match stop() {
        Err(error) => failures.push(error),
        Ok(()) => match unregister_driver(unregister, c"netfilter2") {
            Err(error) => failures.push(error),
            Ok(()) => {
                if let Err(error) = delete_driver(created_file) {
                    failures.push(error);
                }
            }
        },
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

// 生成一行清单文本；只有 expected 与 actual 相等才是 OK。
fn checklist_text(phase: &str, item: &str, expected: &str, actual: &str) -> (String, bool) {
    let ok = expected == actual;
    let result = if ok { "OK" } else { "ERR" };
    (
        format!(
            "[DRIVER-CHECK] phase={phase} item={item} expected={expected} actual={actual} result={result}"
        ),
        ok,
    )
}

// Unix 秒时间戳；取不到时间时记录 ERR 文本。
fn unix_now() -> String {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(duration) => duration.as_secs().to_string(),
        Err(error) => format!("ERR:{error}"),
    }
}

// 追加一行到 logs/driver-checklist.log；失败只打印警告。
// 追加到指定日志；返回错误供测试断言。
fn append_checklist_log_to(path: &Path, line: &str) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(error) = std::fs::create_dir_all(parent)
    {
        return Err(format!("创建清单目录失败: {error}"));
    }
    let mut file = match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        Ok(file) => file,
        Err(error) => return Err(format!("打开清单日志失败: {error}")),
    };
    match writeln!(file, "{line}") {
        Ok(()) => Ok(()),
        Err(error) => Err(format!("写入清单日志失败: {error}")),
    }
}

// 生产路径：固定 logs/driver-checklist.log；失败只告警。
fn append_checklist_log(line: &str) {
    match append_checklist_log_to(Path::new("logs/driver-checklist.log"), line) {
        Ok(()) => {}
        Err(error) => eprintln!("{error}"),
    }
}

// 输出并记录一行清单；ERR 不影响退出码。
fn checklist_line(phase: &str, item: &str, expected: &str, actual: &str) {
    let (line, _) = checklist_text(phase, item, expected, actual);
    println!("{line}");
    append_checklist_log(&line);
}

// 判断驱动名是否属于需要关注的相关网络过滤驱动。
fn is_related_driver(name: &str) -> bool {
    let lower = name.to_lowercase();
    for part in ["netfilter", "wfp", "accel", "vpn"] {
        if lower.contains(part) {
            return true;
        }
    }
    false
}

// 读取 UTF-16 指针并转 String；max_units 防止越界扫描。
fn wide_ptr_to_string(ptr: *const u16, max_units: usize) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut length = 0;
    while length < max_units && unsafe { *ptr.add(length) } != 0 {
        length += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, length) })
}

type RelatedDriver = (String, u32, String);
type RelatedDriverList = (Vec<RelatedDriver>, bool);

// 枚举相关内核驱动，返回 (name, state, ImagePath) 和 truncated。
fn enum_related_drivers() -> Result<RelatedDriverList, String> {
    let manager = unsafe {
        // 安全前提：机器名和数据库名为空，access 为合法常量。
        OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_ENUMERATE_SERVICE,
        )
    };
    if manager.is_null() {
        let error = std::io::Error::last_os_error();
        return Err(format!("打开 SCM 失败: {error}"));
    }
    let mut needed: u32 = 0;
    let mut returned: u32 = 0;
    let mut resume: u32 = 0;
    let mut buffer: Vec<u64> = vec![0; (MAX_ENUM_BYTES as usize).div_ceil(8)];
    let ok = unsafe {
        // 安全前提：manager 有效，buffer 为 256 KiB 且 8 字节对齐。
        EnumServicesStatusExW(
            manager,
            0,
            SERVICE_DRIVER,
            SERVICE_STATE_ALL,
            buffer.as_mut_ptr().cast::<u8>(),
            MAX_ENUM_BYTES,
            &raw mut needed,
            &raw mut returned,
            &raw mut resume,
            std::ptr::null(),
        )
    };
    let error = std::io::Error::last_os_error();
    let truncated_by_more_data = ok == 0 && error.raw_os_error() == Some(ERROR_MORE_DATA);
    if ok == 0 && !truncated_by_more_data {
        close_handle(manager);
        return Err(format!("枚举驱动失败: {error}"));
    }
    let mut drivers = Vec::new();
    let max_entries = MAX_ENUM_BYTES as usize / std::mem::size_of::<EnumServiceStatusProcess>();
    if returned as usize > max_entries {
        close_handle(manager);
        return Err("枚举返回的条目数超出缓冲区".to_owned());
    }
    let mut truncated = truncated_by_more_data;
    let buffer_start = buffer.as_ptr().addr();
    let buffer_end = buffer_start + MAX_ENUM_BYTES as usize;
    for index in 0..returned as usize {
        let entry = unsafe {
            // 安全前提：index 在 returned 范围内，缓冲区包含该结构。
            &*(buffer
                .as_ptr()
                .cast::<EnumServiceStatusProcess>()
                .add(index))
        };
        // needed 表示下一页所需字节数，不能用于当前字符串的可读范围。
        let name_addr = entry.service_name.addr();
        if !(buffer_start..buffer_end).contains(&name_addr) || name_addr % 2 != 0 {
            close_handle(manager);
            return Err("枚举返回的服务名地址无效".to_owned());
        }
        let max_units = (buffer_end - name_addr) / 2;
        let name = wide_ptr_to_string(entry.service_name, max_units);
        if !is_related_driver(&name) || name.eq_ignore_ascii_case("netfilter2") {
            continue;
        }
        if drivers.len() == 64 {
            truncated = true;
            break;
        }
        let path = match query_service_config(&name) {
            Ok((_, path)) => normalize_image_path(&path),
            Err(error) => format!("ERR:{error}"),
        };
        drivers.push((name, entry.status.current_state, path));
    }
    close_handle(manager);
    Ok((drivers, truncated))
}

// 规范化 ImagePath：去引号、转小写、展开 SystemRoot/System32 前缀。
fn normalize_image_path(raw: &str) -> String {
    let lower = raw.trim_matches('"').to_lowercase();
    let lower = match lower.strip_prefix("\\??\\") {
        Some(rest) => rest.to_owned(),
        None => lower,
    };
    let system_root = match std::env::var("SystemRoot") {
        Ok(value) => value.to_lowercase(),
        Err(_) => "c:\\windows".to_owned(),
    };
    if let Some(rest) = lower.strip_prefix("%systemroot%\\") {
        return format!("{system_root}\\{rest}");
    }
    if let Some(rest) = lower.strip_prefix("\\systemroot\\") {
        return format!("{system_root}\\{rest}");
    }
    if lower.starts_with("\\system32\\") {
        return format!("{system_root}{lower}");
    }
    if lower.starts_with("system32\\") {
        return format!("{system_root}\\{lower}");
    }
    lower
}

// 启动清单：服务状态、驱动文件 SHA-256、nfapi.dll 路径。
fn startup_checklist(source: &Path, destination: &Path, nfapi_dll: &Path) {
    let header = format!("[DRIVER-CHECK] phase=startup timestamp={}", unix_now());
    println!("{header}");
    append_checklist_log(&header);

    let service_actual = match query_service_state("netfilter2") {
        Ok(state) => state.to_string(),
        Err(error) => format!("ERR:{error}"),
    };
    checklist_line(
        "startup",
        "service_netfilter2",
        &SERVICE_RUNNING.to_string(),
        &service_actual,
    );

    let expected_start = SERVICE_SYSTEM_START.to_string();
    let expected_path = destination.display().to_string().to_lowercase();
    match query_service_config("netfilter2") {
        Ok((start_type, image_path)) => {
            checklist_line(
                "startup",
                "service_start_type",
                &expected_start,
                &start_type.to_string(),
            );
            checklist_line(
                "startup",
                "service_image_path",
                &expected_path,
                &normalize_image_path(&image_path),
            );
        }
        Err(error) => {
            let actual = format!("ERR:{error}");
            checklist_line("startup", "service_start_type", &expected_start, &actual);
            checklist_line("startup", "service_image_path", &expected_path, &actual);
        }
    }

    match enum_related_drivers() {
        Ok((drivers, truncated)) => {
            if drivers.is_empty() {
                checklist_line("startup", "related_drivers", "NONE", "NONE");
            } else {
                for (name, state, path) in drivers {
                    let actual = format!("state={state} path={path}");
                    checklist_line(
                        "startup",
                        &format!("related_driver_{name}"),
                        "ABSENT",
                        &actual,
                    );
                }
            }
            if truncated {
                checklist_line("startup", "related_drivers_truncated", "false", "true");
            }
        }
        Err(error) => {
            checklist_line(
                "startup",
                "related_drivers",
                "NONE",
                &format!("ERR:{error}"),
            );
        }
    }

    let source_hash = match sha256_file(source) {
        Ok(hash) => hash,
        Err(error) => format!("ERR:{error}"),
    };
    let destination_hash = match sha256_file(destination) {
        Ok(hash) => hash,
        Err(error) => format!("ERR:{error}"),
    };
    checklist_line("startup", "driver_sha256", &source_hash, &destination_hash);

    let expected_dll = nfapi_dll.display().to_string();
    let actual_dll = if nfapi_dll.is_file() {
        expected_dll.clone()
    } else {
        "MISSING".to_owned()
    };
    checklist_line("startup", "nfapi_path", &expected_dll, &actual_dll);
}

// 关闭时驱动文件的期望状态：本次复制过就应删除，否则应保留。
fn file_expectation(copied: bool) -> &'static str {
    if copied { "MISSING" } else { "PRESENT" }
}

// 关闭清单：服务是否残留、驱动文件是否按 copied 清理或保留。
fn shutdown_checklist(source: &Path, destination: &Path, copied: bool) {
    let header = format!("[DRIVER-CHECK] phase=shutdown timestamp={}", unix_now());
    println!("{header}");
    append_checklist_log(&header);

    let service_actual = match service_exists("netfilter2") {
        Ok(true) => "PRESENT".to_owned(),
        Ok(false) => "MISSING".to_owned(),
        Err(error) => format!("ERR:{error}"),
    };
    checklist_line("shutdown", "service_netfilter2", "MISSING", &service_actual);

    let actual_file = if destination.exists() {
        "PRESENT"
    } else {
        "MISSING"
    };
    checklist_line(
        "shutdown",
        "driver_file",
        file_expectation(copied),
        actual_file,
    );

    if !copied {
        let source_hash = match sha256_file(source) {
            Ok(hash) => hash,
            Err(error) => format!("ERR:{error}"),
        };
        let destination_hash = match sha256_file(destination) {
            Ok(hash) => hash,
            Err(error) => format!("ERR:{error}"),
        };
        checklist_line("shutdown", "driver_sha256", &source_hash, &destination_hash);
    }
}

// 五个导出按厂商 C ABI 声明，入口通过它们注册、初始化和清理驱动。
type RegisterDriverFn = unsafe extern "C" fn(*const c_char) -> i32;
type InitFn = unsafe extern "C" fn(*const c_char, *mut NfEventHandler) -> i32;
type SetIpEventHandlerFn = unsafe extern "C" fn(*mut c_void);
type FreeFn = unsafe extern "C" fn();
type UnregisterDriverFn = unsafe extern "C" fn(*const c_char) -> i32;
type NfApiFunctions = (
    RegisterDriverFn,
    InitFn,
    SetIpEventHandlerFn,
    FreeFn,
    UnregisterDriverFn,
);

type ThreadCallback = unsafe extern "C" fn();
type ConnCallback = unsafe extern "C" fn(u64, *mut c_void);
type BufferCallback = unsafe extern "C" fn(u64, *const c_char, i32);
type EndpointCallback = unsafe extern "C" fn(u64);
type UdpBufferCallback = unsafe extern "C" fn(u64, *const u8, *const c_char, i32, *mut c_void);
type IpCallback = unsafe extern "C" fn(*const c_char, i32, *mut c_void);
type IpPostFn = unsafe extern "C" fn(*const c_char, i32, *mut c_void) -> i32;

#[repr(C, packed)]
#[allow(dead_code)]
struct NfEventHandler {
    thread_start: Option<ThreadCallback>,
    thread_end: Option<ThreadCallback>,
    tcp_connect_request: Option<ConnCallback>,
    tcp_connected: Option<ConnCallback>,
    tcp_closed: Option<ConnCallback>,
    tcp_receive: Option<BufferCallback>,
    tcp_send: Option<BufferCallback>,
    tcp_can_receive: Option<EndpointCallback>,
    tcp_can_send: Option<EndpointCallback>,
    udp_created: Option<ConnCallback>,
    udp_connect_request: Option<ConnCallback>,
    udp_closed: Option<ConnCallback>,
    udp_receive: Option<UdpBufferCallback>,
    udp_send: Option<UdpBufferCallback>,
    udp_can_receive: Option<EndpointCallback>,
    udp_can_send: Option<EndpointCallback>,
}

#[repr(C, packed)]
#[allow(dead_code)]
struct NfIpEventHandler {
    ip_receive: Option<IpCallback>,
    ip_send: Option<IpCallback>,
}

const _: [(); 128] = [(); std::mem::size_of::<NfEventHandler>()];
const _: [(); 16] = [(); std::mem::size_of::<NfIpEventHandler>()];
// 与仓库 C 探针对照，编译时核对实际传给 NFAPI 的回调表布局。
const _: () = {
    assert!(std::mem::align_of::<NfEventHandler>() == 1);
    assert!(std::mem::align_of::<NfIpEventHandler>() == 1);
    assert!(std::mem::offset_of!(NfEventHandler, udp_created) == 72);
    assert!(std::mem::offset_of!(NfEventHandler, udp_connect_request) == 80);
    assert!(std::mem::offset_of!(NfEventHandler, udp_closed) == 88);
    assert!(std::mem::offset_of!(NfEventHandler, udp_receive) == 96);
    assert!(std::mem::offset_of!(NfEventHandler, udp_send) == 104);
    assert!(std::mem::offset_of!(NfEventHandler, udp_can_receive) == 112);
    assert!(std::mem::offset_of!(NfEventHandler, udp_can_send) == 120);
};

macro_rules! trace_noop {
    ($name:ident($($parameters:tt)*)) => {
        unsafe extern "C" fn $name($($parameters)*) {
            trace::event(stringify!($name), "noop");
        }
    };
}
trace_noop!(unused_thread_start());
trace_noop!(unused_thread_end());
trace_noop!(unused_tcp_connect_request(_: u64, _: *mut c_void));
trace_noop!(unused_tcp_connected(_: u64, _: *mut c_void));
trace_noop!(unused_tcp_closed(_: u64, _: *mut c_void));
trace_noop!(unused_tcp_receive(_: u64, _: *const c_char, _: i32));
trace_noop!(unused_tcp_send(_: u64, _: *const c_char, _: i32));
trace_noop!(unused_tcp_can_receive(_: u64));
trace_noop!(unused_tcp_can_send(_: u64));
trace_noop!(unused_udp_created(_: u64, _: *mut c_void));
trace_noop!(unused_udp_connect_request(_: u64, _: *mut c_void));
trace_noop!(unused_udp_closed(_: u64, _: *mut c_void));
trace_noop!(unused_udp_receive(_: u64, _: *const u8, _: *const c_char, _: i32, _: *mut c_void));
trace_noop!(unused_udp_can_receive(_: u64));
trace_noop!(unused_udp_can_send(_: u64));
trace_noop!(unused_ip_receive(_: *const c_char, _: i32, _: *mut c_void));
trace_noop!(unused_udp_send(_: u64, _: *const u8, _: *const c_char, _: i32, _: *mut c_void));

// 回调没有用户参数。单一会话持有发送端和当前已发布的 TCP 连接索引。
type TcpConnections = BTreeMap<(SocketAddrV4, SocketAddrV4), u64>;
struct TcpTargetProcess {
    pid: u32,
    handle: OwnedHandle,
    source: Option<Ipv4Addr>,
}

impl TcpTargetProcess {
    fn open(pid: u32) -> Result<Self, String> {
        Self::open_with_access(pid, 0)
    }

    fn open_with_access(pid: u32, access: u32) -> Result<Self, String> {
        const SYNCHRONIZE: u32 = 0x0010_0000;
        if pid == 0 {
            return Err("TCP 目标进程 PID 无效".to_owned());
        }
        // 只请求等待权限，句柄固定到目标进程对象。
        let handle = unsafe { OpenProcess(SYNCHRONIZE | access, 0, pid) };
        if handle.is_null() {
            return Err(format!(
                "打开 TCP 目标进程失败: {}",
                std::io::Error::last_os_error()
            ));
        }
        // OpenProcess 成功返回本进程拥有的句柄。
        let target = Self {
            pid,
            handle: unsafe { OwnedHandle::from_raw_handle(handle) },
            source: None,
        };
        if !target.is_live() {
            return Err("TCP 目标进程已退出或无法核实".to_owned());
        }
        Ok(target)
    }

    fn is_live(&self) -> bool {
        // 零超时只检查该进程实例是否已退出。
        unsafe { WaitForSingleObject(self.handle.as_raw_handle(), 0) == WAIT_TIMEOUT }
    }
}

type TcpDestinations = (SocketAddrV4, Option<SocketAddrV4>);
type TcpStartup = (
    UdpAdmission,
    UdpHost,
    SocketAddrV4,
    Option<SocketAddrV4>,
    u32,
    TcpTargetProcess,
);
type TcpEvent = (u64, Option<[u8; 67]>);
type SetRulesFn = unsafe extern "C" fn(*mut [u8; 83], i32) -> i32;
type CompleteTcpFn = unsafe extern "C" fn(u64, *mut [u8; 67]) -> i32;
type DeleteRulesFn = unsafe extern "C" fn() -> i32;
type SetOptionsFn = unsafe extern "C" fn(u32, u32);
type TcpFunctions = (
    SetRulesFn,
    CompleteTcpFn,
    DeleteRulesFn,
    IpPostFn,
    SetOptionsFn,
);
static TCP_IP_CAPTURE: Mutex<Option<(UdpAdmission, Arc<TcpConnections>)>> = Mutex::new(None);
static TCP_EVENTS: Mutex<Option<(SyncSender<TcpEvent>, TcpTargetProcess, TcpDestinations)>> =
    Mutex::new(None);
static TCP_CLOSE_LOST: AtomicBool = AtomicBool::new(false);
static TCP_SHUTDOWN: AtomicBool = AtomicBool::new(false);
static TCP_IP_REJECTED: AtomicU64 = AtomicU64::new(0);
const MAX_CAPTURED_TCP_BYTES: usize = 1436;
const TCP_RULE_LIMIT: usize = 64;
const NF_BLOCK: u8 = 1;
const NF_PEND_CONNECT_REQUEST: u8 = 64;
const NF_PRESERVE_TEREDO_AND_OFFLOAD: u32 = 1 | 2;
const NF_MANUAL_DRIVER_LIFECYCLE: u32 = 4 | 8;

fn driver_event_handler(tcp: Option<TcpFunctions>) -> NfEventHandler {
    let mut callbacks = event_handler_with_udp_send(unused_udp_send);
    if let Some(api) = tcp {
        // 与固定 C 探针一致，由本程序管理驱动，不改变系统网络选项。
        // 安全前提：本会话尚未调用 nf_init，函数来自仍然加载的同一个 DLL。
        unsafe {
            (api.4)(
                1,
                NF_PRESERVE_TEREDO_AND_OFFLOAD | NF_MANUAL_DRIVER_LIFECYCLE,
            );
        };
        callbacks.tcp_connect_request = Some(tcp_connect_request);
        callbacks.tcp_closed = Some(tcp_closed);
    }
    callbacks
}

// 启动错误按门禁逐项显式返回。
#[allow(clippy::question_mark)]
fn prepare_tcp_proxy(
    arguments: &[PathBuf],
    validate_contract: impl FnOnce() -> Result<(), String>,
) -> Result<TcpStartup, String> {
    if !(6..=7).contains(&arguments.len()) {
        return Err("TCP 参数数量错误".to_owned());
    }
    let parse_address =
        |index: usize| match arguments[index].to_string_lossy().parse::<SocketAddrV4>() {
            Ok(address) if address.port() != 0 && !address.ip().is_unspecified() => Ok(address),
            _ => Err(format!("TCP 地址参数 {index} 无效")),
        };
    let peer = match parse_address(0) {
        Ok(address) => address,
        Err(error) => return Err(error),
    };
    let target = match parse_address(1) {
        Ok(address) => address,
        Err(error) => return Err(error),
    };
    let interface = match arguments[2].to_string_lossy().parse::<u32>() {
        Ok(interface) if interface != 0 => interface,
        _ => return Err("回灌接口索引无效".to_owned()),
    };
    let process = arguments[4]
        .to_string_lossy()
        .parse::<u32>()
        .map_err(|_| "TCP 目标进程 PID 无效".to_owned())?;
    if process == std::process::id() {
        return Err("不能选择 SDK 自身作为 TCP 目标进程".to_owned());
    }
    let source = arguments[5]
        .to_string_lossy()
        .parse::<Ipv4Addr>()
        .map_err(|_| "会话源 IPv4 无效".to_owned())?;
    if source.is_unspecified() || source.is_multicast() || source.is_broadcast() {
        return Err("会话源 IPv4 必须是具体的单播地址".into());
    }
    let blocked = if arguments.len() == 7 {
        match parse_address(6) {
            Ok(address) => Some(address),
            Err(error) => return Err(error),
        }
    } else {
        None
    };
    let binding_arg = arguments[3].to_string_lossy();
    if binding_arg.len() != 24 || !binding_arg.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("签发绑定必须包含 24 位十六进制数字".to_owned());
    }
    let mut binding = [0; 12];
    for (index, byte) in binding.iter_mut().enumerate() {
        match u8::from_str_radix(&binding_arg[index * 2..index * 2 + 2], 16) {
            Ok(value) => *byte = value,
            Err(error) => return Err(format!("签发绑定无效: {error}")),
        }
    }
    validate_contract()?;
    let mut process = TcpTargetProcess::open(process)?;
    process.source = Some(source);
    validate_session_source(target, source)?;
    let session = read_issued_session(binding)?;
    let socket = match UdpSocket::bind("0.0.0.0:0") {
        Ok(socket) => socket,
        Err(error) => return Err(format!("创建 VPN socket 失败: {error}")),
    };
    if let Err(error) = socket.connect(peer) {
        return Err(format!("连接 VPN 对端失败: {error}"));
    }
    // 宿主接管已连接的 socket 和会话，回调通过返回的准入端提交报文。
    match udp_host(socket, session) {
        Ok((admission, host)) => Ok((admission, host, target, blocked, interface, process)),
        Err(error) => Err(error.to_owned()),
    }
}

fn read_issued_session(
    binding: [u8; 12],
) -> Result<simple_vpn_foundation::EncryptedUdpSession, String> {
    let mut stdin = std::io::stdin().lock();
    let deadline = Instant::now() + Duration::from_secs(5);
    wait_startup_pipe(&stdin, 76, deadline)?;
    receive_issued_session(&mut stdin, binding).map_err(str::to_owned)
}

fn wait_startup_pipe(
    stdin: &impl AsRawHandle,
    minimum: u32,
    deadline: Instant,
) -> Result<(), String> {
    loop {
        native_udp::check_cancelled()?;
        let mut available = 0;
        // 安全前提：输入句柄及 available 在调用期间有效，其他输出为可选参数。
        let ready = unsafe {
            PeekNamedPipe(
                stdin.as_raw_handle(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &raw mut available,
                std::ptr::null_mut(),
            )
        };
        if ready == 0 {
            return Err(format!(
                "签发管道不可读: {}",
                std::io::Error::last_os_error()
            ));
        }
        if available >= minimum {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("等待签发记录超时".to_owned());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn validate_session_source(target: SocketAddrV4, source: Ipv4Addr) -> Result<(), String> {
    // UDP connect 只请求系统选路，不发包。
    let selected = UdpSocket::bind("0.0.0.0:0")
        .and_then(|route| {
            route.connect(target)?;
            route.local_addr()
        })
        .map_err(|error| format!("检查 TCP 目标源地址失败: {error}"))?;
    if selected.ip() != source {
        return Err("TCP 目标选路与会话源 IPv4 不一致".into());
    }
    Ok(())
}

fn submit_tcp_event(event: TcpEvent) -> bool {
    let Ok(sender) = TCP_EVENTS.try_lock() else {
        return false;
    };
    let Some((sender, _, _)) = sender.as_ref() else {
        return false;
    };
    sender.try_send(event).is_ok()
}

unsafe extern "C" fn tcp_connect_request(id: u64, info: *mut c_void) {
    if info.is_null() {
        trace::event("tcp_connect_request", "invalid_info");
        TCP_IP_REJECTED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let info = info.cast::<[u8; 67]>();
    // 安全前提：厂商在回调期间提供可修改的 NF_TCP_CONN_INFO，布局由 ABI 探针验证。
    let mut copy = unsafe { info.read() };
    let flags: u32 = match TCP_EVENTS.try_lock() {
        Ok(events) => match events.as_ref() {
            Some((sender, process, destinations)) => {
                let pid = u32::from_le_bytes([copy[4], copy[5], copy[6], copy[7]]);
                let remote = tcp_address(&copy[39..67]);
                if !TCP_SHUTDOWN.load(Ordering::Acquire)
                    && pid == process.pid
                    && process.is_live()
                    && copy[8] == 2
                    && copy[9..11] == [2, 0]
                    && copy[11..13] == [2, 0]
                    && copy[39..41] == [2, 0]
                    && (remote == destinations.0 || Some(remote) == destinations.1)
                {
                    copy[..4].copy_from_slice(&u32::from(NF_PEND_CONNECT_REQUEST).to_le_bytes());
                    // 先写挂起标记，再发布副本。厂商何时确认挂起仍待验证。
                    unsafe { info.write(copy) };
                    if sender.try_send((id, Some(copy))).is_ok() {
                        trace::event("tcp_connect_request", "pending");
                        return;
                    }
                    TCP_IP_REJECTED.fetch_add(1, Ordering::Relaxed);
                    0
                } else {
                    0
                }
            }
            None => 0,
        },
        Err(_) => 0,
    };
    copy[..4].copy_from_slice(&flags.to_le_bytes());
    // 未交给控制面处理的请求原路径放行。
    unsafe { info.write(copy) };
    trace::event("tcp_connect_request", "bypass");
}

unsafe extern "C" fn tcp_closed(id: u64, _: *mut c_void) {
    // 关闭事件只传连接 ID。主线程用它定位要撤销的规则和流映射。
    if submit_tcp_event((id, None)) {
        trace::event("tcp_closed", "queued");
    } else {
        trace::event("tcp_closed", "not_queued");
        TCP_CLOSE_LOST.store(true, Ordering::Release);
    }
}

extern "system" fn tcp_console_ctrl(event: u32) -> i32 {
    if event > 1 {
        return 0;
    }
    TCP_SHUTDOWN.store(true, Ordering::Release);
    1
}

fn tcp_address(bytes: &[u8]) -> SocketAddrV4 {
    let ip = [bytes[4], bytes[5], bytes[6], bytes[7]];
    SocketAddrV4::new(ip.into(), u16::from_be_bytes([bytes[2], bytes[3]]))
}

// 固定版 NF_RULE 的对齐和字段偏移均在 C 探针中检查。
fn tcp_rule(pid: u32, local: Option<SocketAddrV4>, remote: SocketAddrV4) -> [u8; 83] {
    let mut rule = [0; 83];
    rule[0] = 6;
    rule[8] = 2;
    rule[11..13].copy_from_slice(&remote.port().to_be_bytes());
    rule[13] = 2;
    rule[47..51].copy_from_slice(&remote.ip().octets());
    rule[63..67].fill(255);
    if let Some(local) = local {
        rule[9..11].copy_from_slice(&local.port().to_be_bytes());
        rule[15..19].copy_from_slice(&local.ip().octets());
        rule[31..35].fill(255);
        rule[79] = 128;
    } else {
        rule[4..8].copy_from_slice(&pid.to_le_bytes());
        rule[79] = 16;
    }
    rule
}

fn apply_tcp_rules(
    set: SetRulesFn,
    pid: u32,
    destinations: (SocketAddrV4, Option<SocketAddrV4>),
    rules: &BTreeMap<u64, (SocketAddrV4, SocketAddrV4)>,
) -> Result<(), String> {
    let (target, blocked) = destinations;
    let mut table = Vec::with_capacity(rules.len() + 2);
    for &(local, remote) in rules.values() {
        table.push(tcp_rule(pid, Some(local), remote));
    }
    table.push(tcp_rule(pid, None, target));
    if let Some(blocked) = blocked.filter(|address| *address != target) {
        table.push(tcp_rule(pid, None, blocked));
    }
    let Ok(count) = i32::try_from(table.len()) else {
        return Err("TCP 驱动规则数量溢出".to_owned());
    };
    // 安全前提：表为连续的 NF_RULE 数组，替换调用期间保持有效。
    // nf_setRules 用这份快照替换整张表，包含基础规则和所有仍活跃的捕获规则。
    let status = unsafe { set(table.as_mut_ptr(), count) };
    if status != 0 {
        return Err(format!("nf_setRules 失败: {status}"));
    }
    Ok(())
}

fn complete_tcp(
    complete: CompleteTcpFn,
    id: u64,
    mut info: [u8; 67],
    flag: u8,
) -> Result<(), String> {
    info[..4].fill(0);
    info[0] = flag;
    // 安全前提：info 是从厂商连接事件复制的完整 NF_TCP_CONN_INFO。
    // nf_completeTCPConnectRequest 用最终标志完成挂起请求。
    let status = unsafe { complete(id, &raw mut info) };
    trace::tcp(
        "tcp_complete",
        match (status, flag) {
            (0, NF_BLOCK) => "blocked",
            (0, _) => "allowed",
            _ => "failed",
        },
        id,
    );
    if status != 0 {
        return Err(format!("nf_completeTCPConnectRequest 失败: {status}"));
    }
    Ok(())
}

#[allow(clippy::question_mark)]
fn load_tcp_functions(library: &NativeLibrary) -> Result<TcpFunctions, String> {
    let mut addresses = [std::ptr::null_mut(); 5];
    for (address, name) in addresses.iter_mut().zip([
        c"nf_setRules",
        c"nf_completeTCPConnectRequest",
        c"nf_deleteRules",
        c"nf_ipPostReceive",
        c"nf_setOptions",
    ]) {
        // 安全前提：所有地址只在同一个 NFAPI 模块持有期间使用。
        match unsafe { library.required_symbol(name) } {
            Ok(found) => *address = found.as_ptr(),
            Err(error) => return Err(error),
        }
    }
    // 安全前提：函数签名逐项对应固定厂商头文件。
    Ok(unsafe {
        (
            std::mem::transmute::<*mut c_void, SetRulesFn>(addresses[0]),
            std::mem::transmute::<*mut c_void, CompleteTcpFn>(addresses[1]),
            std::mem::transmute::<*mut c_void, DeleteRulesFn>(addresses[2]),
            std::mem::transmute::<*mut c_void, IpPostFn>(addresses[3]),
            std::mem::transmute::<*mut c_void, SetOptionsFn>(addresses[4]),
        )
    })
}

fn run_tcp_proxy(startup: TcpStartup, api: TcpFunctions) -> Result<(), String> {
    let (admission, host, target, blocked, interface, process) = startup;
    let pid = process.pid;
    let destinations = (target, blocked);
    let (sender, events) = sync_channel(TCP_RULE_LIMIT);
    TCP_SHUTDOWN.store(false, Ordering::Release);
    TCP_CLOSE_LOST.store(false, Ordering::Release);
    // 安全前提：回调函数在整个进程中有效。
    if unsafe { SetConsoleCtrlHandler(Some(tcp_console_ctrl), 1) } == 0 {
        return Err(format!(
            "注册退出通知失败: {}",
            std::io::Error::last_os_error()
        ));
    }
    *TCP_EVENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((sender, process, destinations));
    *TCP_IP_CAPTURE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        Some((admission, Arc::new(BTreeMap::new())));

    let mut rules = BTreeMap::new();
    // 活跃连接表为空时，规则表只包含触发连接请求回调的基础规则。
    let result = match apply_tcp_rules(api.0, pid, destinations, &rules) {
        Ok(()) => {
            println!("TCP 代理已启动，按 Ctrl+C 退出");
            // 控制线程独占驱动规则，收发线程独占隧道和回灌。
            let (retire, retired) = sync_channel(TCP_RULE_LIMIT);
            std::thread::scope(|scope| {
                let worker = std::thread::Builder::new()
                    .name("tcp-tunnel".to_owned())
                    .spawn_scoped(scope, move || {
                        let result = tcp_proxy_loop(host, &retired, api.3, interface);
                        TCP_SHUTDOWN.store(true, Ordering::Release);
                        result
                    })
                    .map_err(|error| format!("创建 TCP 收发线程失败: {error}"))?;
                let control = tcp_control_loop(
                    &events,
                    api,
                    (pid, destinations),
                    &mut rules,
                    || worker.is_finished(),
                    |flow| {
                        retire
                            .try_send(flow)
                            .map_err(|error| format!("TCP 流撤销投递失败: {error}"))
                    },
                );
                TCP_SHUTDOWN.store(true, Ordering::Release);
                let data = worker.join().map_err(|_| "TCP 收发线程异常退出".to_owned());
                match (control, data.and_then(|result| result)) {
                    (Ok(()), result) | (result, Ok(())) => result,
                    (Err(control), Err(data)) => Err(format!("{control} / {data}")),
                }
            })
        }
        Err(error) => Err(error),
    };

    // 先关准入，再撤规则。仍在厂商线程上的回调只会观察到关闭态。
    let capture = TCP_IP_CAPTURE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    TCP_EVENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    let mut failures = Vec::new();
    if let Err(error) = result {
        failures.push(error);
    }
    if let Some((admission, _)) = capture
        && let Err(error) = admission.stop()
    {
        failures.push(format!("关闭 TCP 准入失败: {error}"));
    }
    for (id, info) in events.try_iter() {
        // 退出时完成队列里尚未处理的挂起请求，统一返回阻断。
        if let Some(info) = info
            && let Err(error) = complete_tcp(api.1, id, info, NF_BLOCK)
        {
            failures.push(error);
        }
    }
    // 安全前提：本进程拥有 NFAPI 会话及安装的规则。
    let status = unsafe { (api.2)() };
    if status != 0 {
        failures.push(format!("nf_deleteRules 失败: {status}"));
    }
    // 安全前提：注销同一个已注册的进程回调。
    if unsafe { SetConsoleCtrlHandler(Some(tcp_console_ctrl), 0) } == 0 {
        failures.push(format!(
            "注销退出通知失败: {}",
            std::io::Error::last_os_error()
        ));
    }
    if failures.is_empty() {
        return Ok(());
    }
    Err(failures.join(" / "))
}

// 控制面失败走统一退出，报文错误在本轮就地处理。
fn tcp_control_loop(
    events: &Receiver<TcpEvent>,
    api: TcpFunctions,
    target: (u32, TcpDestinations),
    rules: &mut BTreeMap<u64, (SocketAddrV4, SocketAddrV4)>,
    worker_finished: impl Fn() -> bool,
    mut retire: impl FnMut(UdpFlow) -> Result<(), String>,
) -> Result<(), String> {
    while !TCP_SHUTDOWN.load(Ordering::Acquire) && !worker_finished() {
        if TCP_CLOSE_LOST.load(Ordering::Acquire) {
            return Err("TCP 关闭事件丢失，结束代理会话".to_owned());
        }
        match events.recv_timeout(Duration::from_millis(1)) {
            Ok(event) => handle_tcp_event(event, &mut retire, api, target, rules)?,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err("TCP 控制队列已关闭".to_owned());
            }
        }
    }
    Ok(())
}

fn tcp_proxy_loop(
    mut host: UdpHost,
    retired: &Receiver<UdpFlow>,
    post_receive: IpPostFn,
    interface: u32,
) -> Result<(), String> {
    while !TCP_SHUTDOWN.load(Ordering::Acquire) {
        if let Ok(flow) = retired.try_recv() {
            host.close_tcp_flow(flow);
        }
        let connections = match TCP_IP_CAPTURE.try_lock() {
            Ok(capture) => capture
                .as_ref()
                .map(|(_, connections)| Arc::clone(connections)),
            Err(std::sync::TryLockError::WouldBlock) => {
                std::thread::yield_now();
                continue;
            }
            Err(std::sync::TryLockError::Poisoned(_)) => return Err("TCP 捕获索引异常".to_owned()),
        };
        let Some(connections) = connections else {
            return Err("TCP 捕获索引已关闭".to_owned());
        };
        let live = |flow: UdpFlow| connections.get(&(flow.1, flow.2)) == Some(&flow.0);
        // 最多处理一个上行包，发送前确认连接实例和端点仍对应当前规则。
        let sent = host.send_next(live);
        // 最多处理一个下行包，解密并恢复原始端点后，通过指定接口回灌。
        let received = host.receive_next_with_ip(
            |_, _, _, _| Err("tcp-proxy-rejects-udp"),
            |flow, packet| {
                let capture = TCP_IP_CAPTURE.try_lock().map_err(|_| "tcp-capture-busy")?;
                let current = capture
                    .as_ref()
                    .is_some_and(|(_, index)| index.get(&(flow.1, flow.2)) == Some(&flow.0));
                drop(capture);
                if !current {
                    return Err("tcp-flow-closed");
                }
                let mut options = [0_u8; 22];
                options[0] = 2;
                options[2] = 20;
                options[10..14].copy_from_slice(&interface.to_le_bytes());
                let Ok(length) = i32::try_from(packet.len()) else {
                    return Err("tcp-reply-size");
                };
                // 调用 nf_ipPostReceive，把恢复后的 IP 包注入 Windows 协议栈。
                // 查表仅确认当前发布的索引。真实驱动端点与缓冲区契约仍是启用前置。
                let status = unsafe {
                    post_receive(packet.as_ptr().cast(), length, options.as_mut_ptr().cast())
                };
                if status != 0 {
                    return Err("nf-ip-post-receive");
                }
                Ok(())
            },
        );
        if sent.is_err() || received.is_err() {
            TCP_IP_REJECTED.fetch_add(
                u64::from(sent.is_err()) + u64::from(received.is_err()),
                Ordering::Relaxed,
            );
        }
        if let Err(error) = sent
            && error == "sequence-exhausted"
        {
            return Err("TCP 隧道发送序号已耗尽".to_owned());
        }
        if received == Err("nf-ip-post-receive") {
            return Err("TCP 回灌失败，结束代理会话".to_owned());
        }
        if sent == Ok(false) && received == Ok(false) {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    Ok(())
}

fn handle_tcp_event(
    event: TcpEvent,
    mut retire: impl FnMut(UdpFlow) -> Result<(), String>,
    api: TcpFunctions,
    target: (u32, TcpDestinations),
    rules: &mut BTreeMap<u64, (SocketAddrV4, SocketAddrV4)>,
) -> Result<(), String> {
    let (pid, destinations) = target;
    let (id, info) = event;
    let Some(info) = info else {
        let Some((local, remote)) = rules.remove(&id) else {
            return Ok(());
        };
        if let Some((_, connections)) = TCP_IP_CAPTURE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
        {
            Arc::make_mut(connections).remove(&(local, remote));
        }
        // 撤销隧道回包映射，再以剩余连接重建驱动规则表。
        retire((id, local, remote))?;
        return apply_tcp_rules(api.0, pid, destinations, rules);
    };
    if info[4..8] != pid.to_le_bytes()
        || info[9..11] != [2, 0]
        || info[11..13] != [2, 0]
        || info[39..41] != [2, 0]
    {
        return complete_tcp(api.1, id, info, 0);
    }
    let source = TCP_EVENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .filter(|(_, process, _)| process.pid == pid && process.is_live())
        .map(|(_, process, _)| process.source);
    let Some(source) = source else {
        return complete_tcp(api.1, id, info, 0);
    };
    let mut local = tcp_address(&info[11..39]);
    let remote = tcp_address(&info[39..67]);
    // 黑名单优先，未命中代理目的端点的流量直接放行。
    if Some(remote) == destinations.1 {
        return complete_tcp(api.1, id, info, NF_BLOCK);
    }
    if remote != destinations.0 {
        return complete_tcp(api.1, id, info, 0);
    }
    if let Some(source) = source {
        if local.ip().is_unspecified() {
            // 仅补入会话预检固定的来源，保留驱动报告的实际端口。
            local.set_ip(source);
        } else if *local.ip() != source {
            return complete_tcp(api.1, id, info, NF_BLOCK);
        }
    }
    if local.port() == 0
        || local.ip().is_unspecified()
        || rules.len() >= TCP_RULE_LIMIT
        || rules.contains_key(&id)
        || rules.values().any(|&pair| pair == (local, remote))
    {
        TCP_IP_REJECTED.fetch_add(1, Ordering::Relaxed);
        return complete_tcp(api.1, id, info, NF_BLOCK);
    }
    // 先提交五元组捕获规则，失败时拒绝挂起的连接并报错。
    rules.insert(id, (local, remote));
    if let Err(error) = apply_tcp_rules(api.0, pid, destinations, rules) {
        rules.remove(&id);
        return match complete_tcp(api.1, id, info, NF_BLOCK) {
            Ok(()) => Err(error),
            Err(cleanup) => Err(format!("{error} / {cleanup}")),
        };
    }
    {
        let mut capture = TCP_IP_CAPTURE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, connections)) = capture.as_mut() {
            Arc::make_mut(connections).insert((local, remote), id);
        }
    }
    // 驱动规则和回调查表索引都已就绪。放行后由协议栈发出首个 SYN。
    complete_tcp(api.1, id, info, 0)
}

unsafe extern "C" fn tcp_ip_send(data: *const c_char, length: i32, options: *mut c_void) {
    let Ok(length) = usize::try_from(length) else {
        trace::event("ip_send", "invalid_length");
        TCP_IP_REJECTED.fetch_add(1, Ordering::Relaxed);
        return;
    };
    if !(40..=MAX_CAPTURED_TCP_BYTES).contains(&length) || data.is_null() || options.is_null() {
        trace::event("ip_send", "invalid_packet");
        TCP_IP_REJECTED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let Ok(capture) = TCP_IP_CAPTURE.try_lock() else {
        trace::event("ip_send", "busy");
        TCP_IP_REJECTED.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let Some((admission, connections)) = capture.as_ref() else {
        trace::event("ip_send", "inactive");
        TCP_IP_REJECTED.fetch_add(1, Ordering::Relaxed);
        return;
    };
    // 安全前提：NFAPI 保证 data 指向本次回调期间可读的 length 字节。
    // on_ip_send 在返回前复制代理包，队列不持有厂商指针。
    let packet = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), length) };
    // 共享准入按报文端点查找活跃连接，再把报文副本交给隧道。
    if admission.on_ip_send(packet, connections).is_err() {
        trace::event("ip_send", "rejected");
        TCP_IP_REJECTED.fetch_add(1, Ordering::Relaxed);
    } else {
        trace::event("ip_send", "queued");
    }
}

// 普通入口传入空函数，隔离 DLL 测试传入报文检查函数。
// 调用方负责让回调表及其依赖的 DLL 活到回调停止。
fn event_handler_with_udp_send(udp_send: UdpBufferCallback) -> NfEventHandler {
    NfEventHandler {
        thread_start: Some(unused_thread_start),
        thread_end: Some(unused_thread_end),
        tcp_connect_request: Some(unused_tcp_connect_request),
        tcp_connected: Some(unused_tcp_connected),
        tcp_closed: Some(unused_tcp_closed),
        tcp_receive: Some(unused_tcp_receive),
        tcp_send: Some(unused_tcp_send),
        tcp_can_receive: Some(unused_tcp_can_receive),
        tcp_can_send: Some(unused_tcp_can_send),
        udp_created: Some(unused_udp_created),
        udp_connect_request: Some(unused_udp_connect_request),
        udp_closed: Some(unused_udp_closed),
        udp_receive: Some(unused_udp_receive),
        udp_send: Some(udp_send),
        udp_can_receive: Some(unused_udp_can_receive),
        udp_can_send: Some(unused_udp_can_send),
    }
}

fn tcp_ip_event_handler() -> NfIpEventHandler {
    NfIpEventHandler {
        ip_receive: Some(unused_ip_receive),
        ip_send: Some(tcp_ip_send),
    }
}

// 解析 5 个 NFAPI 导出；任一缺失立即返回错误。
// 项目门禁要求显式 match，不使用 `?`；这里局部允许 Clippy 的风格建议。
#[allow(clippy::question_mark)]
fn load_functions(library: &NativeLibrary) -> Result<NfApiFunctions, String> {
    let register: RegisterDriverFn = match unsafe { library.required_symbol(c"nf_registerDriver") }
    {
        Ok(symbol) => {
            // 安全前提：符号已确认存在，函数指针类型与 vendor 声明一致。
            unsafe { std::mem::transmute_copy(&symbol.as_ptr()) }
        }
        Err(error) => return Err(error),
    };
    let init: InitFn = match unsafe { library.required_symbol(c"nf_init") } {
        Ok(symbol) => {
            // 安全前提：符号已确认存在，函数指针类型与 vendor 声明一致。
            unsafe { std::mem::transmute_copy(&symbol.as_ptr()) }
        }
        Err(error) => return Err(error),
    };
    let set_ip: SetIpEventHandlerFn =
        match unsafe { library.required_symbol(c"nf_setIPEventHandler") } {
            Ok(symbol) => {
                // 安全前提：符号已确认存在，函数指针类型与 vendor 声明一致。
                unsafe { std::mem::transmute_copy(&symbol.as_ptr()) }
            }
            Err(error) => return Err(error),
        };
    let free: FreeFn = match unsafe { library.required_symbol(c"nf_free") } {
        Ok(symbol) => {
            // 安全前提：符号已确认存在，函数指针类型与 vendor 声明一致。
            unsafe { std::mem::transmute_copy(&symbol.as_ptr()) }
        }
        Err(error) => return Err(error),
    };
    let unregister: UnregisterDriverFn =
        match unsafe { library.required_symbol(c"nf_unRegisterDriver") } {
            Ok(symbol) => {
                // 安全前提：符号已确认存在，函数指针类型与 vendor 声明一致。
                unsafe { std::mem::transmute_copy(&symbol.as_ptr()) }
            }
            Err(error) => return Err(error),
        };
    Ok((register, init, set_ip, free, unregister))
}

#[cfg(test)]
mod tests {
    use super::{
        SERVICE_RUNNING, append_checklist_log_to, checklist_text, cleanup_driver_with, copy_driver,
        delete_driver, driver_destination, file_expectation, init_driver, is_related_driver,
        load_functions, normalize_image_path, query_service_config, query_service_state,
        register_driver, service_exists, sha256_file, stop_service, unregister_driver,
        validate_arguments, wait_until_running, wait_until_running_with, wide_ptr_to_string,
    };
    use simple_vpn_native_library::NativeLibrary;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use std::ffi::{c_char, c_void};
    const ENDPOINT: u64 = 0x1_0000_0063;
    const REMOTE: [u8; 16] = [2, 0, 0x69, 0x87, 192, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0];
    const OPTIONS: [u8; 9] = [5, 0, 0, 0, 1, 0, 0, 0, 77];
    static OBSERVED: AtomicU32 = AtomicU32::new(0);
    std::thread_local! {
        static UDP: std::cell::Cell<[u8; 3]> = const { std::cell::Cell::new([0; 3]) };
    }

    unsafe extern "C" fn on_packet(
        id: u64,
        remote: *const u8,
        payload: *const c_char,
        len: i32,
        options: *mut c_void,
    ) {
        if id != ENDPOINT {
            return;
        }
        if len < 0 {
            OBSERVED.fetch_or(0x100, Ordering::SeqCst);
            return;
        }
        if len == 0 && payload.is_null() {
            // 夹具单独记录零长度，避免对空指针构造切片。
            OBSERVED.fetch_or(0x400, Ordering::SeqCst);
            return;
        }
        if len != 3 || remote.is_null() || payload.is_null() || options.is_null() {
            return;
        }
        // 只有固定 C 夹具调用此函数。对象在这次回调期间可读。
        let (address, bytes, opts) = unsafe {
            (
                std::slice::from_raw_parts(remote, 16),
                std::slice::from_raw_parts(payload.cast::<u8>(), 3),
                std::slice::from_raw_parts(options.cast::<u8>(), 9),
            )
        };
        if address == REMOTE && bytes == b"abc" && opts == OPTIONS {
            UDP.set([bytes[0], bytes[1], bytes[2]]);
            OBSERVED.fetch_add(1, Ordering::SeqCst);
        }
    }

    unsafe extern "C" fn on_thread_end() {
        if OBSERVED.load(Ordering::SeqCst) == 0x502 {
            OBSERVED.fetch_or(0x200, Ordering::SeqCst);
        }
    }

    #[test]
    #[ignore = "需要固定 vendor 头文件编译的隔离 DLL"]
    fn nfapi_fake_dll_contract() {
        type Emit = unsafe extern "C" fn() -> i32;
        type Post = unsafe extern "C" fn(u64, *const u8, *const c_char, i32, *mut c_void) -> i32;
        let path = std::env::var_os("SVPN_NFAPI_ABI_FAKE").expect("由外部验证脚本编译的隔离 DLL");
        let library = NativeLibrary::load_exact(Path::new(&path)).unwrap();
        let (register, init, set_ip, free, unregister) = load_functions(&library).unwrap();
        // 安全前提：隔离脚本用固定 C 声明编译此 DLL，函数指针在 DLL 持有期间使用。
        let (emit, send, receive): (Emit, Post, Post) = unsafe {
            (
                std::mem::transmute::<*mut c_void, Emit>(
                    library.required_symbol(c"fake_emit_udp").unwrap().as_ptr(),
                ),
                std::mem::transmute::<*mut c_void, Post>(
                    library.required_symbol(c"nf_udpPostSend").unwrap().as_ptr(),
                ),
                std::mem::transmute::<*mut c_void, Post>(
                    library
                        .required_symbol(c"nf_udpPostReceive")
                        .unwrap()
                        .as_ptr(),
                ),
            )
        };
        let (emit_tcp, post_ip) = unsafe {
            (
                std::mem::transmute::<*mut c_void, Emit>(
                    library.required_symbol(c"fake_emit_tcp").unwrap().as_ptr(),
                ),
                std::mem::transmute::<*mut c_void, super::IpPostFn>(
                    library
                        .required_symbol(c"nf_ipPostReceive")
                        .unwrap()
                        .as_ptr(),
                ),
            )
        };
        let mut callbacks = super::event_handler_with_udp_send(on_packet);
        let mut ip = super::tcp_ip_event_handler();
        callbacks.udp_receive = Some(on_packet);
        callbacks.thread_end = Some(on_thread_end);
        let name = c"fake-only";
        register_driver(register, name).unwrap();
        init_driver(init, name, &mut callbacks).unwrap();
        // 两张表在 fake 清除指针前始终有效。post 参数只在调用内借用。
        unsafe {
            let rejected = super::TCP_IP_REJECTED.load(Ordering::Relaxed);
            set_ip(std::ptr::from_mut(&mut ip).cast());
            // 模拟驱动传入空缓冲区，以及在会话发布之前收到合法报文。
            assert_eq!(emit_tcp(), 1);
            assert_eq!(super::TCP_IP_REJECTED.load(Ordering::Relaxed), rejected + 2);
            assert_eq!(emit(), 3);
            assert_eq!(OBSERVED.load(Ordering::SeqCst), 0x501);
            let payload = b"abc".as_ptr().cast();
            for post in [send, receive] {
                let mut options = OPTIONS;
                let opts = options.as_mut_ptr().cast();
                assert_eq!(post(ENDPOINT, REMOTE.as_ptr(), payload, 3, opts), 0);
                assert_eq!(post(ENDPOINT + 1, REMOTE.as_ptr(), payload, 3, opts), -2);
                assert_eq!(post(ENDPOINT, REMOTE.as_ptr(), payload, 2, opts), -1);
            }
            fake_packet_tunnel_roundtrip(
                ENDPOINT,
                &REMOTE,
                &OPTIONS,
                UDP.get(),
                emit_tcp,
                |inbound, id, address, payload, options| {
                    let mut options = options.to_vec();
                    let post = if inbound { receive } else { send };
                    post(
                        id,
                        address.as_ptr(),
                        payload.as_ptr().cast(),
                        i32::try_from(payload.len()).unwrap(),
                        options.as_mut_ptr().cast(),
                    )
                },
                |packet| {
                    // 夹具显式指定入站接口。真实入口不能从出站 options 推断该接口。
                    let mut options = [0_u8; 22];
                    options[0] = 2;
                    options[2] = 20;
                    options[10] = 1;
                    post_ip(
                        packet.as_ptr().cast(),
                        i32::try_from(packet.len()).unwrap(),
                        options.as_mut_ptr().cast(),
                    )
                },
            );
            free();
            assert_eq!(OBSERVED.load(Ordering::SeqCst), 0x702);
            assert_eq!(emit(), 0);
            assert_eq!(emit_tcp(), 0);
            assert_eq!(
                send(ENDPOINT, REMOTE.as_ptr(), payload, 3, std::ptr::null_mut()),
                -3
            );
        }
        unregister_driver(unregister, name).unwrap();
    }

    std::thread_local! {
        static TCP_TEST_CALLS: std::cell::RefCell<Vec<(u64, i32)>> =
            const { std::cell::RefCell::new(Vec::new()) };
        static TCP_TEST_FAIL_SET: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    fn tcp_test_api() -> super::TcpFunctions {
        unsafe extern "C" fn set_rules(_: *mut [u8; 83], count: i32) -> i32 {
            TCP_TEST_CALLS.with_borrow_mut(|calls| calls.push((0, count)));
            if TCP_TEST_FAIL_SET.get() { -1 } else { 0 }
        }
        unsafe extern "C" fn complete(id: u64, info: *mut [u8; 67]) -> i32 {
            // 安全前提：控制面传入完整的测试连接参数。
            let flag = unsafe { info.cast::<u8>().read() };
            TCP_TEST_CALLS.with_borrow_mut(|calls| calls.push((id, i32::from(flag))));
            0
        }
        unsafe extern "C" fn delete() -> i32 {
            0
        }
        unsafe extern "C" fn post(_: *const c_char, _: i32, _: *mut c_void) -> i32 {
            0
        }
        unsafe extern "C" fn options(threads: u32, flags: u32) {
            TCP_TEST_CALLS.with_borrow_mut(|calls| {
                calls.push((u64::from(threads), i32::try_from(flags).unwrap()));
            });
        }
        (set_rules, complete, delete, post, options)
    }

    #[test]
    fn tcp_connect_installs_capture_before_allow_and_close_keeps_other_flow() {
        use std::collections::BTreeMap;
        use std::net::UdpSocket;
        use std::sync::mpsc::sync_channel;
        let mut record = [0; 76];
        record[8..12].copy_from_slice(&[10, 250, 0, 2]);
        record[12..44].fill(1);
        record[44..].fill(2);
        let binding = record[..12].try_into().unwrap();
        let session = super::receive_issued_session(&mut &record[..], binding).unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(peer.local_addr().unwrap()).unwrap();
        let (admission, mut host) = super::udp_host(socket, session).unwrap();
        *super::TCP_IP_CAPTURE.lock().unwrap() =
            Some((admission, std::sync::Arc::new(BTreeMap::new())));
        let (sender, events) = sync_channel(1);
        let pid = std::process::id();
        let destinations = (
            "192.0.2.2:27015".parse().unwrap(),
            Some("192.0.2.2:27016".parse().unwrap()),
        );
        let mut process = super::TcpTargetProcess::open(pid).unwrap();
        process.source = Some("192.0.2.20".parse().unwrap());
        *super::TCP_EVENTS.lock().unwrap() = Some((sender, process, destinations));
        let api = tcp_test_api();
        let callbacks = super::driver_event_handler(Some(api));
        let connect_request = callbacks.tcp_connect_request.unwrap();
        let closed = callbacks.tcp_closed.unwrap();
        let mut rules = BTreeMap::new();
        let handle = |event, host: &mut super::UdpHost, rules: &mut BTreeMap<_, _>| {
            super::handle_tcp_event(
                event,
                |flow| {
                    host.close_tcp_flow(flow);
                    Ok(())
                },
                api,
                (pid, destinations),
                rules,
            )
        };
        super::apply_tcp_rules(api.0, pid, destinations, &rules).unwrap();
        let mut info = [0; 67];
        info[8] = 2;
        info[9] = 2;
        info[11..19].copy_from_slice(&[2, 0, 156, 65, 0, 0, 0, 0]);
        info[39..47].copy_from_slice(&[2, 0, 105, 135, 192, 0, 2, 2]);
        // 安全前提：夹具为注册回调提供与 NF_TCP_CONN_INFO 同布局的可写缓冲区。
        unsafe {
            connect_request(6, info.as_mut_ptr().cast());
            assert_eq!(info[0], 0);
            assert!(events.try_recv().is_err());
            info[4..8].copy_from_slice(&pid.to_le_bytes());
            connect_request(7, info.as_mut_ptr().cast());
            assert_eq!(info[0], super::NF_PEND_CONNECT_REQUEST);
            connect_request(99, info.as_mut_ptr().cast());
            assert_eq!(info[0], 0);
            info[4..8].fill(0);
            connect_request(100, info.as_mut_ptr().cast());
            assert_eq!(info[0], 0);
            info[4..8].copy_from_slice(&pid.to_le_bytes());
        }
        handle(events.try_recv().unwrap(), &mut host, &mut rules).unwrap();
        info[14] = 66;
        handle((8, Some(info)), &mut host, &mut rules).unwrap();
        // 安全前提：关闭回调只读取 endpoint ID。
        unsafe { closed(7, std::ptr::null_mut()) };
        handle(events.try_recv().unwrap(), &mut host, &mut rules).unwrap();
        assert_eq!(rules.keys().copied().collect::<Vec<_>>(), [8]);
        assert_remaining_tcp_forwards(&peer, &mut host, &rules);

        info[42] = 136;
        handle((9, Some(info)), &mut host, &mut rules).unwrap();
        info[42] = 137;
        handle((10, Some(info)), &mut host, &mut rules).unwrap();
        info[42] = 135;
        info[14] = 67;
        TCP_TEST_FAIL_SET.set(true);
        assert!(handle((11, Some(info)), &mut host, &mut rules).is_err());
        assert_eq!(rules.keys().copied().collect::<Vec<_>>(), [8]);
        assert_eq!(
            TCP_TEST_CALLS.take(),
            [
                (1, 15),
                (0, 2),
                (0, 3),
                (7, 0),
                (0, 4),
                (8, 0),
                (0, 3),
                (9, 1),
                (10, 0),
                (0, 4),
                (11, 1)
            ]
        );
        drop(super::TCP_EVENTS.lock().unwrap().take());
        drop(super::TCP_IP_CAPTURE.lock().unwrap().take());
    }

    fn assert_remaining_tcp_forwards(
        peer: &std::net::UdpSocket,
        host: &mut super::UdpHost,
        rules: &std::collections::BTreeMap<u64, (super::SocketAddrV4, super::SocketAddrV4)>,
    ) {
        let (local, remote) = rules[&8];
        let mut syn = TCP_REPLY;
        syn[12..16].copy_from_slice(&local.ip().octets());
        syn[16..20].copy_from_slice(&remote.ip().octets());
        syn[20..22].copy_from_slice(&local.port().to_be_bytes());
        syn[22..24].copy_from_slice(&remote.port().to_be_bytes());
        syn[33] = 2;
        let mut options = [0_u8; 22];
        let ip_send = super::tcp_ip_event_handler().ip_send.unwrap();
        // 安全前提：两份夹具缓冲区持续有效，回调只在调用期间读取。
        unsafe { ip_send(syn.as_ptr().cast(), 40, options.as_mut_ptr().cast()) };
        assert_eq!(host.send_next(|flow| flow == (8, local, remote)), Ok(true));
        peer.set_read_timeout(Some(super::Duration::from_secs(2)))
            .unwrap();
        let mut ciphertext = [0; 1472];
        let size = peer.recv(&mut ciphertext).unwrap();
        let plain = simple_vpn_foundation::open_vpn_udp(&[1; 32], 0, &ciphertext[..size]).unwrap();
        assert_eq!(&plain[20..24], &[10, 250, 0, 2]);
        assert_eq!(&plain[24..28], &remote.ip().octets());
    }

    const UDP_REPLY: [u8; 31] = [
        0x45, 0, 0, 31, 0, 0, 0x40, 0, 64, 17, 0x6d, 0xd0, 192, 0, 2, 2, 10, 250, 0, 2, 0x69, 0x87,
        0x9c, 0x41, 0, 11, 0, 0, b'a', b'b', b'c',
    ];
    const TCP_REPLY: [u8; 40] = [
        0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0x6d, 0xd2, 192, 0, 2, 2, 10, 250, 0, 2, 0x69, 0x87,
        0x9c, 0x41, 0, 0, 0, 0, 0, 0, 0, 1, 0x50, 0x14, 0, 0, 0xdd, 8, 0, 0,
    ];

    fn admit_fake_tcp(
        admission: super::UdpAdmission,
        flow: simple_vpn_foundation::UdpFlow,
        emit_tcp: unsafe extern "C" fn() -> i32,
    ) -> super::UdpAdmission {
        let connections = super::TcpConnections::from([((flow.1, flow.2), flow.0)]);
        let rejected_before = super::TCP_IP_REJECTED.load(Ordering::Relaxed);
        let mut capture = super::TCP_IP_CAPTURE.lock().unwrap();
        *capture = Some((admission, std::sync::Arc::new(connections)));
        // 安全前提：夹具持有回调表及报文。控制面持锁时，回调必须立即拒收。
        assert_eq!(unsafe { emit_tcp() }, 1);
        drop(capture);
        // 安全前提：同一回调在锁释放后借用仍有效的报文和连接索引。
        let callback_count = unsafe { emit_tcp() };
        let (admission, _) = super::TCP_IP_CAPTURE.lock().unwrap().take().unwrap();
        assert_eq!(callback_count, 1);
        assert_eq!(
            super::TCP_IP_REJECTED.load(Ordering::Relaxed),
            rejected_before + 1
        );
        admission
    }

    fn fake_packet_tunnel_roundtrip(
        endpoint: u64,
        remote_bytes: &[u8; 16],
        options: &[u8; 9],
        udp: [u8; 3],
        emit_tcp: unsafe extern "C" fn() -> i32,
        post_udp: impl Fn(bool, u64, &[u8; 16], &[u8], &[u8]) -> i32,
        post_ip: impl Fn(&[u8]) -> i32,
    ) {
        use simple_vpn_foundation::udp_host::{UdpCallback, receive_issued_session, udp_host};
        use simple_vpn_foundation::{legacy_ipv4_header, open_vpn_udp, seal_vpn_udp};
        use std::net::UdpSocket;
        use std::time::{Duration, Instant};

        let binding = [1, 2, 3, 4, 0x12, 0x34, 0, 101, 10, 250, 0, 2];
        let mut record = [0; 76];
        record[..12].copy_from_slice(&binding);
        record[12..44].fill(1);
        record[44..].fill(2);
        let session = receive_issued_session(&mut &record[..], binding).unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        peer.connect(client.local_addr().unwrap()).unwrap();
        client.connect(peer.local_addr().unwrap()).unwrap();
        let (admission, mut host) = udp_host(client, session).unwrap();
        let flow = (
            endpoint,
            "192.0.2.20:40001".parse().unwrap(),
            "192.0.2.2:27015".parse().unwrap(),
        );
        let mut connection = [0; 34];
        connection[4] = 2;
        connection[6..14].copy_from_slice(&[2, 0, 0x9c, 0x41, 192, 0, 2, 20]);
        let callback = UdpCallback {
            endpoint,
            process: "cs2.exe",
            tunnel_socket: false,
            connection: &connection,
            remote: remote_bytes,
            payload: &udp,
            length: 3,
            options,
        };
        assert_eq!(
            admission.on_selected_send(
                &callback,
                |_, _, _| false,
                |id, address, bytes, opts| {
                    assert_eq!(post_udp(false, id, address, bytes, opts), 0);
                    Ok(())
                }
            ),
            Ok(false)
        );
        assert_eq!(host.send_next(|_| panic!("直连不能入队")), Ok(false));
        assert_eq!(
            admission.on_selected_send(
                &callback,
                |_, _, _| true,
                |_, _, _, _| panic!("代理不回发原包")
            ),
            Ok(true)
        );
        let admission = admit_fake_tcp(admission, flow, emit_tcp);
        let header = legacy_ipv4_header(0x1234_0065);
        for (sequence, response) in [(0, &UDP_REPLY[..]), (1, &TCP_REPLY[..])] {
            assert_eq!(host.send_next(|candidate| candidate == flow), Ok(true));
            let mut buffer = [0; 1473];
            let size = peer.recv(&mut buffer).unwrap();
            let request = open_vpn_udp(&[1; 32], 0x0102_0304, &buffer[..size]).unwrap();
            assert_eq!(&request[..8], &header);
            assert_eq!(request[17], response[9]);
            assert_eq!(&request[20..24], &[10, 250, 0, 2]);
            assert_eq!(&request[28..30], &[0x9c, 0x41]);
            let frame = seal_vpn_udp(
                &[2; 32],
                0x0102_0304,
                sequence,
                &[header.as_slice(), response].concat(),
            )
            .unwrap();
            peer.send(&frame).unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while !host
                .receive_next_with_ip(
                    |original, address, payload, metadata| {
                        assert_eq!((sequence, original), (0, flow));
                        assert_eq!(post_udp(true, original.0, address, payload, metadata), 0);
                        Ok(())
                    },
                    |original, packet| {
                        assert_eq!((sequence, original), (1, flow));
                        assert_eq!(post_ip(packet), 0);
                        Ok(())
                    },
                )
                .unwrap()
            {
                assert!(Instant::now() < deadline, "隔离回灌超时");
                std::thread::yield_now();
            }
        }
        admission.stop().unwrap();
        host.close_flow(flow);
        host.close_tcp_flow(flow);
        assert_eq!(host.send_next(|_| panic!("队列已排空")), Ok(false));
    }

    // 把字符串切片转成路径列表，供测试复用。
    fn paths(values: &[&str]) -> Vec<PathBuf> {
        values.iter().map(PathBuf::from).collect()
    }

    // 按 C 探针读取 IPv4 地址的原始字节，保留端口和地址的网络字节序。
    fn copy_ipv4_address(bytes: &[u8]) -> Option<[u8; 16]> {
        if bytes.len() < 16 || bytes[..2] != 2_u16.to_le_bytes() {
            return None;
        }
        let mut address = [0; 16];
        address.copy_from_slice(&bytes[..16]);
        Some(address)
    }

    // 连接信息的进程号和地址族为本机字节序。逐字节读取允许非对齐输入。
    fn copy_udp_conn_info(bytes: &[u8]) -> Option<(u32, [u8; 16])> {
        if bytes.len() != 34 || bytes[4..6] != 2_u16.to_le_bytes() {
            return None;
        }
        let process_id = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let address = copy_ipv4_address(&bytes[6..]);
        address.map(|value| (process_id, value))
    }

    // Options 的可变尾部从偏移 8 开始。保留原始 flags 和长度字段。
    fn copy_udp_options(bytes: &[u8]) -> Option<Vec<u8>> {
        if bytes.len() < 8 {
            return None;
        }
        let len = i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if !(0..=1024).contains(&len) {
            return None;
        }
        let Ok(len) = usize::try_from(len) else {
            return None;
        };
        bytes.get(..8 + len).map(<[u8]>::to_vec)
    }

    // Fake 提供可读范围，先验证有符号长度和 IPv4 UDP 上限，再复制。
    fn copy_udp_payload(bytes: &[u8], len: i32) -> Option<Vec<u8>> {
        if !(0..=65_507).contains(&len) {
            return None;
        }
        let Ok(end) = usize::try_from(len) else {
            return None;
        };
        bytes.get(..end).map(<[u8]>::to_vec)
    }

    // 模拟回调只接受指定目标，并在返回前把负载复制给有界队列。
    fn queue_udp_echo(
        sender: Option<&std::sync::mpsc::SyncSender<Vec<u8>>>,
        target: &[u8; 16],
        address: &[u8],
        payload: &[u8],
        len: i32,
    ) -> Result<(), &'static str> {
        use std::sync::mpsc::TrySendError;
        let Some(sender) = sender else {
            return Err("已关闭");
        };
        if copy_ipv4_address(address).as_ref() != Some(target) {
            return Err("目标不匹配");
        }
        if len > 64 {
            return Err("超出测试容量");
        }
        let Some(owned) = copy_udp_payload(payload, len) else {
            return Err("负载无效");
        };
        match sender.try_send(owned) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err("队列已满"),
            Err(TrySendError::Disconnected(_)) => Err("已关闭"),
        }
    }

    // 测试线程顺序处理回环收发，两个 socket 的读写均有超时。
    fn fake_udp_echo_after_close(reply: bool) {
        use std::io::ErrorKind;
        use std::net::UdpSocket;
        use std::sync::mpsc::{TryRecvError, sync_channel};
        use std::time::Duration;

        let peer = UdpSocket::bind("127.0.0.1:0").expect("绑定 Echo 端口");
        let client = UdpSocket::bind("127.0.0.1:0").expect("绑定客户端端口");
        let destination = peer.local_addr().expect("获取 Echo 地址");
        client.connect(destination).expect("连接指定 Echo 目标");
        for socket in [&client, &peer] {
            let limit = Some(Duration::from_secs(1));
            socket.set_read_timeout(limit).expect("设置读取超时");
            socket.set_write_timeout(limit).expect("设置写入超时");
        }
        let mut target = [2, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        target[2..4].copy_from_slice(&destination.port().to_be_bytes());
        let (tx, rx) = sync_channel(1);
        let mut input = *b"ping";
        assert_eq!(
            queue_udp_echo(Some(&tx), &target, &[0; 16], &input, 4),
            Err("目标不匹配")
        );
        let admission = queue_udp_echo(Some(&tx), &target, &target, &input, 4);
        assert_eq!(admission, Ok(()));
        input.fill(0);
        let admission = queue_udp_echo(Some(&tx), &target, &target, &input, 4);
        assert_eq!(admission, Err("队列已满"));
        drop(tx);
        let admission = queue_udp_echo(None, &target, &target, &input, 4);
        assert_eq!(admission, Err("已关闭"));

        // 关闭后仍取出已经接受的数据，回包或超时只记录一次。
        let accepted = rx.try_recv().expect("取出关闭前接受的数据");
        assert_eq!(client.send(&accepted).expect("发送回环数据"), 4);
        let mut buffer = [0; 64];
        let (len, source) = peer.recv_from(&mut buffer).expect("目标收到数据");
        assert_eq!(source, client.local_addr().expect("获取客户端地址"));
        assert_eq!(&buffer[..len], b"ping");
        if reply {
            assert_eq!(peer.send_to(&buffer[..len], source).expect("回显数据"), len);
        }
        let terminal = client.recv(&mut buffer);
        if reply {
            let len = terminal.expect("收到 Echo");
            assert_eq!(&buffer[..len], b"ping");
        } else {
            let error = terminal.expect_err("对端未回包时应超时");
            assert!(matches!(
                error.kind(),
                ErrorKind::TimedOut | ErrorKind::WouldBlock
            ));
        }
        assert_eq!(rx.try_recv(), Err(TryRecvError::Disconnected));
    }

    #[test]
    fn fake_udp_echo_drains_on_close() {
        fake_udp_echo_after_close(true);
    }

    #[test]
    fn fake_udp_echo_times_out_on_close() {
        fake_udp_echo_after_close(false);
    }

    #[test]
    fn fake_ipv4_udp_copies_owned_bytes() {
        let ((process_id, local), remote, payload, options) = {
            let mut conn = [0_u8; 35];
            let address = [2, 0, 0x12, 0x34, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
            conn[1..5].copy_from_slice(&0x1234_5678_u32.to_le_bytes());
            conn[5] = 2;
            conn[7..23].copy_from_slice(&address);
            let mut payload = [0x41, 0x42, 0xff];
            let mut options = [0x80, 0, 0, 0, 2, 0, 0, 0, 0xab, 0xcd, 0xff];
            let local = copy_udp_conn_info(&conn[1..]).expect("复制连接信息");
            let remote = copy_ipv4_address(&address).expect("复制远端地址");
            let data = copy_udp_payload(&payload, 2).expect("复制负载");
            let metadata = copy_udp_options(&options).expect("复制 Options");
            conn.fill(0);
            payload.fill(0);
            options.fill(0);
            (local, remote, data, metadata)
        };
        assert_eq!(process_id, 0x1234_5678);
        assert_eq!(local, remote);
        assert_eq!(remote[..8], [2, 0, 0x12, 0x34, 127, 0, 0, 1]);
        assert_eq!(payload, b"AB");
        assert_eq!(options, [0x80, 0, 0, 0, 2, 0, 0, 0, 0xab, 0xcd]);
    }

    #[test]
    fn fake_ipv4_udp_rejects_invalid_bytes() {
        assert!(copy_udp_conn_info(&[0; 33]).is_none());
        assert!(copy_udp_conn_info(&[0; 34]).is_none());
        assert!(copy_ipv4_address(&[2; 15]).is_none());
        assert!(copy_ipv4_address(&[23; 16]).is_none());
        assert!(copy_udp_options(&[0; 7]).is_none());
        assert!(copy_udp_options(&[0, 0, 0, 0, 2, 0, 0, 0, 1]).is_none());
        assert!(copy_udp_options(&[0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]).is_none());
        let mut oversized = [0; 1033];
        oversized[4..8].copy_from_slice(&1025_i32.to_le_bytes());
        assert!(copy_udp_options(&oversized).is_none());
        assert_eq!(copy_udp_options(&[0; 9]), Some(vec![0; 8]));
        assert!(copy_udp_payload(b"A", -1).is_none());
        assert!(copy_udp_payload(b"A", 2).is_none());
        assert!(copy_udp_payload(&vec![0; 65_508], 65_508).is_none());
        assert_eq!(copy_udp_payload(&[], 0), Some(Vec::new()));
    }

    #[test]
    fn rejects_bad_arguments() {
        assert!(validate_arguments(&paths(&[])).is_err());
        assert!(validate_arguments(&paths(&[r"C:\a.dll"])).is_err());
        assert!(
            validate_arguments(&paths(&[
                "nfapi.dll",
                r"C:\Windows\System32\drivers\tcpip.sys",
            ]))
            .is_err()
        );
        assert!(validate_arguments(&paths(&[r"C:\a.dll", "netfilter2.sys"])).is_err());
        assert_eq!(
            super::run_driver(
                Path::new(r"C:\a.dll"),
                Path::new(r"C:\simple-vpn-missing-4f3c.sys"),
                None,
                None,
            ),
            std::process::ExitCode::from(2)
        );
    }

    #[test]
    fn accepts_existing_driver_file() {
        assert!(
            validate_arguments(&paths(&[
                r"C:\a.dll",
                r"C:\Windows\System32\drivers\tcpip.sys",
            ]))
            .is_ok()
        );
    }

    #[test]
    fn reports_missing_nfapi_exports() {
        let root = std::env::var_os("SystemRoot").expect("SystemRoot 必须存在");
        let path = Path::new(&root).join("System32/winhttp.dll");
        let library = NativeLibrary::load_exact(&path).expect("winhttp.dll 必须能加载");
        assert!(load_functions(&library).is_err());
    }

    #[test]
    fn queries_service_state() {
        assert!(query_service_state("simple-vpn-missing-service").is_err());
        assert!(query_service_state("EventLog").is_ok());
    }

    #[test]
    fn detects_existing_service() {
        assert_eq!(service_exists("simple-vpn-missing-service"), Ok(false));
        assert_eq!(service_exists("EventLog"), Ok(true));
    }

    #[test]
    fn formats_checklist_result() {
        assert!(checklist_text("p", "i", "a", "a").1);
        assert!(checklist_text("p", "i", "a", "b").0.contains("ERR"));
        assert_eq!(file_expectation(true), "MISSING");
        assert_eq!(file_expectation(false), "PRESENT");
    }

    #[test]
    fn queries_service_config() {
        assert!(query_service_config("EventLog").is_ok());
        assert!(query_service_config("simple-vpn-missing-service").is_err());
    }

    #[test]
    fn filters_related_drivers() {
        assert!(is_related_driver("xlaccwfp"));
        assert!(is_related_driver("nfwfp"));
        assert!(is_related_driver("PgyVPNService"));
        assert!(!is_related_driver("EventLog"));
    }

    #[test]
    fn converts_wide_string() {
        let value = [u16::from(b'a'), u16::from(b'b'), 0];
        assert_eq!(wide_ptr_to_string(value.as_ptr(), value.len()), "ab");
    }

    #[test]
    fn normalizes_service_image_paths() {
        let root = std::env::var("SystemRoot").expect("SystemRoot 必须存在");
        let expected = format!("{}\\system32\\drivers\\netfilter2.sys", root.to_lowercase());
        assert_eq!(
            normalize_image_path("\\SystemRoot\\System32\\drivers\\netfilter2.sys"),
            expected
        );
        assert_eq!(
            normalize_image_path(&format!("\"{root}\\System32\\drivers\\netfilter2.sys\"")),
            expected
        );
        assert_eq!(
            normalize_image_path(&format!("\\??\\{root}\\System32\\drivers\\netfilter2.sys")),
            expected
        );
        assert_eq!(
            normalize_image_path("%SystemRoot%\\System32\\drivers\\netfilter2.sys"),
            expected
        );
    }

    #[test]
    fn computes_sha256() {
        let directory = TestDirectory(
            std::env::temp_dir().join(format!("simple-vpn-sha-{}", std::process::id())),
        );
        std::fs::create_dir_all(&directory.0).expect("创建测试目录");
        let path = directory.0.join("abc");
        std::fs::write(&path, b"abc").expect("写入测试文件");
        assert_eq!(
            sha256_file(&path),
            Ok("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_owned())
        );
    }

    // 测试用临时目录守卫；离开作用域时删除目录。
    struct TestDirectory(PathBuf);

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            if let Err(error) = std::fs::remove_dir_all(&self.0) {
                eprintln!("清理测试目录失败: {error}");
            }
        }
    }

    #[test]
    fn copies_and_deletes_driver_file() {
        use std::os::windows::fs::OpenOptionsExt;
        let path = std::env::temp_dir().join(format!("simple-vpn-driver-{}", std::process::id()));
        if path.exists() {
            std::fs::remove_dir_all(&path).expect("清理旧测试目录");
        }
        let directory = TestDirectory(path);
        std::fs::create_dir_all(&directory.0).expect("创建测试目录");
        let source = directory.0.join("source.sys");
        let destination = directory.0.join("netfilter2.sys");
        std::fs::write(&source, b"driver").expect("写入源文件");

        let created =
            copy_driver("simple-vpn-missing-service", &source, &destination).expect("复制驱动");
        assert!(created.is_some());
        assert_eq!(
            std::fs::read(&destination).expect("共享读取目标"),
            b"driver"
        );
        assert!(std::fs::write(&destination, b"replace").is_err());
        assert!(std::fs::rename(&destination, directory.0.join("moved.sys")).is_err());
        assert_eq!(delete_driver(created), Ok(()));
        assert!(!destination.exists());

        std::fs::write(&destination, b"driver").expect("预存同内容文件");
        let reused =
            copy_driver("simple-vpn-missing-service", &source, &destination).expect("复用预存文件");
        assert!(reused.is_none());
        assert_eq!(delete_driver(reused), Ok(()));
        assert_eq!(
            std::fs::read(&destination).expect("保留预存文件"),
            b"driver"
        );

        std::fs::write(&destination, b"old").expect("写入旧目标");
        assert!(copy_driver("simple-vpn-missing-service", &source, &destination).is_err());
        assert_eq!(std::fs::read(&destination).expect("读取旧目标"), b"old");
        // 模拟预检后目标被其他进程抢先创建，独占创建必须保留旧内容。
        let race = super::copy_file(&source, &destination).expect_err("拒绝抢先创建的文件");
        assert!(race.contains("拒绝覆盖"));
        assert_eq!(
            std::fs::read(&destination).expect("读取抢先创建的目标"),
            b"old"
        );

        // 用带删除权限的已创建句柄验证部分复制回滚的 Windows ABI。
        let partial = directory.0.join("partial.sys");
        let partial_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(0x4001_0000)
            .open(&partial)
            .expect("独占创建部分文件");
        super::mark_created_file_for_deletion(&partial_file).expect("标记原始句柄删除");
        drop(partial_file);
        assert!(!partial.exists());

        let missing_source = directory.0.join("missing.sys");
        let missing_destination = directory.0.join("missing-copy.sys");
        assert!(
            copy_driver(
                "simple-vpn-missing-service",
                &missing_source,
                &missing_destination
            )
            .is_err()
        );
        assert!(!missing_destination.exists());

        std::fs::write(&destination, b"keep").expect("写入保留目标");
        assert!(copy_driver("simple-vpn-missing-service", &missing_source, &destination).is_err());
        assert_eq!(std::fs::read(&destination).expect("读取保留目标"), b"keep");

        let missing_parent = directory.0.join("missing-dir").join("copy.sys");
        assert!(copy_driver("simple-vpn-missing-service", &source, &missing_parent).is_err());
    }

    #[test]
    fn refuses_existing_service() {
        let directory = TestDirectory(
            std::env::temp_dir().join(format!("simple-vpn-conflict-{}", std::process::id())),
        );
        std::fs::create_dir_all(&directory.0).expect("创建测试目录");
        let source = directory.0.join("source.sys");
        let destination = directory.0.join("netfilter2.sys");
        std::fs::write(&source, b"driver").expect("写入源文件");
        assert!(copy_driver("EventLog", &source, &destination).is_err());
        assert!(!destination.exists());
    }

    #[test]
    fn waits_for_running_transition() {
        static STATE: AtomicU32 = AtomicU32::new(0);
        #[allow(clippy::unnecessary_wraps)]
        fn transition(_: &str) -> Result<u32, String> {
            let current = STATE.fetch_add(1, Ordering::SeqCst);
            if current == 0 {
                Ok(0)
            } else {
                Ok(SERVICE_RUNNING)
            }
        }
        STATE.store(0, Ordering::SeqCst);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        assert!(wait_until_running_with(transition, "netfilter2", deadline).is_ok());
    }

    #[test]
    fn reports_running_timeout_and_query_error() {
        #[allow(clippy::unnecessary_wraps)]
        fn never_running(_: &str) -> Result<u32, String> {
            Ok(0)
        }
        fn query_fails(_: &str) -> Result<u32, String> {
            Err("query failed".to_owned())
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1);
        assert!(wait_until_running_with(never_running, "netfilter2", deadline).is_err());
        let future = std::time::Instant::now() + std::time::Duration::from_secs(1);
        assert!(wait_until_running_with(query_fails, "netfilter2", future).is_err());
    }

    #[test]
    fn registration_failure_removes_copied_file() {
        unsafe extern "C" fn fail(_: *const std::ffi::c_char) -> i32 {
            -1
        }
        let directory = TestDirectory(
            std::env::temp_dir().join(format!("simple-vpn-register-{}", std::process::id())),
        );
        std::fs::create_dir_all(&directory.0).expect("创建测试目录");
        let path = directory.0.join("netfilter2.sys");
        let source = directory.0.join("source.sys");
        std::fs::write(&source, b"driver").expect("写入源文件");
        let created = super::copy_file(&source, &path).expect("创建目标文件");
        assert!(register_driver(fail, c"netfilter2").is_err());
        assert!(delete_driver(Some(created)).is_ok());
        assert!(!path.exists());
        std::fs::write(&path, b"keep").expect("写入预存文件");
        assert!(delete_driver(None).is_ok());
        assert!(path.exists());
    }

    #[test]
    fn checklist_log_failure_is_reported() {
        let directory = TestDirectory(
            std::env::temp_dir().join(format!("simple-vpn-checklist-log-{}", std::process::id())),
        );
        std::fs::create_dir_all(&directory.0).expect("创建测试目录");
        assert!(append_checklist_log_to(&directory.0, "line").is_err());
        let file = directory.0.join("driver-checklist.log");
        assert!(append_checklist_log_to(&file, "line").is_ok());
        assert!(
            std::fs::read_to_string(&file)
                .expect("读取清单日志")
                .contains("line")
        );
    }

    #[test]
    fn reports_delete_failure() {
        let directory = TestDirectory(
            std::env::temp_dir().join(format!("simple-vpn-delete-{}", std::process::id())),
        );
        std::fs::create_dir_all(&directory.0).expect("创建测试目录");
        let path = directory.0.join("unowned.sys");
        std::fs::write(&path, b"keep").expect("写入外部文件");
        let reader = std::fs::File::open(&path).expect("打开无删除权限的句柄");
        assert!(delete_driver(Some(reader)).is_err());
        assert_eq!(std::fs::read(&path).expect("保留外部文件"), b"keep");
    }

    #[test]
    fn stops_missing_service() {
        assert!(stop_service("simple-vpn-missing-service").is_err());
    }

    #[test]
    fn register_and_unregister_status() {
        unsafe extern "C" fn ok(_: *const std::ffi::c_char) -> i32 {
            0
        }
        unsafe extern "C" fn fail(_: *const std::ffi::c_char) -> i32 {
            -1
        }
        assert!(register_driver(ok, c"netfilter2").is_ok());
        assert!(register_driver(fail, c"netfilter2").is_err());
        assert!(unregister_driver(ok, c"netfilter2").is_ok());
        assert!(unregister_driver(fail, c"netfilter2").is_err());
    }

    #[test]
    fn builds_driver_destination() {
        let destination = driver_destination().expect("SystemRoot 应存在");
        assert!(destination.ends_with("System32/drivers/netfilter2.sys"));
    }

    #[test]
    fn waits_for_missing_service_until_error() {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1);
        assert!(wait_until_running("simple-vpn-missing-service", deadline).is_err());
    }

    #[test]
    fn cleanup_orders_stop_unregister_delete() {
        #[allow(clippy::unnecessary_wraps)]
        fn stop_ok() -> Result<(), String> {
            Ok(())
        }
        fn stop_fail() -> Result<(), String> {
            Err("stop failed".to_owned())
        }
        unsafe extern "C" fn unregister_ok(_: *const std::ffi::c_char) -> i32 {
            0
        }
        unsafe extern "C" fn unregister_fail(_: *const std::ffi::c_char) -> i32 {
            -1
        }
        unsafe extern "C" fn must_not_run(_: *const std::ffi::c_char) -> i32 {
            panic!("停止失败时不应注销");
        }
        unsafe extern "C" fn free_noop() {}

        let directory = TestDirectory(
            std::env::temp_dir().join(format!("simple-vpn-cleanup-{}", std::process::id())),
        );
        std::fs::create_dir_all(&directory.0).expect("创建测试目录");
        let path = directory.0.join("netfilter2.sys");
        let source = directory.0.join("source.sys");
        std::fs::write(&source, b"driver").expect("写入源文件");
        let file = super::copy_file(&source, &path).expect("创建目标文件");
        assert!(
            cleanup_driver_with(
                stop_fail,
                Some(file.try_clone().expect("复制测试句柄")),
                must_not_run,
                free_noop,
                false
            )
            .is_err()
        );
        assert!(path.exists());
        assert!(
            cleanup_driver_with(
                stop_ok,
                Some(file.try_clone().expect("复制测试句柄")),
                unregister_fail,
                free_noop,
                false
            )
            .is_err()
        );
        assert!(path.exists());
        assert!(cleanup_driver_with(stop_ok, Some(file), unregister_ok, free_noop, false).is_ok());
        assert!(!path.exists());
    }

    #[test]
    fn free_runs_before_stop() {
        static ORDER: AtomicU32 = AtomicU32::new(0);
        unsafe extern "C" fn free_first() {
            assert_eq!(ORDER.fetch_add(1, Ordering::SeqCst), 0);
        }
        #[allow(clippy::unnecessary_wraps)]
        fn stop_second() -> Result<(), String> {
            assert_eq!(ORDER.fetch_add(1, Ordering::SeqCst), 1);
            Ok(())
        }
        unsafe extern "C" fn unregister_third(_: *const std::ffi::c_char) -> i32 {
            assert_eq!(ORDER.fetch_add(1, Ordering::SeqCst), 2);
            0
        }

        let directory = TestDirectory(
            std::env::temp_dir().join(format!("simple-vpn-free-order-{}", std::process::id())),
        );
        std::fs::create_dir_all(&directory.0).expect("创建测试目录");
        let path = directory.0.join("netfilter2.sys");
        let source = directory.0.join("source.sys");
        std::fs::write(&source, b"driver").expect("写入源文件");
        let file = super::copy_file(&source, &path).expect("创建目标文件");
        ORDER.store(0, Ordering::SeqCst);
        assert!(
            cleanup_driver_with(stop_second, Some(file), unregister_third, free_first, true)
                .is_ok()
        );
        assert!(!path.exists());
    }

    #[test]
    fn init_failure_cleanup_skips_free() {
        static FREE_CALLED: AtomicBool = AtomicBool::new(false);
        unsafe extern "C" fn free_must_not_run() {
            FREE_CALLED.store(true, Ordering::SeqCst);
        }
        #[allow(clippy::unnecessary_wraps)]
        fn stop_ok() -> Result<(), String> {
            Ok(())
        }
        unsafe extern "C" fn unregister_ok(_: *const std::ffi::c_char) -> i32 {
            0
        }

        let directory = TestDirectory(
            std::env::temp_dir().join(format!("simple-vpn-init-fail-{}", std::process::id())),
        );
        std::fs::create_dir_all(&directory.0).expect("创建测试目录");
        let path = directory.0.join("netfilter2.sys");
        let source = directory.0.join("source.sys");
        std::fs::write(&source, b"driver").expect("写入源文件");
        let file = super::copy_file(&source, &path).expect("创建目标文件");
        FREE_CALLED.store(false, Ordering::SeqCst);
        assert!(
            cleanup_driver_with(stop_ok, Some(file), unregister_ok, free_must_not_run, false)
                .is_ok()
        );
        assert!(!FREE_CALLED.load(Ordering::SeqCst));
        assert!(!path.exists());
    }

    #[test]
    fn init_driver_status() {
        unsafe extern "C" fn ok(_: *const c_char, _: *mut super::NfEventHandler) -> i32 {
            0
        }
        unsafe extern "C" fn fail(_: *const c_char, _: *mut super::NfEventHandler) -> i32 {
            -1
        }
        let mut callbacks = super::event_handler_with_udp_send(on_packet);
        assert!(init_driver(ok, c"netfilter2", &mut callbacks).is_ok());
        assert!(init_driver(fail, c"netfilter2", &mut callbacks).is_err());
    }
}
