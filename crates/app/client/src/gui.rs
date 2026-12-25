//! 原生 CS2 窗口和可信进程发现。
use crate::control_plane::{self, Area};
use crate::login_cache::LoginCache;
use crate::status::{GuiStage, gui_begin, gui_finish};
use std::cell::RefCell;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::ptr::null_mut;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU8, Ordering},
    mpsc::{Receiver, TryRecvError, sync_channel},
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, WPARAM},
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Controls::Dialogs::{
            GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
        },
        WindowsAndMessaging::{
            CB_ADDSTRING, CB_GETCURSEL, CB_RESETCONTENT, CB_SETCURSEL, CW_USEDEFAULT,
            CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
            GetWindowTextLengthW, GetWindowTextW, HMENU, IDC_ARROW, LoadCursorW, MSG, MessageBoxW,
            PostQuitMessage, RegisterClassW, SW_SHOW, SendMessageW, SetTimer, SetWindowTextW,
            ShowWindow, TranslateMessage, WM_CLOSE, WM_COMMAND, WM_DESTROY, WM_TIMER, WNDCLASSW,
            WS_BORDER, WS_CAPTION, WS_CHILD, WS_MINIMIZEBOX, WS_OVERLAPPED, WS_SYSMENU, WS_TABSTOP,
            WS_VISIBLE, WS_VSCROLL,
        },
    },
};
use zeroize::Zeroizing;

static STOP: AtomicBool = AtomicBool::new(false);
static PHASE: AtomicU8 = AtomicU8::new(0);
#[repr(u8)]
pub(super) enum Phase {
    Connected = 1,
    CaptureReady = 2,
}

pub(super) fn publish_phase(phase: Phase) {
    let value = phase as u8;
    if PHASE.swap(value, Ordering::AcqRel) != value {
        let state = if value == Phase::Connected as u8 {
            "connected"
        } else {
            "capture_ready"
        };
        println!("{{\"component\":\"sdk-client\",\"state\":\"{state}\"}}");
    }
}
pub(super) fn current_phase() -> u8 {
    PHASE.load(Ordering::Acquire)
}

pub(super) fn stopping() -> bool {
    STOP.load(Ordering::Acquire)
}

pub(super) fn same_path(actual: &Path, trusted: &Path) -> bool {
    actual == trusted
        || actual
            .to_str()
            .zip(trusted.to_str())
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
}

#[derive(serde::Deserialize)]
struct Config {
    #[serde(default)]
    trace: bool,
    #[serde(default = "default_dns_upstream")]
    dns_upstream: std::net::SocketAddrV4,
    control_plane: String,
    heartbeat_control_plane: Option<String>,
    #[serde(default = "bundled_nfapi")]
    nfapi_dll: PathBuf,
    #[serde(default = "bundled_driver")]
    driver_sys: PathBuf,
}

fn bundled_nfapi() -> PathBuf {
    PathBuf::from("nfapi.dll")
}
fn bundled_driver() -> PathBuf {
    PathBuf::from("netfilter2.sys")
}

fn desktop_config(source: &str, exe: &Path) -> Result<Config, &'static str> {
    let mut config: Config = match serde_json::from_str(source) {
        Ok(config) => config,
        Err(_) => return Err("control_plane_config"),
    };
    let directory = exe.parent().ok_or("sdk_executable_directory")?;
    // 快捷方式的工作目录可以不同。相对路径从 SDK 程序目录解析，旧配置仍可指定绝对路径。
    for asset in [&mut config.nfapi_dll, &mut config.driver_sys] {
        if asset.is_relative() {
            *asset = directory.join(&*asset);
        }
    }
    Ok(config)
}

fn default_dns_upstream() -> std::net::SocketAddrV4 {
    std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(8, 8, 8, 8), 53)
}

#[cfg(test)]
#[test]
fn desktop_assets_follow_the_executable_directory() {
    let exe = Path::new(r"D:\moved\sdk-client.exe");
    let defaults = desktop_config(r#"{"control_plane":""}"#, exe).unwrap();
    assert_eq!(defaults.nfapi_dll, Path::new(r"D:\moved\nfapi.dll"));
    assert_eq!(defaults.driver_sys, Path::new(r"D:\moved\netfilter2.sys"));
    let overrides = desktop_config(
        r#"{"control_plane":"","nfapi_dll":"bin/nfapi.dll","driver_sys":"C:/custom/driver.sys"}"#,
        exe,
    )
    .unwrap();
    assert_eq!(overrides.nfapi_dll, Path::new(r"D:\moved\bin\nfapi.dll"));
    assert_eq!(overrides.driver_sys, Path::new(r"C:\custom\driver.sys"));
}

#[derive(serde::Deserialize)]
pub(super) struct BundledGame<'a> {
    pub game: &'a str,
    steam_app: &'a str,
    steam_image: &'a str,
}

pub(super) fn bundled_game() -> Result<BundledGame<'static>, &'static str> {
    serde_json::from_str(include_str!("../default-game.json")).map_err(|_| "invalid_game_preset")
}

#[derive(Clone, PartialEq, Eq)]
struct Selection {
    rule_owner: String,
    game: String,
    area: String,
}

type LoginResult = Result<(control_plane::Account, Zeroizing<String>), String>;
type CacheUpdate = (Zeroizing<String>, control_plane::Account);
enum CatalogResult {
    Games(Result<Vec<control_plane::Game>, String>),
    Areas(Result<Vec<Area>, String>),
}
enum GuiTask {
    Login {
        config: Arc<Config>,
        user: Zeroizing<String>,
        password: Zeroizing<String>,
        sender: std::sync::mpsc::SyncSender<LoginResult>,
    },
    Catalog {
        config: Arc<Config>,
        game: Option<String>,
        token: Zeroizing<String>,
        cache_update: Option<CacheUpdate>,
        sender: std::sync::mpsc::SyncSender<(CatalogResult, bool)>,
    },
    Session {
        config: Arc<Config>,
        token: Zeroizing<String>,
        scope: Selection,
        sender: std::sync::mpsc::SyncSender<Result<(), String>>,
    },
}

// 窗口仅在上一任务结束后启动下一任务，启动槽只传递一次所有权。
static GUI_TASK: Mutex<Option<GuiTask>> = Mutex::new(None);

fn launch_task(task: GuiTask, name: &str) -> Result<std::thread::JoinHandle<()>, String> {
    let Ok(mut pending) = GUI_TASK.lock() else {
        return Err("任务状态不可用".into());
    };
    if pending.is_some() {
        return Err("任务正在启动".into());
    }
    *pending = Some(task);
    match std::thread::Builder::new()
        .name(name.into())
        .spawn(run_gui_task)
    {
        Ok(worker) => Ok(worker),
        Err(error) => {
            *pending = None;
            Err(format!("任务启动失败（{error}）"))
        }
    }
}

fn run_gui_task() {
    let Ok(mut pending) = GUI_TASK.lock() else {
        eprintln!("sdk_gui_task_state");
        return;
    };
    let Some(task) = pending.take() else {
        eprintln!("sdk_gui_task_missing");
        return;
    };
    drop(pending);
    match task {
        GuiTask::Login {
            config,
            user,
            password,
            sender,
        } => {
            let result = control_plane::gui_login(
                &config.control_plane,
                user.as_bytes(),
                password.as_bytes(),
            );
            let result = result.map(|account| (account, user));
            gui_finish(GuiStage::LoginTask, "none", None);
            if sender.send(result).is_err() {
                eprintln!("sdk_gui_login_result_receiver_closed");
            }
        }
        GuiTask::Catalog {
            config,
            game,
            token,
            cache_update,
            sender,
        } => {
            let persisted = cache_update.is_none_or(|(user, account)| {
                match LoginCache::new(&config.control_plane)
                    .and_then(|cache| cache.save(&user, &account))
                {
                    Ok(()) => true,
                    Err(error) => {
                        eprintln!("{error}");
                        false
                    }
                }
            });
            let result = match game {
                Some(game) => CatalogResult::Areas(control_plane::gui_refresh_areas(
                    &config.control_plane,
                    &token,
                    &game,
                )),
                None => CatalogResult::Games(control_plane::gui_fetch_games(
                    &config.control_plane,
                    &token,
                )),
            };
            if sender.send((result, persisted)).is_err() {
                eprintln!("sdk_gui_catalog_receiver_closed");
            }
        }
        GuiTask::Session {
            config,
            token,
            scope,
            sender,
        } => {
            SESSION_ERROR.set(None);
            let code = start_session(&config, &token, &scope, true, None);
            let result = if code == ExitCode::SUCCESS {
                Ok(())
            } else {
                let message = SESSION_ERROR.take().unwrap_or_else(session_failure_message);
                Err(message)
            };
            if sender.send(result).is_err() {
                eprintln!("gui_session_receiver_closed");
            }
        }
    }
}
enum CommandStep {
    Command,
    Username,
    Password(Zeroizing<String>),
}
struct Window {
    login_controls: [HWND; 5],
    selection_controls: [HWND; 6],
    tools_controls: [HWND; 6],
    accelerate: HWND,
    logout: HWND,
    tools: HWND,
    tools_visible: bool,
    catalog: Option<Receiver<(CatalogResult, bool)>>,
    games: Vec<control_plane::Game>,
    retry_at: Option<std::time::Instant>,
    restoring: Option<control_plane::Account>,
    account_status: HWND,
    log: HWND,
    log_lines: std::collections::VecDeque<String>,
    refresh_after: Option<std::time::Instant>,
    task: Option<std::thread::JoinHandle<()>>,
    command: HWND,
    reply: HWND,
    address: HWND,
    step: CommandStep,
    operations: Option<crate::ops::Server>,
    started: std::time::Instant,
    config: Arc<Config>,
    user: HWND,
    password: HWND,
    game: HWND,
    catalog_game: Option<String>,
    preset: BundledGame<'static>,
    area_list: HWND,
    status: HWND,
    rule_owner: String,
    token: Option<Zeroizing<String>>,
    heartbeat: Option<control_plane::Heartbeat>,
    areas: Vec<Area>,
    login: Option<Receiver<LoginResult>>,
    session: Option<Receiver<Result<(), String>>>,
    steam: Option<(PathBuf, PathBuf)>,
    path_file: PathBuf,
    closing: bool,
    phase: u8,
}

thread_local! { static WINDOW: RefCell<Option<Window>> = const { RefCell::new(None) }; }
thread_local! { static SESSION_ERROR: std::cell::Cell<Option<String>> = const { std::cell::Cell::new(None) }; }

pub(super) fn record_session_error(error: &str) {
    let first = SESSION_ERROR.take();
    let message = match first {
        Some(message) => message,
        None => error.to_owned(),
    };
    SESSION_ERROR.set(Some(message));
}

fn session_failure_message() -> String {
    if current_phase() == Phase::CaptureReady as u8 {
        return "转发或资源清理失败，请查看诊断".into();
    }
    if current_phase() == Phase::Connected as u8 {
        return "驱动或捕获初始化失败，请查看诊断".into();
    }
    "连接失败，请查看诊断".into()
}

fn retry_seconds(error: &str) -> Option<u64> {
    error
        .split_once("retry_after=")?
        .1
        .split(';')
        .next()?
        .parse()
        .ok()
}

fn feedback_error(error: &str) -> &'static str {
    if let Some(status) = control_status(error) {
        return match (control_code(error), status) {
            (Some("login_rejected"), 401) => "账号或密码不正确",
            (_, 400) => "请求参数错误",
            (Some("session_invalid"), 401) => "登录已过期，请重新登录",
            (_, 401) => "登录验证失败，请重新登录",
            (_, 403) => "权限不足，请检查会员或区服权限",
            (_, 503) => "服务暂不可用，请稍后重试",
            (_, 429) => "请求过多，请稍后重试",
            _ => "控制面请求失败，请查看诊断",
        };
    }
    match error {
        "login_http_status=401" => "账号或密码不正确",
        "lines_http_status=401" | "control_plane_login_rejected" | "game_rules_http_status=401" => {
            "登录已过期，请重新登录"
        }
        "lines_http_status=403"
        | "login_http_status=403"
        | "game_rules_http_status=403"
        | "control_plane_entitlement_rejected" => "权限不足，请检查会员或区服权限",
        "control_plane_unavailable"
        | "lines_http_status=503"
        | "login_http_status=503"
        | "game_rules_http_status=503" => "服务暂不可用，请稍后重试",
        "gui_tls"
        | "control_mtls_identity_format"
        | "control_plane_tls_init"
        | "managed_ca_format" => "TLS 验证失败",
        "gui_timeout" | "control_plane_timeout" | "vpn-v02-read-timeout" => "连接超时",
        "gui_transport"
        | "login_transport"
        | "lines_transport"
        | "game_rules_transport"
        | "control_plane_transport" => "控制面连接失败",
        "game_rules_cache_schema" | "game_rules_cache_size" => "本地游戏规则格式错误或文件过大",
        "game_rules_cache_io" | "game_rules_cache_random" | "game_rules_cache_write" => {
            "本地游戏规则读取或保存失败，请检查目录权限"
        }
        "game_rules_schema" => "游戏规则格式或版本无效",
        "native_udp_assets_unverified" => "驱动文件校验失败",
        "driver_access_denied" => "驱动注册权限不足，请退出后以管理员身份运行 sdk-client.exe",
        "驱动文件不存在" => "找不到驱动文件 netfilter2.sys",
        "NFAPI DLL 加载失败" => "无法加载 nfapi.dll",
        "驱动 DLL 导出函数校验失败" => "nfapi.dll 接口不兼容",
        "系统驱动路径不可用" => "系统驱动路径不可用",
        "等待服务 netfilter2 启动超时" => "驱动服务 netfilter2 启动超时",
        "服务 netfilter2 已存在，拒绝覆盖驱动" => {
            "驱动服务 netfilter2 已存在，请检查其他实例"
        }
        "vpn-v02-auth-timeout" => "VPN 节点认证超时",
        _ if error.starts_with("driver_scm_open_failed:") => "无法打开服务管理器检查驱动权限",
        _ if error.starts_with("driver_scm_close_failed:") => "驱动权限检查句柄关闭失败",
        _ if error.starts_with("读取文件失败:") => {
            "无法读取驱动文件，请检查 nfapi.dll 和 netfilter2.sys"
        }
        _ if error.starts_with("目标驱动已存在且 SHA-256 不同") => {
            "系统已有不同版本的驱动，已拒绝覆盖"
        }
        _ if error.starts_with("创建目标驱动失败:") => "无法在系统目录创建驱动文件",
        _ if error.starts_with("nf_registerDriver 失败:") => {
            "驱动注册失败，请检查系统权限和驱动签名"
        }
        _ if error.starts_with("nf_init 失败:") => "驱动捕获初始化失败",
        _ if error.starts_with("nf_unRegisterDriver 失败:") => "驱动注销失败，请检查服务状态",
        _ if error.starts_with("另一个实例正在运行") => "已有加速实例正在运行，请先停止",
        "game_rules_rule" => "游戏规则条目无效",
        _ if error
            .split_once("_http_status=")
            .is_some_and(|(_, value)| value == "429" || value.starts_with("429:")) =>
        {
            "请求过多，请稍后重试"
        }
        _ => "操作失败，请查看诊断",
    }
}

fn control_status(error: &str) -> Option<u16> {
    error
        .split_once("http_status=")?
        .1
        .split(';')
        .next()?
        .parse()
        .ok()
}

fn control_code(error: &str) -> Option<&str> {
    error.split_once("control_code=")?.1.split(';').next()
}

fn friendly_error(error: &str) -> String {
    let message: String = if let Some(seconds) = retry_seconds(error) {
        format!("请求过多，请在 {seconds} 秒后重试")
    } else {
        feedback_error(error).into()
    };
    let (Some(status), Some(code)) = (control_status(error), control_code(error)) else {
        return message;
    };
    let stage = match error.split_once(";stage=") {
        Some((_, stage)) if stage.starts_with("game_rules") => "游戏规则",
        Some((_, stage)) if stage.starts_with("sessions") => "节点签票",
        Some((_, stage)) if stage.starts_with("login") => "登录",
        Some((_, stage)) if stage.starts_with("heartbeat") => "心跳",
        _ => "目录",
    };
    format!("{message} [{stage} HTTP {status} · {code}]")
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}
fn display(handle: HWND, value: &str) {
    unsafe { SetWindowTextW(handle, wide(value).as_ptr()) };
}

fn input(handle: HWND) -> Result<Zeroizing<String>, String> {
    let length = unsafe { GetWindowTextLengthW(handle) };
    if !(1..=256).contains(&length) {
        return Err("请输入有效的用户名和密码".into());
    }
    let mut buffer = Zeroizing::new(vec![
        0;
        usize::try_from(length + 1)
            .map_err(|_| "input length")?
    ]);
    if unsafe { GetWindowTextW(handle, buffer.as_mut_ptr(), length + 1) } != length {
        return Err("输入读取失败".into());
    }
    String::from_utf16(&buffer[..buffer.len() - 1])
        .map(Zeroizing::new)
        .map_err(|_| "输入编码无效".into())
}

fn steam_installation(preset: &BundledGame<'_>) -> Option<(PathBuf, PathBuf)> {
    let root = PathBuf::from(std::env::var_os("ProgramFiles(x86)")?).join("Steam");
    let application = root.join("steam.exe");
    let libraries =
        std::fs::read_to_string(root.join("steamapps/libraryfolders.vdf")).unwrap_or_default();
    let paths = libraries.lines().filter_map(|line| {
        let mut fields = line.split('"');
        fields.next()?;
        if fields.next()? != "path" {
            return None;
        }
        fields.next()?;
        Some(PathBuf::from(fields.next()?.replace("\\\\", "\\")))
    });
    for library in std::iter::once(root).chain(paths) {
        let apps = library.join("steamapps");
        let game = apps.join(preset.steam_image);
        if application.is_file()
            && apps
                .join(format!("appmanifest_{}.acf", preset.steam_app))
                .is_file()
            && let Ok(path) = game.canonicalize()
        {
            return Some((application, path));
        }
    }
    None
}

fn choose_path(owner: HWND) -> Option<PathBuf> {
    let mut path = [0_u16; 1024];
    let filter = wide("游戏程序 (*.exe)\0*.exe\0");
    let mut dialog: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    dialog.lStructSize =
        u32::try_from(std::mem::size_of::<OPENFILENAMEW>()).expect("OPENFILENAMEW size");
    dialog.hwndOwner = owner;
    dialog.lpstrFilter = filter.as_ptr();
    dialog.lpstrFile = path.as_mut_ptr();
    dialog.nMaxFile = 1024;
    dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if unsafe { GetOpenFileNameW(&raw mut dialog) } == 0 {
        return None;
    }
    let end = path.iter().position(|unit| *unit == 0)?;
    let path = PathBuf::from(std::ffi::OsString::from_wide(&path[..end]));
    if !path.extension()?.eq_ignore_ascii_case("exe") {
        return None;
    }
    path.canonicalize().ok()
}

fn start_session(
    config: &Config,
    token: &str,
    selection: &Selection,
    desktop_feedback: bool,
    target: Option<&Path>,
) -> ExitCode {
    let mutex = match crate::acquire_mutex(crate::DRIVER_MUTEX) {
        Ok(mutex) => mutex,
        Err(error) => return crate::report_driver_result(Err(error), Ok(())),
    };
    crate::trace::begin_operation();
    crate::status::reset_reauth();
    let result = crate::native_udp::with_console_stop(|| {
        let session = serde_json::json!({
            "version":1,"control_plane":config.control_plane,
            "dns_upstream":config.dns_upstream,
            "game":selection.game,"area":selection.area,
        });
        let startup = crate::native_udp::prepare_v02_gui(
            &session.to_string(),
            (&config.nfapi_dll, &config.driver_sys),
            token,
            &selection.rule_owner,
            desktop_feedback,
            target,
        );
        match startup {
            Ok(startup) => {
                crate::status::set(&crate::status::DRIVER, crate::status::PENDING);
                crate::status::set(&crate::status::WORKER, crate::status::PENDING);
                crate::trace::event("driver", "started");
                crate::trace::operation_phase("driver", "started");
                let result =
                    crate::run_driver(&config.nfapi_dll, &config.driver_sys, None, Some(startup));
                crate::trace::event("driver", "finished");
                crate::trace::operation_phase(
                    "driver",
                    if result == ExitCode::SUCCESS {
                        "finished"
                    } else {
                        "failed"
                    },
                );
                crate::control_plane::set_active_session(None);
                crate::rule_store::stop();
                crate::status::finish_native_session(result == ExitCode::SUCCESS);
                result
            }
            Err(error) => crate::report_driver_result(Err(error), Ok(())),
        }
    });
    crate::trace::end_operation();
    if crate::release_mutex(mutex) {
        result
    } else {
        ExitCode::FAILURE
    }
}

pub(super) fn connect_cli(config_path: &Path, game: &str, area: &str, path: &Path) -> ExitCode {
    let result = (|| -> Result<ExitCode, String> {
        if !control_plane::identifier(game) || !control_plane::identifier(area) {
            return Err("control_plane_scope".into());
        }
        let exe = std::env::current_exe().map_err(|_| "sdk_executable_path")?;
        let config = desktop_config(&crate::read_bounded_rules(config_path, 64 * 1024)?, &exe)?;
        let path = path.canonicalize().map_err(|_| "game_process_path")?;
        if !path.is_file()
            || !path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        {
            return Err("game_process_path".into());
        }
        let origin = control_plane::control_origin(&config.control_plane)?;
        let client = control_plane::fixed_control_client()?;
        let mut pipe = control_plane::startup_pipe()?;
        let account = control_plane::login(
            &client,
            &origin,
            &mut pipe,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        )?;
        let areas = control_plane::fetch_areas(&client, &origin, &account.token, game)?;
        if !areas.iter().any(|entry| entry.area == area) {
            return Err("control_plane_area_unavailable".into());
        }
        let selection = Selection {
            rule_owner: account.rule_owner.clone(),
            game: game.into(),
            area: area.into(),
        };
        let heartbeat_origin = config
            .heartbeat_control_plane
            .as_deref()
            .unwrap_or(&config.control_plane);
        let _heartbeat = control_plane::Heartbeat::start(heartbeat_origin, &account)?;
        Ok(start_session(
            &config,
            &account.token,
            &selection,
            false,
            Some(&path),
        ))
    })();
    match result {
        Ok(code) => code,
        Err(reason) => {
            eprintln!("sdk_connect_failed={reason}");
            ExitCode::FAILURE
        }
    }
}

fn clear_login_cache(origin: &str) -> Result<(), String> {
    LoginCache::new(origin)?.clear()
}

impl Window {
    fn restore_login(&mut self) -> Result<bool, String> {
        let cache = LoginCache::new(&self.config.control_plane)?;
        let Some(saved) = cache.load()? else {
            return Ok(false);
        };
        display(self.user, &saved.username);
        gui_begin(GuiStage::Result);
        self.restoring = Some(saved.account);
        if let Err(error) = self.request_catalog(None, None) {
            self.restoring = None;
            gui_finish(GuiStage::Result, "restore_failed", None);
            return Err(error);
        }
        display(self.status, "正在验证本地登录…");
        self.update_buttons();
        Ok(true)
    }

    fn log(&mut self, stage: &str, result: &str) {
        const EM_GETLINECOUNT: u32 = 0x00BA;
        const EM_LINESCROLL: u32 = 0x00B6;
        if self.log_lines.len() == 32 {
            self.log_lines.pop_front();
        }
        let seconds = control_plane::unix_time().map_or(0, |seconds| seconds % 86_400);
        self.log_lines.push_back(format!(
            "{:02}:{:02}:{:02}Z  {stage}  {result}",
            seconds / 3600,
            seconds / 60 % 60,
            seconds % 60
        ));
        display(self.log, &self.log_lines.make_contiguous().join("\r\n"));
        unsafe {
            let lines = SendMessageW(self.log, EM_GETLINECOUNT, 0, 0);
            SendMessageW(self.log, EM_LINESCROLL, 0, lines);
        }
    }

    fn accept_account(&mut self, account: control_plane::Account, user: Option<Zeroizing<String>>) {
        let origin = self
            .config
            .heartbeat_control_plane
            .as_deref()
            .unwrap_or(&self.config.control_plane);
        match control_plane::Heartbeat::start(origin, &account) {
            Ok(heartbeat) => self.heartbeat = Some(heartbeat),
            Err(_) => self.log("登录", "心跳启动失败"),
        }
        self.rule_owner.clone_from(&account.rule_owner);
        self.token = Some(account.token.clone());
        display(self.account_status, "已登录");
        self.log(
            "登录",
            if user.is_none() {
                "已恢复登录"
            } else {
                "登录成功"
            },
        );
        self.show_page();
        let cache_update = user.map(|user| (user, account));
        if cache_update.is_some()
            && let Err(error) = self.request_catalog(None, cache_update)
        {
            self.catalog_error(&error);
        }
    }

    fn catalog_error(&mut self, error: &str) {
        if control_status(error) == Some(401) {
            self.reject_login(error);
            self.log("目录", &friendly_error(error));
            return;
        }
        self.defer_retry(error);
        display(self.status, &friendly_error(error));
        self.log("目录", &friendly_error(error));
    }

    fn defer_retry(&mut self, error: &str) {
        self.retry_at = retry_seconds(error)
            .and_then(|s| std::time::Instant::now().checked_add(std::time::Duration::from_secs(s)));
    }

    fn can_retry(&self) -> bool {
        self.retry_at
            .is_none_or(|at| std::time::Instant::now() >= at)
    }

    fn switch_account(&mut self) -> Result<(), String> {
        clear_login_cache(&self.config.control_plane)?;
        self.reset_login();
        Ok(())
    }

    fn reset_login(&mut self) {
        self.heartbeat = None;
        self.token = None;
        self.catalog_game = None;
        self.refresh_after = None;
        self.retry_at = None;
        self.games.clear();
        unsafe { SendMessageW(self.game, CB_RESETCONTENT, 0, 0) };
        display(self.account_status, "");
        self.clear_catalog();
        self.tools_visible = false;
        self.show_page();
        display(self.password, "");
        display(self.status, "请登录");
    }

    fn reject_login(&mut self, error: &str) {
        // 401 始终拒绝使用当前授权。仅明确的会话失效允许自动删除本地凭据。
        self.reset_login();
        if control_status(error) == Some(401) && control_code(error) == Some("session_invalid") {
            match clear_login_cache(&self.config.control_plane) {
                Ok(()) => self.log("登录", "会话过期"),
                Err(reason) => {
                    eprintln!("{reason}");
                    self.log("登录", "会话过期，本地记录清除失败");
                }
            }
        } else {
            self.log("登录", "验证未通过，保留本地登录，可重新验证");
        }
        display(self.status, &friendly_error(error));
    }

    fn show_page(&self) {
        let logged_in = self.token.is_some();
        for handle in self.login_controls {
            unsafe {
                ShowWindow(handle, i32::from(!logged_in));
            }
        }
        for handle in self.selection_controls {
            unsafe {
                ShowWindow(handle, i32::from(logged_in));
            }
        }
        unsafe {
            ShowWindow(self.logout, i32::from(logged_in));
            ShowWindow(self.tools, SW_SHOW);
        }
        for (index, handle) in self.tools_controls.into_iter().enumerate() {
            let visible = self.tools_visible && (index >= 2 || logged_in);
            unsafe {
                ShowWindow(handle, i32::from(visible));
            }
        }
        self.update_buttons();
    }

    fn update_buttons(&self) {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
        let busy = self.login.is_some() || self.catalog.is_some() || self.session.is_some();
        unsafe {
            EnableWindow(self.login_controls[4], i32::from(!busy && self.can_retry()));
            EnableWindow(
                self.selection_controls[5],
                i32::from(self.session.is_none() && self.catalog.is_none() && self.can_retry()),
            );
            EnableWindow(self.logout, i32::from(!busy));
            EnableWindow(
                self.accelerate,
                i32::from(if self.session.is_some() {
                    !stopping()
                } else {
                    !busy
                        && self.can_retry()
                        && self.refresh_after.is_none()
                        && !self.areas.is_empty()
                }),
            );
        }
    }

    fn join_task(&mut self) {
        if let Some(task) = self.task.take()
            && task.join().is_err()
        {
            eprintln!("sdk_gui_worker_panicked");
        }
    }

    fn clear_catalog(&mut self) {
        self.areas.clear();
        unsafe {
            SendMessageW(self.area_list, CB_RESETCONTENT, 0, 0);
        }
    }

    fn apply_catalog(&mut self, result: Result<Vec<Area>, String>) {
        self.clear_catalog();
        match result {
            Ok(areas) => {
                for area in &areas {
                    unsafe {
                        SendMessageW(
                            self.area_list,
                            CB_ADDSTRING,
                            0,
                            wide(&area.label).as_ptr() as isize,
                        );
                    }
                }
                if areas.is_empty() {
                    display(self.status, "已登录，暂无可用区服");
                } else {
                    unsafe {
                        SendMessageW(self.area_list, CB_SETCURSEL, 0, 0);
                    }
                    display(self.status, "请选择区服");
                }
                self.areas = areas;
            }
            Err(error) => self.catalog_error(&error),
        }
    }

    fn selected_game(&self) -> Option<&str> {
        let index = unsafe { SendMessageW(self.game, CB_GETCURSEL, 0, 0) };
        usize::try_from(index)
            .ok()
            .and_then(|index| self.games.get(index))
            .map(|game| game.game.as_str())
    }

    fn request_catalog(
        &mut self,
        game: Option<String>,
        cache_update: Option<CacheUpdate>,
    ) -> Result<(), String> {
        let token = self
            .token
            .as_ref()
            .or_else(|| self.restoring.as_ref().map(|account| &account.token))
            .ok_or("请先登录")?
            .clone();
        let (sender, receiver) = sync_channel(1);
        display(
            self.status,
            if game.is_some() {
                "正在加载区服…"
            } else {
                "正在加载游戏…"
            },
        );
        let task = GuiTask::Catalog {
            config: self.config.clone(),
            game: game.clone(),
            token,
            cache_update,
            sender,
        };
        self.task = Some(launch_task(task, "sdk-catalog")?);
        self.catalog_game = game;
        self.catalog = Some(receiver);
        Ok(())
    }

    fn apply_games(&mut self, games: Vec<control_plane::Game>) {
        self.clear_catalog();
        unsafe { SendMessageW(self.game, CB_RESETCONTENT, 0, 0) };
        for game in &games {
            unsafe {
                SendMessageW(
                    self.game,
                    CB_ADDSTRING,
                    0,
                    wide(&game.label).as_ptr() as isize,
                )
            };
        }
        self.games = games;
        if self.games.is_empty() {
            display(self.status, "暂无开放游戏");
            self.log("游戏目录", "暂无开放游戏");
        } else {
            display(self.status, "请选择游戏");
            self.log("游戏目录", "已加载");
        }
    }

    fn set_selection_enabled(&self, enabled: bool) {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
        unsafe {
            EnableWindow(self.game, i32::from(enabled));
            EnableWindow(self.area_list, i32::from(enabled));
        }
    }

    fn selected_scope(&self) -> Result<Selection, String> {
        let game = self.selected_game().ok_or("请选择游戏")?.to_owned();
        let index = unsafe { SendMessageW(self.area_list, CB_GETCURSEL, 0, 0) };
        let area = usize::try_from(index)
            .ok()
            .and_then(|index| self.areas.get(index))
            .ok_or("请选择区服")?;
        Ok(Selection {
            rule_owner: self.rule_owner.clone(),
            game,
            area: area.area.clone(),
        })
    }

    fn submit_login(&mut self) -> Result<(), String> {
        gui_begin(GuiStage::Submit);
        self.heartbeat = None;
        self.token = None;
        self.areas.clear();
        unsafe { SendMessageW(self.area_list, CB_RESETCONTENT, 0, 0) };
        let user = input(self.user);
        let password = input(self.password);
        if password.is_err() {
            let cache = LoginCache::new(&self.config.control_plane)?;
            if let (Ok(username), Ok(Some(saved))) = (&user, cache.load())
                && username.as_str() == saved.username
                && self.restore_login()?
            {
                gui_finish(GuiStage::Submit, "none", None);
                return Ok(());
            }
        }
        display(self.password, "");
        let (Ok(user), Ok(password)) = (user, password) else {
            gui_finish(GuiStage::Submit, "input_invalid", None);
            return Err("请输入账号和密码".into());
        };
        // 手动登录即替换旧账号，防止失败后再次启动恢复旧身份。
        clear_login_cache(&self.config.control_plane)?;
        self.retry_at = None;
        gui_finish(GuiStage::Submit, "none", None);
        let config = self.config.clone();
        let (sender, receiver) = sync_channel(1);
        gui_begin(GuiStage::LoginTask);
        gui_begin(GuiStage::Result);
        let task = GuiTask::Login {
            config,
            user,
            password,
            sender,
        };
        match launch_task(task, "sdk-login") {
            Ok(worker) => self.task = Some(worker),
            Err(error) => {
                gui_finish(GuiStage::LoginTask, "spawn_failed", None);
                gui_finish(GuiStage::Result, "spawn_failed", None);
                return Err(error);
            }
        }
        self.login = Some(receiver);
        self.show_page();
        display(self.status, "正在登录…");
        self.log("登录", "正在认证");
        Ok(())
    }

    fn send_command(&mut self) {
        use windows_sys::Win32::UI::Controls::{EM_EMPTYUNDOBUFFER, EM_SETPASSWORDCHAR};
        let value = input(self.command);
        display(self.command, "");
        unsafe {
            SendMessageW(self.command, EM_EMPTYUNDOBUFFER, 0, 0);
        }
        let Ok(value) = value else {
            display(self.reply, "请输入 1 到 256 个字符");
            return;
        };
        let step = std::mem::replace(&mut self.step, CommandStep::Command);
        let message = match step {
            CommandStep::Command => match value.trim() {
                "ops" => {
                    if let Some(server) = &self.operations {
                        display(self.address, &server.url());
                        "已就绪，复制下方地址到浏览器".into()
                    } else {
                        self.step = CommandStep::Username;
                        "请输入运维用户名".into()
                    }
                }
                "ops stop" => {
                    display(self.address, "");
                    if let Some(mut server) = self.operations.take()
                        && let Err(error) = server.close()
                    {
                        display(self.reply, &format!("关闭失败  {error}"));
                        return;
                    }
                    "运维接口已关闭".into()
                }
                _ => "未知命令".into(),
            },
            CommandStep::Username => {
                self.step = CommandStep::Password(value);
                unsafe {
                    SendMessageW(self.command, EM_SETPASSWORDCHAR, 0x25cf, 0);
                }
                "请输入密码".into()
            }
            CommandStep::Password(user) => {
                // 密码已从编辑框清空，此时才恢复明文输入。
                unsafe {
                    SendMessageW(self.command, EM_SETPASSWORDCHAR, 0, 0);
                }
                match crate::ops::Server::login(&user, &value, self.started) {
                    Ok(server) => {
                        display(self.address, &server.url());
                        self.operations = Some(server);
                        "已就绪，复制下方地址到浏览器".into()
                    }
                    Err(error) => format!("{error}，请重新输入 ops"),
                }
            }
        };
        display(self.reply, &message);
    }

    fn action(&mut self, owner: HWND, id: usize) -> Result<(), String> {
        match id {
            115 => self.send_command(),
            114 if self.session.is_none()
                && self.token.is_some()
                && self.selected_game().is_some() =>
            {
                self.clear_catalog();
                self.refresh_after =
                    Some(std::time::Instant::now() + std::time::Duration::from_millis(350));
                display(self.status, "正在加载区服…");
            }
            101 if self.session.is_none()
                && self.login.is_none()
                && self.catalog.is_none()
                && self.token.is_none()
                && self.can_retry() =>
            {
                self.submit_login()?;
            }
            102 | 103 if self.session.is_some() && !stopping() => {
                STOP.store(true, Ordering::Release);
                crate::native_udp::wake_control();
                display(self.accelerate, "正在停止…");
                display(self.status, "正在停止加速…");
                self.log("加速", "正在停止");
            }
            102 if self.session.is_none()
                && self.catalog.is_none()
                && self.refresh_after.is_none()
                && self.login.is_none()
                && self.can_retry() =>
            {
                if crate::native_udp::cleanup_requires_restart() {
                    return Err("驱动清理未确认，当前进程无法重新开启会话".into());
                }
                let token = self.token.as_ref().ok_or("请先登录")?.clone();
                let scope = self.selected_scope()?;
                if self.catalog_game.as_deref() != Some(scope.game.as_str()) {
                    return Err("请刷新所选游戏的区服".into());
                }
                let config = self.config.clone();
                STOP.store(false, Ordering::Release);
                PHASE.store(0, Ordering::Release);
                self.phase = 0;
                let (sender, receiver) = sync_channel(1);
                let task = GuiTask::Session {
                    config,
                    token,
                    scope,
                    sender,
                };
                self.task = Some(launch_task(task, "sdk-session")?);
                self.set_selection_enabled(false);
                self.session = Some(receiver);
                display(self.accelerate, "取消加速");
                display(self.status, "正在获取规则、分配节点并连接…");
                self.log("加速", "正在启动");
            }
            106 if self.task.is_none() => {
                self.switch_account()?;
            }
            107 => {
                self.tools_visible = !self.tools_visible;
                self.show_page();
            }
            108 if self.token.is_some() && self.session.is_none() && self.can_retry() => {
                self.clear_catalog();
                self.refresh_after = Some(std::time::Instant::now());
            }
            104 => self.launch_game(owner)?,
            105 if self.session.is_none() => {
                self.pick(owner)?;
                display(self.status, "已保存游戏路径");
            }
            _ => {}
        }
        self.update_buttons();
        Ok(())
    }

    fn launch_game(&mut self, owner: HWND) -> Result<(), String> {
        if self.session.is_some() && stopping() {
            return Err("请等待当前会话清理完成".into());
        }
        if self.session.is_some() && PHASE.load(Ordering::Acquire) != Phase::CaptureReady as u8 {
            return Err("请等待捕获就绪和 DNS 缓存刷新".into());
        }
        let path = self.selected_path(owner)?;
        if let Some((steam, installed)) = &self.steam
            && self.selected_scope()?.game == self.preset.game
            && same_path(&path, installed)
        {
            Command::new(steam)
                .args(["-applaunch", self.preset.steam_app])
                .spawn()
                .map_err(|_| "Steam 启动请求失败")?;
            display(self.status, "已请求 Steam 启动游戏");
            println!(r#"{{"component":"sdk-client","event":"steam_launch_requested"}}"#);
        } else {
            Command::new(&path)
                .current_dir(path.parent().ok_or("游戏目录无效")?)
                .spawn()
                .map_err(|_| "启动游戏失败")?;
            display(self.status, "已启动所选游戏程序");
        }
        Ok(())
    }

    fn game_path_file(&self, game: &str) -> PathBuf {
        use sha2::{Digest, Sha256};
        self.path_file.with_file_name(format!(
            "game-{:x}-path.txt",
            Sha256::digest(game.as_bytes())
        ))
    }

    fn pick(&self, owner: HWND) -> Result<PathBuf, String> {
        let path = choose_path(owner).ok_or("请选择有效的游戏可执行文件")?;
        let path_text = path.to_str().ok_or("游戏路径编码无效")?;
        std::fs::write(self.game_path_file(&self.selected_scope()?.game), path_text)
            .map_err(|_| "无法保存游戏路径")?;
        Ok(path)
    }

    fn selected_path(&mut self, owner: HWND) -> Result<PathBuf, String> {
        let scope = self.selected_scope()?;
        let saved = self.game_path_file(&scope.game);
        if saved.exists() {
            let raw = crate::read_bounded_rules(&saved, 8192)?;
            let path = PathBuf::from(raw);
            if path.is_file()
                && path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
            {
                return path.canonicalize().map_err(|error| error.to_string());
            }
        }
        if scope.game == self.preset.game
            && let Some((_, path)) = &self.steam
            && path.is_file()
        {
            return Ok(path.clone());
        }
        self.pick(owner)
    }

    fn update_login(&mut self) {
        if let Some(login) = &self.login {
            match login.try_recv() {
                Ok(Ok((account, user))) => {
                    self.login = None;
                    self.join_task();
                    if !self.closing {
                        gui_finish(GuiStage::Result, "none", None);
                        self.accept_account(account, Some(user));
                    }
                }
                Ok(Err(error)) => {
                    display(self.status, &friendly_error(&error));
                    self.log("登录", &friendly_error(&error));
                    self.defer_retry(&error);
                    self.login = None;
                    self.join_task();
                    gui_finish(GuiStage::Result, "login_failed", None);
                }
                Err(TryRecvError::Disconnected) => {
                    display(self.status, "登录任务中断");
                    self.login = None;
                    self.join_task();
                    gui_finish(GuiStage::LoginTask, "worker_disconnected", None);
                    gui_finish(GuiStage::Result, "worker_disconnected", None);
                }
                Err(TryRecvError::Empty) => {}
            }
        }
    }

    fn complete_games(&mut self, result: Result<Vec<control_plane::Game>, String>) {
        let restored = self.restoring.take();
        match result {
            Ok(games) => {
                if let Some(account) = restored {
                    gui_finish(GuiStage::Result, "none", None);
                    self.accept_account(account, None);
                }
                self.apply_games(games);
            }
            Err(error) => {
                if restored.is_some() {
                    gui_finish(GuiStage::Result, "restore_failed", None);
                    if control_status(&error) != Some(401) {
                        self.catalog_error(&error);
                        self.log("登录", "保留本地登录，可点击登录重试验证");
                        return;
                    }
                }
                self.catalog_error(&error);
            }
        }
    }

    fn update_catalog(&mut self) {
        if let Some(catalog) = &self.catalog {
            match catalog.try_recv() {
                Ok((result, persisted)) => {
                    self.catalog = None;
                    self.join_task();
                    if !self.closing {
                        if !persisted {
                            self.log("登录", "本地保存失败");
                        }
                        match result {
                            CatalogResult::Games(result) => self.complete_games(result),
                            CatalogResult::Areas(result) if self.refresh_after.is_none() => {
                                if result.is_ok() {
                                    self.log("区服目录", "已加载");
                                }
                                self.apply_catalog(result);
                            }
                            CatalogResult::Areas(Err(error))
                                if control_status(&error) == Some(401) =>
                            {
                                self.catalog_error(&error);
                            }
                            CatalogResult::Areas(_) => {}
                        }
                    }
                }
                Err(TryRecvError::Disconnected) => {
                    self.catalog = None;
                    self.join_task();
                    if self.restoring.take().is_some() {
                        gui_finish(GuiStage::Result, "restore_failed", None);
                    }
                    self.catalog_error("catalog_worker_disconnected");
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if !self.closing
            && self.task.is_none()
            && self.token.is_some()
            && self.can_retry()
            && self
                .refresh_after
                .is_some_and(|deadline| std::time::Instant::now() >= deadline)
        {
            self.refresh_after = None;
            if let Err(error) = self.request_catalog(self.selected_game().map(str::to_owned), None)
            {
                self.catalog_error(&error);
            }
        }
    }

    fn update(&mut self, owner: HWND) {
        self.update_login();
        self.update_catalog();
        if let Some(session) = &self.session {
            match session.try_recv() {
                Ok(result) => {
                    match result {
                        Ok(()) => {
                            display(self.status, "已停止加速");
                            self.log("加速", "已停止");
                        }
                        Err(reason) => {
                            if control_status(&reason) == Some(401) {
                                self.reject_login(&reason);
                            }
                            self.defer_retry(&reason);
                            let message = friendly_error(&reason);
                            display(self.status, &format!("加速失败：{message}"));
                            // 只记录归类后的提示，避免把原始路径或服务端响应写入窗口日志。
                            self.log("加速", &format!("启动或清理失败：{message}"));
                        }
                    }
                    self.session = None;
                    self.join_task();
                    display(self.accelerate, "开始加速");
                    self.set_selection_enabled(true);
                }
                Err(TryRecvError::Disconnected) => {
                    display(self.status, "加速任务中断");
                    self.session = None;
                    self.join_task();
                    display(self.accelerate, "开始加速");
                    self.set_selection_enabled(true);
                }
                Err(TryRecvError::Empty) => {
                    let phase = current_phase();
                    if !stopping() && phase != self.phase {
                        self.phase = phase;
                        if phase == Phase::CaptureReady as u8 {
                            display(self.status, "加速中");
                            self.log("加速", "捕获已就绪");
                            display(self.accelerate, "停止加速");
                        } else {
                            display(self.status, "节点已连接，正在启用加速…");
                        }
                    }
                }
            }
        }
        // 等目录写缓存、加速清理及 join 完成后再清除登录，防止迟到写入恢复旧凭据。
        if self.task.is_none()
            && let Some(heartbeat) = self.heartbeat.as_mut()
            && let Some(error) = heartbeat.take_rejection()
        {
            self.reject_login(&error);
            self.log("心跳", &friendly_error(&error));
        }
        self.update_buttons();
        if self.closing
            && self.session.is_none()
            && self.login.is_none()
            && self.catalog.is_none()
            && unsafe { DestroyWindow(owner) } == 0
        {
            gui_finish(GuiStage::Close, "destroy_failed", None);
        }
    }
}

unsafe extern "system" fn window_proc(
    owner: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if message == WM_DESTROY {
        unsafe { PostQuitMessage(0) };
        return 0;
    }
    if matches!(message, WM_COMMAND | WM_TIMER | WM_CLOSE) {
        WINDOW.with(|cell| {
            let Ok(mut state) = cell.try_borrow_mut() else {
                return;
            };
            let Some(window) = state.as_mut() else {
                return;
            };
            match message {
                WM_COMMAND if !window.closing => {
                    if (wparam & 0xffff) == 114 && wparam >> 16 != 1 {
                        return;
                    }
                    if let Err(error) = window.action(owner, wparam & 0xffff) {
                        display(window.status, &error);
                        if matches!(wparam & 0xffff, 101 | 102 | 103 | 108) {
                            window.log("界面", "操作失败，请查看状态");
                        }
                    }
                }
                WM_TIMER => window.update(owner),
                WM_CLOSE => {
                    if !window.closing {
                        gui_begin(GuiStage::Close);
                        // 先撤销恢复资格，目录工作线程仍由窗口等待回收。
                        if window.restoring.take().is_some() {
                            gui_finish(GuiStage::Result, "restore_cancelled", None);
                        }
                    }
                    // 先唤醒数据面，避免其清理排在运维连接和心跳的 join 之后。
                    window.closing = true;
                    STOP.store(true, Ordering::Release);
                    crate::native_udp::wake_control();
                    display(window.status, "正在退出");
                    window.operations = None;
                    window.heartbeat = None;
                    window.update(owner);
                }
                _ => {}
            }
        });
        return 0;
    }
    unsafe { DefWindowProcW(owner, message, wparam, lparam) }
}

fn control(
    owner: HWND,
    class: &str,
    label: &str,
    style: u32,
    rect: (i32, i32, i32, i32),
    id: usize,
) -> HWND {
    let (x, y, w, h) = rect;
    unsafe {
        CreateWindowExW(
            0,
            wide(class).as_ptr(),
            wide(label).as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            x,
            y,
            w,
            h,
            owner,
            id as HMENU,
            GetModuleHandleW(std::ptr::null()),
            std::ptr::null(),
        )
    }
}

fn acquire_login_owner(config: &Config) -> Result<Option<crate::login_cache::CacheOwner>, String> {
    let cache = LoginCache::new(&config.control_plane)?;
    match cache.acquire_owner() {
        Ok(owner) => Ok(Some(owner)),
        Err(error) => {
            eprintln!("login_cache_owner={error}");
            unsafe {
                MessageBoxW(
                    null_mut(),
                    wide("已有客户端正在使用此控制面，请关闭后重试。").as_ptr(),
                    wide("游戏加速").as_ptr(),
                    0,
                );
            }
            Err("login_cache_owner".into())
        }
    }
}

fn read_gui_config(path: &Path) -> Result<Config, &'static str> {
    let config_path = path.with_file_name("sdk-client.json");
    let source = crate::read_bounded_rules(&config_path, 16_384);
    match source {
        Ok(value) => desktop_config(&value, path),
        Err(_) => Err("control_plane_config"),
    }
}

fn show_config_error() {
    unsafe {
        MessageBoxW(
            null_mut(),
            wide("请在程序目录提供隔离配置 sdk-client.json。").as_ptr(),
            wide("游戏加速").as_ptr(),
            0,
        )
    };
}

pub(super) fn run(started: std::time::Instant, status_requested: bool) -> ExitCode {
    let Ok(path) = std::env::current_exe() else {
        return ExitCode::FAILURE;
    };
    let Ok(config) = read_gui_config(&path) else {
        show_config_error();
        return ExitCode::FAILURE;
    };
    let _cache_owner = match acquire_login_owner(&config) {
        Ok(owner) => owner,
        Err(error) if error == "login_cache_owner" => return ExitCode::FAILURE,
        Err(error) => {
            eprintln!("{error}");
            None
        }
    };
    let status_server = if config.trace || status_requested {
        match crate::status::Server::start(started) {
            Ok(server) => Some(server),
            Err(error) if status_requested => {
                eprintln!("sdk_status_start_failed={error}");
                return ExitCode::FAILURE;
            }
            Err(error) => {
                eprintln!("sdk_gui_trace_status_unavailable={error}");
                None
            }
        }
    } else {
        None
    };
    let _trace = (config.trace && status_server.is_some()).then(crate::trace::Session::start);
    let _status = status_server;
    crate::trace::event("gui", "started");
    let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
    let class = wide("SimpleVpnAccelerator");
    let mut spec: WNDCLASSW = unsafe { std::mem::zeroed() };
    spec.lpfnWndProc = Some(window_proc);
    spec.hInstance = instance;
    spec.lpszClassName = class.as_ptr();
    spec.hCursor = unsafe { LoadCursorW(null_mut(), IDC_ARROW) };
    spec.hbrBackground = 6 as _;
    if unsafe { RegisterClassW(&raw const spec) } == 0 {
        return ExitCode::FAILURE;
    }
    let owner = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            wide("游戏加速").as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            440,
            524,
            null_mut(),
            null_mut(),
            instance,
            std::ptr::null(),
        )
    };
    if owner.is_null() {
        return ExitCode::FAILURE;
    }
    let operations = match crate::ops::Server::start_default(started) {
        Ok(server) => Some(server),
        Err(error) => {
            eprintln!("sdk_ops_start_failed={error}");
            None
        }
    };
    if !initialize_controls(owner, config, &path, started, operations) {
        return ExitCode::FAILURE;
    }
    if unsafe { SetTimer(owner, 1, 100, None) } == 0 {
        return ExitCode::FAILURE;
    }
    unsafe {
        ShowWindow(owner, SW_SHOW);
    }
    let mut message: MSG = unsafe { std::mem::zeroed() };
    loop {
        let read = unsafe { GetMessageW(&raw mut message, null_mut(), 0, 0) };
        if read == 0 {
            crate::status::gui_closed();
            return ExitCode::SUCCESS;
        }
        if read < 0 {
            return ExitCode::FAILURE;
        }
        unsafe {
            TranslateMessage(&raw const message);
            DispatchMessageW(&raw const message);
        }
    }
}

fn command_controls(owner: HWND) -> (HWND, HWND, HWND, HWND) {
    let command = control(
        owner,
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | 0x80,
        (24, 278, 275, 25),
        116,
    );
    let send = control(owner, "BUTTON", "发送", WS_TABSTOP, (314, 277, 76, 27), 115);
    let reply = control(
        owner,
        "EDIT",
        "请输入命令",
        WS_TABSTOP | 0x800 | 0x80,
        (24, 320, 366, 25),
        117,
    );
    let address = control(
        owner,
        "EDIT",
        "",
        WS_TABSTOP | 0x800 | 0x80,
        (24, 350, 366, 24),
        118,
    );
    (command, send, reply, address)
}

fn create_login_controls(owner: HWND) -> [HWND; 5] {
    let user_label = control(owner, "STATIC", "用户名", 0, (24, 98, 85, 23), 0);
    let user = control(
        owner,
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP,
        (115, 95, 275, 24),
        110,
    );
    let password_label = control(owner, "STATIC", "密码", 0, (24, 137, 85, 23), 0);
    let password = control(
        owner,
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | 0x20,
        (115, 134, 275, 24),
        111,
    );
    let login_button = control(owner, "BUTTON", "登录", WS_TABSTOP, (24, 178, 366, 38), 101);
    [user_label, password_label, user, password, login_button]
}

fn create_selection_controls(owner: HWND) -> [HWND; 6] {
    let game_label = control(owner, "STATIC", "游戏", 0, (24, 98, 48, 24), 0);
    let game = control(
        owner,
        "COMBOBOX",
        "",
        3 | WS_TABSTOP | WS_VSCROLL,
        (115, 94, 275, 120),
        114,
    );
    let area_label = control(owner, "STATIC", "区服", 0, (24, 137, 90, 24), 0);
    let line = control(
        owner,
        "COMBOBOX",
        "",
        3 | WS_TABSTOP | WS_VSCROLL,
        (115, 133, 275, 150),
        112,
    );
    let accelerate = control(
        owner,
        "BUTTON",
        "开始加速",
        WS_TABSTOP,
        (24, 178, 366, 38),
        102,
    );
    let refresh = control(
        owner,
        "BUTTON",
        "重试目录",
        WS_TABSTOP,
        (115, 57, 90, 28),
        108,
    );
    [game_label, area_label, game, line, accelerate, refresh]
}

fn create_feedback_controls(owner: HWND) -> (HWND, HWND) {
    let account_status = control(owner, "STATIC", "", 0, (112, 26, 184, 24), 119);
    let log = control(
        owner,
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | WS_VSCROLL | 0x0804,
        (24, 398, 366, 70),
        120,
    );
    (account_status, log)
}

fn initialize_controls(
    owner: HWND,
    config: Config,
    path: &Path,
    started: std::time::Instant,
    operations: Option<crate::ops::Server>,
) -> bool {
    let Ok(preset) = bundled_game() else {
        return false;
    };
    let login_controls = create_login_controls(owner);
    let selection_controls = create_selection_controls(owner);
    let [_, _, user, password, _] = login_controls;
    let [_, _, game, line, accelerate, _] = selection_controls;
    let logout = control(
        owner,
        "BUTTON",
        "切换账号",
        WS_TABSTOP,
        (302, 22, 88, 28),
        106,
    );
    let tools = control(owner, "BUTTON", "工具", WS_TABSTOP, (24, 22, 70, 28), 107);
    let launch = control(
        owner,
        "BUTTON",
        "启动游戏",
        WS_TABSTOP,
        (210, 57, 90, 28),
        104,
    );
    let pick = control(
        owner,
        "BUTTON",
        "选择路径",
        WS_TABSTOP,
        (302, 57, 88, 28),
        105,
    );
    let status = control(owner, "STATIC", "请登录", 0, (24, 233, 366, 42), 113);
    let (account_status, log) = create_feedback_controls(owner);
    let (command, send, reply, address) = command_controls(owner);
    let tools_controls = [launch, pick, command, send, reply, address];
    for handle in login_controls
        .into_iter()
        .chain(selection_controls)
        .chain(tools_controls)
        .chain([logout, tools, status, account_status, log])
    {
        if handle.is_null() {
            return false;
        }
    }
    let steam = steam_installation(&preset);
    WINDOW.with(|cell| {
        let mut window = Window {
            login_controls,
            selection_controls,
            tools_controls,
            accelerate,
            logout,
            tools,
            tools_visible: false,
            catalog: None,
            games: Vec::new(),
            retry_at: None,
            restoring: None,
            account_status,
            log,
            log_lines: std::collections::VecDeque::with_capacity(32),
            refresh_after: None,
            task: None,
            command,
            reply,
            address,
            step: CommandStep::Command,
            operations,
            started,
            config: Arc::new(config),
            user,
            password,
            area_list: line,
            status,
            rule_owner: String::new(),
            token: None,
            heartbeat: None,
            areas: Vec::new(),
            login: None,
            session: None,
            game,
            catalog_game: None,
            preset,
            steam,
            path_file: path.to_owned(),
            closing: false,
            phase: 0,
        };
        window.show_page();
        if let Err(error) = window.restore_login() {
            eprintln!("{error}");
            display(window.status, "登录状态恢复失败，请重新登录");
        }
        *cell.borrow_mut() = Some(window);
    });
    true
}
