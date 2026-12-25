//! 普通入口在启用捕获前完成控制面签发及节点准入。
use reqwest::blocking::ClientBuilder;
use reqwest::{Url, blocking::Client};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::net::SocketAddrV4;
use std::os::windows::io::AsHandle;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use x509_parser::prelude::FromDer;
use zeroize::Zeroizing;
pub(crate) mod diagnostics;
use diagnostics::Attempt;
mod heartbeat;
pub(super) use heartbeat::Heartbeat;
use heartbeat::device;

pub(super) fn set_active_session(session_id: Option<String>) {
    heartbeat::set_active_session(session_id);
}

const MAX_BODY: usize = 16 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u32,
    control_plane: String,
    dns_upstream: Option<SocketAddrV4>,
    game: String,
    area: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StandbyConfig {
    version: u32,
    control_plane: String,
    heartbeat_control_plane: Option<String>,
}

#[derive(Serialize)]
struct LoginRequest<'a> {
    username: &'a str,
    password: &'a str,
    platform: &'static str,
    device_id: &'a str,
}

#[derive(Deserialize)]
struct LoginResponse<'a> {
    access_token: &'a str,
    expires_at: u64,
}

pub(super) struct Account {
    pub rule_owner: String,
    pub(super) token: Zeroizing<String>,
    pub(super) expires_at: u64,
}

#[derive(Serialize)]
struct Target<'a> {
    game: &'a str,
    area: &'a str,
}

fn secure_url(input: &str) -> Result<Url, &'static str> {
    let url = Url::parse(input).map_err(|_| "control_plane_url")?;
    if input.len() > 2048
        || !input.starts_with("https://")
        || input.bytes().any(|byte| !byte.is_ascii_graphic())
        || input.contains(['\\', '?', '#', '@'])
        || url.scheme() != "https"
        || url.host_str().is_none()
        || url.port() == Some(0)
    {
        return Err("control_plane_url");
    }
    Ok(url)
}

pub(super) fn identifier(input: &str) -> bool {
    (1..=128).contains(&input.len())
        && input
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.:-".contains(&byte))
}

fn read_pipe_field(
    stdin: &mut std::fs::File,
    deadline: Instant,
    limit: u16,
) -> Result<Zeroizing<Vec<u8>>, String> {
    crate::wait_startup_pipe(stdin, 2, deadline)?;
    let mut header = [0; 2];
    stdin
        .read_exact(&mut header)
        .map_err(|_| "managed_startup_pipe")?;
    let size = u16::from_be_bytes(header);
    if !(1..=limit).contains(&size) {
        return Err("managed_startup_length".into());
    }
    crate::wait_startup_pipe(stdin, u32::from(size), deadline)?;
    let mut credential = Zeroizing::new(vec![0; usize::from(size)]);
    stdin
        .read_exact(&mut credential)
        .map_err(|_| "managed_startup_pipe")?;
    Ok(credential)
}

pub(super) fn control_origin(input: &str) -> Result<Url, &'static str> {
    let url = secure_url(input)?;
    if url.path() != "/" {
        return Err("control_plane_url");
    }
    Ok(url)
}

pub(super) fn startup_pipe() -> Result<std::fs::File, &'static str> {
    // 直接读取句柄，避免标准输入预读干扰后续 PeekNamedPipe。
    let pipe = std::io::stdin()
        .as_handle()
        .try_clone_to_owned()
        .map_err(|_| "managed_startup_pipe")?;
    Ok(std::fs::File::from(pipe))
}

pub(super) fn login(
    client: &Client,
    origin: &Url,
    pipe: &mut std::fs::File,
    deadline: Instant,
) -> Result<Account, String> {
    crate::trace::event("http_login", "started");
    let username = read_pipe_field(pipe, deadline, 4096)?;
    let password = read_pipe_field(pipe, deadline, 4096)?;
    let device_id = device::read_default().map_err(str::to_owned)?;
    login_with(client, origin, &username, &password, &device_id, false)
}

fn login_with(
    client: &Client,
    origin: &Url,
    username: &[u8],
    password: &[u8],
    device_id: &str,
    gui: bool,
) -> Result<Account, String> {
    let body = serde_json::to_vec(&LoginRequest {
        username: std::str::from_utf8(username).map_err(|_| "login_input_format")?,
        password: std::str::from_utf8(password).map_err(|_| "login_input_format")?,
        platform: "windows",
        device_id,
    })
    .map_err(|_| "login_request")?;
    let request_id = new_request_id()?;
    crate::trace::operation_http_request(&request_id);
    let mut attempt = Attempt::new("login", "", "", &request_id);
    let request = client
        .post(origin.join("/v1/login").map_err(|_| "control_plane_url")?)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body);
    let response = attempt.send(request, gui, "login_transport")?;
    crate::trace::event("http_login", "response");
    attempt.finish(parse_login(response, username))
}

fn parse_login(response: reqwest::blocking::Response, username: &[u8]) -> Result<Account, String> {
    let body = response_body(response)?;
    let response: LoginResponse<'_> =
        serde_json::from_slice(&body).map_err(|_| "login_response")?;
    if !(1..=4096).contains(&response.access_token.len())
        || !response
            .access_token
            .bytes()
            .all(|byte| byte.is_ascii_graphic())
    {
        return Err("login_response_invalid_or_expired".into());
    }
    // expires_at 是首次签发时的时间戳，后续有效性由控制面确认。
    Ok(Account {
        rule_owner: crate::rule_store::owner(username),
        token: Zeroizing::new(response.access_token.to_owned()),
        expires_at: response.expires_at,
    })
}

#[derive(Deserialize)]
pub(super) struct Area {
    pub area: String,
    pub label: String,
}

#[derive(Deserialize)]
struct Areas {
    areas: Vec<Area>,
}

pub(super) fn gui_login(url: &str, username: &[u8], password: &[u8]) -> Result<Account, String> {
    use crate::status::GuiStage;
    crate::status::gui_begin(GuiStage::TlsConfig);
    let origin = control_origin(url).map_err(str::to_owned);
    let origin = observe_gui_result(GuiStage::TlsConfig, origin)?;
    let client = fixed_control_client().map_err(str::to_owned);
    let client = observe_gui_result(GuiStage::TlsConfig, client)?;
    crate::status::gui_begin(GuiStage::HttpLogin);
    let account = device::read_default()
        .map_err(str::to_owned)
        .and_then(|device_id| login_with(&client, &origin, username, password, &device_id, true));
    observe_gui_result(GuiStage::HttpLogin, account)
}

#[derive(Deserialize)]
pub(super) struct Game {
    pub game: String,
    pub label: String,
}

#[derive(Deserialize)]
struct GamesPage {
    games: Vec<Game>,
    next_after: Option<String>,
}

pub(super) fn gui_fetch_games(url: &str, token: &str) -> Result<Vec<Game>, String> {
    let origin = control_origin(url)?;
    let client = fixed_control_client()?;
    crate::status::gui_begin(crate::status::GuiStage::Lines);
    observe_gui_result(
        crate::status::GuiStage::Lines,
        fetch_games(&client, &origin, token),
    )
}

fn fetch_games(client: &Client, origin: &Url, token: &str) -> Result<Vec<Game>, String> {
    const MAX_PAGES: usize = 32;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut result: Vec<Game> = Vec::new();
    let mut after: Option<String> = None;

    for _ in 0..MAX_PAGES {
        let mut endpoint = origin.join("/v1/games").map_err(|_| "control_plane_url")?;
        if let Some(cursor) = &after {
            endpoint.query_pairs_mut().append_pair("after", cursor);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("gui_timeout".into());
        }
        let mut attempt = Attempt::query("games", &endpoint, &new_request_id()?);
        let request = client.get(endpoint).bearer_auth(token).timeout(remaining);
        let reply = attempt.send(request, true, "lines_transport")?;
        let page = attempt.finish(parse_game_page(reply, after.as_deref()))?;
        result.extend(page.games);
        after = page.next_after;
        if after.is_none() {
            return Ok(result);
        }
    }
    Err("games_capacity".into())
}

fn parse_game_page(
    reply: reqwest::blocking::Response,
    after: Option<&str>,
) -> Result<GamesPage, String> {
    const PAGE_SIZE: usize = 32;
    let content_type = reply
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next());
    if !content_type.is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json")) {
        return Err("lines_response_invalid".into());
    }
    let body = response_body(reply)?;
    let value: serde_json::Value = serde_json::from_slice(&body).map_err(|_| "lines_response")?;
    if value.get("next_after").is_none() {
        return Err("lines_response_invalid".into());
    }
    let page: GamesPage = serde_json::from_value(value).map_err(|_| "lines_response")?;
    if page.games.len() > PAGE_SIZE || (page.games.is_empty() && after.is_some()) {
        return Err("lines_response_invalid".into());
    }
    if let Some(cursor) = &page.next_after
        && (page.games.len() != PAGE_SIZE || page.games.last().map(|g| &g.game) != Some(cursor))
    {
        return Err("lines_response_invalid".into());
    }
    // SQLite BINARY 对原始标识逐字节比较，跨页使用上一页末项。
    let mut previous = after.map(str::as_bytes);
    for game in &page.games {
        if !identifier(&game.game)
            || game.label.is_empty()
            || game.label.len() > 256
            || game.label.chars().any(char::is_control)
            || previous.is_some_and(|id| id >= game.game.as_bytes())
        {
            return Err("lines_response_invalid".into());
        }
        previous = Some(game.game.as_bytes());
    }
    Ok(page)
}

fn gui_transport(error: &reqwest::Error) -> String {
    if error.is_timeout() {
        return "gui_timeout".into();
    }
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        if cause.downcast_ref::<rustls::Error>().is_some() {
            return "gui_tls".into();
        }
        // TLS 错误可能保存在 io::Error 内，其 source 会跳过这一层。
        source = cause
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            .map(|inner| inner as &dyn std::error::Error)
            .or_else(|| cause.source());
    }
    "gui_transport".into()
}

fn gui_http_error(attempt: &mut Attempt, response: reqwest::blocking::Response) -> String {
    let status = response.status().as_u16();
    let seconds = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
                return value
                    .parse::<u64>()
                    .ok()
                    .map(|seconds| seconds.min(u64::from(u32::MAX)));
            }
            let date = httpdate::parse_http_date(value).ok()?;
            let remaining = date
                .duration_since(SystemTime::now())
                .unwrap_or(Duration::ZERO);
            Some(remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0))
        });
    let header_id = match response.headers().get("X-Request-Id") {
        Some(id) => match id.to_str() {
            Ok(value) if is_uuid(value) => value.to_owned(),
            _ => "missing".to_owned(),
        },
        None => "missing".to_owned(),
    };
    // HTTP 状态优先。正文过大或格式未知时仍保留请求关联和 HTTP 诊断。
    let failure = match response_body_with_limit(response, MAX_BODY) {
        Ok(body) => match serde_json::from_slice::<HttpFailure>(&body) {
            Ok(value) => value,
            Err(_error) => {
                crate::trace::event("http_error", "invalid_body");
                HttpFailure::default()
            }
        },
        Err(reason) => {
            crate::trace::event("http_error", reason);
            HttpFailure::default()
        }
    };
    let request_id = if is_uuid(&failure.request_id) {
        &failure.request_id
    } else {
        &header_id
    };
    let code = failure.safe_code();
    attempt.http_failure(code, request_id, failure.safe_reason());
    // 旧 CLI 的目录阶段名保持 lines，网页和文件使用独立的接口名。
    let stage = match attempt.stage() {
        "games" | "areas" => "lines",
        name => name,
    };
    let mut result =
        format!("control_code={code};http_status={status};request_id={request_id};stage={stage}");
    if let Some(delay) = seconds {
        use std::fmt::Write;
        write!(result, ";retry_after={delay}").expect("format String");
    }
    result
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct HttpFailure {
    code: String,
    message: String,
    request_id: String,
}

impl HttpFailure {
    fn safe_code(&self) -> &str {
        // 仅输出稳定机器码，不将任意服务端字符串拼进 CLI 或日志。
        match self.code.as_str() {
            "bad_request"
            | "invalid_request"
            | "invalid_parameter"
            | "invalid_argument"
            | "unknown_parameter"
            | "unsupported_parameter"
            | "invalid_game"
            | "invalid_area"
            | "login_rejected"
            | "session_invalid"
            | "unauthenticated"
            | "unauthorized"
            | "forbidden"
            | "permission_denied"
            | "membership_expired"
            | "not_found"
            | "game_not_found"
            | "rules_not_found"
            | "rate_limited"
            | "too_many_requests"
            | "unavailable"
            | "service_unavailable"
            | "no_available_node"
            | "internal_error"
            | "internal" => &self.code,
            _ => "http_failure",
        }
    }

    fn safe_reason(&self) -> Option<&'static str> {
        // 任意 message 可能包含凭据，只映射已知的无敏感信息模板。
        match self.message.as_str() {
            "unsupported parameter: area"
            | "unknown parameter: area"
            | "unknown query parameter: area"
            | "不支持的请求参数 area" => Some("不支持的请求参数 area"),
            "missing parameter: game" | "missing query parameter: game" | "缺少请求参数 game" => {
                Some("缺少请求参数 game")
            }
            "invalid game" | "无效的游戏标识" => Some("无效的游戏标识"),
            "invalid area" | "无效的区服标识" => Some("无效的区服标识"),
            _ => None,
        }
    }
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.as_bytes().iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

pub(super) fn gui_refresh_areas(url: &str, token: &str, game: &str) -> Result<Vec<Area>, String> {
    let origin = control_origin(url)?;
    let client = fixed_control_client()?;
    crate::status::gui_begin(crate::status::GuiStage::Lines);
    let result = fetch_areas_with(&client, &origin, token, game, true);
    observe_gui_result(crate::status::GuiStage::Lines, result)
}

fn observe_gui_result<T>(
    stage: crate::status::GuiStage,
    result: Result<T, String>,
) -> Result<T, String> {
    use crate::status::{GuiStage, gui_finish};
    let (reason, http_status) = match &result {
        Ok(_) if matches!(stage, GuiStage::TlsConfig) => ("none", None),
        Ok(_) => ("none", Some(200)),
        Err(error) => match error.as_str() {
            "login_transport" | "lines_transport" | "gui_transport" => ("transport", None),
            "gui_timeout" => ("timeout", None),
            "gui_tls" => ("tls", None),
            "login_response"
            | "login_response_invalid_or_expired"
            | "lines_response"
            | "lines_response_invalid"
            | "control_plane_response_read"
            | "control_plane_response_size" => ("response_invalid", Some(200)),
            _ if matches!(stage, GuiStage::TlsConfig) => ("configuration", None),
            _ => {
                let status = error
                    .split_once("http_status=")
                    .and_then(|(_, value)| value.split(';').next())
                    .and_then(|value| value.parse::<u16>().ok());
                (
                    if status.is_some() {
                        "http_status"
                    } else {
                        "request_failed"
                    },
                    status,
                )
            }
        },
    };
    gui_finish(stage, reason, http_status);
    result
}

pub(super) fn fetch_areas(
    client: &Client,
    origin: &Url,
    token: &str,
    game: &str,
) -> Result<Vec<Area>, String> {
    fetch_areas_with(client, origin, token, game, false)
}
fn fetch_areas_with(
    client: &Client,
    origin: &Url,
    token: &str,
    game: &str,
    gui: bool,
) -> Result<Vec<Area>, String> {
    let mut endpoint = origin.join("/v1/areas").map_err(|_| "control_plane_url")?;
    endpoint.query_pairs_mut().append_pair("game", game);
    let mut attempt = Attempt::query("areas", &endpoint, &new_request_id()?);
    let reply = attempt.send(
        client.get(endpoint).bearer_auth(token),
        gui,
        "lines_transport",
    )?;
    attempt.finish(parse_areas(reply))
}

fn parse_areas(reply: reqwest::blocking::Response) -> Result<Vec<Area>, String> {
    let areas: Areas =
        serde_json::from_slice(&response_body(reply)?).map_err(|_| "lines_response")?;
    let mut ids = std::collections::HashSet::new();
    if areas.areas.len() > 128
        || areas.areas.iter().any(|item| {
            !identifier(&item.area)
                || !ids.insert(item.area.to_ascii_lowercase())
                || item.label.is_empty()
                || item.label.len() > 256
                || item.label.chars().any(char::is_control)
        })
    {
        return Err("lines_response_invalid".into());
    }
    Ok(areas.areas)
}

// 规则合同验证入口复用登录管道，输出仅包含规则数量。
pub(super) fn check_game_rules(path: &Path) -> Result<(), String> {
    let source = crate::read_bounded_rules(path, 64 * 1024)?;
    let config: StandbyConfig =
        serde_json::from_str(&source).map_err(|_| "control_plane_config")?;
    if config.version != 1 {
        return Err("control_plane_config".into());
    }
    let origin = control_origin(&config.control_plane)?;
    let client = fixed_control_client()?;
    let mut pipe = startup_pipe()?;
    let bearer = login(
        &client,
        &origin,
        &mut pipe,
        Instant::now() + Duration::from_secs(5),
    )?;
    let default = crate::gui::bundled_game()?;
    let snapshot = fetch_game_rules(&client, &origin, &bearer.token, default.game, false)?;
    let count = snapshot["rules"]
        .as_array()
        .ok_or("game_rules_schema")?
        .len();
    println!(
        "sdk_game_rules_validated=1 count={count} rule_version={}",
        snapshot["rule_version"]
    );
    Ok(())
}

fn fetch_game_rules(
    client: &Client,
    origin: &Url,
    bearer: &str,
    game: &str,
    desktop_feedback: bool,
) -> Result<serde_json::Value, String> {
    let mut endpoint = origin
        .join("/v1/game-rules")
        .map_err(|_| "control_plane_url")?;
    // 同一游戏的所有区服共享规则，区服只在后续签票时提交。
    endpoint.query_pairs_mut().append_pair("game", game);
    let mut attempt = Attempt::query("game_rules", &endpoint, &new_request_id()?);
    let reply = attempt.send(
        client.get(endpoint).bearer_auth(bearer),
        desktop_feedback,
        "game_rules_transport",
    )?;
    attempt.finish(parse_rules(reply, game))
}

fn parse_rules(
    reply: reqwest::blocking::Response,
    game: &str,
) -> Result<serde_json::Value, String> {
    let body = response_body_with_limit(
        reply,
        simple_vpn_foundation::udp_policy::MAX_GAME_RULES_BODY,
    )?;
    simple_vpn_foundation::udp_policy::parse_game_rules(&body, game).map_err(str::to_owned)
}

pub(super) fn standby(path: &Path) -> Result<(), String> {
    let source = crate::read_bounded_rules(path, 64 * 1024)?;
    let config: StandbyConfig =
        serde_json::from_str(&source).map_err(|_| "control_plane_config")?;
    if config.version != 1 {
        return Err("control_plane_config".into());
    }
    let url = control_origin(&config.control_plane)?;
    let client = fixed_control_client()?;
    let mut pipe = startup_pipe()?;
    let bearer = crate::status::stage(&crate::status::LOGIN, || {
        login(
            &client,
            &url,
            &mut pipe,
            Instant::now() + Duration::from_secs(5),
        )
    })?;
    let _heartbeat = Heartbeat::start(
        config
            .heartbeat_control_plane
            .as_deref()
            .unwrap_or(&config.control_plane),
        &bearer,
    )?;
    println!("sdk_login_standby_ready=1");
    let mut command = [0];
    match pipe.read(&mut command) {
        Ok(0) => Ok(()),
        Ok(1) if command[0] == b'Q' => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Ok(_) => Err("login_standby_command".into()),
        Err(_) => Err("login_standby_pipe".into()),
    }
}

fn tls_builder() -> ClientBuilder {
    Client::builder()
        .https_only(true)
        .http1_only()
        .no_proxy()
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(Duration::from_secs(10))
}

fn tls_with_ca(pem: &[u8]) -> Result<ClientBuilder, &'static str> {
    if pem.len() > MAX_BODY {
        return Err("managed_ca_size");
    }
    let root = reqwest::Certificate::from_pem(pem).map_err(|_| "managed_ca_format")?;
    Ok(tls_builder()
        .tls_built_in_root_certs(false)
        .add_root_certificate(root))
}

pub(super) fn fixed_control_client() -> Result<Client, &'static str> {
    control_client(
        include_bytes!("../../../../vpn-config/ca/ca.pem"),
        include_bytes!("../../../../vpn-config/sdk/sdk-identity.pem"),
    )
}

fn control_client(ca: &[u8], identity: &[u8]) -> Result<Client, &'static str> {
    preflight_tls_inputs(ca, identity)?;
    if identity.len() > MAX_BODY {
        return Err("control_mtls_identity_size");
    }
    let identity =
        reqwest::Identity::from_pem(identity).map_err(|_| "control_mtls_identity_format")?;
    tls_with_ca(ca)?
        .identity(identity)
        .build()
        .map_err(|_| "control_plane_tls_init")
}

fn preflight_tls_inputs(ca: &[u8], identity: &[u8]) -> Result<(), &'static str> {
    if ca.is_empty() || identity.is_empty() || ca.len() > MAX_BODY || identity.len() > MAX_BODY {
        return Err("control_mtls_input_size");
    }
    let (_, ca_pem) = x509_parser::pem::parse_x509_pem(ca).map_err(|_| "control_mtls_ca_format")?;
    let (_, identity_pem) =
        x509_parser::pem::parse_x509_pem(identity).map_err(|_| "control_mtls_identity_format")?;
    let (_, ca_cert) = x509_parser::certificate::X509Certificate::from_der(&ca_pem.contents)
        .map_err(|_| "control_mtls_ca_format")?;
    let (_, identity_cert) =
        x509_parser::certificate::X509Certificate::from_der(&identity_pem.contents)
            .map_err(|_| "control_mtls_identity_format")?;
    if !ca_cert.validity().is_valid() || !identity_cert.validity().is_valid() {
        return Err("control_mtls_certificate_expired");
    }
    if identity_cert.issuer() != ca_cert.subject()
        || identity_cert
            .verify_signature(Some(ca_cert.public_key()))
            .is_err()
        || ca_cert.verify_signature(None).is_err()
    {
        return Err("control_mtls_chain_mismatch");
    }
    Ok(())
}

#[derive(serde::Deserialize)]
pub(super) struct V03Issued {
    pub node_id: String,
    pub node_endpoint: SocketAddrV4,
    pub peer_ip: std::net::Ipv4Addr,
    #[serde(deserialize_with = "deserialize_v02_token")]
    pub token: Zeroizing<String>,
    #[serde(deserialize_with = "deserialize_session_id")]
    pub session_id: u64,
}

fn deserialize_session_id<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<u64, D::Error> {
    let value = String::deserialize(deserializer)?;
    let sid = value.parse::<u64>().map_err(serde::de::Error::custom)?;
    if sid == 0 || value != sid.to_string() {
        return Err(serde::de::Error::custom("session_id_format"));
    }
    Ok(sid)
}

fn deserialize_v02_token<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(deserializer).map(Zeroizing::new)
}

pub(super) fn prepare_v02_gui(
    source: &str,
    bearer: &str,
    rule_owner: &str,
    desktop_feedback: bool,
) -> Result<
    (
        V03Issued,
        simple_vpn_foundation::udp_policy::UdpPolicy,
        crate::rule_store::Store,
    ),
    String,
> {
    let config: Config = serde_json::from_str(source).map_err(|_| "control_plane_config")?;
    if let Some(upstream) = config.dns_upstream {
        let ip = upstream.ip();
        if upstream.port() == 0 || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
            return Err("invalid_dns_upstream".into());
        }
    }
    if config.version != 1 {
        return Err("control_plane_config".into());
    }
    let url = control_origin(&config.control_plane)?;
    let client = fixed_control_client()?;
    let cache = crate::rule_store::Cache::open(url.as_str(), rule_owner, &config.game)?;
    let snapshot = fetch_game_rules(&client, &url, bearer, &config.game, desktop_feedback)?;
    let (store, policy) = cache.select(&snapshot, config.area.clone())?;
    crate::native_udp::check_cancelled()?;
    let issued = issue(&client, &config, &url, bearer, desktop_feedback)?;
    Ok((issued, policy, store))
}

fn parse_issued(body: &[u8]) -> Result<V03Issued, String> {
    let issued: V03Issued =
        serde_json::from_slice(body).map_err(|_| "control_plane_response_schema")?;
    if !identifier(&issued.node_id) {
        return Err("control_plane_response_schema".into());
    }
    // 签发响应只携带密文，SDK 校验传输格式后保留原始文本供 AUTH 使用。
    if !simple_vpn_foundation::vpn_v02::valid_ticket(issued.token.as_bytes()) {
        return Err("vpn-v02-token".into());
    }
    if issued.node_endpoint.port() == 0
        || issued.node_endpoint.ip().is_unspecified()
        || issued.node_endpoint.ip().is_multicast()
        || issued.node_endpoint.ip().is_broadcast()
        || issued.peer_ip.is_unspecified()
        || issued.peer_ip.is_multicast()
        || issued.peer_ip.is_broadcast()
    {
        return Err("vpn-v02-issue-address".into());
    }
    Ok(issued)
}

fn issue(
    client: &Client,
    config: &Config,
    url: &Url,
    credential: &str,
    desktop_feedback: bool,
) -> Result<V03Issued, String> {
    crate::trace::event("http_issue", "started");
    let body = serde_json::to_vec(&Target {
        game: &config.game,
        area: &config.area,
    })
    .map_err(|_| "control_plane_request")?;
    let idempotency_key = new_idempotency_key()?;
    let request_id = new_request_id()?;
    crate::trace::operation_http_request(&request_id);
    let mut attempt = Attempt::new("sessions", &config.game, &config.area, &request_id);
    let request = client
        .post(url.join("/v1/sessions").map_err(|_| "control_plane_url")?)
        .bearer_auth(credential)
        .header("VPN-Wire-Version", "0.3")
        .header("Idempotency-Key", idempotency_key)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body);
    let response = attempt.send(request, desktop_feedback, "control_plane_transport")?;
    crate::trace::event("http_issue", "response");
    let result = match response_body(response) {
        Ok(body) => parse_issued(&body),
        Err(reason) => Err(reason.into()),
    };
    attempt.finish(result)
}

fn response_body(
    response: reqwest::blocking::Response,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    response_body_with_limit(response, MAX_BODY)
}

fn response_body_with_limit(
    response: reqwest::blocking::Response,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let mut body = Zeroizing::new(Vec::new());
    response
        .take((limit + 1) as u64)
        .read_to_end(&mut body)
        .map_err(|_| "control_plane_response_read")?;
    if body.len() > limit {
        return Err("control_plane_response_size");
    }
    Ok(body)
}

pub(super) fn unix_time() -> Result<u64, &'static str> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "control_plane_clock")?
        .as_secs())
}

pub(super) fn new_request_id() -> Result<String, &'static str> {
    new_uuid()
}

fn new_idempotency_key() -> Result<String, &'static str> {
    new_uuid()
}

fn new_uuid() -> Result<String, &'static str> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| "control_plane_random")?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    ))
}

// HTTPS 已按签名 URL 校验身份，且禁用代理和重定向。UDP 只能使用该连接的 IPv4 地址。
#[cfg(test)]
mod tests {
    // 合成票据包含标准字母表中的特殊字符和填充，解码后长度不按 16 字节对齐。
    const TICKET: &str = "+/8=";
    const HIGH_SID: u64 = 4_294_967_297;
    #[test]
    fn login_request_contains_windows_platform_and_device_identity() {
        let body = serde_json::to_value(super::LoginRequest {
            username: "user",
            password: "password",
            platform: "windows",
            device_id: "00000000-0000-4000-8000-000000000000",
        })
        .unwrap();
        assert_eq!(body["platform"], "windows");
        assert_eq!(body["device_id"], "00000000-0000-4000-8000-000000000000");
    }

    #[test]
    fn rejects_invalid_signed_response_fields() {
        let valid = serde_json::json!({
            "node_id":"fixture", "node_endpoint":"127.0.0.1:9000",
            "peer_ip":"100.64.0.4", "token":TICKET, "session_id":HIGH_SID.to_string()
        });
        for (field, value, reason) in [
            (
                "session_id",
                serde_json::json!(HIGH_SID),
                "control_plane_response_schema",
            ),
            (
                "session_id",
                serde_json::json!("0"),
                "control_plane_response_schema",
            ),
            (
                "session_id",
                serde_json::json!("042"),
                "control_plane_response_schema",
            ),
            (
                "session_id",
                serde_json::json!("+42"),
                "control_plane_response_schema",
            ),
            (
                "session_id",
                serde_json::json!("18446744073709551616"),
                "control_plane_response_schema",
            ),
            (
                "node_id",
                serde_json::json!(""),
                "control_plane_response_schema",
            ),
            (
                "node_endpoint",
                serde_json::json!("127.0.0.1:0"),
                "vpn-v02-issue-address",
            ),
            (
                "peer_ip",
                serde_json::json!("224.0.0.1"),
                "vpn-v02-issue-address",
            ),
            ("token", serde_json::json!("a.b.c.d.1.42"), "vpn-v02-token"),
            ("token", serde_json::json!(""), "vpn-v02-token"),
            ("token", serde_json::json!("YQ==\n"), "vpn-v02-token"),
            (
                "token",
                serde_json::json!("AAAAAAAAAAAAAAAAAAAAAB=="),
                "vpn-v02-token",
            ),
            (
                "token",
                serde_json::json!("_AAAAAAAAAAAAAAAAAAAAA=="),
                "vpn-v02-token",
            ),
            (
                "token",
                serde_json::json!("AAAAAAAAAAAAAAAAAAAAAA"),
                "vpn-v02-token",
            ),
        ] {
            let mut body = valid.clone();
            body[field] = value;
            assert_eq!(
                super::parse_issued(body.to_string().as_bytes())
                    .err()
                    .as_deref(),
                Some(reason)
            );
        }
        assert!(!simple_vpn_foundation::vpn_v02::valid_ticket(&vec![
            b'A';
            65_536
        ]));
    }

    fn acknowledge_first_auth(peer: &std::net::UdpSocket) {
        use simple_vpn_foundation::vpn_v02::{AUTH, AUTH_OK, open, seal};
        let key = [7; 32];
        // 独立回环节点检查首个 AUTH 的高位 SID 和未改动的票据文本。
        let mut buffer = [0; 256];
        let (size, source) = peer.recv_from(&mut buffer).unwrap();
        let (kind, plain) = open(&key, HIGH_SID, &buffer[..size]).unwrap();
        assert_eq!(kind, AUTH);
        assert_eq!(&plain[4..12], &HIGH_SID.to_be_bytes());
        assert_eq!(&plain[24..], TICKET.as_bytes());
        let reply = seal(&key, AUTH_OK, HIGH_SID, &plain[16..24]).unwrap();
        assert_eq!(peer.send_to(&reply, source).unwrap(), reply.len());
    }

    #[test]
    fn control_mtls_rejects_invalid_identity() {
        use super::control_client;
        assert_eq!(
            control_client(b"invalid", b"invalid").err(),
            Some("control_mtls_ca_format")
        );
        assert_eq!(
            control_client(
                include_bytes!("../../../../vpn-config/ca/ca.pem"),
                b"invalid"
            )
            .err(),
            Some("control_mtls_identity_format")
        );
        assert_eq!(
            control_client(b"invalid", &vec![0; super::MAX_BODY + 1]).err(),
            Some("control_mtls_input_size")
        );
    }

    #[test]
    fn control_mtls_rejects_identity_with_unmatched_private_key() {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let identity_key = rcgen::KeyPair::generate().unwrap();
        let identity_params = rcgen::CertificateParams::default();
        let identity = identity_params.signed_by(&identity_key, &issuer).unwrap();
        let wrong_key = rcgen::KeyPair::generate().unwrap();
        let identity_pem = identity.pem() + wrong_key.serialize_pem().as_str();

        assert_eq!(
            super::control_client(ca.pem().as_bytes(), identity_pem.as_bytes()).err(),
            Some("control_plane_tls_init")
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn session_issue_sends_v03_wire_version_and_requires_v03_response() {
        use std::io::{BufRead, BufReader, Write};
        use std::sync::Arc;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let origin = format!("https://{}", listener.local_addr().unwrap());
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let client = super::tls_with_ca(cert.pem().as_bytes())
            .unwrap()
            .build()
            .unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .unwrap();
        let config = serde_json::from_value(serde_json::json!({
            "version": 1, "control_plane": origin,
            "game": "cs2", "area": "hk"
        }))
        .unwrap();
        let url = super::control_origin(&origin).unwrap();
        let tls = Arc::new(tls);

        for (http, v03_response) in [
            ("201 Created", true),
            ("201 Created", false),
            ("503 Service Unavailable", false),
        ] {
            std::thread::scope(|scope| {
                let server = scope.spawn(|| {
                    let (socket, _) = listener.accept().unwrap();
                    let timeout = Some(std::time::Duration::from_secs(5));
                    socket.set_read_timeout(timeout).unwrap();
                    socket.set_write_timeout(timeout).unwrap();
                    let connection = rustls::ServerConnection::new(Arc::clone(&tls)).unwrap();
                    let mut stream = rustls::StreamOwned::new(connection, socket);
                    let mut reader = BufReader::new(&mut stream);
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    assert_eq!(line.trim_end(), "POST /v1/sessions HTTP/1.1");
                    let mut versions = Vec::new();
                    let mut length = 0;
                    let mut credentials = Vec::new();
                    loop {
                        line.clear();
                        assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                        if line.trim().is_empty() {
                            break;
                        }
                        let (name, value) = line.split_once(':').unwrap();
                        if name.eq_ignore_ascii_case("VPN-Wire-Version") {
                            versions.push(value.trim().to_owned());
                        }
                        if name.eq_ignore_ascii_case("Content-Length") {
                            length = value.trim().parse().unwrap();
                        }
                        if name.eq_ignore_ascii_case("Authorization") {
                            credentials.push(value.trim().to_owned());
                        }
                    }
                    let mut request = vec![0; length];
                    std::io::Read::read_exact(&mut reader, &mut request).unwrap();
                    assert_eq!(serde_json::from_slice::<serde_json::Value>(&request).unwrap(), serde_json::json!({"game":"cs2","area":"hk"}));
                    assert_eq!(versions, ["0.3"]);
                    assert_eq!(credentials, ["Bearer fixture-token"]);
                    let body = if v03_response {
                        serde_json::json!({
                            "node_id":"allocated", "node_endpoint":peer_addr,
                            "peer_ip":"100.64.0.4", "token":TICKET, "session_id":HIGH_SID.to_string()
                        })
                    } else {
                        serde_json::json!({"token":"fixture","session_id":"old"})
                    }.to_string();
                    write!(
                        stream,
                        "HTTP/1.1 {http}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .unwrap();
                    stream.flush().unwrap();
                    drop(stream);
                    if v03_response {
                        acknowledge_first_auth(&peer);
                    }
                });
                let issued = super::issue(&client, &config, &url, "fixture-token", false);
                if http.starts_with("503") {
                    assert!(
                        issued
                            .err()
                            .is_some_and(|error| error.contains("http_status=503"))
                    );
                } else if v03_response {
                    let issued = issued.unwrap();
                    assert_eq!(std::net::SocketAddr::V4(issued.node_endpoint), peer_addr);
                    assert_eq!(issued.peer_ip, std::net::Ipv4Addr::new(100, 64, 0, 4));
                    assert_eq!(issued.token.as_str(), TICKET);
                    assert_eq!(issued.session_id, HIGH_SID);
                    assert_eq!(issued.node_id, "allocated");
                    crate::native_udp::dial_v02(
                        issued.node_endpoint,
                        zeroize::Zeroizing::new([7; 32]),
                        issued.session_id,
                        issued.token,
                        issued.peer_ip,
                    )
                    .expect("production UDP admission over loopback");
                } else {
                    assert_eq!(
                        issued.err().as_deref(),
                        Some("control_plane_response_schema")
                    );
                }
                server.join().unwrap();
            });
        }
    }
}
