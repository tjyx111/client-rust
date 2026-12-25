//! 控制面请求的脱敏记录。只接收固定接口和已经筛选的字段。
use reqwest::blocking::{RequestBuilder, Response};
use serde::Serialize;
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const LIMIT: usize = 128;
const FILE_LIMIT: u64 = 1024 * 1024;
static RECORDS: Mutex<VecDeque<Record>> = Mutex::new(VecDeque::new());
static WRITER: Mutex<()> = Mutex::new(());
static EVICTED: AtomicU64 = AtomicU64::new(0);
static WRITE_ERRORS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Serialize)]
struct Record {
    at_unix_ms: u64,
    elapsed_ms: u64,
    stage: &'static str,
    method: &'static str,
    path: &'static str,
    game: Option<String>,
    area: Option<String>,
    request_id: String,
    response_request_id: Option<String>,
    http_status: Option<u16>,
    result: &'static str,
    control_code: Option<String>,
    reason: Option<&'static str>,
}

pub(super) struct Attempt {
    start: Instant,
    row: Record,
}

fn scope(value: &str) -> Option<String> {
    if super::identifier(value) {
        Some(value.to_owned())
    } else {
        None
    }
}

impl Attempt {
    pub(super) fn query(stage: &'static str, endpoint: &reqwest::Url, id: &str) -> Self {
        let mut attempt = Self::new(stage, "", "", id);
        // 从实际构造好的 URL 提取参数，接口升级后仍能看见误传的旧区服参数。
        // 不收集分页游标、未知参数或原始查询串。
        for (key, value) in endpoint.query_pairs().take(8) {
            if key == "game" {
                attempt.row.game = scope(&value);
            } else if key == "area" {
                attempt.row.area = scope(&value);
            }
        }
        attempt
    }

    pub(super) fn new(stage: &'static str, game: &str, area: &str, id: &str) -> Self {
        let (method, path) = match stage {
            "login" => ("POST", "/v1/login"),
            "games" => ("GET", "/v1/games"),
            "areas" => ("GET", "/v1/areas"),
            "game_rules" => ("GET", "/v1/game-rules"),
            "sessions" => ("POST", "/v1/sessions"),
            "heartbeat" => ("POST", "/v1/sdk/heartbeat"),
            _ => ("unknown", "unknown"),
        };
        let at_unix_ms = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(value) => u64::try_from(value.as_millis()).unwrap_or(u64::MAX),
            Err(error) => {
                eprintln!("control_log_clock_error={error}");
                0
            }
        };
        Self {
            start: Instant::now(),
            row: Record {
                at_unix_ms,
                elapsed_ms: 0,
                stage,
                method,
                path,
                game: scope(game),
                area: scope(area),
                request_id: id.to_owned(),
                response_request_id: None,
                http_status: None,
                result: "pending",
                control_code: None,
                reason: None,
            },
        }
    }

    pub(super) fn response(&mut self, reply: &Response) {
        self.row.http_status = Some(reply.status().as_u16());
        if let Some(header) = reply.headers().get("X-Request-Id")
            && let Ok(id) = header.to_str()
            && super::is_uuid(id)
        {
            self.row.response_request_id = Some(id.to_owned());
        }
    }

    pub(super) fn send(
        &mut self,
        request: RequestBuilder,
        gui: bool,
        fallback: &str,
    ) -> Result<Response, String> {
        let reply = match request.header("X-Request-Id", &self.row.request_id).send() {
            Ok(reply) => reply,
            Err(error) => {
                let category = super::gui_transport(&error);
                self.transport(&category);
                if gui {
                    return Err(category);
                }
                if self.row.stage == "sessions" && error.is_timeout() {
                    return Err("control_plane_timeout".into());
                }
                return Err(fallback.to_owned());
            }
        };
        self.response(&reply);
        let expected = if self.row.stage == "sessions" {
            201
        } else {
            200
        };
        if reply.status().as_u16() != expected {
            return Err(super::gui_http_error(self, reply));
        }
        Ok(reply)
    }

    pub(super) fn transport(&mut self, category: &str) {
        self.publish(match category {
            "gui_timeout" => "timeout",
            "gui_tls" => "tls",
            _ => "transport",
        });
    }

    pub(super) fn http_failure(
        &mut self,
        code: &str,
        response_id: &str,
        reason: Option<&'static str>,
    ) {
        if super::is_uuid(response_id) {
            self.row.response_request_id = Some(response_id.to_owned());
        }
        self.row.reason = reason;
        self.row.control_code = Some(code.to_owned());
        self.publish("http_error");
    }

    pub(super) fn stage(&self) -> &'static str {
        self.row.stage
    }

    pub(super) fn finish<T>(&mut self, result: Result<T, String>) -> Result<T, String> {
        match &result {
            Ok(_) => self.publish("ok"),
            Err(error) => {
                // 仅复制本地稳定原因，杜绝透传网络响应或任意错误文本。
                self.row.reason = Some(match error.as_str() {
                    "game_rules_schema" => "game_rules_schema",
                    "game_rules_rule" => "game_rules_rule",
                    "game_rules_json" => "game_rules_json",
                    "vpn-v02-token" => "vpn-v02-token",
                    "vpn-v02-issue-address" => "vpn-v02-issue-address",
                    "control_plane_response_read" => "control_plane_response_read",
                    "control_plane_response_size" => "control_plane_response_size",
                    _ => "invalid_response",
                });
                self.publish("invalid_response");
            }
        }
        result
    }

    pub(super) fn publish(&mut self, result: &'static str) {
        self.row.result = result;
        self.row.elapsed_ms = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        // 内存和文件分开加锁，文件写入不阻塞运维台读取。
        let mut rows = RECORDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if retain(&mut rows, self.row.clone()) {
            EVICTED.fetch_add(1, Ordering::Relaxed);
        }
        drop(rows);
        if !cfg!(test)
            && let Err(error) = persist(&self.row)
        {
            WRITE_ERRORS.fetch_add(1, Ordering::Relaxed);
            eprintln!("control_log_write_failed={:?}", error.kind());
        }
    }
}

fn retain(rows: &mut VecDeque<Record>, row: Record) -> bool {
    let full = rows.len() == LIMIT;
    if full {
        rows.pop_front();
    }
    rows.push_back(row);
    full
}

pub(crate) fn snapshot() -> serde_json::Value {
    let rows = RECORDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    serde_json::json!({"schema_version":1,"capacity":LIMIT,"records":rows,
        "evicted_total":EVICTED.load(Ordering::Relaxed),"write_errors_total":WRITE_ERRORS.load(Ordering::Relaxed)})
}

fn persist(row: &Record) -> io::Result<()> {
    let root = std::env::var_os("LOCALAPPDATA").ok_or(io::ErrorKind::NotFound)?;
    let dir = Path::new(&root).join("SimpleVpnClient").join("logs");
    let mut line = serde_json::to_vec(row)?;
    line.push(b'\n');
    // 心跳和目录可同时返回，仅串行化控制面文件写入。网页及数据面不获取此锁。
    let _guard = WRITER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    append(&dir, &line)
}

fn append(dir: &Path, line: &[u8]) -> io::Result<()> {
    if line.len() > 4096 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    fs::create_dir_all(dir)?;
    let path = dir.join("control.jsonl");
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            if meta.len().saturating_add(line.len() as u64) > FILE_LIMIT {
                fs::rename(&path, dir.join("control.1.jsonl"))?;
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?
        .write_all(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_query_identifies_unexpected_area_without_recording_secrets() {
        let endpoint = reqwest::Url::parse(
            "https://example.test/v1/game-rules?game=cs2&area=west&token=fixture-private",
        )
        .unwrap();
        let attempt = Attempt::query(
            "game_rules",
            &endpoint,
            "00000000-0000-4000-8000-000000000001",
        );
        assert_eq!(attempt.row.game.as_deref(), Some("cs2"));
        assert_eq!(attempt.row.area.as_deref(), Some("west"));
        assert!(
            !serde_json::to_string(&attempt.row)
                .unwrap()
                .contains("fixture-private")
        );
    }

    #[test]
    fn diagnostic_history_is_bounded_and_rejects_untrusted_detail() {
        let failure: super::super::HttpFailure = serde_json::from_str(
            r#"{"code":"bad;stage=secret","message":"Bearer fixture-private","token":"private"}"#,
        )
        .unwrap();
        assert_eq!(failure.safe_code(), "http_failure");
        assert_eq!(failure.safe_reason(), None);
        let mut rows = VecDeque::new();
        for i in 0..=LIMIT {
            let item = Attempt::new(
                "game_rules",
                &i.to_string(),
                "invalid/path",
                "00000000-0000-4000-8000-000000000001",
            );
            assert_eq!(retain(&mut rows, item.row), i == LIMIT);
        }
        assert_eq!(rows.len(), LIMIT);
        assert_eq!(rows[0].game.as_deref(), Some("1"));
        assert_eq!(rows[0].area, None);
        let mut attempt = Attempt::new("areas", "cs2", "", "00000000-0000-4000-8000-000000000002");
        attempt.transport("gui_tls");
        assert_eq!(attempt.row.result, "tls");
        assert_eq!(attempt.row.http_status, None);
    }

    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn diagnostic_file_rotation_and_write_failure() {
        let path = std::env::temp_dir().join(format!(
            "sdk-log-{}",
            super::super::new_request_id().unwrap()
        ));
        fs::create_dir(&path).unwrap();
        let dir = TempDir(path);
        let current = dir.0.join("control.jsonl");
        let previous = dir.0.join("control.1.jsonl");
        fs::File::create(&current)
            .unwrap()
            .set_len(FILE_LIMIT - 3)
            .unwrap();
        append(&dir.0, b"{}\n").unwrap();
        assert!(!previous.exists());
        for _ in 0..2 {
            append(&dir.0, b"{}\n").unwrap();
            assert_eq!(fs::metadata(&previous).unwrap().len(), FILE_LIMIT);
            assert_eq!(fs::read(&current).unwrap(), b"{}\n");
            OpenOptions::new()
                .write(true)
                .open(&current)
                .unwrap()
                .set_len(FILE_LIMIT)
                .unwrap();
        }
        assert!(append(&current, b"{}\n").is_err());
        assert!(append(&dir.0, &[0; 4097]).is_err());
    }
}
