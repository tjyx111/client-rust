use serde_json::Value;
use std::{
    fs::File,
    io::{self, Read},
    time::{Duration, Instant},
};

pub fn path(pid: u32) -> String {
    format!(r"\\.\pipe\simple-vpn-client-status-{pid}")
}

pub fn read(pid: u32) -> io::Result<Value> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut pipe = loop {
        match File::open(path(pid)) {
            Ok(pipe) => break pipe,
            Err(error)
                if matches!(error.raw_os_error(), Some(2 | 231)) && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(error) => return Err(error),
        }
    };
    let mut bytes = [0; 4096];
    let count = pipe.read(&mut bytes)?;
    let value: Value = serde_json::from_slice(&bytes[..count]).map_err(io::Error::other)?;
    if value["schema_version"] != 1
        || value["component"] != "simple-vpn-client"
        || value["version"] != env!("CARGO_PKG_VERSION")
        || value["sampled_at_unix_ms"].as_u64().is_none()
        || value["uptime_ms"].as_u64().is_none()
        || !value["state"].is_object()
        || !value["metrics"].is_object()
        || value.as_object().map(serde_json::Map::len) != Some(7)
    {
        return Err(io::Error::other("unexpected SDK status schema"));
    }
    Ok(value)
}
