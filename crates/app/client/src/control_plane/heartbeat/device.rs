use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

pub(crate) fn read_default() -> Result<String, &'static str> {
    let root = std::env::var_os("PROGRAMDATA").ok_or("heartbeat_device_id_missing")?;
    read_from(&PathBuf::from(root).join("simple-vpn").join("device-id"))
}

fn read_from(path: &Path) -> Result<String, &'static str> {
    let file = File::open(path).map_err(|error| match error.kind() {
        ErrorKind::NotFound => "heartbeat_device_id_missing",
        ErrorKind::PermissionDenied => "heartbeat_device_id_denied",
        _ => "heartbeat_device_id_read",
    })?;
    let mut bytes = Vec::with_capacity(37);
    file.take(37)
        .read_to_end(&mut bytes)
        .map_err(|_| "heartbeat_device_id_read")?;
    if bytes.len() != 36
        || bytes[14] != b'4'
        || !b"89ab".contains(&bytes[19])
        || !bytes.iter().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(b)
            }
        })
    {
        return Err("heartbeat_device_id_invalid");
    }
    String::from_utf8(bytes).map_err(|_| "heartbeat_device_id_invalid")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, process::Command};

    fn installer(directory: &Path) -> Command {
        let mut command = Command::new("powershell.exe");
        command.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
            "$ErrorActionPreference='Stop'; . $env:FIXTURE_INSTALLER; Publish-DeviceId $env:FIXTURE_DIRECTORY"])
            .env("FIXTURE_INSTALLER", Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../scripts/initialize-device-id.ps1"))
            .env("FIXTURE_DIRECTORY", directory);
        command
    }

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).expect("清理本次设备身份夹具");
        }
    }

    #[test]
    fn concurrent_installers_publish_one_persistent_uuid_and_reject_corruption() {
        let directory = std::env::temp_dir().join(format!("vpn-device-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let _cleanup = Cleanup(directory.clone());
        let path = directory.join("device-id");
        assert_eq!(
            read_from(&path).as_deref(),
            Err(&"heartbeat_device_id_missing")
        );
        let mut first = installer(&directory).spawn().unwrap();
        let mut second = installer(&directory).spawn().unwrap();
        assert!(first.wait().unwrap().success());
        assert!(second.wait().unwrap().success());
        let original = read_from(&path).unwrap();
        assert!(installer(&directory).status().unwrap().success());
        assert_eq!(read_from(&path), Ok(original.clone()));
        for value in [
            original.to_uppercase().replace('4', "C"),
            original.replacen(&original[14..15], "x", 1),
            format!("{original}\n"),
            String::new(),
        ] {
            fs::write(&path, &value).unwrap();
            assert_eq!(
                read_from(&path).as_deref(),
                Err(&"heartbeat_device_id_invalid")
            );
        }
        assert!(!installer(&directory).output().unwrap().status.success());
        assert_eq!(fs::read(&path).unwrap(), b"");
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
    }
}
