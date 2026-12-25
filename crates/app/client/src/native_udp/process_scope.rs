use super::{TcpTargetProcess, open_image};
use simple_vpn_foundation::udp_host::ProcessRoute;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::Threading::GetProcessTimes;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ownership {
    Target,
    Other,
    Unknown,
}

impl Ownership {
    pub(super) fn route(self) -> ProcessRoute {
        match self {
            Self::Target => ProcessRoute::Target,
            Self::Other => ProcessRoute::Other,
            Self::Unknown => ProcessRoute::Unknown,
        }
    }
}

pub(super) struct ProcessScope {
    path: PathBuf,
    target: Mutex<Option<(TcpTargetProcess, u64)>>,
}

impl ProcessScope {
    pub(super) fn new(path: PathBuf) -> Self {
        Self {
            path,
            target: Mutex::new(None),
        }
    }

    pub(super) fn resolve(
        &self,
        pid: u32,
        observed: SystemTime,
    ) -> Result<(String, ProcessRoute), ()> {
        let (process, image) = open_image(pid).map_err(identity_error)?;
        let name = super::image_name(&image).map_err(identity_error)?;
        match self.classify(process, &image, observed) {
            Ownership::Unknown => Err(()),
            ownership => Ok((name, ownership.route())),
        }
    }

    fn classify(&self, process: TcpTargetProcess, image: &Path, observed: SystemTime) -> Ownership {
        // 迟到回调不能认领后来创建的进程。
        let Some(created) = creation_time(&process) else {
            return Ownership::Unknown;
        };
        let Ok(observed) = observed.duration_since(SystemTime::UNIX_EPOCH) else {
            return Ownership::Unknown;
        };
        let event_time = observed.as_nanos() / 100 + 116_444_736_000_000_000;
        if u128::from(created) > event_time {
            return Ownership::Unknown;
        }
        let Ok(image) = image.canonicalize() else {
            return Ownership::Unknown;
        };
        if image != self.path {
            return Ownership::Other;
        }
        let Ok(mut target) = self.target.lock() else {
            return Ownership::Unknown;
        };
        if let Some((pinned, started)) = target.as_ref() {
            return if pinned.pid == process.pid && *started == created && pinned.is_live() {
                Ownership::Target
            } else {
                Ownership::Other
            };
        }
        if !process.is_live() {
            return Ownership::Unknown;
        }
        *target = Some((process, created));
        Ownership::Target
    }
}

fn identity_error(_: String) {}

fn creation_time(process: &TcpTargetProcess) -> Option<u64> {
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    // 查询使用刚打开的具体进程对象，避免混用同 PID 的其他实例。
    if unsafe {
        GetProcessTimes(
            process.handle.as_raw_handle(),
            &raw mut created,
            &raw mut exited,
            &raw mut kernel,
            &raw mut user,
        )
    } == 0
    {
        return None;
    }
    Some((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_matches_full_image_and_rejects_events_older_than_process() {
        let pid = std::process::id();
        let (_, path) = open_image(pid).unwrap();
        let path = path.canonicalize().unwrap();
        let other = path
            .parent()
            .unwrap()
            .join("other-directory")
            .join(path.file_name().unwrap());
        let scope = ProcessScope::new(path);
        let now = SystemTime::now();
        assert!(matches!(
            ProcessScope::new(other).resolve(pid, now),
            Ok((_, ProcessRoute::Other))
        ));
        assert!(scope.resolve(pid, SystemTime::UNIX_EPOCH).is_err());
        assert!(matches!(
            scope.resolve(pid, now),
            Ok((_, ProcessRoute::Target))
        ));
        assert!(scope.resolve(pid, SystemTime::UNIX_EPOCH).is_err());
        assert!(scope.resolve(0, now).is_err());
        assert!(matches!(
            scope.resolve(pid, now),
            Ok((_, ProcessRoute::Target))
        ));
    }
}
