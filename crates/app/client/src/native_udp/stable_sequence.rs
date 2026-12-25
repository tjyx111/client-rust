//! 在进入数据面前持久预留当前进程的上行序号段。
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;

const HEADER: &[u8; 8] = b"STSEQ001";
const ISSUED_HEADER: &[u8; 8] = b"STSEQ002";
const MARK: u8 = 0xa5;
const MAX_RESERVATIONS: usize = 4096;
const SEGMENT: u64 = 1 << 32;

pub(super) fn reserve(path: &Path, fingerprint: [u8; 32]) -> Result<Range<u64>, String> {
    if !path.is_absolute() {
        return Err("stable-state-path-must-be-absolute".into());
    }
    // 独占打开预先配置的文件。缺失时拒绝启动，避免从零复用。
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(path)
        .map_err(|error| format!("stable-state-open: {error}"))?;
    let mut state = Vec::new();
    (&mut file)
        .take((40 + MAX_RESERVATIONS + 1) as u64)
        .read_to_end(&mut state)
        .map_err(|error| format!("stable-state-read: {error}"))?;
    if state.len() < 40 || state[8..40] != fingerprint {
        return Err("stable-state-binding".into());
    }
    let range = match &state[..8] {
        header if header == ISSUED_HEADER => {
            let bounds = state
                .get(40..)
                .filter(|bytes| bytes.len() == 16)
                .ok_or("stable-issued-range-invalid-or-consumed")?;
            let start =
                u64::from_be_bytes(bounds[..8].try_into().map_err(|_| "stable-issued-range")?);
            let end =
                u64::from_be_bytes(bounds[8..].try_into().map_err(|_| "stable-issued-range")?);
            if start >= end {
                return Err("stable-issued-range".into());
            }
            start..end
        }
        header if header == HEADER => {
            let reservations = &state[40..];
            if reservations.len() >= MAX_RESERVATIONS
                || reservations.iter().any(|value| *value != MARK)
            {
                return Err("stable-state-invalid-or-exhausted".into());
            }
            let start = reservations.len() as u64 * SEGMENT;
            start..start + SEGMENT
        }
        _ => return Err("stable-state-binding".into()),
    };
    // 任何已写入标记都视为已消耗。同步失败时本进程不得使用该段。
    file.seek(SeekFrom::End(0))
        .and_then(|_| file.write_all(&[MARK]))
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("stable-state-persist: {error}"))?;
    Ok(range)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reopening_advances_and_invalid_state_refuses() {
        let directory =
            std::env::temp_dir().join(format!("svpn-stable-state-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("state");
        let fingerprint = [17; 32];
        assert!(reserve(&path, fingerprint).is_err());
        let state = [HEADER.as_slice(), &fingerprint].concat();
        std::fs::write(&path, &state).unwrap();
        let first = reserve(&path, fingerprint).unwrap();
        let second = reserve(&path, fingerprint).unwrap();
        assert_eq!((first, second), (0..SEGMENT, SEGMENT..2 * SEGMENT));
        assert_eq!(reserve(&path, [18; 32]), Err("stable-state-binding".into()));
        let held = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        assert!(
            reserve(&path, fingerprint)
                .unwrap_err()
                .starts_with("stable-state-open")
        );
        drop(held);
        std::fs::write(&path, [&state[..], &[MARK, 0]].concat()).unwrap();
        assert_eq!(
            reserve(&path, fingerprint),
            Err("stable-state-invalid-or-exhausted".into())
        );
        let issued = [
            ISSUED_HEADER.as_slice(),
            &fingerprint,
            &17_u64.to_be_bytes(),
            &42_u64.to_be_bytes(),
        ]
        .concat();
        std::fs::write(&path, issued).unwrap();
        assert_eq!(reserve(&path, fingerprint), Ok(17..42));
        assert_eq!(
            reserve(&path, fingerprint),
            Err("stable-issued-range-invalid-or-consumed".into())
        );
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&directory).unwrap();
    }
}
