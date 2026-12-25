//! 当前 Windows 用户的登录凭据缓存。
use crate::control_plane::{self, Account};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    },
};
use zeroize::{Zeroize, Zeroizing};

const LIMIT: usize = 16 * 1024;

#[derive(Serialize, Deserialize)]
struct Record {
    version: u8,
    origin: String,
    username: String,
    token: String,
    expires_at: u64,
}

impl Drop for Record {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

pub(super) struct CachedLogin {
    pub username: String,
    pub account: Account,
}

pub(super) struct LoginCache {
    path: PathBuf,
    origin: String,
}

pub(super) struct CacheOwner(*mut std::ffi::c_void);

impl Drop for CacheOwner {
    fn drop(&mut self) {
        if !crate::release_mutex(self.0) {
            eprintln!("login_cache_owner_release_failed");
        }
    }
}

impl LoginCache {
    pub fn acquire_owner(&self) -> Result<CacheOwner, String> {
        // 同一用户与控制面只允许一个 GUI 持有记录，切换账号后不会收到另一实例的旧写入。
        let identity = self.path.to_string_lossy().to_lowercase();
        let name = format!(
            "Global\\SimpleVpnClient.Login.{:x}",
            Sha256::digest(identity.as_bytes())
        );
        let handle = crate::acquire_mutex(&name)?;
        Ok(CacheOwner(handle))
    }
    pub fn new(origin: &str) -> Result<Self, String> {
        let origin = control_plane::control_origin(origin)?.to_string();
        let root = std::env::var_os("LOCALAPPDATA").ok_or("login_cache_directory")?;
        let name = format!("{:x}.dpapi", Sha256::digest(origin.as_bytes()));
        let path = PathBuf::from(root)
            .join("SimpleVpnClient")
            .join("login")
            .join(name);
        Ok(Self { path, origin })
    }

    pub fn load(&self) -> Result<Option<CachedLogin>, String> {
        let file = match fs::File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("login_cache_read".into()),
        };
        let mut encrypted = Vec::new();
        file.take((LIMIT + 1) as u64)
            .read_to_end(&mut encrypted)
            .map_err(cache_read_error)?;
        if encrypted.len() > LIMIT || encrypted.is_empty() {
            return Err("login_cache_size".into());
        }
        let plain = dpapi(&mut encrypted, false)?;
        let record: Record = serde_json::from_slice(&plain).map_err(cache_decode_error)?;
        if record.version != 1
            || record.origin != self.origin
            || record.username.is_empty()
            || record.username.len() > 4096
            || record.token.is_empty()
            || record.token.len() > 4096
            || !record.token.as_bytes().iter().all(u8::is_ascii_graphic)
        {
            return Err("login_cache_invalid".into());
        }
        // 服务端可能已对原令牌续期。这里仅恢复候选凭据，游戏目录验证通过后才能登录。
        Ok(Some(CachedLogin {
            username: record.username.clone(),
            account: Account {
                rule_owner: crate::rule_store::owner(record.username.as_bytes()),
                token: Zeroizing::new(record.token.clone()),
                expires_at: record.expires_at,
            },
        }))
    }

    pub fn save(&self, username: &str, account: &Account) -> Result<(), String> {
        let record = Record {
            version: 1,
            origin: self.origin.clone(),
            username: username.into(),
            token: account.token.to_string(),
            expires_at: account.expires_at,
        };
        let mut plain = Zeroizing::new(serde_json::to_vec(&record).map_err(cache_decode_error)?);
        let encrypted = dpapi(&mut plain, true)?;
        if encrypted.len() > LIMIT {
            return Err("login_cache_size".into());
        }
        let directory = self.path.parent().ok_or("login_cache_directory")?;
        fs::create_dir_all(directory).map_err(cache_write_error)?;
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| "login_cache_random")?;
        let temporary = directory.join(format!("{}.tmp", u128::from_le_bytes(random)));
        write_atomic(&temporary, &self.path, &encrypted)
    }

    pub fn clear(&self) -> Result<(), String> {
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err("login_cache_clear".into()),
        }
    }
}

fn cache_read_error(_: io::Error) -> String {
    "login_cache_read".into()
}
fn cache_write_error(_: io::Error) -> String {
    "login_cache_write".into()
}
fn cache_decode_error(_: serde_json::Error) -> String {
    "login_cache_decode".into()
}

pub(super) fn write_atomic(
    temporary: &Path,
    destination: &Path,
    encrypted: &[u8],
) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temporary)
        .map_err(cache_write_error)?;
    let written = match file.write_all(encrypted) {
        Ok(()) => file.sync_all(),
        Err(error) => Err(error),
    };
    drop(file);
    let result = match written {
        Ok(()) => fs::rename(temporary, destination),
        Err(error) => Err(error),
    };
    if result.is_err() {
        if let Err(error) = fs::remove_file(temporary) {
            eprintln!("login_cache_temporary_cleanup_failed={}", error.kind());
        }
        return Err("login_cache_write".into());
    }
    Ok(())
}

fn dpapi(input: &mut [u8], encrypt: bool) -> Result<Zeroizing<Vec<u8>>, String> {
    let size = u32::try_from(input.len()).map_err(|_| "login_cache_size")?;
    let source = CRYPT_INTEGER_BLOB {
        cbData: size,
        pbData: input.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // DPAPI 默认绑定当前用户，禁止弹窗。函数返回的内存由 LocalFree 释放。
    let success = unsafe {
        if encrypt {
            CryptProtectData(
                &raw const source,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut output,
            )
        } else {
            CryptUnprotectData(
                &raw const source,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut output,
            )
        }
    };
    if success == 0 {
        return Err("login_cache_dpapi".into());
    }
    if output.pbData.is_null() || output.cbData == 0 {
        if !output.pbData.is_null() {
            unsafe {
                LocalFree(output.pbData.cast());
            }
        }
        return Err("login_cache_dpapi_output".into());
    }
    let bytes = unsafe { std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize) };
    let result = if bytes.len() <= LIMIT {
        Ok(Zeroizing::new(bytes.to_vec()))
    } else {
        Err("login_cache_size".into())
    };
    bytes.zeroize();
    unsafe {
        LocalFree(output.pbData.cast());
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_user_cache_roundtrip_retains_old_expiry_until_server_rejection() {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).unwrap();
        let path =
            std::env::temp_dir().join(format!("sdk-login-{}.dpapi", u128::from_le_bytes(random)));
        let cache = LoginCache {
            path,
            origin: "https://127.0.0.1:1/".into(),
        };
        assert!(cache.load().unwrap().is_none());
        let now = control_plane::unix_time().unwrap();
        let account = Account {
            rule_owner: crate::rule_store::owner(b"fixture-user"),
            token: Zeroizing::new("fixture-token".into()),
            expires_at: now + 60,
        };
        cache.save("fixture-user", &account).unwrap();
        let encrypted = fs::read(&cache.path).unwrap();
        assert!(!encrypted.windows(13).any(|bytes| bytes == b"fixture-token"));
        let saved = cache.load().unwrap().unwrap();
        assert_eq!(saved.username, "fixture-user");
        assert_eq!(saved.account.token.as_str(), "fixture-token");
        let expired = Account {
            rule_owner: crate::rule_store::owner(b"other-user"),
            token: Zeroizing::new("fixture-other".into()),
            expires_at: now,
        };
        cache.save("other-user", &expired).unwrap();
        let candidate = cache.load().unwrap().unwrap();
        assert_eq!(candidate.account.expires_at, now);
        assert_eq!(candidate.account.token.as_str(), "fixture-other");
        assert_eq!(candidate.username, "other-user");
        fs::write(&cache.path, b"corrupt").unwrap();
        assert!(cache.load().is_err());
        cache.clear().unwrap();
        assert!(cache.load().unwrap().is_none());
    }
}
