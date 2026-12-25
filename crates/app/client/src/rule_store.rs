//! 游戏规则文件由控制面准备，运维线程只在完整保存成功后发布新规则。
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use simple_vpn_foundation::{
    operations::{
        self,
        custom::{self, Rule, Rules},
    },
    udp_policy::{UdpPolicy, parse_game_rules},
};
use std::{
    fs,
    io::{self, Read},
    net::SocketAddrV4,
    path::PathBuf,
    sync::Mutex,
};

const LIMIT: usize = 65536;
static ACTIVE: Mutex<Option<Store>> = Mutex::new(None);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRules {
    source: Value,
    users: Vec<Rule>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Changes {
    generation: u64,
    edit: u64,
    users: Vec<Rule>,
}
pub(super) struct Cache {
    path: PathBuf,
    local: Option<FileRules>,
}
pub(super) struct Store {
    path: PathBuf,
    file: FileRules,
    area: String,
    edit: u64,
    generation: u64,
    peer: Option<SocketAddrV4>,
}
pub(super) fn owner(username: &[u8]) -> String {
    format!("{:x}", Sha256::digest(username))
}
fn storage_error(_: io::Error) -> &'static str {
    "game_rules_cache_io"
}
fn json_error(_: serde_json::Error) -> &'static str {
    "game_rules_cache_schema"
}
fn random_error(_: getrandom::Error) -> &'static str {
    "game_rules_cache_random"
}
fn write_error(_: String) -> &'static str {
    "game_rules_cache_write"
}
fn path_for(root: &std::path::Path, origin: &str, account: &str, game: &str) -> PathBuf {
    let name = owner(format!("{origin}\0{account}\0{game}").as_bytes());
    root.join("SimpleVpnClient")
        .join("rules")
        .join(format!("{name}.json"))
}
impl Cache {
    pub(super) fn open(origin: &str, account: &str, game: &str) -> Result<Self, &'static str> {
        let root = std::env::var_os("LOCALAPPDATA").ok_or("game_rules_cache_io")?;
        Self::read(path_for(&PathBuf::from(root), origin, account, game), game)
    }
    fn read(path: PathBuf, game: &str) -> Result<Self, &'static str> {
        let local = match fs::File::open(&path) {
            Ok(file) => {
                let mut bytes = Vec::new();
                file.take(65537)
                    .read_to_end(&mut bytes)
                    .map_err(storage_error)?;
                if bytes.len() > LIMIT {
                    return Err("game_rules_cache_size");
                }
                let file: FileRules = serde_json::from_slice(&bytes).map_err(json_error)?;
                parse_game_rules(&serde_json::to_vec(&file.source).map_err(json_error)?, game)?;
                Some(file)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(storage_error(error)),
        };
        Ok(Self { path, local })
    }
    pub(super) fn select(self, online: &Value, area: String) -> Result<(Store, UdpPolicy), String> {
        let version = online["rule_version"].as_u64().ok_or("game_rules_schema")?;
        let mut replace = true;
        // 版本只接受无符号整数，不比较 revision 字符串。
        let file = match self.local {
            Some(local) if local.source["rule_version"].as_u64() >= Some(version) => {
                replace = false;
                local
            }
            _ => {
                let mut source = json!({"schema_version":1,"rule_version":version,"game":online["game"],"rules":online["rules"]});
                if let Some(revision) = online.get("revision") {
                    source["revision"] = revision.clone();
                }
                FileRules {
                    source,
                    users: Vec::new(),
                }
            }
        };
        let policy = UdpPolicy::from_game_snapshot(file.source.clone())?;
        let store = Store {
            path: self.path,
            file,
            area,
            edit: 0,
            generation: 0,
            peer: None,
        };
        if replace {
            store.persist(&[])?;
        }
        Ok((store, policy))
    }
}
impl Store {
    fn persist(&self, users: &[Rule]) -> Result<(), &'static str> {
        let body = serde_json::to_vec(&json!({"source":self.file.source,"users":users}))
            .map_err(json_error)?;
        if body.len() > LIMIT {
            return Err("game_rules_cache_size");
        }
        let parent = self.path.parent().ok_or("game_rules_cache_io")?;
        fs::create_dir_all(parent).map_err(storage_error)?;
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(random_error)?;
        let temp = parent.join(format!("{:x}.tmp", u128::from_le_bytes(random)));
        crate::login_cache::write_atomic(&temp, &self.path, &body).map_err(write_error)
    }
    pub(super) fn start(mut self, node: String, peer: SocketAddrV4) -> Result<(), String> {
        let rules = Rules::compile(&self.file.users, peer)?;
        // 进程重启后 generation 可能重复。使用随机起点隔离旧页面，保持 JS 整数精度。
        let mut serial = [0u8; 8];
        getrandom::fill(&mut serial[..6]).map_err(random_error)?;
        self.edit = u64::from_le_bytes(serial);
        let mut active = ACTIVE.lock().map_err(lock_error)?;
        operations::session(node);
        self.generation = operations::snapshot()["generation"]
            .as_u64()
            .ok_or("rule_generation")?;
        self.peer = Some(peer);
        custom::publish(Some(rules));
        *active = Some(self);
        Ok(())
    }
    fn save(&mut self, edit: Changes) -> Result<Rules, &'static str> {
        if self.generation != edit.generation || self.edit != edit.edit {
            return Err("规则版本或会话已变更，请重新加载");
        }
        let next = self.edit.checked_add(1).ok_or("编辑次数已达上限")?;
        let rules = Rules::compile(&edit.users, self.peer.ok_or("请先启动加速")?)?;
        // 校验和原子替换成功前，当前生效的列表不变。
        self.persist(&edit.users)?;
        self.file.users = edit.users;
        self.edit = next;
        Ok(rules)
    }
    fn view(&self) -> Value {
        let source = &self.file.source;
        json!({"generation":self.generation,"edit":self.edit,"area":self.area,"game":source["game"],
               "rule_version":source["rule_version"].to_string(),"revision":source["revision"],
               "online":source["rules"],"users":self.file.users,"hits":custom::hits()})
    }
}
fn lock_error<T>(_: std::sync::PoisonError<T>) -> &'static str {
    "规则状态不可用"
}
pub(super) fn stop() {
    let mut active = ACTIVE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *active = None;
    custom::publish(None);
    operations::session(String::new());
}
pub(super) fn snapshot() -> Value {
    match ACTIVE.lock() {
        Ok(active) => active.as_ref().map_or(Value::Null, Store::view),
        Err(error) => json!({"error":lock_error(error)}),
    }
}
fn edit_error(_: serde_json::Error) -> &'static str {
    "规则格式错误"
}
pub(super) fn save(bytes: &[u8]) -> Result<Value, &'static str> {
    let edit: Changes = serde_json::from_slice(bytes).map_err(edit_error)?;
    let mut active = ACTIVE.lock().map_err(lock_error)?;
    let store = active.as_mut().ok_or("请先启动加速")?;
    let rules = store.save(edit)?;
    custom::publish(Some(rules));
    Ok(store.view())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            if let Err(error) = fs::remove_dir_all(&self.0) {
                panic!("规则测试清理失败 {error}")
            }
        }
    }
    #[test]
    fn cache_scope_versions_and_rollback() {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).unwrap();
        let root =
            Temp(std::env::temp_dir().join(format!("sdk-edit-{}", u128::from_le_bytes(bytes))));
        fs::create_dir(&root.0).unwrap();
        let path = path_for(&root.0, "fixture", "one", "game");
        for (origin, account, game) in [
            ("other", "one", "game"),
            ("fixture", "two", "game"),
            ("fixture", "one", "other"),
        ] {
            assert_ne!(path, path_for(&root.0, origin, account, game));
        }
        let mut online = json!({"game":"game","rule_version":3,"schema_version":1,"rules":[]});
        let (mut store, _) = Cache::read(path.clone(), "game")
            .unwrap()
            .select(&online, "hk".into())
            .unwrap();
        store.peer = Some("192.0.2.1:19083".parse().unwrap());
        let data = json!({"generation":0,"edit":0,"users":[{"head":true,"enabled":true,"protocol":"TCP","process":"curl.exe","action":"block","remote":"192.0.2.5:443"}]});
        store
            .save(serde_json::from_value(data.clone()).unwrap())
            .unwrap();
        assert!(
            store
                .save(serde_json::from_value(data.clone()).unwrap())
                .is_err()
        );
        let mut stale = data.clone();
        stale["generation"] = json!(1);
        stale["edit"] = json!(1);
        assert!(store.save(serde_json::from_value(stale).unwrap()).is_err());
        assert_eq!(store.edit, 1);
        for version in [3, 2] {
            online["rule_version"] = json!(version);
            let (again, _) = Cache::read(path.clone(), "game")
                .unwrap()
                .select(&online, "west".into())
                .unwrap();
            assert_eq!(again.file.users, store.file.users);
            assert_eq!(again.file.source["rule_version"], 3);
        }
        let original = fs::read(&path).unwrap();
        store.path = path.join("invalid");
        assert!(
            store
                .save(Changes {
                    generation: 0,
                    edit: 1,
                    users: Vec::new()
                })
                .is_err()
        );
        assert_eq!(store.edit, 1);
        assert_eq!(store.file.users.len(), 1);
        assert_eq!(fs::read(&path).unwrap(), original);
        online["rule_version"] = json!(u64::MAX);
        let (next, _) = Cache::read(path.clone(), "game")
            .unwrap()
            .select(&online, "hk".into())
            .unwrap();
        assert!(next.file.users.is_empty());
        assert_eq!(next.view()["rule_version"], u64::MAX.to_string());
        assert!(Cache::read(path.clone(), "other").is_err());
        fs::write(&path, vec![0; LIMIT + 1]).unwrap();
        assert!(Cache::read(path, "game").is_err());
    }
}
