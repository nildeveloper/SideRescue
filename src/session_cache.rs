//! Persistent scoped developer session.
//! Never persist the Apple password, OTP, or GrandSlam account state.
use crate::{
    Result,
    storage::{Storage, Workspace},
};
use isideload::util::storage::SideloadingStorage;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

const FORMAT: &[u8; 8] = b"SRSES002";
const LIMIT: usize = 64 * 1024;
const SLOT: &str = "developer-session-v1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionData {
    pub email: String,
    pub server: String,
    pub team: Option<String>,
    pub token: String,
    pub adsid: String,
    pub duration: u64,
    pub expiry: u64,
}
impl Drop for SessionData {
    fn drop(&mut self) {
        self.token.zeroize();
        self.adsid.zeroize();
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum CacheState {
    #[default]
    Missing,
    Saved,
    Invalid,
}

fn storage(ws: &Workspace) -> Result<Storage> {
    ws.account_storage("session")
}

fn read(ws: &Workspace) -> Result<Option<Zeroizing<Vec<u8>>>> {
    storage(ws)?
        .retrieve_data(SLOT)
        .map(|value| value.map(Zeroizing::new))
        .map_err(|_| "无法读取本地会话".into())
}

pub fn status(ws: &Workspace) -> CacheState {
    match read(ws) {
        Ok(None) => CacheState::Missing,
        Ok(Some(bytes)) if bytes.starts_with(FORMAT) && bytes.len() <= LIMIT => CacheState::Saved,
        _ => CacheState::Invalid,
    }
}

pub fn save(ws: &Workspace, data: &SessionData) -> Result<()> {
    let payload = Zeroizing::new(serde_json::to_vec(data).map_err(|_| "会话序列化失败")?);
    if payload.len() > LIMIT - FORMAT.len() {
        return Err("会话数据过大".into());
    }
    let mut bytes = Zeroizing::new(FORMAT.to_vec());
    bytes.extend_from_slice(&payload);
    storage(ws)?
        .store_data(SLOT, &bytes)
        .map_err(|_| "无法保存本地会话".into())
}

pub fn load(ws: &Workspace) -> Result<SessionData> {
    let bytes = read(ws)?.ok_or("没有已保存的会话，请先登录 Apple ID")?;
    if bytes.len() > LIMIT {
        return Err("本地会话文件过大".into());
    }
    let payload = bytes
        .strip_prefix(FORMAT)
        .ok_or("本地会话格式不受支持，请重新登录 Apple ID")?;
    serde_json::from_slice(payload).map_err(|_| "本地会话格式无效，请重新登录 Apple ID".into())
}

pub fn clear(ws: &Workspace) -> Result<()> {
    let cache = storage(ws)?;
    let removed = cache.delete(SLOT);
    let cleaned = remove_stale_writes(&cache);
    removed.map_err(|_| "无法删除本地会话")?;
    cleaned
}

fn remove_stale_writes(cache: &Storage) -> Result<()> {
    cache
        .remove_stale_writes()
        .map_err(|_| "无法清除遗留的会话临时文件".into())
}

pub fn remove_interrupted_writes(ws: &Workspace) -> Result<()> {
    remove_stale_writes(&storage(ws)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Scratch;
    use std::os::unix::fs::PermissionsExt;

    fn sample() -> SessionData {
        SessionData {
            email: "test@example.invalid".into(),
            server: "https://anisette.example.invalid:8443/ani".into(),
            team: Some("TEST".into()),
            token: "synthetic-session-value".into(),
            adsid: "123".into(),
            duration: 1,
            expiry: 2,
        }
    }

    #[test]
    fn persisted_session_is_private_and_logout_cleans_interrupted_writes() {
        let root = Scratch::new(&std::env::temp_dir()).unwrap();
        let ws = Workspace::open(root.0.clone()).unwrap();
        let data = sample();
        assert_eq!(status(&ws), CacheState::Missing);
        save(&ws, &data).unwrap();
        assert_eq!(status(&ws), CacheState::Saved);
        let saved = load(&ws).unwrap();
        assert_eq!(saved.token, data.token);
        assert_eq!(saved.server, data.server);
        let dir = ws.root.join("session");
        let files = std::fs::read_dir(&dir).unwrap();
        let paths: Vec<_> = files.map(|e| e.unwrap().path()).collect();
        assert_eq!(paths.len(), 1);
        assert_eq!(
            std::fs::metadata(&paths[0]).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let staged = dir.join(format!(".tmp-{}", "a".repeat(64)));
        let other = dir.join(".tmp-other");
        let link = dir.join(format!(".tmp-{}", "b".repeat(64)));
        let subdir = dir.join(format!(".tmp-{}", "c".repeat(64)));
        std::fs::write(&staged, b"interrupted synthetic session").unwrap();
        std::fs::write(&other, b"keep").unwrap();
        std::os::unix::fs::symlink(&other, &link).unwrap();
        std::fs::create_dir(&subdir).unwrap();

        clear(&ws).unwrap();
        assert_eq!(status(&ws), CacheState::Missing);
        assert!(!staged.exists());
        assert!(other.is_file());
        assert!(link.is_symlink());
        assert!(subdir.is_dir());
    }

    #[test]
    fn unsupported_cache_requires_login() {
        let root = Scratch::new(&std::env::temp_dir()).unwrap();
        let ws = Workspace::open(root.0.clone()).unwrap();
        let unsupported = b"unsupported cache format";
        storage(&ws).unwrap().store_data(SLOT, unsupported).unwrap();
        assert!(load(&ws).is_err());

        let handle = crate::engine::EngineHandle::start(ws).unwrap();
        handle.with_state(|state| {
            assert_eq!(state.session, CacheState::Invalid);
            assert_eq!(state.task_kind, None);
            assert!(!state.busy);
            assert!(!state.logged_in);
            assert!(state.message.contains("重新登录"));
        });
        let ws = Workspace::open(root.0.clone()).unwrap();
        assert_eq!(&**read(&ws).unwrap().unwrap(), unsupported);
        save(&ws, &sample()).unwrap();
        assert_eq!(status(&ws), CacheState::Saved);
    }
}
