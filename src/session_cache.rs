//! Persistent scoped developer session; legacy password decryption is migration-only.
//! Never persist the Apple password, OTP, or GrandSlam account state.
use crate::{
    Result,
    storage::{Storage, Workspace},
};
use isideload::util::storage::SideloadingStorage;
use ring::{aead, pbkdf2};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU32;
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 8] = b"SRSES001";
const CURRENT: &[u8; 8] = b"SRSES002";
const HEADER: usize = 8 + 16 + 12;
const LIMIT: usize = 64 * 1024;
const ROUNDS: u32 = 600_000;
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

fn key(passphrase: &str, salt: &[u8]) -> Result<aead::LessSafeKey> {
    if !(12..=256).contains(&passphrase.chars().count()) {
        return Err("本地解锁密码需为 12–256 个字符".into());
    }
    let mut derived = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(ROUNDS).unwrap(),
        salt,
        passphrase.as_bytes(),
        &mut *derived,
    );
    let key = aead::UnboundKey::new(&aead::AES_256_GCM, &*derived)
        .map_err(|_| "会话加密密钥初始化失败")?;
    Ok(aead::LessSafeKey::new(key))
}
#[cfg(test)]
fn encrypt(data: &SessionData, passphrase: &str) -> Result<Vec<u8>> {
    let mut header = [0u8; HEADER];
    header[..8].copy_from_slice(MAGIC);
    use ring::rand::{SecureRandom, SystemRandom};
    SystemRandom::new()
        .fill(&mut header[8..])
        .map_err(|_| "安全随机数不可用")?;
    let cipher = key(passphrase, &header[8..24])?;
    let nonce = aead::Nonce::assume_unique_for_key(header[24..].try_into()?);
    let mut body = Zeroizing::new(serde_json::to_vec(data).map_err(|_| "会话序列化失败")?);
    if body.len() > LIMIT - HEADER - 16 {
        return Err("会话数据过大".into());
    }
    cipher
        .seal_in_place_append_tag(nonce, aead::Aad::from(&header), &mut *body)
        .map_err(|_| "会话加密失败")?;
    let mut out = header.to_vec();
    out.extend_from_slice(&body);
    Ok(out)
}
fn decrypt(bytes: &[u8], passphrase: &str) -> Result<SessionData> {
    if !(HEADER + 16..=LIMIT).contains(&bytes.len()) || !bytes.starts_with(MAGIC) {
        return Err("不支持或已损坏的本地会话".into());
    }
    let cipher = key(passphrase, &bytes[8..24])?;
    let nonce = aead::Nonce::assume_unique_for_key(bytes[24..HEADER].try_into()?);
    let mut body = Zeroizing::new(bytes[HEADER..].to_vec());
    let plain = cipher
        .open_in_place(nonce, aead::Aad::from(&bytes[..HEADER]), &mut body)
        .map_err(|_| "本地解锁密码错误或会话已损坏")?;
    serde_json::from_slice(plain).map_err(|_| "本地会话格式无效".into())
}
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum CacheState {
    #[default]
    Missing,
    Legacy,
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
        Ok(Some(bytes)) if bytes.starts_with(CURRENT) && bytes.len() <= LIMIT => CacheState::Saved,
        Ok(Some(bytes)) if bytes.starts_with(MAGIC) && bytes.len() <= LIMIT => CacheState::Legacy,
        _ => CacheState::Invalid,
    }
}

pub fn save(ws: &Workspace, data: &SessionData) -> Result<()> {
    // Same atomic, owner-only slot as v1. Do not keep a second copy of the token.
    let payload = Zeroizing::new(serde_json::to_vec(data).map_err(|_| "会话序列化失败")?);
    if payload.len() > LIMIT - CURRENT.len() {
        return Err("会话数据过大".into());
    }
    let mut bytes = Zeroizing::new(CURRENT.to_vec());
    bytes.extend_from_slice(&payload);
    storage(ws)?
        .store_data(SLOT, &bytes)
        .map_err(|_| "无法保存本地会话".into())
}

pub fn load(ws: &Workspace, migration_password: Option<&str>) -> Result<SessionData> {
    let bytes = read(ws)?.ok_or("没有已保存的会话，请先登录 Apple ID")?;
    if bytes.len() > LIMIT {
        return Err("本地会话文件过大".into());
    }
    if let Some(payload) = bytes.strip_prefix(CURRENT) {
        if migration_password.is_some() {
            return Err("旧会话已迁移，请直接重试连接".into());
        }
        serde_json::from_slice(payload).map_err(|_| "本地会话格式无效，请重新登录".into())
    } else if bytes.starts_with(MAGIC) {
        decrypt(
            &bytes,
            migration_password.ok_or("请在 Web 设置中完成旧会话的一次性迁移")?,
        )
    } else {
        Err("不支持或已损坏的本地会话，请重新登录".into())
    }
}

pub fn clear(ws: &Workspace) -> Result<()> {
    storage(ws)?
        .delete(SLOT)
        .map_err(|_| "无法删除本地会话".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Scratch;
    use std::os::unix::fs::PermissionsExt;

    fn sample() -> SessionData {
        SessionData {
            email: "test@example.invalid".into(),
            server: "https://example.invalid".into(),
            team: Some("TEST".into()),
            token: "synthetic-session-value".into(),
            adsid: "123".into(),
            duration: 1,
            expiry: 2,
        }
    }

    #[test]
    fn persisted_session_is_owner_only_and_needs_no_password() {
        let root = Scratch::new(&std::env::temp_dir()).unwrap();
        let ws = Workspace::open(root.0.clone()).unwrap();
        let data = sample();
        assert_eq!(status(&ws), CacheState::Missing);
        save(&ws, &data).unwrap();
        assert_eq!(status(&ws), CacheState::Saved);
        assert_eq!(load(&ws, None).unwrap().token, data.token);
        let files = std::fs::read_dir(ws.root.join("session")).unwrap();
        let paths: Vec<_> = files.map(|e| e.unwrap().path()).collect();
        assert_eq!(paths.len(), 1);
        assert_eq!(
            std::fs::metadata(&paths[0]).unwrap().permissions().mode() & 0o777,
            0o600
        );
        clear(&ws).unwrap();
        assert_eq!(status(&ws), CacheState::Missing);
    }

    #[test]
    fn legacy_migration_is_explicit_and_atomic() {
        let root = Scratch::new(&std::env::temp_dir()).unwrap();
        let ws = Workspace::open(root.0.clone()).unwrap();
        let data = sample();
        let pass = "local-test-passphrase";
        let sealed = encrypt(&data, pass).unwrap();
        storage(&ws).unwrap().store_data(SLOT, &sealed).unwrap();
        assert_eq!(status(&ws), CacheState::Legacy);
        assert!(load(&ws, None).is_err());
        assert!(load(&ws, Some("different-passphrase")).is_err());
        assert_eq!(&**read(&ws).unwrap().unwrap(), &sealed);
        let migrated = load(&ws, Some(pass)).unwrap();
        assert_eq!(migrated.token, data.token);
        save(&ws, &migrated).unwrap();
        assert_eq!(status(&ws), CacheState::Saved);
        assert_eq!(load(&ws, None).unwrap().token, data.token);
        assert!(load(&ws, Some(pass)).is_err());
    }

    #[test]
    fn legacy_encryption_authenticates_data_and_password() {
        let data = sample();
        let pass = "local-test-passphrase";
        let sealed = encrypt(&data, pass).unwrap();
        assert!(
            !sealed
                .windows(data.token.len())
                .any(|s| s == data.token.as_bytes())
        );
        assert_eq!(decrypt(&sealed, pass).unwrap().token, data.token);
        let mut tampered = sealed;
        *tampered.last_mut().unwrap() ^= 1;
        assert!(decrypt(&tampered, pass).is_err());
        assert!(encrypt(&data, "short").is_err());
    }
}
