//! Optional local encryption of the application's own scoped developer session.
//! Never persist the Apple password, OTP, or GrandSlam account state.
use crate::{
    Result,
    storage::{Storage, Workspace},
};
use isideload::util::storage::SideloadingStorage;
use ring::{
    aead, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU32;
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 8] = b"SRSES001";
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
fn encrypt(data: &SessionData, passphrase: &str) -> Result<Vec<u8>> {
    let mut header = [0u8; HEADER];
    header[..8].copy_from_slice(MAGIC);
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
fn storage(ws: &Workspace) -> Result<Storage> {
    ws.account_storage("session")
}
pub fn exists(ws: &Workspace) -> Result<bool> {
    storage(ws)?
        .retrieve_data(SLOT)
        .map(|v| v.is_some())
        .map_err(|_| "无法读取本地会话".into())
}
pub fn save(ws: &Workspace, data: &SessionData, passphrase: &str) -> Result<()> {
    let encrypted = encrypt(data, passphrase)?;
    storage(ws)?
        .store_data(SLOT, &encrypted)
        .map_err(|_| "无法保存加密会话".into())
}
pub fn load(ws: &Workspace, passphrase: &str) -> Result<SessionData> {
    let encrypted = storage(ws)?
        .retrieve_data(SLOT)
        .map_err(|_| "无法读取本地会话")?
        .ok_or("没有已保存的会话")?;
    decrypt(&encrypted, passphrase)
}
pub fn clear(ws: &Workspace) -> Result<()> {
    storage(ws)?
        .delete(SLOT)
        .map_err(|_| "无法删除本地会话".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encrypted_session_authenticates_data_and_password() {
        let data = SessionData {
            email: "test@example.invalid".into(),
            server: "https://example.invalid".into(),
            team: Some("TEST".into()),
            token: "synthetic-session-value".into(),
            adsid: "123".into(),
            duration: 1,
            expiry: 2,
        };
        let pass = "local-test-passphrase";
        let sealed = encrypt(&data, pass).unwrap();
        assert!(
            !sealed
                .windows(data.token.len())
                .any(|s| s == data.token.as_bytes())
        );
        assert_eq!(decrypt(&sealed, pass).unwrap().token, data.token);
        assert!(decrypt(&sealed, "different-passphrase").is_err());
        let mut tampered = sealed;
        *tampered.last_mut().unwrap() ^= 1;
        assert!(decrypt(&tampered, pass).is_err());
        assert!(encrypt(&data, "short").is_err());
    }
}
