//! All persistent material stays under a private directory, not in the project or logs.
use crate::{Result, profiles::fingerprint};
use isideload::util::storage::SideloadingStorage;
use ring::rand::{SecureRandom, SystemRandom};
use rootcause::{Report, prelude::*};
use std::{
    ffi::OsStr,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

/// Share the already-supported local listening socket between Web and CLI.
/// It is released by the OS even if a shortcut is terminated.
pub const LOCAL_ENDPOINT: &str = "127.0.0.1:8765";
const ATOMIC_TEMP_PREFIX: &str = ".tmp-";

pub async fn reserve_instance() -> Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind(LOCAL_ENDPOINT)
        .await
        .map_err(|e| {
            format!("无法取得 SideRescue 本地运行锁（请停止其他 Web/CLI 实例）：{e}").into()
        })
}

pub fn random_id() -> Result<String> {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "secure randomness unavailable")?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
fn has_random_suffix(name: &OsStr, prefix: &[u8]) -> bool {
    name.as_encoded_bytes()
        .strip_prefix(prefix)
        .is_some_and(|id| {
            id.len() == 64 && id.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}
pub fn private_dir(path: &Path) -> Result<()> {
    if !path.exists() {
        fs::DirBuilder::new().mode(0o700).create(path)?;
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err("private directory is not a real directory".into());
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or("missing parent directory")?;
    let tmp = parent.join(format!("{ATOMIC_TEMP_PREFIX}{}", random_id()?));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}
#[derive(Clone)]
pub struct Storage {
    root: PathBuf,
}
impl Storage {
    pub fn new(root: PathBuf) -> Result<Self> {
        private_dir(&root)?;
        Ok(Self { root })
    }
    fn path(&self, key: &str) -> PathBuf {
        self.root.join(fingerprint(key.as_bytes()))
    }

    /// Call while holding the instance socket, so no write is using these files.
    pub fn remove_stale_writes(&self) -> Result<()> {
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            if has_random_suffix(&entry.file_name(), ATOMIC_TEMP_PREFIX.as_bytes())
                && entry.file_type()?.is_file()
            {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }
}
impl SideloadingStorage for Storage {
    fn store(&self, key: &str, value: &str) -> std::result::Result<(), Report> {
        self.store_data(key, value.as_bytes())
    }
    fn retrieve(&self, key: &str) -> std::result::Result<Option<String>, Report> {
        self.retrieve_data(key)?
            .map(|v| String::from_utf8(v).map_err(|_| report!("invalid storage text")))
            .transpose()
    }
    fn store_data(&self, key: &str, data: &[u8]) -> std::result::Result<(), Report> {
        atomic_write(&self.path(key), data).map_err(|_| report!("private storage write failed"))
    }
    fn retrieve_data(&self, key: &str) -> std::result::Result<Option<Vec<u8>>, Report> {
        let p = self.path(key);
        match fs::symlink_metadata(&p) {
            Ok(m) if m.is_file() && !m.file_type().is_symlink() && m.len() <= 1024 * 1024 => {
                fs::read(p)
                    .map(Some)
                    .map_err(|_| report!("private storage read failed"))
            }
            Ok(_) => Err(report!("invalid private storage file")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(report!("private storage read failed")),
        }
    }
    fn delete(&self, key: &str) -> std::result::Result<(), Report> {
        match fs::remove_file(self.path(key)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(report!("private storage delete failed")),
        }
    }
}
pub struct Workspace {
    pub root: PathBuf,
    pub pairing: PathBuf,
    pub p12: PathBuf,
    pub ipa: PathBuf,
}
impl Workspace {
    pub fn open(root: PathBuf) -> Result<Self> {
        private_dir(&root)?;
        Ok(Self {
            pairing: root.join("pairing.plist"),
            p12: root.join("incoming.p12"),
            ipa: root.join("incoming.ipa"),
            root,
        })
    }
    pub fn default_path() -> Result<PathBuf> {
        Ok(
            PathBuf::from(std::env::var_os("HOME").ok_or("HOME is unavailable")?)
                .join(".siderescue"),
        )
    }
    pub fn account_storage(&self, namespace: &str) -> Result<Storage> {
        Storage::new(self.root.join(namespace))
    }
}
pub struct Scratch(pub PathBuf);
impl Scratch {
    pub fn new(root: &Path) -> Result<Self> {
        let path = root.join(format!("work-{}", random_id()?));
        private_dir(&path)?;
        Ok(Self(path))
    }

    pub fn remove_stale(root: &Path) -> Result<()> {
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            if has_random_suffix(&entry.file_name(), b"work-") && entry.file_type()?.is_dir() {
                fs::remove_dir_all(entry.path())?;
            }
        }
        Ok(())
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_only_removes_owned_work_directories() {
        let state = Scratch::new(&std::env::temp_dir()).unwrap();
        let orphan = Scratch::new(&state.0).unwrap();
        fs::write(orphan.0.join("upload"), b"temporary").unwrap();
        let nearby = state.0.join("work-keep");
        fs::create_dir(&nearby).unwrap();
        let symlink = state.0.join(format!("work-{}", random_id().unwrap()));
        std::os::unix::fs::symlink(&nearby, &symlink).unwrap();
        let file = state.0.join(format!("work-{}", random_id().unwrap()));
        fs::write(&file, b"keep").unwrap();

        Scratch::remove_stale(&state.0).unwrap();

        assert!(!orphan.0.exists());
        assert!(nearby.is_dir());
        assert!(symlink.is_symlink());
        assert!(file.is_file());
    }
}
