//! Device-scoped records for writes that may outlive the local process.
use crate::{
    Result,
    device::App,
    ipa::{ExtensionMode, VerifiedIpa},
    managed, profiles,
    storage::{Storage, Workspace},
};
use isideload::util::storage::SideloadingStorage;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::{BTreeMap, BTreeSet};

const LEGACY_REFRESH: &str = "pending-profile-refresh";
pub const CHECK_PENDING_REFRESH: &str = "上次续签待核对，请先读取设备清单";

fn read_record<T: DeserializeOwned>(store: &Storage, key: &str) -> Result<Option<T>> {
    store
        .retrieve_data(key)
        .map_err(|_| "无法读取设备操作记录")?
        .map(|data| serde_json::from_slice(&data).map_err(|_| "设备操作记录已损坏".into()))
        .transpose()
}

#[derive(Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RefreshReadback {
    Waiting {
        message: String,
    },
    Partial {
        message: String,
        profiles: BTreeMap<String, bool>,
    },
    Complete {
        message: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum PendingProfile {
    Named {
        bundle_id: String,
        fingerprint: String,
    },
    Legacy(String),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingRefresh {
    device: String,
    profiles: Vec<PendingProfile>,
    #[serde(skip)]
    legacy_slot: bool,
}

impl PendingRefresh {
    pub fn read(ws: &Workspace, udid: &str) -> Result<Option<Self>> {
        let store = ws.account_storage("refresh")?;
        let device = profiles::fingerprint(udid.as_bytes());
        if let Some(record) = read_record::<Self>(&store, &device)? {
            if record.device != device {
                return Err("续签记录的设备标识不一致".into());
            }
            return Ok(Some(record));
        }
        let legacy = read_record::<Self>(&store, LEGACY_REFRESH)?;
        Ok(legacy
            .filter(|record| record.device == device)
            .map(|mut record| {
                record.legacy_slot = true;
                record
            }))
    }

    pub fn begin(ws: &Workspace, udid: &str, fresh: &[(&str, &[u8])]) -> Result<()> {
        let pending = Self {
            device: profiles::fingerprint(udid.as_bytes()),
            profiles: fresh
                .iter()
                .map(|(bundle_id, raw)| PendingProfile::Named {
                    bundle_id: (*bundle_id).into(),
                    fingerprint: profiles::fingerprint(raw),
                })
                .collect(),
            legacy_slot: false,
        };
        ws.account_storage("refresh")?
            .store_data(&pending.device, &serde_json::to_vec(&pending)?)
            .map_err(|_| "无法记录续签操作".into())
    }

    pub fn clear(ws: &Workspace, udid: &str) -> Result<()> {
        Self::delete(ws, &profiles::fingerprint(udid.as_bytes()))
    }

    fn delete(ws: &Workspace, key: &str) -> Result<()> {
        ws.account_storage("refresh")?
            .delete(key)
            .map_err(|_| "无法清除待核对的续签记录".into())
    }

    pub fn reconcile(
        &self,
        ws: &Workspace,
        raw: &[Vec<u8>],
        failed: usize,
        acknowledge_partial: bool,
    ) -> Result<RefreshReadback> {
        if failed != 0 {
            return Err("上次续签待核对。请重新读取未解析的描述文件。".into());
        }
        let total = self.profiles.len();
        if total == 0 {
            return Err("待核对的续签记录已损坏".into());
        }
        let observed: BTreeSet<_> = raw.iter().map(|p| profiles::fingerprint(p)).collect();
        let mut verified = 0;
        let mut profiles = BTreeMap::new();
        for profile in &self.profiles {
            let (bundle_id, fingerprint) = match profile {
                PendingProfile::Named {
                    bundle_id,
                    fingerprint,
                } => (Some(bundle_id), fingerprint),
                PendingProfile::Legacy(fingerprint) => (None, fingerprint),
            };
            let present = observed.contains(fingerprint);
            verified += usize::from(present);
            if let Some(bundle_id) = bundle_id {
                profiles.insert(bundle_id.clone(), present);
            }
        }
        let summary = format!("上次续签已读回 {verified}/{total} 份描述文件。");
        if verified < total && !acknowledge_partial {
            return Ok(RefreshReadback::Partial {
                message: summary + "请在 iPhone 核对应用后确认处理。",
                profiles,
            });
        }
        let key = if self.legacy_slot {
            LEGACY_REFRESH
        } else {
            &self.device
        };
        Self::delete(ws, key)?;
        let detail = if verified == total {
            "请在 iPhone 核对应用有效期。"
        } else {
            "已完成核对，可以重新选择应用续签。"
        };
        Ok(RefreshReadback::Complete {
            message: summary + detail,
        })
    }
}

// A successful install describes which extension IDs actually need their own
// profile. Historical profiles may outlive the extension on the device.
#[derive(Default, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct InstallModes(BTreeMap<String, InstalledMode>);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InstalledMode {
    team: String,
    identifier: String,
    version: String,
    pub mode: ExtensionMode,
    extensions: BTreeSet<String>,
}

impl InstalledMode {
    pub fn has_extensions(&self) -> bool {
        !self.extensions.is_empty()
    }

    pub fn registered(&self) -> impl Iterator<Item = &String> {
        self.extensions
            .iter()
            .filter(|_| matches!(self.mode, ExtensionMode::Separate | ExtensionMode::Custom))
    }
}

impl InstallModes {
    pub fn read(ws: &Workspace, udid: &str) -> Result<Self> {
        Ok(read_record(&ws.account_storage("install-modes")?, udid)?.unwrap_or_default())
    }

    pub fn get(&self, app: &App, team: &str) -> Option<&InstalledMode> {
        self.0.get(&app.id).filter(|saved| {
            saved.team == team
                && saved.version == app.version
                && app
                    .application_identifier
                    .as_ref()
                    .is_none_or(|id| id == &saved.identifier)
        })
    }

    pub fn record(
        ws: &Workspace,
        udid: &str,
        apps: &[App],
        id: &str,
        mode: ExtensionMode,
        verified: &VerifiedIpa,
    ) -> Result<()> {
        let main = verified
            .profiles
            .iter()
            .find(|p| p.bundle_id == id)
            .ok_or("缺少主描述文件，无法记录安装模式")?;
        let identifier = main
            .entitlements
            .get("application-identifier")
            .and_then(plist::Value::as_string)
            .ok_or("缺少应用签名标识，无法记录安装模式")?;
        let app = apps
            .iter()
            .find(|a| {
                managed::matches_main(a, main)
                    && a.application_identifier
                        .as_deref()
                        .is_none_or(|value| value == identifier)
            })
            .ok_or("设备读回的 App 身份不匹配，未更新安装模式")?;
        let mut modes = Self::read(ws, udid)?;
        modes.0.insert(
            id.into(),
            InstalledMode {
                team: main.team.clone(),
                identifier: identifier.into(),
                version: app.version.clone(),
                mode,
                extensions: verified.extensions.keys().cloned().collect(),
            },
        );
        ws.account_storage("install-modes")?
            .store_data(udid, &serde_json::to_vec(&modes)?)
            .map_err(|_| "无法保存安装模式，续签前请核对扩展清单".into())
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PendingInstalls {
    // Bundle ID to owned AFC staging nonce, stored under this device's key.
    pub stages: BTreeMap<String, String>,
}

impl PendingInstalls {
    pub fn read(ws: &Workspace, udid: &str) -> Result<Self> {
        Ok(read_record(&ws.account_storage("install")?, udid)?.unwrap_or_default())
    }

    pub fn save(&self, ws: &Workspace, udid: &str) -> Result<()> {
        let store = ws.account_storage("install")?;
        let result = if self.stages.is_empty() {
            store.delete(udid)
        } else {
            store.store_data(udid, &serde_json::to_vec(self)?)
        };
        result.map_err(|_| "无法保存安装待核对记录".into())
    }

    pub fn clear(&mut self, ws: &Workspace, udid: &str, bundle_id: &str) -> Result<()> {
        let Some(nonce) = self.stages.remove(bundle_id) else {
            return Ok(());
        };
        if let Err(e) = self.save(ws, udid) {
            self.stages.insert(bundle_id.into(), nonce);
            return Err(e);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Scratch;

    #[test]
    fn refresh_readback_survives_restart_and_only_changes_its_device() {
        let root = Scratch::new(&std::env::temp_dir()).unwrap();
        let ws = Workspace::open(root.0.clone()).unwrap();
        let raw = vec![b"first".to_vec(), b"second".to_vec()];
        let writes = [
            ("example.app", raw[0].as_slice()),
            ("example.app.ext", raw[1].as_slice()),
        ];
        PendingRefresh::begin(&ws, "phone-a", &writes).unwrap();
        assert!(PendingRefresh::read(&ws, "phone-b").unwrap().is_none());
        PendingRefresh::begin(&ws, "phone-b", &writes).unwrap();
        let ws = Workspace::open(root.0.clone()).unwrap();
        let pending = PendingRefresh::read(&ws, "phone-a").unwrap().unwrap();
        assert!(pending.reconcile(&ws, &raw, 1, true).is_err());
        for verified in 0..2 {
            let RefreshReadback::Partial { message, profiles } =
                pending.reconcile(&ws, &raw[..verified], 0, false).unwrap()
            else {
                panic!("partial readback must wait for confirmation");
            };
            assert!(message.contains(&format!("{verified}/2")));
            assert_eq!(profiles["example.app"], verified == 1);
            assert!(!profiles["example.app.ext"]);
            assert!(PendingRefresh::read(&ws, "phone-a").unwrap().is_some());
        }
        assert!(matches!(pending.reconcile(&ws, &raw[..1], 0, true),
            Ok(RefreshReadback::Complete { message }) if message.contains("1/2")));
        assert!(PendingRefresh::read(&ws, "phone-a").unwrap().is_none());
        let pending = PendingRefresh::read(&ws, "phone-b").unwrap().unwrap();
        assert!(matches!(pending.reconcile(&ws, &raw, 0, false),
            Ok(RefreshReadback::Complete { message }) if message.contains("2/2")));
        assert!(PendingRefresh::read(&ws, "phone-b").unwrap().is_none());
    }

    #[test]
    fn legacy_refresh_record_only_blocks_its_device() {
        let root = Scratch::new(&std::env::temp_dir()).unwrap();
        let ws = Workspace::open(root.0.clone()).unwrap();
        let store = ws.account_storage("refresh").unwrap();
        let record = serde_json::json!({
            "device": profiles::fingerprint(b"phone-a"),
            "profiles": [profiles::fingerprint(b"missing-profile")],
        });
        store
            .store_data(LEGACY_REFRESH, &serde_json::to_vec(&record).unwrap())
            .unwrap();
        assert!(PendingRefresh::read(&ws, "phone-b").unwrap().is_none());
        let pending = PendingRefresh::read(&ws, "phone-a").unwrap().unwrap();
        assert!(matches!(pending.reconcile(&ws, &[], 0, false),
            Ok(RefreshReadback::Partial { message, profiles }) if message.contains("0/1") && profiles.is_empty()));
        assert!(PendingRefresh::read(&ws, "phone-a").unwrap().is_some());
        assert!(matches!(
            pending.reconcile(&ws, &[], 0, true),
            Ok(RefreshReadback::Complete { .. })
        ));
        assert!(store.retrieve_data(LEGACY_REFRESH).unwrap().is_none());
    }

    #[test]
    fn clearing_one_install_preserves_other_apps_and_devices() {
        let root = Scratch::new(&std::env::temp_dir()).unwrap();
        let ws = Workspace::open(root.0.clone()).unwrap();
        let mut pending = PendingInstalls::default();
        pending
            .stages
            .insert("example.first".into(), "a".repeat(64));
        pending.save(&ws, "phone-a").unwrap();
        pending.save(&ws, "phone-b").unwrap();
        pending
            .stages
            .insert("example.second".into(), "b".repeat(64));
        pending.save(&ws, "phone-a").unwrap();
        let mut pending = PendingInstalls::read(&ws, "phone-a").unwrap();
        pending.clear(&ws, "phone-a", "example.first").unwrap();
        let same_device = PendingInstalls::read(&ws, "phone-a").unwrap();
        let other_device = PendingInstalls::read(&ws, "phone-b").unwrap();
        assert_eq!(
            same_device.stages.keys().collect::<Vec<_>>(),
            &["example.second"]
        );
        assert_eq!(
            other_device.stages.keys().collect::<Vec<_>>(),
            &["example.first"]
        );
    }
}
