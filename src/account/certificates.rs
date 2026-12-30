//! Display the existing iOS signing identities without making a signing request.
use super::{
    Account, AppIdsApi, DevelopmentCertificate, Identifier, P12_SELECTION, Team, p12_key_slot,
    read_signing_key,
};
use crate::{Result, profiles, storage::Storage};
use isideload::util::storage::SideloadingStorage;
use rsa::pkcs1::EncodeRsaPublicKey;
use serde::Serialize;
use x509_cert::{Certificate, der::Decode};

#[derive(Clone, Copy, Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
enum KeyStatus {
    Available,
    Missing,
    Invalid,
    Unknown,
}

#[derive(Clone, Serialize)]
struct Cert {
    fingerprint: Option<String>,
    serial: Option<String>,
    name: String,
    expires: Option<String>,
    status: Option<String>,
    active: bool,
    current: bool,
    p12_imported: bool,
    local_key: KeyStatus,
    // Keep only the public part for switching back without another Apple request.
    #[serde(skip)]
    public_key: Option<Vec<u8>>,
}

impl From<DevelopmentCertificate> for Cert {
    fn from(c: DevelopmentCertificate) -> Self {
        let active = c.is_active();
        let content = c.cert_content.as_ref().map(|d| d.as_ref());
        let public_key = content
            .and_then(|der| Certificate::from_der(der).ok())
            .and_then(|cert| {
                cert.tbs_certificate
                    .subject_public_key_info
                    .subject_public_key
                    .as_bytes()
                    .map(<[u8]>::to_vec)
            });
        Self {
            fingerprint: content.map(profiles::fingerprint),
            serial: c.serial_number,
            name: c
                .name
                .filter(|s| !s.is_empty())
                .or(c.machine_name)
                .unwrap_or_default(),
            expires: c.expiration_date.map(|d| d.to_xml_format()),
            status: c.status,
            active,
            current: false,
            p12_imported: false,
            local_key: KeyStatus::Unknown,
            public_key,
        }
    }
}

#[derive(Clone, Serialize)]
pub struct PortalView {
    pub team: Team,
    certs: Vec<Cert>,
    pub ids: Option<Vec<Identifier>>,
    max_ids: Option<u64>,
    available_ids: Option<i64>,
    #[serde(skip)]
    pub p12_selected: bool,
    signing_issue: Option<&'static str>,
}

// The original key belongs to the account/team. Imported keys belong to an
// exact certificate, even when Apple issues two certificates for one key.
fn public_key(storage: &Storage, slot: &str) -> Result<Option<Vec<u8>>> {
    read_signing_key(storage, slot)?
        .map(|key| Ok(key.to_public_key().to_pkcs1_der()?.as_bytes().to_vec()))
        .transpose()
}

impl PortalView {
    fn new(team: Team, certs: Vec<DevelopmentCertificate>) -> Self {
        Self {
            team,
            certs: certs.into_iter().map(Cert::from).collect(),
            ids: None,
            max_ids: None,
            available_ids: None,
            p12_selected: false,
            signing_issue: None,
        }
    }

    pub fn keep_app_ids(&mut self, previous: Option<Self>) {
        if let Some(old) = previous.filter(|old| old.team.id == self.team.id) {
            self.ids = old.ids;
            self.max_ids = old.max_ids;
            self.available_ids = old.available_ids;
        }
    }

    fn mark_keys(&mut self, storage: &Storage, local_slot: &str) {
        let selected = storage.retrieve(P12_SELECTION);
        let legacy = storage.retrieve(super::LEGACY_SELECTION);
        let original = public_key(storage, local_slot);
        let pinned = selected.as_ref().ok().and_then(|v| v.as_deref());
        let previous = legacy.as_ref().ok().and_then(|v| v.as_deref());
        self.p12_selected = pinned.is_some();
        let mut matches = 0;
        let mut unreadable = false;
        for cert in &mut self.certs {
            cert.current = false;
            cert.p12_imported = false;
            cert.local_key = KeyStatus::Unknown;
            let Some(fp) = cert.fingerprint.as_deref() else {
                continue;
            };
            let imported = public_key(storage, &p12_key_slot(fp));
            let selected_here = pinned == Some(fp);
            let legacy_here = previous == Some(fp);
            cert.p12_imported = selected_here || legacy_here || matches!(imported, Ok(Some(_)));
            let Some(key) = &cert.public_key else {
                unreadable |= cert.active && pinned.or(previous).is_none_or(|id| id == fp);
                continue;
            };
            let local_match = original.as_ref().is_ok_and(|k| k.as_ref() == Some(key));
            let imported_match = imported.as_ref().is_ok_and(|k| k.as_ref() == Some(key));
            cert.local_key = if selected_here && !imported_match {
                if matches!(imported, Ok(None)) {
                    KeyStatus::Missing
                } else {
                    KeyStatus::Invalid
                }
            } else if local_match || imported_match {
                KeyStatus::Available
            } else if original.is_err()
                || !matches!(imported, Ok(None))
                || (legacy_here && matches!(original, Ok(Some(_))))
            {
                KeyStatus::Invalid
            } else {
                KeyStatus::Missing
            };
            cert.current = cert.active
                && if pinned.is_some() {
                    selected_here && imported_match
                } else {
                    local_match && previous.is_none_or(|id| id == fp)
                };
            matches += usize::from(cert.current);
        }
        self.signing_issue = if selected.is_err() || (pinned.is_none() && legacy.is_err()) {
            Some("无法读取本地签名身份，请检查本地存储。")
        } else if unreadable {
            Some("无法核对开发证书内容，请刷新后重试。")
        } else if matches > 1 {
            Some("多张有效证书匹配同一私钥，请导入目标证书的 P12。")
        } else if matches == 1 {
            None
        } else if pinned.is_some() {
            Some("已选择的 P12 无法用于签名，请核对证书和私钥，或切回原签名身份。")
        } else if previous.is_some() || original.is_err() {
            Some("原签名身份不可用，请核对证书和本地私钥。")
        } else {
            Some("原签名身份没有匹配的有效证书，可导入对应的 P12。")
        };
        if self.signing_issue.is_some() {
            for cert in &mut self.certs {
                cert.current = false;
            }
        }
    }
}

impl Account {
    pub fn has_selected_p12(&self, ws: &super::Workspace) -> bool {
        self.signing_namespace()
            .and_then(|name| ws.account_storage(&name))
            .is_ok_and(|storage| {
                storage
                    .retrieve_data(P12_SELECTION)
                    .is_ok_and(|v| v.is_some())
            })
    }

    pub fn update_identity(&self, portal: &mut PortalView, storage: &Storage) {
        portal.mark_keys(storage, &self.key_slot());
    }

    pub(super) fn certificate_view(
        &self,
        team: Team,
        certs: Vec<DevelopmentCertificate>,
        storage: &Storage,
    ) -> PortalView {
        let mut portal = PortalView::new(team, certs);
        self.update_identity(&mut portal, storage);
        portal
    }

    pub async fn portal(&mut self, storage: &Storage) -> Result<PortalView> {
        let team = self.team()?;
        let certs = self.ios_certificates().await?;
        let mut portal = self.certificate_view(Team::from(&team), certs, storage);
        // App ID quota is independent of the certificate list.
        if let Ok(ids) = self.dev.list_app_ids(&team, None).await {
            portal.ids = Some(ids.app_ids.iter().map(Identifier::from).collect());
            portal.max_ids = ids.max_quantity;
            portal.available_ids = ids.available_quantity;
        }
        Ok(portal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        account::{LEGACY_SELECTION, p12::tests::fixture, save_p12_key, tests::fixture_account},
        storage::{Scratch, Workspace},
    };
    use isideload::sideload::cert_identity::CertificateIdentity;
    use rsa::pkcs8::EncodePrivateKey;
    use std::time::{Duration, SystemTime};
    use x509_cert::der::Encode;

    fn record(identity: &CertificateIdentity) -> DevelopmentCertificate {
        let mut item: DevelopmentCertificate = serde_json::from_str("{}").unwrap();
        item.name = Some("Same name".into());
        item.cert_content = Some(identity.certificate.to_der().unwrap().into());
        item.expiration_date = Some((SystemTime::now() + Duration::from_secs(3600)).into());
        item
    }

    #[tokio::test]
    async fn active_identity_follows_import_restore_and_team_not_certificate_name() {
        let root = Scratch::new(&std::env::temp_dir()).unwrap();
        let ws = Workspace::open(root.0.clone()).unwrap();
        let mut account = fixture_account(&ws).await;
        let storage = ws
            .account_storage(&account.signing_namespace().unwrap())
            .unwrap();
        let local = fixture();
        let other = fixture();
        let certs = vec![record(&local), record(&other)];
        let team = Team::from(&account.team().unwrap());
        let mut portal = account.certificate_view(team.clone(), certs.clone(), &storage);
        assert!(
            portal
                .certs
                .iter()
                .all(|c| !c.current && c.local_key == KeyStatus::Missing)
        );
        let slot = account.key_slot();
        assert!(storage.retrieve_data(&slot).unwrap().is_none());
        storage
            .store_data(&slot, local.private_key.to_pkcs8_der().unwrap().as_bytes())
            .unwrap();
        account.update_identity(&mut portal, &storage);
        assert!(portal.certs[0].current && !portal.certs[1].current);
        let fp = portal.certs[1].fingerprint.clone().unwrap();
        save_p12_key(&storage, &fp, &other.private_key).unwrap();
        let storage = ws
            .account_storage(&account.signing_namespace().unwrap())
            .unwrap();
        assert!(account.has_selected_p12(&ws));
        let mut portal = account.certificate_view(team, certs, &storage);
        assert!(portal.certs[1].current && portal.certs[1].p12_imported);
        assert!(!portal.certs[0].current && !portal.certs[0].p12_imported);
        assert!(
            portal
                .certs
                .iter()
                .all(|c| c.local_key == KeyStatus::Available)
        );
        let json = serde_json::to_value(&portal).unwrap();
        assert!(json["certs"][1].get("public_key").is_none());
        assert_eq!(json["certs"][1]["local_key"], "available");
        let mut second = account.team().unwrap();
        second.team_id = "OTHER".into();
        account.teams.push(second);
        account.choose("OTHER").unwrap();
        assert!(!account.has_selected_p12(&ws));
        account.choose("TEAM").unwrap();
        Account::restore_signing_identity(&storage).unwrap();
        account.update_identity(&mut portal, &storage);
        assert!(!account.has_selected_p12(&ws));
        assert!(portal.certs[0].current && !portal.certs[1].current);
        assert!(portal.certs[1].p12_imported);
        assert_eq!(portal.certs[1].local_key, KeyStatus::Available);
    }

    #[tokio::test]
    async fn pinned_identity_never_falls_back_when_unavailable_or_inactive() {
        let root = Scratch::new(&std::env::temp_dir()).unwrap();
        let ws = Workspace::open(root.0.clone()).unwrap();
        let account = fixture_account(&ws).await;
        let storage = ws
            .account_storage(&account.signing_namespace().unwrap())
            .unwrap();
        let id = fixture();
        let mut cert = record(&id);
        let team = Team::from(&account.team().unwrap());
        let key = id.private_key.to_pkcs8_der().unwrap();
        storage
            .store_data(&account.key_slot(), key.as_bytes())
            .unwrap();
        let fp = profiles::fingerprint(cert.cert_content.as_ref().unwrap().as_ref());
        let mut portal =
            account.certificate_view(team.clone(), vec![cert.clone(), cert.clone()], &storage);
        assert!(portal.signing_issue.unwrap().contains("多张"));
        assert!(!portal.certs.iter().any(|c| c.current));
        storage.store(LEGACY_SELECTION, &fp).unwrap();
        portal = account.certificate_view(team.clone(), vec![cert.clone()], &storage);
        assert!(portal.certs[0].current && portal.certs[0].p12_imported && !portal.p12_selected);
        storage.store(P12_SELECTION, &fp).unwrap();
        account.update_identity(&mut portal, &storage);
        assert!(!portal.certs[0].current && portal.signing_issue.is_some());
        assert_eq!(portal.certs[0].local_key, KeyStatus::Missing);
        storage.store_data(&p12_key_slot(&fp), b"invalid").unwrap();
        account.update_identity(&mut portal, &storage);
        assert_eq!(portal.certs[0].local_key, KeyStatus::Invalid);
        save_p12_key(&storage, &fp, &fixture().private_key).unwrap();
        account.update_identity(&mut portal, &storage);
        assert!(!portal.certs[0].current);
        assert_eq!(portal.certs[0].local_key, KeyStatus::Invalid);
        save_p12_key(&storage, &fp, &id.private_key).unwrap();
        cert.status = Some("revoked".into());
        let revoked = account.certificate_view(team.clone(), vec![cert.clone()], &storage);
        assert!(revoked.certs[0].p12_imported && !revoked.certs[0].current);
        assert!(revoked.p12_selected && revoked.signing_issue.is_some());
        cert.cert_content = None;
        let missing = account.certificate_view(team, vec![cert], &storage);
        assert!(!missing.certs[0].current && !missing.certs[0].p12_imported);
        assert_eq!(missing.certs[0].local_key, KeyStatus::Unknown);
    }
}
