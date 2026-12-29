//! Shared signing with a development profile downloaded from the current Apple team.
use crate::{Result, device::App, ipa, macho_entitlements, profiles, storage::Workspace};
use apple_codesign_quick::{
    BundleSigningSettings, ProvisioningProfile, RustCryptoCmsSigner, sign_bundle,
};
use isideload::{
    sideload::{
        application::Application, cert_identity::CertificateIdentity,
        entitlements::DataAccessGroups,
    },
    util::storage::SideloadingStorage,
};
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::SystemTime,
};
use x509_cert::der::Encode;

const APP_IDENTIFIER: &str = "application-identifier";
const TEAM_IDENTIFIER: &str = "com.apple.developer.team-identifier";
const KEYCHAIN_GROUPS: &str = "keychain-access-groups";
const GET_TASK_ALLOW: &str = "get-task-allow";

pub fn covers(pattern: &str, id: &str) -> bool {
    !id.contains('*')
        && pattern.strip_suffix('*').is_some_and(|prefix| {
            !prefix.contains('*') && id.strip_prefix(prefix).is_some_and(|rest| !rest.is_empty())
        })
}

fn executable_entitlements(path: &Path, info: &Dictionary) -> Result<Dictionary> {
    macho_entitlements::read(&ipa::bundle_executable(path, info)?)
}

struct Target {
    original_id: String,
    entitlements: Dictionary,
}

impl Target {
    fn original_identity(&self) -> Option<&str> {
        self.entitlements
            .get(APP_IDENTIFIER)
            .and_then(Value::as_string)
            .filter(|id| {
                id.split_once('.')
                    .is_some_and(|(_, bundle)| bundle == self.original_id)
            })
    }
}

pub struct Requirements {
    app: Application,
    main_id: String,
    targets: BTreeMap<String, Target>,
}

impl Requirements {
    pub fn inspect(path: &Path, expected_id: &str) -> Result<Self> {
        ipa::validate_signing_paths(path)?;
        let mut app =
            Application::new(path.to_owned()).map_err(|_| "无法读取主 App 和扩展的签名信息")?;
        if app.get_special_app().is_some() {
            return Err("此自签工具依赖专用签名配置，请使用各自注册".into());
        }
        let extensions = app.bundle.app_extensions();
        let supported_paths: BTreeSet<_> = std::iter::once(path.to_owned())
            .chain(extensions.iter().map(|bundle| bundle.bundle_dir.clone()))
            .collect();
        if extensions
            .iter()
            .any(|bundle| bundle.bundle_dir.parent() != Some(path.join("PlugIns").as_path()))
            || supported_paths != ipa::bundle_paths(path)?.into_iter().collect()
        {
            return Err("此 IPA 含有当前签名器无法共用描述文件的嵌套目标".into());
        }
        let original_main = app.main_bundle_id().map_err(|_| "主 App 缺少 Bundle ID")?;
        let mut targets = BTreeMap::new();
        for bundle in std::iter::once(&app.bundle).chain(extensions) {
            let original_id = ipa::bundle_info(&bundle.bundle_dir)?.bundle_id;
            let suffix = original_id
                .strip_prefix(&original_main)
                .ok_or("扩展的 Bundle ID 与主 App 不匹配")?;
            if bundle.bundle_dir != path && !(suffix.starts_with('.') && suffix.len() > 1) {
                return Err("扩展的 Bundle ID 与主 App 不匹配".into());
            }
            let id = format!("{expected_id}{suffix}");
            let entitlements = executable_entitlements(&bundle.bundle_dir, &bundle.app_info)
                .map_err(|error| format!("{original_id} 的签名权限无法核对：{error}"))?;
            if id.len() > 255
                || targets
                    .insert(
                        id,
                        Target {
                            original_id,
                            entitlements,
                        },
                    )
                    .is_some()
            {
                return Err("签名目标的 Bundle ID 重复或过长".into());
            }
        }
        app.update_bundle_id(&original_main, expected_id)
            .map_err(|_| "无法为主 App 和扩展准备各自的 Bundle ID")?;
        Ok(Self {
            app,
            main_id: expected_id.to_owned(),
            targets,
        })
    }

    pub fn covered_by(&self, pattern: &str) -> bool {
        self.targets.keys().all(|id| covers(pattern, id))
    }

    pub fn qualify(
        &self,
        raw: &[u8],
        pattern: &str,
        team: &str,
        udid: &str,
        certificate: &str,
    ) -> Result<(Proof, SystemTime)> {
        let profile = profiles::parse(raw).map_err(|_| "Apple 返回的通配描述文件无法解析")?;
        if profile.team != team || profile.bundle_id != pattern || !self.covered_by(pattern) {
            return Err("通配描述文件未覆盖主 App 和所有扩展的 Bundle ID".into());
        }
        if !profile.development || profile.date <= SystemTime::now() {
            return Err("通配描述文件已过期或不适用于开发签名".into());
        }
        if !profile.devices.contains(udid) {
            return Err("通配描述文件未授权当前设备".into());
        }
        if !profile.certs.contains(certificate) {
            return Err("通配描述文件未授权当前开发证书".into());
        }
        if profile
            .entitlements
            .get(TEAM_IDENTIFIER)
            .and_then(Value::as_string)
            != Some(team)
        {
            return Err("通配描述文件的签名团队授权信息无效".into());
        }
        let prefix = profile
            .entitlements
            .get(APP_IDENTIFIER)
            .and_then(Value::as_string)
            .and_then(|id| id.split_once('.'))
            .map(|(prefix, _)| prefix)
            .ok_or("通配描述文件缺少有效签名标识")?;
        let identities: BTreeMap<_, _> = self
            .targets
            .iter()
            .filter_map(|(id, target)| {
                target
                    .original_identity()
                    .map(|old| (old, format!("{prefix}.{id}")))
            })
            .collect();
        let entitlements = self
            .targets
            .iter()
            .map(|(id, target)| {
                signing_entitlements(&profile.entitlements, target, id, prefix, team, &identities)
                    .map(|entitlements| (id.clone(), entitlements))
                    .map_err(|error| format!("{id}：{error}"))
            })
            .collect::<std::result::Result<BTreeMap<_, _>, _>>()?;
        let proof = Proof {
            profile_id: pattern.to_owned(),
            profile_fingerprint: profiles::fingerprint(raw),
            entitlements,
        };
        proof
            .entitlements_fingerprint()
            .map_err(|_| "签名权限格式无法用于通配签名")?;
        Ok((proof, profile.date))
    }
}

fn signing_entitlements(
    allowed: &Dictionary,
    target: &Target,
    id: &str,
    prefix: &str,
    team: &str,
    identities: &BTreeMap<&str, String>,
) -> Result<Dictionary> {
    let mut result = target.entitlements.clone();
    let identifier = format!("{prefix}.{id}");
    if let Some(groups) = result.get_mut(KEYCHAIN_GROUPS) {
        let groups = groups.as_array_mut().ok_or("原始钥匙串权限格式无效")?;
        let allowed_groups = allowed
            .get(KEYCHAIN_GROUPS)
            .and_then(Value::as_array)
            .ok_or("通配描述文件未授权所需的钥匙串权限")?;
        for group in groups {
            let name = group.as_string().ok_or("原始钥匙串权限格式无效")?;
            let name = identities.get(name).map_or(name, String::as_str);
            if name.contains('*')
                || !allowed_groups
                    .iter()
                    .filter_map(Value::as_string)
                    .any(|pattern| pattern == name || covers(pattern, name))
            {
                return Err("通配描述文件未授权所需的钥匙串访问组".into());
            }
            *group = Value::String(name.to_owned());
        }
    }
    for (key, requested) in &result {
        if [
            APP_IDENTIFIER,
            TEAM_IDENTIFIER,
            GET_TASK_ALLOW,
            KEYCHAIN_GROUPS,
        ]
        .contains(&key.as_str())
        {
            continue;
        }
        if !allowed.get(key).is_some_and(|value| {
            value == requested
                || value
                    .as_array()
                    .zip(requested.as_array())
                    .is_some_and(|(allowed, requested)| {
                        requested.iter().all(|value| allowed.contains(value))
                    })
        }) {
            let key: String = key.chars().filter(|c| !c.is_control()).take(100).collect();
            return Err(format!("通配描述文件未授权所需的签名权限（{key}）").into());
        }
    }
    result.insert(APP_IDENTIFIER.into(), identifier.into());
    result.insert(TEAM_IDENTIFIER.into(), team.into());
    result.insert(GET_TASK_ALLOW.into(), true.into());
    Ok(result)
}

pub struct Ready {
    pub requirements: Requirements,
    pub raw: Vec<u8>,
    pub proof: Proof,
    pub certificate: String,
    pub team: String,
    pub udid: String,
    pub expiration: SystemTime,
}

pub fn certificate_chain(
    raw: &[u8],
    identity: &CertificateIdentity,
) -> Result<Vec<x509_cert::Certificate>> {
    let profile = ProvisioningProfile::parse(raw).map_err(|_| "通配描述文件无法用于当前签名器")?;
    identity
        .profile_to_certificate_chain(&profile)
        .map_err(|_| "无法核对通配描述文件的签名证书链".into())
}

impl Ready {
    pub fn sign(mut self, identity: CertificateIdentity) -> Result<(PathBuf, String, Proof)> {
        if self.expiration <= SystemTime::now() {
            return Err("通配描述文件已过期，请重新检查".into());
        }
        if profiles::fingerprint(&identity.certificate.to_der()?) != self.certificate {
            return Err("开发证书已变化，请重新核对通配描述文件".into());
        }
        let chain = certificate_chain(&self.raw, &identity)?;
        let signer = RustCryptoCmsSigner::new(identity.private_key, identity.certificate, chain);
        let app = &mut self.requirements.app;
        ipa::validate_signing_paths(&app.bundle.bundle_dir)?;
        app.bundle
            .write_info()
            .map_err(|_| "无法写入主 App 的签名标识")?;
        for extension in app.bundle.app_extensions_mut() {
            extension
                .write_info()
                .map_err(|_| "无法写入扩展的签名标识")?;
        }
        let mut settings = BundleSigningSettings::new(
            &self.team,
            self.proof.entitlements[&self.requirements.main_id].clone(),
            Some(&signer),
        );
        settings.embedded_mobileprovision = Some(&self.raw);
        settings.embedded_mobileprovisions_by_bundle_id = self
            .proof
            .entitlements
            .keys()
            .map(|id| (id.clone(), self.raw.as_slice()))
            .collect();
        settings.entitlements_by_bundle_id = self.proof.entitlements.clone();
        sign_bundle(&app.bundle.bundle_dir, &settings)?;
        Ok((app.bundle.bundle_dir.clone(), self.certificate, self.proof))
    }
}

pub struct Proof {
    pub profile_id: String,
    profile_fingerprint: String,
    entitlements: BTreeMap<String, Dictionary>,
}

impl Proof {
    pub fn verify_bundle(&self, id: &str, raw: &[u8], claims: &Dictionary) -> Result<()> {
        let entitlements = self
            .entitlements
            .get(id)
            .ok_or("签名产物包含未授权的目标")?;
        if profiles::fingerprint(raw) != self.profile_fingerprint {
            return Err("签名产物中的通配描述文件与 Apple 返回的文件不一致".into());
        }
        if claims != entitlements {
            return Err(format!("{id} 的签名权限与核对结果不一致").into());
        }
        Ok(())
    }

    pub fn check_targets(&self, ids: &BTreeSet<String>) -> Result<()> {
        if self.entitlements.keys().ne(ids.iter()) {
            return Err("已签名目标与核对通配描述文件时不一致".into());
        }
        Ok(())
    }

    fn entitlements_fingerprint(&self) -> Result<String> {
        let fingerprints = self
            .entitlements
            .iter()
            .map(|(id, entitlements)| {
                apple_codesign_quick::signature::der_entitlements(entitlements)
                    .map(|der| (id, profiles::fingerprint(&der)))
            })
            .collect::<std::result::Result<BTreeMap<_, _>, _>>()?;
        Ok(profiles::fingerprint(&serde_json::to_vec(&fingerprints)?))
    }

    pub fn check_overwrite(
        &self,
        ws: &Workspace,
        team: &str,
        udid: &str,
        bundle_id: &str,
        installed: &[App],
        old_profiles: &[Vec<u8>],
    ) -> Result<()> {
        let Some(app) = installed.iter().find(|app| app.id == bundle_id) else {
            return Ok(());
        };
        let (installed_identifier, installed_groups) = ipa::installed_access(app)?;
        let expected = self
            .entitlements
            .get(bundle_id)
            .ok_or("通配签名缺少主 App 的签名权限")?;
        let identifier = expected.get(APP_IDENTIFIER).and_then(Value::as_string);
        let bytes = ws
            .account_storage("shared-signatures")?
            .retrieve_data(&receipt_key(udid, bundle_id))
            .map_err(|_| "无法读取原有通配签名记录")?
            .ok_or("现有 App 缺少可核对的通配签名记录，无法安全覆盖安装")?;
        let receipt: Receipt = serde_json::from_slice(&bytes)?;
        if receipt.team != team
            || receipt.profile_id != self.profile_id
            || app.development == Some(false)
            || app.team.as_deref().is_some_and(|actual| actual != team)
            || Some(installed_identifier) != identifier
            || receipt.entitlements_fingerprint != self.entitlements_fingerprint()?
            || !old_profiles
                .iter()
                .any(|raw| profiles::fingerprint(raw) == receipt.profile_fingerprint)
        {
            return Err("原有 App 的通配描述文件或签名权限无法核对，无法安全覆盖安装".into());
        }
        if !installed_groups
            .same_effective_groups(&DataAccessGroups::read(expected)?, installed_identifier)
        {
            return Err(
                "已安装 App 的钥匙串组或 App Group 与新签名不同，拒绝覆盖安装以保护原数据".into(),
            );
        }
        Ok(())
    }

    pub fn save_receipt(
        &self,
        ws: &Workspace,
        team: &str,
        udid: &str,
        bundle_id: &str,
    ) -> Result<()> {
        let receipt = Receipt {
            team: team.to_owned(),
            profile_id: self.profile_id.clone(),
            profile_fingerprint: self.profile_fingerprint.clone(),
            entitlements_fingerprint: self.entitlements_fingerprint()?,
        };
        ws.account_storage("shared-signatures")?
            .store_data(
                &receipt_key(udid, bundle_id),
                &serde_json::to_vec(&receipt)?,
            )
            .map_err(|_| "无法保存通配签名记录".into())
    }
}

#[derive(Serialize, Deserialize)]
struct Receipt {
    team: String,
    profile_id: String,
    profile_fingerprint: String,
    entitlements_fingerprint: String,
}

fn receipt_key(udid: &str, bundle_id: &str) -> String {
    profiles::fingerprint(format!("{udid}:{bundle_id}").as_bytes())
}

pub fn clear_receipt(ws: &Workspace, udid: &str, bundle_id: &str) -> Result<()> {
    if !ws.root.join("shared-signatures").exists() {
        return Ok(());
    }
    ws.account_storage("shared-signatures")?
        .delete(&receipt_key(udid, bundle_id))
        .map_err(|_| "无法清理原有通配签名记录".into())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        profiles::tests::{sample, synthetic_cms},
        storage::Scratch,
    };
    use std::time::Duration;

    pub(crate) fn fixture(path: &Path, app_groups: bool) -> Requirements {
        let extension = path.join("PlugIns/Widget.appex");
        std::fs::create_dir_all(&extension).unwrap();
        for (folder, id) in [
            (path, "com.example.app"),
            (&extension, "com.example.app.widget"),
        ] {
            let mut info = Dictionary::new();
            info.insert("CFBundleIdentifier".into(), id.into());
            info.insert("CFBundleExecutable".into(), "Binary".into());
            plist::to_file_xml(folder.join("Info.plist"), &info).unwrap();

            let mut entitlements = Dictionary::new();
            entitlements.insert(APP_IDENTIFIER.into(), format!("SOURCE.{id}").into());
            entitlements.insert(
                KEYCHAIN_GROUPS.into(),
                Value::Array(vec!["SOURCE.com.example.app".into()]),
            );
            if app_groups && folder == extension {
                entitlements.insert(
                    "com.apple.security.application-groups".into(),
                    Value::Array(vec!["group.com.example.app".into()]),
                );
            }
            macho_entitlements::write_signed_fixture(
                &folder.join("Binary"),
                id,
                "SOURCE",
                &entitlements,
            );
        }
        Requirements::inspect(path, "com.example.app.TEAM").unwrap()
    }

    pub(crate) fn fixture_profile(pattern: &str, certificate: Vec<u8>) -> Vec<u8> {
        let mut profile = sample();
        profile.insert(
            "ExpirationDate".into(),
            Value::Date((SystemTime::now() + Duration::from_secs(3600)).into()),
        );
        profile.insert(
            "DeveloperCertificates".into(),
            Value::Array(vec![Value::Data(certificate)]),
        );
        let entitlements = profile
            .get_mut("Entitlements")
            .unwrap()
            .as_dictionary_mut()
            .unwrap();
        entitlements.insert(APP_IDENTIFIER.into(), format!("TEAM.{pattern}").into());
        entitlements.insert(TEAM_IDENTIFIER.into(), "TEAM".into());
        entitlements.insert(KEYCHAIN_GROUPS.into(), Value::Array(vec!["TEAM.*".into()]));
        synthetic_cms(&profile)
    }

    #[test]
    fn qualifying_profile_keeps_each_bundle_id_and_authorizes_shared_keychain_access() {
        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let requirements = fixture(&scratch.0.join("Example.app"), false);
        let raw = fixture_profile("com.example.*", vec![1, 2, 3]);
        let cert = profiles::fingerprint(&[1, 2, 3]);
        let (proof, _) = requirements
            .qualify(&raw, "com.example.*", "TEAM", "UDID", &cert)
            .unwrap();
        for (id, entitlements) in &proof.entitlements {
            assert_eq!(
                entitlements[APP_IDENTIFIER].as_string(),
                Some(format!("TEAM.{id}").as_str())
            );
            assert_eq!(
                entitlements[KEYCHAIN_GROUPS],
                Value::Array(vec!["TEAM.com.example.app.TEAM".into()])
            );
        }
        assert_eq!(proof.entitlements.len(), 2);
        let wrong_scope = fixture_profile("com.example.app.TEAM.*", vec![1, 2, 3]);
        assert!(
            requirements
                .qualify(
                    &wrong_scope,
                    "com.example.app.TEAM.*",
                    "TEAM",
                    "UDID",
                    &cert
                )
                .is_err()
        );
        assert!(
            requirements
                .qualify(&raw, "com.example.*", "TEAM", "unregistered", &cert)
                .is_err()
        );
        assert!(
            requirements
                .qualify(&raw, "com.example.*", "TEAM", "UDID", "another-certificate")
                .is_err()
        );
    }

    #[test]
    fn shared_overwrite_requires_the_receipt_and_actual_main_groups() {
        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let ws = Workspace::open(scratch.0.clone()).unwrap();
        let id = "com.example.app.TEAM";
        let requirements = fixture(&scratch.0.join("Example.app"), false);
        let raw = fixture_profile("com.example.*", vec![1, 2, 3]);
        let cert = profiles::fingerprint(&[1, 2, 3]);
        let (proof, _) = requirements
            .qualify(&raw, "com.example.*", "TEAM", "UDID", &cert)
            .unwrap();
        let mut claims = proof.entitlements[id].clone();
        let app = App {
            id: id.into(),
            name: "Example".into(),
            version: "1".into(),
            team: Some("TEAM".into()),
            development: Some(true),
            application_identifier: Some(format!("TEAM.{id}")),
            access_groups: Some(DataAccessGroups::read(&claims).unwrap()),
        };
        let verify = |app| {
            proof.check_overwrite(&ws, "TEAM", "UDID", id, &[app], std::slice::from_ref(&raw))
        };
        assert!(verify(app.clone()).is_err());
        proof.save_receipt(&ws, "TEAM", "UDID", id).unwrap();
        assert!(verify(app.clone()).is_ok());
        let mut unverifiable = app.clone();
        unverifiable.access_groups = None;
        assert!(verify(unverifiable).is_err());
        let mut different = app;
        claims.insert(KEYCHAIN_GROUPS.into(), Value::Array(vec!["TEAM.*".into()]));
        different.access_groups = Some(DataAccessGroups::read(&claims).unwrap());
        let error = verify(different).unwrap_err().to_string();
        assert!(error.contains("与新签名不同"), "{error}");
    }

    #[test]
    fn shared_profile_rejects_unapproved_extension_entitlements() {
        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let requirements = fixture(&scratch.0.join("Example.app"), true);
        let raw = fixture_profile("com.example.*", vec![1, 2, 3]);
        let result = requirements.qualify(
            &raw,
            "com.example.*",
            "TEAM",
            "UDID",
            &profiles::fingerprint(&[1, 2, 3]),
        );
        let reason = result.err().unwrap().to_string();
        assert!(
            reason.contains("com.apple.security.application-groups"),
            "{reason}"
        );
        assert!(reason.contains("com.example.app.TEAM.widget"), "{reason}");
    }
}
