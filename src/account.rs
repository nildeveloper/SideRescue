//! Apple authentication and developer API; persisted scoped developer session.
use crate::{
    Result, profiles,
    session_cache::{self, SessionData},
    storage::{Storage, Workspace},
};
use isideload::{
    SideloadError,
    anisette::remote_v3::RemoteV3AnisetteProvider,
    auth::apple_account::{
        AppToken, AppleAccount, TwoFactorCallbackParams, TwoFactorCallbackResponse,
    },
    dev::developer_session::{
        AppId, AppIdsApi, CertificatesApi, DeveloperSession, DeveloperTeam, DevelopmentCertificate,
        DevicesApi, TeamsApi,
    },
    sideload::{
        application::Application,
        builder::{
            ExtensionsBehavior, ExtensionsBehaviorSelection, MaxCertsBehavior, SideloaderBuilder,
        },
        sideloader::SignOptions,
    },
};
use isideload::{sideload::cert_identity::CertificateIdentity, util::storage::SideloadingStorage};
use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy};
use rootcause::Report;
use rsa::{
    RsaPrivateKey,
    pkcs1::EncodeRsaPublicKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    sync::Arc,
    time::{Duration, SystemTime},
};
use x509_cert::{
    Certificate,
    der::{Decode, Encode},
};
use zeroize::Zeroizing;

/// Built-in HTTPS V3 endpoints. SideStore entries checked against
/// https://github.com/SideStore/anisette-servers/blob/main/servers.json (2026-12-07).
#[derive(Serialize)]
pub struct AnisetteServer {
    pub name: &'static str,
    pub url: &'static str,
}
pub const ANIS: &[AnisetteServer] = &[
    AnisetteServer {
        name: "SideStore (New)",
        url: "https://new.ani.sidestore.io",
    },
    AnisetteServer {
        name: "iLoader",
        url: "https://ani.iloader.app",
    },
    AnisetteServer {
        name: "jkcoxson (Mac)",
        url: "https://mac-ani.jkcoxson.com",
    },
    AnisetteServer {
        name: "SideStore (Windows ADI)",
        url: "https://win.ani.sidestore.io",
    },
    AnisetteServer {
        name: "jkcoxson (Windows ADI)",
        url: "https://ani.jkcoxson.com",
    },
    AnisetteServer {
        name: "SideStore (.io)",
        url: "https://ani.sidestore.io",
    },
    AnisetteServer {
        name: "SideStore (.app)",
        url: "https://ani.sidestore.app",
    },
    AnisetteServer {
        name: "SideStore (.zip)",
        url: "https://ani.sidestore.zip",
    },
    AnisetteServer {
        name: "SideStore (.xyz)",
        url: "https://ani.846969.xyz",
    },
    AnisetteServer {
        name: "nythepegasus",
        url: "https://ani.npeg.us",
    },
    AnisetteServer {
        name: "WE. Studio",
        url: "https://anisette.wedotstud.io",
    },
];
fn supported_anisette(url: &str) -> bool {
    ANIS.iter().any(|server| server.url == url)
}

pub fn safe_error(stage: &str, e: Report) -> Box<dyn std::error::Error + Send + Sync> {
    for report in e.iter_reports() {
        if let Some(
            SideloadError::AuthWithMessage(code, _) | SideloadError::DeveloperError(code, _),
        ) = report.downcast_current_context::<SideloadError>()
        {
            return format!("{stage} (Apple error {code})").into();
        }
    }
    format!("{stage} failed; check network, account, and selected team").into()
}

fn session_validation_error(e: Report) -> Box<dyn std::error::Error + Send + Sync> {
    // Use only typed errors, HTTP status, and the service name. Error strings
    // and request URLs can contain account information.
    let reason = e.iter_reports().find_map(|report| {
        if let Some(
            SideloadError::AuthWithMessage(code, _) | SideloadError::DeveloperError(code, _),
        ) = report.downcast_current_context::<SideloadError>()
        {
            return Some(format!(
                "Apple 返回会话验证错误（代码 {code}），请重新登录 Apple ID"
            ));
        }

        let error = report
            .downcast_current_context::<reqwest::Error>()
            .or_else(|| {
                match report.downcast_current_context::<reqwest_middleware::Error>()? {
                    reqwest_middleware::Error::Reqwest(error) => Some(error),
                    reqwest_middleware::Error::Middleware(_) => None,
                }
            })?;
        let service = match error.url() {
            Some(url) if apple_url(url) => "Apple",
            Some(_) => "Anisette",
            None => "会话验证服务",
        };
        Some(match error.status().map(|status| status.as_u16()) {
            Some(code @ (401 | 403)) if service == "Apple" => {
                format!("Apple 拒绝验证会话（HTTP {code}），请重新登录 Apple ID")
            }
            Some(code) => format!("{service} 返回 HTTP {code}，请稍后重试连接"),
            None if error.is_timeout() => format!("等待 {service} 响应超时，请重试连接"),
            None if error.is_request() || error.is_body() => {
                format!("与 {service} 的请求未完成，请检查网络后重试连接")
            }
            None => return None,
        })
    });
    let reason = reason.unwrap_or_else(|| {
        "Apple 会话验证失败，请重试连接。若持续失败，请重新登录 Apple ID".into()
    });
    format!("{reason}。已保留本地会话。").into()
}

fn apple_url(url: &reqwest::Url) -> bool {
    url.scheme() == "https"
        && url.port_or_known_default() == Some(443)
        && url.username().is_empty()
        && url.password().is_none()
        && url
            .host_str()
            .is_some_and(|h| h == "apple.com" || h.ends_with(".apple.com"))
}
struct AppleOnly;
#[async_trait::async_trait]
impl reqwest_middleware::Middleware for AppleOnly {
    async fn handle(
        &self,
        mut req: reqwest::Request,
        ext: &mut http::Extensions,
        next: reqwest_middleware::Next<'_>,
    ) -> reqwest_middleware::Result<reqwest::Response> {
        if !apple_url(req.url()) {
            return Err(reqwest_middleware::Error::middleware(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "non-Apple request blocked",
            )));
        }
        // The upstream client explicitly sets Connection: close. Allow
        // standard HTTP keep-alive for sequential developer portal requests,
        // retaining the original authentication service headers.
        if req.url().host_str() == Some("developerservices2.apple.com") {
            req.headers_mut().remove(reqwest::header::CONNECTION);
        }
        next.run(req, ext).await
    }
}

#[derive(Clone, Serialize)]
pub struct Team {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub status: String,
}
impl From<&DeveloperTeam> for Team {
    fn from(t: &DeveloperTeam) -> Self {
        Self {
            id: t.team_id.clone(),
            name: t.name.clone().unwrap_or_else(|| t.team_id.clone()),
            kind: t.r#type.clone().unwrap_or_default(),
            status: t.status.clone().unwrap_or_default(),
        }
    }
}
#[derive(Clone, Serialize)]
pub struct Cert {
    pub fingerprint: Option<String>,
    pub serial: Option<String>,
    pub name: String,
    pub expires: Option<String>,
    pub status: Option<String>,
    pub active: bool,
}
fn active_cert(c: &DevelopmentCertificate) -> bool {
    c.cert_content.is_some()
        && c.expiration_date
            .is_some_and(|d| SystemTime::from(d) > SystemTime::now())
        && !c.status.as_ref().is_some_and(|s| {
            let s = s.to_ascii_lowercase();
            s.contains("revok")
                || s.contains("invalid")
                || s.contains("expir")
                || s.contains("disable")
        })
}
impl From<&DevelopmentCertificate> for Cert {
    fn from(c: &DevelopmentCertificate) -> Self {
        Self {
            fingerprint: c
                .cert_content
                .as_ref()
                .map(|v| profiles::fingerprint(v.as_ref())),
            serial: c.serial_number.clone(),
            name: c.name.clone().unwrap_or_default(),
            expires: c.expiration_date.map(|d| d.to_xml_format()),
            status: c.status.clone(),
            active: active_cert(c),
        }
    }
}
#[derive(Clone, Serialize)]
pub struct Identifier {
    pub id: String,
    pub name: String,
    pub expires: Option<String>,
}
impl From<&AppId> for Identifier {
    fn from(a: &AppId) -> Self {
        Self {
            id: a.identifier.clone(),
            name: a.name.clone(),
            expires: a.expiration_date.map(|v| v.to_xml_format()),
        }
    }
}
#[derive(Clone, Serialize)]
pub struct PortalView {
    pub team: Team,
    pub certs: Vec<Cert>,
    pub ids: Vec<Identifier>,
    pub max_ids: Option<u64>,
    pub available_ids: Option<i64>,
}
pub struct Account {
    pub dev: DeveloperSession,
    pub teams: Vec<DeveloperTeam>,
    pub email: String,
    pub selected: Option<String>,
    server: String,
}
impl Account {
    pub async fn login(
        ws: &Workspace,
        email: String,
        password: Zeroizing<String>,
        server: String,
        callback: impl isideload::util::callbacks::TwoFactorCallback,
    ) -> Result<Self> {
        if !supported_anisette(&server) {
            return Err("unsupported anisette endpoint".into());
        }
        if email.len() > 254
            || !email.contains('@')
            || email.chars().any(char::is_control)
            || password.is_empty()
            || password.len() > 1024
        {
            return Err("invalid Apple ID or password".into());
        }
        let mut apple = Self::build_apple(ws, &email, &server).await?;
        tokio::time::timeout(Duration::from_secs(600), apple.login(&password, callback))
            .await
            .map_err(|_| "Apple login timeout")?
            .map_err(|e| safe_error("Apple login", e))?;
        drop(password);
        let mut dev = DeveloperSession::from_account(&mut apple)
            .await
            .map_err(|e| safe_error("Developer token", e))?;
        let teams = dev
            .list_teams()
            .await
            .map_err(|e| safe_error("List teams", e))?;
        if teams.is_empty() {
            return Err("Apple returned no development teams".into());
        }
        let selected = if teams.len() == 1 {
            Some(teams[0].team_id.clone())
        } else {
            None
        };
        Ok(Self {
            dev,
            teams,
            email,
            selected,
            server,
        })
    }
    // Reuse the same guarded client for fresh authentication and restoration.
    async fn build_apple(ws: &Workspace, email: &str, server: &str) -> Result<AppleAccount> {
        if !supported_anisette(server) {
            return Err("unsupported anisette endpoint".into());
        }
        let namespace = format!("anisette-{}", profiles::fingerprint(server.as_bytes()));
        let provider = RemoteV3AnisetteProvider::new(
            server,
            Box::new(ws.account_storage(&namespace)?),
            "0".into(),
        )
        .map_err(|e| safe_error("Anisette setup", e))?;
        let mut apple = tokio::time::timeout(
            Duration::from_secs(90),
            AppleAccount::builder(email)
                .danger_debug(false)
                .err_429_retries(None)
                .anisette_provider(provider)
                .build(),
        )
        .await
        .map_err(|_| "Apple setup timeout")?
        .map_err(|e| safe_error("Apple setup", e))?;
        let gs = Arc::get_mut(&mut apple.grandslam_client).ok_or("unable to guard Apple client")?;
        gs.client = reqwest_middleware::ClientBuilder::new(
            reqwest::Client::builder()
                .add_root_certificate(reqwest::Certificate::from_der(
                    isideload::sideload::cert_identity::APPLE_ROOT,
                )?)
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .http1_title_case_headers()
                .timeout(Duration::from_secs(60))
                .build()?,
        )
        .with(AppleOnly)
        .build();
        Ok(apple)
    }
    pub fn save_session(&self, ws: &Workspace) -> Result<()> {
        let (token, adsid) = self.dev.session_parts();
        let data = SessionData {
            email: self.email.clone(),
            server: self.server.clone(),
            team: self.selected.clone(),
            token: token.token.clone(),
            adsid: adsid.into(),
            duration: token.duration,
            expiry: token.expiry,
        };
        session_cache::save(ws, &data)
    }
    pub async fn restore_session(
        ws: &Workspace,
        mut data: SessionData,
        load_ms: u128,
        mut progress: impl FnMut(String),
    ) -> Result<Self> {
        if data.email.len() > 254
            || !data.email.contains('@')
            || data.email.chars().any(char::is_control)
            || data.token.is_empty()
            || data.adsid.is_empty()
            || !supported_anisette(&data.server)
        {
            return Err("已保存的会话信息无效，请重新登录".into());
        }
        progress(format!("本地会话已读取（{load_ms} ms），正在连接 Apple…"));
        let init = std::time::Instant::now();
        let apple = Self::build_apple(ws, &data.email, &data.server).await?;
        let init_ms = init.elapsed().as_millis();
        let mut dev = DeveloperSession::new(
            AppToken {
                token: std::mem::take(&mut data.token),
                duration: data.duration,
                expiry: data.expiry,
            },
            std::mem::take(&mut data.adsid),
            apple.grandslam_client.clone(),
            apple.anisette_generator.clone(),
        );
        // The locally stored token is not proof of a valid login.
        progress(format!("Apple 客户端已就绪（{init_ms} ms），正在验证会话…"));
        let validate = std::time::Instant::now();
        let teams = tokio::time::timeout(Duration::from_secs(90), dev.list_teams())
            .await
            .map_err(|_| "Apple 会话验证超时。已保留本地会话，可重试连接。")?
            .map_err(session_validation_error)?;
        eprintln!(
            "[session] load={}ms init={}ms validate={}ms",
            load_ms,
            init_ms,
            validate.elapsed().as_millis()
        );
        if teams.is_empty() {
            return Err("Apple 未返回开发者团队".into());
        }
        // Never silently change the saved team if it no longer exists.
        let selected = match data.team.as_ref() {
            Some(id) => teams
                .iter()
                .find(|t| &t.team_id == id)
                .map(|t| t.team_id.clone()),
            None => None,
        };
        Ok(Self {
            dev,
            teams,
            email: data.email.clone(),
            server: data.server.clone(),
            selected,
        })
    }
    pub fn choose(&mut self, id: &str) -> Result<()> {
        if !self.teams.iter().any(|t| t.team_id == id) {
            return Err("unknown team".into());
        }
        self.selected = Some(id.into());
        Ok(())
    }
    pub fn team(&self) -> Result<DeveloperTeam> {
        self.teams
            .iter()
            .find(|t| Some(&t.team_id) == self.selected.as_ref())
            .cloned()
            .ok_or_else(|| "select a developer team first".into())
    }
    pub async fn portal(&mut self) -> Result<PortalView> {
        let t = self.team()?;
        let certs = self
            .dev
            .list_all_development_certs(&t, None)
            .await
            .map_err(|e| safe_error("List certificates", e))?;
        let ids = self
            .dev
            .list_app_ids(&t, None)
            .await
            .map_err(|e| safe_error("List App IDs", e))?;
        Ok(PortalView {
            team: Team::from(&t),
            certs: certs.iter().map(Cert::from).collect(),
            ids: ids.app_ids.iter().map(Identifier::from).collect(),
            max_ids: ids.max_quantity,
            available_ids: ids.available_quantity,
        })
    }
    pub async fn fresh_profiles(
        &mut self,
        ids: &[String],
        mut progress: impl FnMut(String),
    ) -> Result<(BTreeSet<String>, Vec<Vec<u8>>)> {
        let team = self.team()?;
        progress("正在查询 Apple App IDs…".into());
        let app_ids =
            tokio::time::timeout(Duration::from_secs(75), self.dev.list_app_ids(&team, None))
                .await
                .map_err(|_| "Apple App IDs 查询超时")?
                .map_err(|e| safe_error("List App IDs", e))?;
        let mut result = Vec::new();
        for (i, id) in ids.iter().enumerate() {
            let matches = app_ids
                .app_ids
                .iter()
                .filter(|a| {
                    a.identifier == *id
                        && a.expiration_date
                            .is_none_or(|d| SystemTime::from(d) > SystemTime::now())
                })
                .collect::<Vec<_>>();
            if matches.len() != 1 {
                return Err(format!("App ID {id} missing, expired, or ambiguous").into());
            }
            progress(format!("获取 Apple 描述文件 {}/{}：{id}", i + 1, ids.len()));
            let p = tokio::time::timeout(
                Duration::from_secs(75),
                self.dev
                    .download_team_provisioning_profile(&team, matches[0], None),
            )
            .await
            .map_err(|_| format!("Apple 描述文件获取超时：{id}"))?
            .map_err(|e| safe_error("Download provisioning profile", e))?;
            result.push(p.encoded_profile.as_ref().to_vec());
        }
        // Check certificates after downloading the set, as close as possible
        // to the actual device write, not before a potentially long download.
        progress("正在核对 Apple 当前有效开发证书…".into());
        let certs = tokio::time::timeout(
            Duration::from_secs(75),
            self.dev.list_all_development_certs(&team, None),
        )
        .await
        .map_err(|_| "Apple 开发证书查询超时")?
        .map_err(|e| safe_error("List certificates", e))?;
        let active = certs
            .iter()
            .filter(|c| active_cert(c))
            .filter_map(|c| {
                c.cert_content
                    .as_ref()
                    .map(|d| profiles::fingerprint(d.as_ref()))
            })
            .collect::<BTreeSet<_>>();
        if active.is_empty() {
            return Err("没有有效的开发证书".into());
        }
        Ok((active, result))
    }
    pub fn signing_namespace(&self) -> Result<String> {
        Ok(format!(
            "signing-{}",
            profiles::fingerprint(format!("{}:{}", self.email, self.team()?.team_id).as_bytes())
        ))
    }

    fn key_slot(&self) -> String {
        format!("{}/key", profiles::fingerprint(self.email.as_bytes()))
    }

    async fn matching_identity(
        &mut self,
        key: RsaPrivateKey,
        fingerprint: Option<&str>,
    ) -> Result<CertificateIdentity> {
        let team = self.team()?;
        let public = key.to_public_key().to_pkcs1_der()?;
        let certs = self
            .dev
            .list_ios_certs(&team)
            .await
            .map_err(|e| safe_error("List certificates", e))?;
        let mut matches = Vec::new();
        for c in certs.iter().filter(|c| active_cert(c)) {
            let Some(raw) = &c.cert_content else { continue };
            if fingerprint.is_some_and(|fp| fp != profiles::fingerprint(raw.as_ref())) {
                continue;
            }
            let Ok(cert) = Certificate::from_der(raw.as_ref()) else {
                continue;
            };
            if cert
                .tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .as_bytes()
                != Some(public.as_bytes())
            {
                continue;
            }
            let (Some(machine_id), Some(machine_name)) = (&c.machine_id, &c.machine_name) else {
                continue;
            };
            if machine_id.is_empty() || machine_name.is_empty() {
                continue;
            }
            matches.push((machine_id.clone(), machine_name.clone(), cert));
        }
        if matches.len() != 1 {
            return Err(
                "no unique active iOS development certificate matching this key in selected team"
                    .into(),
            );
        }
        let (machine_id, machine_name, certificate) = matches.pop().unwrap();
        Ok(CertificateIdentity {
            machine_id,
            machine_name,
            private_key: key,
            certificate,
        })
    }

    pub async fn import_p12(
        &mut self,
        storage: &Storage,
        data: &[u8],
        password: &str,
    ) -> Result<()> {
        if data.is_empty() || data.len() > 1024 * 1024 || password.len() > 1024 {
            return Err("invalid P12 size or password length".into());
        }
        let store = KeyStore::from_pkcs12(data, password, Pkcs12ImportPolicy::Strict)
            .map_err(|_| "invalid P12 or incorrect password")?;
        let chains = store
            .entries()
            .filter_map(|(_, e)| match e {
                KeyStoreEntry::PrivateKeyChain(chain) => Some(chain),
                _ => None,
            })
            .collect::<Vec<_>>();
        if chains.len() != 1 {
            return Err("P12 must contain exactly one private key identity".into());
        }
        let chain = chains[0];
        let leaf = chain.certs().first().ok_or("P12 missing certificate")?;
        let key = RsaPrivateKey::from_pkcs8_der(chain.key().as_der())
            .map_err(|_| "P12 must contain an RSA private key")?;
        key.validate().map_err(|_| "invalid RSA private key")?;
        let fp = profiles::fingerprint(leaf.as_der());
        let identity = self.matching_identity(key, Some(&fp)).await?;
        let der = identity.private_key.to_pkcs8_der()?;
        let slot = self.key_slot();
        if let Some(existing) = storage
            .retrieve_data(&slot)
            .map_err(|_| "read local key failed")?
        {
            let old = RsaPrivateKey::from_pkcs8_der(&Zeroizing::new(existing))
                .map_err(|_| "existing key invalid; refusing overwrite")?;
            if old != identity.private_key {
                return Err(
                    "a different local signing key already exists; refusing to replace it".into(),
                );
            }
        }
        storage
            .store_data(&slot, der.as_bytes())
            .map_err(|_| "save signing key failed")?;
        storage
            .store("imported_certificate", &fp)
            .map_err(|_| "save certificate selection failed")?;
        Ok(())
    }

    pub async fn export_p12(&mut self, storage: &Storage, password: &str) -> Result<Vec<u8>> {
        if !(8..=1024).contains(&password.len()) {
            return Err(
                "export password must be at least 8 characters and at most 1024 bytes".into(),
            );
        }
        let raw = Zeroizing::new(
            storage
                .retrieve_data(&self.key_slot())
                .map_err(|_| "read signing key failed")?
                .ok_or("no local signing key; export cannot create one")?,
        );
        let key = RsaPrivateKey::from_pkcs8_der(&raw).map_err(|_| "local key invalid")?;
        let fp = storage
            .retrieve("imported_certificate")
            .map_err(|_| "read certificate selection failed")?;
        let identity = self.matching_identity(key, fp.as_deref()).await?;
        identity
            .as_p12(password)
            .await
            .map_err(|_| "P12 export failed".into())
    }

    pub async fn sign(
        &mut self,
        storage: Storage,
        bundle: std::path::PathBuf,
        device: &crate::device::DeviceInfo,
        embed_private_key: bool,
        progress: impl Fn(f32) + Send + Sync + Clone,
    ) -> Result<(std::path::PathBuf, String)> {
        use isideload::util::callbacks::{ExtensionsBehaviorCallbackBox, MaxCertsCallbackBox};
        let team = self.team()?;
        let app = Application::new(bundle).map_err(|e| safe_error("Inspect IPA", e))?;
        if embed_private_key
            && !app
                .get_special_app()
                .is_some_and(|app| app.supports_key_embedding())
        {
            return Err("此 IPA 不支持自签工具私钥兼容模式，请取消该选项后签名".into());
        }
        let certificate_identity = if let Some(fp) = storage
            .retrieve("imported_certificate")
            .map_err(|_| "read imported certificate selection failed")?
        {
            let raw = Zeroizing::new(
                storage
                    .retrieve_data(&self.key_slot())
                    .map_err(|_| "read local key failed")?
                    .ok_or("imported signing key missing")?,
            );
            let key =
                RsaPrivateKey::from_pkcs8_der(&raw).map_err(|_| "imported signing key invalid")?;
            Some(self.matching_identity(key, Some(&fp)).await?)
        } else {
            None
        };
        self.dev
            .ensure_device_registered(&team, &device.name, &device.udid, None)
            .await
            .map_err(|e| safe_error("Register device", e))?;
        let mut signer =
            SideloaderBuilder::<MaxCertsCallbackBox, ExtensionsBehaviorCallbackBox>::new(
                self.dev.clone(),
                self.email.clone(),
            )
            .storage(Box::new(storage))
            .machine_name("SideRescue".into())
            .max_certs_behavior(MaxCertsBehavior::Error)
            .extensions_behavior(ExtensionsBehaviorSelection::Fixed(
                ExtensionsBehavior::RegisterAll,
            ))
            .delete_app_after_install(false)
            .build();
        let (path, _, certificate) = signer
            .sign_app(
                app,
                Some(team),
                Some(move |p| {
                    let progress = progress.clone();
                    async move { progress(p) }
                }),
                SignOptions {
                    device_udid: Some(&device.udid),
                    certificate_identity,
                    embed_private_key,
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| safe_error("Sign IPA", e))?;
        Ok((path, profiles::fingerprint(&certificate.to_der()?)))
    }
}

#[derive(Clone, Serialize)]
pub struct TwoFactorView {
    pub unknown: bool,
    pub sms: bool,
    pub options: Vec<(u32, String)>,
    pub retry: bool,
}
impl From<&TwoFactorCallbackParams> for TwoFactorView {
    fn from(p: &TwoFactorCallbackParams) -> Self {
        Self {
            unknown: p.unknown,
            sms: p.sms,
            options: p
                .numbers
                .iter()
                .map(|n| (n.id, format!("••{}", n.last_two_digits)))
                .collect(),
            retry: p.last_error.is_some(),
        }
    }
}
pub fn response(
    action: &str,
    code: Option<&str>,
    number: Option<u32>,
) -> Result<TwoFactorCallbackResponse> {
    Ok(match action {
        "code" => {
            let c = code.ok_or("missing code")?;
            if c.len() != 6 || !c.bytes().all(|b| b.is_ascii_digit()) {
                return Err("enter a six digit code".into());
            }
            TwoFactorCallbackResponse::SubmitCode(c.into())
        }
        "sms" => TwoFactorCallbackResponse::SendSms(number.ok_or("select a phone number")?),
        "devices" => TwoFactorCallbackResponse::SendToDevices,
        "resend" => TwoFactorCallbackResponse::ResendCode,
        "cancel" => TwoFactorCallbackResponse::Abort,
        _ => return Err("invalid two-factor action".into()),
    })
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_session_validation_reports_the_service_without_exposing_request_data() {
        let cases = [
            (401, "developerservices2.apple.com", "请重新登录 Apple ID"),
            (503, "new.ani.sidestore.io", "Anisette 返回 HTTP 503"),
        ];
        for (status, host, expected) in cases {
            let response =
                reqwest::Response::from(http::Response::builder().status(status).body("").unwrap());
            let url = reqwest::Url::parse(&format!("https://{host}/?account=synthetic")).unwrap();
            let error = response.error_for_status().unwrap_err().with_url(url);
            let report = rootcause::report!(reqwest_middleware::Error::Reqwest(error));
            let message = session_validation_error(report.into()).to_string();
            assert!(message.contains(expected));
            assert!(message.contains("已保留本地会话"));
            assert!(!message.contains("synthetic"));
        }
    }

    #[test]
    fn restrict_apple_destinations() {
        for u in [
            "http://apple.com/",
            "https://apple.com.evil.example/",
            "https://evilapple.com/",
            "https://apple.com:444/",
            "https://user@apple.com/",
        ] {
            assert!(!apple_url(&reqwest::Url::parse(u).unwrap()));
        }
        assert!(apple_url(
            &reqwest::Url::parse("https://gsa.apple.com/auth").unwrap()
        ));
    }
    #[test]
    fn anisette_catalog_is_https_unique_and_exact() {
        let mut urls = BTreeSet::new();
        for server in ANIS {
            assert!(!server.name.is_empty());
            let url = reqwest::Url::parse(server.url).unwrap();
            assert_eq!(url.scheme(), "https");
            assert_eq!(url.port_or_known_default(), Some(443));
            assert!(url.username().is_empty() && url.password().is_none());
            assert_eq!(url.path(), "/");
            assert!(url.query().is_none() && url.fragment().is_none());
            assert!(urls.insert(server.url));
            assert!(supported_anisette(server.url));
        }
        assert!(!supported_anisette("http://new.ani.sidestore.io"));
        assert!(!supported_anisette(
            "https://new.ani.sidestore.io.evil.example"
        ));
        assert!(!supported_anisette("https://example.invalid"));
        assert_eq!(ANIS[0].url, "https://new.ani.sidestore.io");
    }

    #[test]
    fn validate_otp() {
        assert!(response("code", Some("abcdef"), None).is_err());
        assert!(response("code", Some("123456"), None).is_ok());
    }

    #[tokio::test]
    async fn compatibility_embedding_requires_opt_in() {
        use isideload::sideload::{
            application::{Application, SpecialApp},
            cert_identity::APPLE_ROOT,
        };
        let scratch = crate::storage::Scratch::new(&std::env::temp_dir()).unwrap();
        let mut info = plist::Dictionary::new();
        info.insert("CFBundleIdentifier".into(), "com.example.fixture".into());
        plist::to_file_xml(scratch.0.join("Info.plist"), &info).unwrap();
        let mut app = Application::new(scratch.0.clone()).unwrap();
        let cert = CertificateIdentity {
            machine_id: "synthetic-test-password".into(),
            machine_name: "Fixture".into(),
            private_key: RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 1024).unwrap(),
            certificate: Certificate::from_der(APPLE_ROOT).unwrap(),
        };
        assert!(!SignOptions::default().embed_private_key);
        let special = Some(SpecialApp::AltStore);
        for embed in [false, true] {
            app.apply_special_app_behavior(&special, "group.fixture", &cert, None, None, embed)
                .await
                .unwrap();
            assert_eq!(scratch.0.join("ALTCertificate.p12").is_file(), embed);
        }
    }
}
