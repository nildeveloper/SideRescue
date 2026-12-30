//! Apple authentication and developer API; persisted scoped developer session.
use crate::{
    Result,
    ipa::{self, ExtensionMode, ProfilePlan},
    profiles,
    session_cache::{self, SessionData},
    storage::{Storage, Workspace},
};
use apple_codesign_quick::bundle::ResourceHashes;
use isideload::{
    SideloadError,
    anisette::remote_v3::{DEFAULT_ANISETTE_V3_URL, RemoteV3AnisetteProvider},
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
        entitlements::DataAccessGroupError,
        sideloader::SignOptions,
    },
};
use isideload::{sideload::cert_identity::CertificateIdentity, util::storage::SideloadingStorage};
use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy};
use rootcause::Report;
use rsa::{
    RsaPrivateKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
};
use serde::Serialize;
use std::{
    cell::Cell,
    collections::BTreeSet,
    sync::Arc,
    time::{Duration, SystemTime},
};
use x509_cert::der::Encode;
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
        name: "iLoader",
        url: DEFAULT_ANISETTE_V3_URL,
    },
    AnisetteServer {
        name: "SideStore (New)",
        url: "https://new.ani.sidestore.io",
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
fn normalize_anisette_url(address: &str) -> Result<String> {
    let invalid = "请填写 Anisette V3 的 HTTPS 基础地址，例如 https://anisette.example.com";
    let address = address.trim();
    if address.len() > 2048
        || address.contains('\\')
        || address.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(invalid.into());
    }
    let url = reqwest::Url::parse(address).map_err(|_| invalid)?;
    if url.scheme() != "https"
        || !url.has_host()
        || url.port() == Some(0)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid.into());
    }
    let normalized = url.as_str().trim_end_matches('/');
    if normalized.len() > 2048 {
        return Err(invalid.into());
    }
    Ok(normalized.to_owned())
}

pub fn safe_error(stage: &str, e: Report) -> Box<dyn std::error::Error + Send + Sync> {
    if let Some(code) = apple_error_code(&e) {
        let hint = match code {
            7460 => {
                "开发证书已达上限或有待处理的申请。请在「证书」中刷新，核对团队并导入已有有效证书的 P12。未吊销任何证书。"
            }
            -20970 => "Apple 未接受登录请求，请核对 Apple ID 后再试。",
            -29004 => "Apple 未通过当前登录环境校验，请检查 Anisette 服务状态。",
            -20209 => "Apple 已限制登录，请先检查 Apple 账户状态。",
            _ => return format!("{stage} (Apple error {code})").into(),
        };
        return format!("{stage}（Apple 错误 {code}）。{hint}").into();
    }
    if let Some(reason) = request_error_reason(&e, false) {
        return format!("{stage}。{reason}。").into();
    }
    let reason = e.iter_reports().find_map(|report| {
        if let Some(error) = report.downcast_current_context::<DataAccessGroupError>() {
            return Some(format!("签名权限校验失败。{error}"));
        }
        match report.downcast_current_context::<SideloadError>()? {
            SideloadError::InvalidBundle(_) => Some("IPA 的应用或扩展结构无效".to_owned()),
            SideloadError::AmbiguousCertificate => {
                Some("本地私钥匹配多张有效开发证书，请导入要使用的 P12 指定证书".to_owned())
            }
            SideloadError::AppIdQuota {
                required,
                available,
            } => Some(format!(
                "此 IPA 需要新建 {required} 个 App ID，当前团队只剩 {available} 个名额"
            )),
            _ => None,
        }
    });
    match reason {
        Some(reason) => format!("{stage}未完成。{reason}。"),
        None => format!("{stage}未完成。"),
    }
    .into()
}

fn apple_error_code(e: &Report) -> Option<i64> {
    e.iter_reports().find_map(|report| {
        match report.downcast_current_context::<SideloadError>()? {
            SideloadError::AuthWithMessage(code, _) | SideloadError::DeveloperError(code, _) => {
                Some(*code)
            }
            _ => None,
        }
    })
}

fn request_error_reason(e: &Report, restoring: bool) -> Option<String> {
    // Keep HTTP diagnostics limited to the service, status, and error kind.
    if let Some(status) = e.iter_reports().find_map(|report| {
        if let SideloadError::AnisetteHttp(status) =
            report.downcast_current_context::<SideloadError>()?
        {
            Some(*status)
        } else {
            None
        }
    }) {
        return Some(http_error_reason("Anisette", status, restoring));
    }
    let error = e.iter_reports().find_map(|report| {
        if let Some(error) = report.downcast_current_context::<reqwest::Error>() {
            return Some(error);
        }
        match report.downcast_current_context::<reqwest_middleware::Error>()? {
            reqwest_middleware::Error::Reqwest(error) => Some(error),
            reqwest_middleware::Error::Middleware(_) => None,
        }
    })?;
    let service = match error.url() {
        Some(url) if apple_url(url) => "Apple",
        Some(_) => "Anisette",
        None => "登录服务",
    };
    Some(match error.status().map(|status| status.as_u16()) {
        Some(status) => http_error_reason(service, status, restoring),
        None if error.is_timeout() => format!("等待 {service} 响应超时，请重试连接"),
        None if error.is_request() || error.is_body() => {
            format!("与 {service} 的请求未完成，请检查网络后重试连接")
        }
        None => return None,
    })
}

fn http_error_reason(service: &str, status: u16, restoring: bool) -> String {
    match status {
        401 | 403 if restoring && service == "Apple" => {
            format!("Apple 拒绝验证会话（HTTP {status}），请重新登录 Apple ID")
        }
        429 => format!("{service} 返回 HTTP 429，请等待后再试"),
        500..=599 if !restoring && service == "Anisette" => {
            format!("Anisette 返回 HTTP {status}，可切换登录页上的 Anisette 服务后重试")
        }
        _ => format!("{service} 返回 HTTP {status}，请稍后重试连接"),
    }
}

fn session_validation_error(e: Report) -> Box<dyn std::error::Error + Send + Sync> {
    let reason = apple_error_code(&e)
        .map(|code| format!("Apple 返回会话验证错误（代码 {code}），请重新登录 Apple ID"))
        .or_else(|| request_error_reason(&e, true))
        .unwrap_or_else(|| {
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
            active: c.is_active(),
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

pub(crate) struct Registration {
    app: Application,
    embed_private_key: bool,
    behavior: ExtensionsBehavior,
    plan: ProfilePlan,
}

impl Registration {
    /// Decide what to register and what to verify together, before any request to Apple.
    pub fn prepare(
        staged: &std::path::Path,
        expected_id: &str,
        mode: ExtensionMode,
        embed_private_key: bool,
    ) -> Result<Self> {
        let app = ipa::signing_application(staged, mode)?;
        if embed_private_key
            && !app
                .get_special_app()
                .is_some_and(|app| app.supports_key_embedding())
        {
            return Err("此 IPA 不支持写入签名私钥，请取消勾选后签名".into());
        }
        let plan = ProfilePlan::prepare(&app, expected_id, mode)?;
        let behavior = if plan.main_profile {
            ExtensionsBehavior::ReuseMain
        } else {
            ExtensionsBehavior::RegisterAll
        };
        Ok(Self {
            app,
            embed_private_key,
            behavior,
            plan,
        })
    }
}

const P12_SELECTION: &str = "selected_p12_certificate";

fn p12_key_slot(fingerprint: &str) -> String {
    format!("p12/{fingerprint}/key")
}

fn save_p12_key(storage: &Storage, fingerprint: &str, key: &RsaPrivateKey) -> Result<()> {
    let der = key.to_pkcs8_der()?;
    storage
        .store_data(&p12_key_slot(fingerprint), der.as_bytes())
        .map_err(|_| "无法保存导入的签名私钥")?;
    storage
        .store(P12_SELECTION, fingerprint)
        .map_err(|_| "无法启用导入的签名身份".into())
}

fn load_signing_key(storage: &Storage, slot: &str) -> Result<RsaPrivateKey> {
    let raw = Zeroizing::new(
        storage
            .retrieve_data(slot)
            .map_err(|_| "无法读取签名私钥")?
            .ok_or("没有已保存的签名私钥")?,
    );
    RsaPrivateKey::from_pkcs8_der(&raw).map_err(|_| "本地签名私钥无效".into())
}

fn pinned_signing_key(
    storage: &Storage,
    local_slot: &str,
) -> Result<Option<(String, RsaPrivateKey)>> {
    if let Some(fingerprint) = storage
        .retrieve(P12_SELECTION)
        .map_err(|_| "无法读取当前签名身份")?
    {
        let key = load_signing_key(storage, &p12_key_slot(&fingerprint))?;
        return Ok(Some((fingerprint, key)));
    }
    // Existing certificate selections use the original local key slot.
    storage
        .retrieve("imported_certificate")
        .map_err(|_| "无法读取原签名身份")?
        .map(|fingerprint| Ok((fingerprint, load_signing_key(storage, local_slot)?)))
        .transpose()
}

impl Account {
    pub async fn login(
        ws: &Workspace,
        email: String,
        password: Zeroizing<String>,
        server: String,
        callback: impl isideload::util::callbacks::TwoFactorCallback,
    ) -> Result<Self> {
        let server = normalize_anisette_url(&server)?;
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
        let namespace = format!("anisette-{}", profiles::fingerprint(server.as_bytes()));
        let provider = RemoteV3AnisetteProvider::new(
            server,
            Box::new(ws.account_storage(&namespace)?),
            "0".into(),
        )
        .map_err(|e| safe_error("Anisette setup", e))?;
        // Normalize the name sent to Apple while retaining the existing signing storage key.
        let login_email = email.trim().to_lowercase();
        let mut apple = tokio::time::timeout(
            Duration::from_secs(90),
            AppleAccount::builder(&login_email)
                .danger_debug(false)
                .err_429_retries(None)
                .anisette_provider(provider)
                .build(),
        )
        .await
        .map_err(|_| "Apple setup timeout")?
        .map_err(|e| safe_error("Apple setup", e))?;
        apple.set_login_app(
            reqwest::header::HeaderValue::from_static("io.github.nildeveloper.siderescue"),
            reqwest::header::HeaderValue::from_static("SideRescue"),
        );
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
        {
            return Err("已保存的会话信息无效，请重新登录".into());
        }
        let server = normalize_anisette_url(&data.server)
            .map_err(|_| "已保存的 Anisette 地址无效，请重新登录")?;
        progress(format!("本地会话已读取（{load_ms} ms），正在连接 Apple…"));
        let init = std::time::Instant::now();
        let apple = Self::build_apple(ws, &data.email, &server).await?;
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
            server,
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
            .filter(|c| c.is_active())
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
        let certs = self
            .dev
            .list_ios_certs(&team)
            .await
            .map_err(|e| safe_error("查询开发证书", e))?;
        let candidates = certs.iter().filter(|c| {
            fingerprint.is_none_or(|fp| {
                c.cert_content
                    .as_ref()
                    .is_some_and(|raw| profiles::fingerprint(raw.as_ref()) == fp)
            })
        });
        let (cert, certificate) =
            CertificateIdentity::find_matching(&key.to_public_key(), candidates)
                .map_err(|e| safe_error("核对开发证书", e))?
                .ok_or("当前团队没有与该私钥和所选身份匹配的有效开发证书，请核对团队及 P12")?;
        Ok(CertificateIdentity {
            machine_id: cert.machine_id.clone().unwrap_or_default(),
            machine_name: cert.machine_name.clone().unwrap_or_default(),
            private_key: key,
            certificate,
        })
    }

    pub async fn signing_identity(
        &mut self,
        storage: &Storage,
        allow_request: bool,
    ) -> Result<CertificateIdentity> {
        let slot = self.key_slot();
        match pinned_signing_key(storage, &slot)? {
            Some((fingerprint, key)) => self.matching_identity(key, Some(&fingerprint)).await,
            None if allow_request => {
                let team = self.team()?;
                CertificateIdentity::retrieve(
                    "SideRescue",
                    &self.email,
                    &mut self.dev,
                    &team,
                    storage,
                    &MaxCertsBehavior::<isideload::util::callbacks::MaxCertsCallbackBox>::Error,
                )
                .await
                .map_err(|e| safe_error("准备开发证书", e))
            }
            None => {
                self.matching_identity(load_signing_key(storage, &slot)?, None)
                    .await
            }
        }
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
        save_p12_key(storage, &fp, &identity.private_key)
    }

    pub fn restore_signing_identity(storage: &Storage) -> Result<bool> {
        let imported = storage
            .retrieve_data(P12_SELECTION)
            .map_err(|_| "无法读取当前签名身份")?
            .is_some();
        if imported {
            storage
                .delete(P12_SELECTION)
                .map_err(|_| "无法恢复原签名身份")?;
        }
        Ok(imported)
    }

    pub async fn export_p12(&mut self, storage: &Storage, password: &str) -> Result<Vec<u8>> {
        if !(8..=1024).contains(&password.len()) {
            return Err(
                "export password must be at least 8 characters and at most 1024 bytes".into(),
            );
        }
        self.signing_identity(storage, false)
            .await?
            .as_p12(password)
            .await
            .map_err(|_| "P12 export failed".into())
    }

    pub async fn sign(
        &mut self,
        registration: Registration,
        identity: CertificateIdentity,
        device: &crate::device::DeviceInfo,
        resource_hashes: &ResourceHashes,
        progress: impl Fn(&str),
    ) -> Result<(std::path::PathBuf, String, ProfilePlan)> {
        use isideload::util::callbacks::{ExtensionsBehaviorCallbackBox, MaxCertsCallbackBox};
        let Registration {
            app,
            embed_private_key,
            behavior,
            plan,
        } = registration;
        let team = self.team()?;
        progress("核对设备注册");
        self.dev
            .ensure_device_registered(&team, &device.name, &device.udid, None)
            .await
            .map_err(|e| safe_error("核对设备注册", e))?;
        let mut signer =
            SideloaderBuilder::<MaxCertsCallbackBox, ExtensionsBehaviorCallbackBox>::new(
                self.dev.clone(),
                self.email.clone(),
            )
            .max_certs_behavior(MaxCertsBehavior::Error)
            .extensions_behavior(ExtensionsBehaviorSelection::Fixed(behavior))
            .delete_app_after_install(false)
            .build();
        let phase = Cell::new("准备 App ID");
        let (path, _, certificate) = signer
            .sign_app(
                app,
                Some(team),
                Some(|p| {
                    // Each signing milestone starts the next operation.
                    let step = match p {
                        0.1 => "准备 App ID",
                        0.12 => "配置 App Group",
                        0.15 => "准备开发描述文件",
                        0.2 => "写入签名配置",
                        _ => "在本地签名",
                    };
                    phase.set(step);
                    progress(step);
                    std::future::ready(())
                }),
                SignOptions {
                    device_udid: Some(&device.udid),
                    certificate_identity: Some(identity),
                    embed_private_key,
                    resource_hashes: Some(resource_hashes),
                    extension_requests: plan.requests.as_ref(),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| safe_error(phase.get(), e))?;
        Ok((path, profiles::fingerprint(&certificate.to_der()?), plan))
    }
}

#[derive(Clone, Serialize)]
pub struct TwoFactorView {
    pub unknown: bool,
    pub sms: bool,
    pub options: Vec<(u32, String)>,
    pub selected_number_id: Option<u32>,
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
            selected_number_id: p.selected_number_id,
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
pub(crate) mod tests {
    use super::*;
    use x509_cert::{Certificate, der::Decode};

    pub(crate) async fn fixture_account(ws: &Workspace) -> Account {
        let _ = crate::crypto_provider().install_default();
        let email = "example@example.invalid";
        let server = "https://anisette.example.invalid";
        let apple = Account::build_apple(ws, email, server).await.unwrap();
        Account {
            dev: DeveloperSession::new(
                AppToken {
                    token: "fixture".into(),
                    expiry: 0,
                    duration: 0,
                },
                "fixture".into(),
                apple.grandslam_client,
                apple.anisette_generator,
            ),
            teams: vec![DeveloperTeam {
                team_id: "TEAM".into(),
                name: None,
                r#type: None,
                status: None,
            }],
            selected: Some("TEAM".into()),
            email: email.into(),
            server: server.into(),
        }
    }

    #[test]
    fn only_an_explicit_main_profile_request_registers_just_the_parent_with_extensions() {
        let root = crate::storage::Scratch::new(&std::env::temp_dir()).unwrap();
        let path = root.0.join("Example.app");
        ipa::tests::write_extension_fixture(&path);
        let prepare = |mode| Registration::prepare(&path, "com.example.app.TEAM", mode, false);
        let regular = prepare(ExtensionMode::default()).unwrap();
        assert!(matches!(regular.behavior, ExtensionsBehavior::RegisterAll));
        assert!(!regular.plan.main_profile);
        let main = prepare(ExtensionMode::MainProfile).unwrap();
        assert!(matches!(main.behavior, ExtensionsBehavior::ReuseMain));
        assert!(main.plan.main_profile);
        assert_eq!(main.plan.requests.unwrap().len(), 1);
        assert_eq!(main.app.bundle.app_extensions().len(), 1);
    }

    #[test]
    fn certificate_reuse_depends_on_active_public_key_not_machine_label() {
        use isideload::sideload::cert_identity::{APPLE_ROOT, APPLE_WWDR_G3_CERTIFICATE_DER};
        use rsa::pkcs1::DecodeRsaPublicKey;

        // Use public DER fixtures only. No developer account or signing secrets.
        let der = Certificate::from_der(APPLE_ROOT).unwrap();
        let public = rsa::RsaPublicKey::from_pkcs1_der(
            der.tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .as_bytes()
                .unwrap(),
        )
        .unwrap();
        let mut cert: DevelopmentCertificate =
            plist::from_value(&plist::Value::Dictionary(plist::Dictionary::new())).unwrap();
        cert.expiration_date = Some((SystemTime::now() + Duration::from_secs(3600)).into());
        cert.cert_content = Some(APPLE_ROOT.to_vec().into());
        let matches = |c: &DevelopmentCertificate| {
            CertificateIdentity::find_matching(&public, [c])
                .unwrap()
                .is_some()
        };
        assert!(matches(&cert));
        cert.machine_name = Some("Another signing tool".into());
        assert!(matches(&cert));
        let mut other = cert.clone();
        other.machine_name = Some("SideRescue".into());
        other.cert_content = Some(APPLE_WWDR_G3_CERTIFICATE_DER.to_vec().into());
        assert!(!matches(&other));
        let err = CertificateIdentity::find_matching(&public, [&cert, &cert]).unwrap_err();
        assert!(safe_error("准备开发证书", err).to_string().contains("多张"));
        for status in ["Revoked", "INACTIVE", "Pending"] {
            cert.status = Some(status.into());
            assert!(!matches(&cert));
        }
        cert.status = None;
        cert.expiration_date = Some(SystemTime::UNIX_EPOCH.into());
        assert!(!matches(&cert));
    }

    #[test]
    fn certificate_quota_explains_reuse_without_leaking_apple_details() {
        let error = rootcause::report!(SideloadError::DeveloperError(7460, "private".into()));
        let message = safe_error("准备开发证书", error.into()).to_string();
        for expected in ["7460", "上限", "P12", "未吊销"] {
            assert!(message.contains(expected), "{message}");
        }
        assert!(!message.contains("private"));
    }

    #[tokio::test]
    async fn missing_pinned_or_read_only_signing_key_does_not_fall_back_to_issuing() {
        let root = crate::storage::Scratch::new(&std::env::temp_dir()).unwrap();
        let ws = Workspace::open(root.0.clone()).unwrap();
        let mut account = fixture_account(&ws).await;
        let storage = ws
            .account_storage(&account.signing_namespace().unwrap())
            .unwrap();
        for allow_request in [false, true] {
            if allow_request {
                storage
                    .store(P12_SELECTION, &profiles::fingerprint(b"missing"))
                    .unwrap();
            }
            let err = account
                .signing_identity(&storage, allow_request)
                .await
                .err()
                .unwrap();
            assert!(err.to_string().contains("没有已保存的签名私钥"));
            assert!(
                storage
                    .retrieve_data(&account.key_slot())
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn signing_errors_explain_app_id_quota_and_hide_bundle_details() {
        let quota = rootcause::report!(SideloadError::AppIdQuota {
            required: 3,
            available: 1
        });
        let message = safe_error("准备 App ID", quota.into()).to_string();
        assert!(message.contains("需要新建 3 个 App ID"));
        assert!(message.contains("只剩 1 个名额"));
        let invalid = rootcause::report!(SideloadError::InvalidBundle("private-path".into()));
        let message = safe_error("准备 App ID", invalid.into()).to_string();
        assert!(message.contains("结构无效"));
        assert!(!message.contains("private-path"));
    }

    #[test]
    fn signing_errors_report_group_authorization_without_private_context() {
        use rootcause::prelude::*;

        let error = Err::<(), _>(report!(DataAccessGroupError::UnauthorizedGroup(
            "keychain-access-groups",
        )))
        .context("private diagnostic context")
        .unwrap_err();
        let message = safe_error("签名和生成描述文件", error.into()).to_string();
        assert!(message.contains("keychain-access-groups"), "{message}");
        assert!(message.contains("超出了描述文件授权"), "{message}");
        assert!(!message.contains("private diagnostic context"));
    }

    #[test]
    fn p12_import_selects_a_separate_key_and_restores_the_original_identity() {
        let scratch = crate::storage::Scratch::new(&std::env::temp_dir()).unwrap();
        let storage = Storage::new(scratch.0.clone()).unwrap();
        let original = RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 1024).unwrap();
        let imported = RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 1024).unwrap();
        let local_slot = "test-account/key";
        let original_fp = profiles::fingerprint(b"original certificate");
        let imported_fp = profiles::fingerprint(b"imported certificate");
        storage
            .store_data(local_slot, original.to_pkcs8_der().unwrap().as_bytes())
            .unwrap();
        storage.store("imported_certificate", &original_fp).unwrap();

        save_p12_key(&storage, &imported_fp, &imported).unwrap();
        let storage = Storage::new(scratch.0.clone()).unwrap();
        let (fingerprint, key) = pinned_signing_key(&storage, local_slot).unwrap().unwrap();
        assert_eq!(fingerprint, imported_fp);
        assert!(key == imported);
        assert!(load_signing_key(&storage, local_slot).unwrap() == original);

        assert!(Account::restore_signing_identity(&storage).unwrap());
        let (fingerprint, key) = pinned_signing_key(&storage, local_slot).unwrap().unwrap();
        assert_eq!(fingerprint, original_fp);
        assert!(key == original);
        assert!(!Account::restore_signing_identity(&storage).unwrap());
    }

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
    fn login_errors_distinguish_apple_rejection_from_provider_outage() {
        let apple = rootcause::report!(SideloadError::AuthWithMessage(
            -20970,
            "synthetic-secret".into()
        ));
        let message = safe_error("Apple 登录", apple.into()).to_string();
        assert!(message.contains("-20970"));
        assert!(message.contains("核对 Apple ID"));
        assert!(!message.contains("synthetic-secret"));

        let provider = rootcause::report!(SideloadError::AnisetteHttp(503));
        let message = safe_error("Apple 登录", provider.into()).to_string();
        assert!(message.contains("Anisette 返回 HTTP 503"));
        assert!(message.contains("切换登录页上的 Anisette 服务"));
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
            assert_eq!(normalize_anisette_url(server.url).unwrap(), server.url);
        }
        assert_eq!(ANIS[0].url, "https://ani.iloader.app");
    }

    #[test]
    fn custom_anisette_base_url_keeps_the_host_port_and_path() {
        assert_eq!(
            normalize_anisette_url(" https://Ani.Example.invalid:443/ ").unwrap(),
            "https://ani.example.invalid"
        );
        assert_eq!(
            normalize_anisette_url("https://[::1]:8443/anisette/").unwrap(),
            "https://[::1]:8443/anisette"
        );
        for invalid in [
            "http://ani.example.invalid",
            "https://user:password@ani.example.invalid",
            "https://ani.example.invalid?token=synthetic",
            "https://ani.example.invalid#section",
            "https://ani.example.invalid:0",
            "https://ani.example.invalid/a\\b",
        ] {
            assert!(normalize_anisette_url(invalid).is_err(), "{invalid}");
        }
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
        info.insert("CFBundleDisplayName".into(), "Fixture".into());
        plist::to_file_xml(scratch.0.join("Info.plist"), &info).unwrap();
        let mut app = Application::new(scratch.0.clone()).unwrap();
        assert_eq!(app.main_app_name().unwrap(), "Fixture");
        let mut cert = CertificateIdentity {
            machine_id: "synthetic-test-password".into(),
            machine_name: "Fixture".into(),
            private_key: RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 1024).unwrap(),
            certificate: Certificate::from_der(APPLE_ROOT).unwrap(),
        };
        assert!(!SignOptions::default().embed_private_key);
        let special = Some(SpecialApp::AltStore);
        let machine_id = std::mem::take(&mut cert.machine_id);
        assert!(
            app.apply_special_app_behavior(&special, "group.fixture", &cert, None, None, true)
                .await
                .is_err()
        );
        assert!(!scratch.0.join("ALTCertificate.p12").exists());
        cert.machine_id = machine_id;
        for embed in [false, true] {
            app.apply_special_app_behavior(&special, "group.fixture", &cert, None, None, embed)
                .await
                .unwrap();
            assert_eq!(scratch.0.join("ALTCertificate.p12").is_file(), embed);
        }
    }
}
