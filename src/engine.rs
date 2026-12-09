//! A single worker owns all account/device mutations. HTTP threads never access credentials.
use crate::{
    Result,
    account::{Account, PortalView, Team, TwoFactorView},
    device::{self, App, DeviceInfo, Session},
    ipa::{self, IpaInfo},
    managed::{self, ManagedApp},
    profiles::{self, Profile},
    session_cache,
    storage::{self, Scratch, Workspace},
};
use isideload::{
    auth::apple_account::TwoFactorCallbackResponse, util::storage::SideloadingStorage,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, mpsc},
    time::{Duration, Instant, SystemTime},
};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

#[derive(Clone, Serialize)]
pub struct RefreshReport {
    pub id: u64,
    pub app_ids: Vec<String>,
    pub app_names: Vec<String>,
    pub total: usize,
    pub profiles: Vec<Profile>,
    pub previous_expirations: BTreeMap<String, String>,
    pub acknowledged: usize,
    pub verified_ids: BTreeSet<String>,
    pub status: &'static str,
    pub message: String,
}
#[derive(Clone, Serialize)]
pub struct SignedView {
    pub id: String,
    pub bundle_id: String,
    pub profiles: Vec<Profile>,
    pub install_status: InstallStatus,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallStatus {
    Ready,
    NeedsReadback,
    RetryAfterReadback,
}
#[derive(Serialize, Default)]
pub struct View {
    // Unlike the remembered browser credential, this identifier changes on every process restart.
    pub instance_id: String,
    pub busy: bool,
    pub message: String,
    pub error: bool,
    pub task_id: u64,
    pub task_kind: Option<&'static str>,
    pub task_request_id: Option<String>,
    pub paired: bool,
    pub device: Option<DeviceInfo>,
    #[serde(skip_serializing)]
    pub apps: Vec<App>,
    pub managed_apps: Vec<ManagedApp>,
    pub inventory_complete: bool,
    pub profiles: Vec<Profile>,
    pub profile_parse_failures: usize,
    pub logged_in: bool,
    pub session: session_cache::CacheState,
    pub teams: Vec<Team>,
    pub selected_team: Option<String>,
    pub portal: Option<PortalView>,
    pub otp: Option<TwoFactorView>,
    pub ipa: Option<IpaInfo>,
    pub refresh_report: Option<RefreshReport>,
    pub p12_import_ready: bool,
    pub p12_export_id: Option<String>,
    pub signed: Option<SignedView>,
}
impl View {
    // Derive only when the underlying device inventory changes.
    fn rebuild_managed_apps(&mut self) {
        self.managed_apps = self
            .device
            .as_ref()
            .map(|device| managed::apps(&self.apps, &self.profiles, &device.udid))
            .unwrap_or_default();
    }

    pub fn progress(&self) -> Progress<'_> {
        Progress {
            instance_id: &self.instance_id,
            task_id: self.task_id,
            task_kind: self.task_kind,
            task_request_id: self.task_request_id.as_deref(),
            busy: self.busy,
            error: self.error,
            message: &self.message,
            otp: self.otp.as_ref(),
            refresh_report: self
                .refresh_report
                .as_ref()
                .filter(|r| r.id == self.task_id),
        }
    }
}

#[derive(Serialize)]
pub struct Progress<'a> {
    instance_id: &'a str,
    task_id: u64,
    task_kind: Option<&'static str>,
    task_request_id: Option<&'a str>,
    busy: bool,
    error: bool,
    message: &'a str,
    otp: Option<&'a TwoFactorView>,
    refresh_report: Option<&'a RefreshReport>,
}

type Shared = Arc<Mutex<View>>;
type Otp = Arc<Mutex<Option<oneshot::Sender<TwoFactorCallbackResponse>>>>;
struct Exported {
    id: String,
    bytes: Vec<u8>,
    created: Instant,
}
type ExportSlot = Arc<Mutex<Option<Exported>>>;
fn lock<T>(v: &Mutex<T>) -> MutexGuard<'_, T> {
    v.lock().unwrap_or_else(|e| e.into_inner())
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Login {
        email: String,
        password: String,
        server: String,
    },
    Logout,
    RestoreSession,
    MigrateSession {
        passphrase: String,
    },
    SelectTeam {
        team: String,
    },
    Portal,
    Inventory,
    Refresh {
        app_ids: Vec<String>,
        team: String,
        component_ids: Vec<String>,
        confirm: bool,
    },
    Sign {
        expected_id: String,
        confirm: bool,
        #[serde(default)]
        embed_private_key: bool,
    },
    Install {
        id: String,
        confirm: bool,
    },
    ImportCertificate {
        password: String,
        confirm: bool,
    },
    ExportCertificate {
        password: String,
        confirm: bool,
    },
    DiscardSigned,
}
pub enum Command {
    Action(Action),
    Pairing(Scratch, PathBuf),
    P12(Scratch, PathBuf),
    Ipa(Scratch, PathBuf),
}
impl Command {
    fn kind(&self) -> &'static str {
        match self {
            Self::Pairing(..) => "pairing",
            Self::P12(..) => "certificate",
            Self::Ipa(..) => "ipa",
            Self::Action(a) => match a {
                Action::Login { .. } => "login",
                Action::Logout => "logout",
                Action::RestoreSession => "restore_session",
                Action::MigrateSession { .. } => "migrate_session",
                Action::SelectTeam { .. } => "select_team",
                Action::Portal => "portal",
                Action::Inventory => "inventory",
                Action::Refresh { .. } => "refresh",
                Action::Sign { .. } => "sign",
                Action::Install { .. } => "install",
                Action::ImportCertificate { .. } => "import_certificate",
                Action::ExportCertificate { .. } => "export_certificate",
                Action::DiscardSigned => "discard_signed",
            },
        }
    }
}
// A delayed or repeated POST must not execute against a newer task state.
fn next_task_id(state: &View, expected: u64) -> Result<u64> {
    if state.busy || state.task_id != expected {
        return Err("任务状态已变化，请核对后重新确认".into());
    }
    state
        .task_id
        .checked_add(1)
        .ok_or_else(|| "task counter exhausted".into())
}
pub struct EngineHandle {
    view: Shared,
    tx: mpsc::SyncSender<Command>,
    otp: Otp,
    export: ExportSlot,
}
impl EngineHandle {
    pub fn start(ws: Workspace) -> Result<Self> {
        let mut engine = Engine::new(ws)?;
        lock(&engine.state).ipa = ipa::inspect(&engine.ws.ipa).ok();
        let view = engine.state.clone();
        let otp = engine.otp.clone();
        let export = engine.export.clone();
        let auto_restore = lock(&view).session == session_cache::CacheState::Saved;
        if auto_restore {
            let mut s = lock(&view);
            s.busy = true;
            s.task_id = 1;
            s.task_kind = Some("restore_session");
            s.message = "正在恢复登录…".into();
        }
        let (tx, rx) = mpsc::sync_channel(1);
        // Keep all account and device operations on one engine thread.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        std::thread::Builder::new()
            .name("siderescue-engine".into())
            .spawn(move || {
                if auto_restore {
                    let result = rt.block_on(engine.run(Command::Action(Action::RestoreSession)));
                    engine.complete(result);
                }
                while let Ok(command) = rx.recv() {
                    let result = rt.block_on(engine.run(command));
                    engine.complete(result);
                }
            })?;
        Ok(Self {
            view,
            tx,
            otp,
            export,
        })
    }
    // Borrow the snapshot only for serialization; never clone the inventory
    // or hold its lock while writing to a client socket.
    pub fn with_state<T>(&self, f: impl FnOnce(&View) -> T) -> T {
        f(&lock(&self.view))
    }
    pub fn can_submit(&self, base: u64) -> bool {
        next_task_id(&lock(&self.view), base).is_ok()
    }
    pub fn submit(&self, c: Command, expected_task_id: u64, request_id: &str) -> Result<u64> {
        let mut s = lock(&self.view);
        let id = next_task_id(&s, expected_task_id)?;
        let kind = c.kind();
        // Publish the accepted task while holding the same lock the worker
        // uses to report completion; a fast task cannot overtake this update.
        self.tx.try_send(c).map_err(|_| "engine unavailable")?;
        s.task_id = id;
        s.task_kind = Some(kind);
        s.task_request_id = Some(request_id.into());
        s.busy = true;
        s.error = false;
        s.message = "已接收任务，正在处理…".into();
        Ok(id)
    }
    pub fn take_export(&self, id: &str) -> Result<Vec<u8>> {
        let mut view = lock(&self.view);
        if view.busy {
            return Err("another task is running".into());
        }
        let mut slot = lock(&self.export);
        let current = slot.as_ref().ok_or("no certificate export available")?;
        if current.created.elapsed() > Duration::from_secs(600) {
            *slot = None;
            view.p12_export_id = None;
            return Err("certificate export expired".into());
        }
        if current.id != id {
            return Err("invalid certificate export ID".into());
        }
        view.p12_export_id = None;
        Ok(slot.take().unwrap().bytes)
    }
    pub fn otp(&self, r: TwoFactorCallbackResponse, expected_task_id: u64) -> Result<()> {
        let state = lock(&self.view);
        if !state.busy || state.task_id != expected_task_id {
            return Err("验证任务已变化，请重新同步".into());
        }
        let sender = lock(&self.otp)
            .take()
            .ok_or("no pending verification challenge")?;
        sender
            .send(r)
            .map_err(|_| "verification challenge expired".into())
    }
}
struct Signed {
    view: SignedView,
    _scratch: Scratch,
    path: PathBuf,
    team: String,
    udid: String,
    certificate_fingerprint: String,
    created: Instant,
}
impl Signed {
    fn review_readback(&mut self, udid: &str, apps: &[App]) -> Option<String> {
        if self.view.install_status != InstallStatus::NeedsReadback || self.udid != udid {
            return None;
        }
        self.view.install_status = InstallStatus::RetryAfterReadback;
        let Some(app) = apps.iter().find(|app| app.id == self.view.bundle_id) else {
            return Some("设备清单中未找到目标 App。可以重新确认安装。".into());
        };
        Some(format!(
            "设备上已有目标 App（版本 {}）。请在 iPhone 核对上次安装结果，再决定是否重试。",
            app.version
        ))
    }
}
// Only fingerprints are persisted before device writes, never session tokens
// or profile bodies. Interrupted shortcuts must reconcile before writing again.
const PENDING_REFRESH: &str = "pending-profile-refresh";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingRefresh {
    device: String,
    profiles: Vec<String>,
}

impl PendingRefresh {
    fn read(ws: &Workspace) -> Result<Option<Self>> {
        ws.account_storage("refresh")?
            .retrieve_data(PENDING_REFRESH)
            .map_err(|_| "无法读取待核对的续签记录")?
            .map(|bytes| {
                serde_json::from_slice::<Self>(&bytes).map_err(|_| "待核对的续签记录已损坏".into())
            })
            .transpose()
    }

    fn begin(ws: &Workspace, udid: &str, fresh: &[Vec<u8>]) -> Result<()> {
        let pending = Self {
            device: profiles::fingerprint(udid.as_bytes()),
            profiles: fresh.iter().map(|raw| profiles::fingerprint(raw)).collect(),
        };
        ws.account_storage("refresh")?
            .store_data(PENDING_REFRESH, &serde_json::to_vec(&pending)?)
            .map_err(|_| "无法记录续签事务；未写入设备".into())
    }

    fn clear(ws: &Workspace) -> Result<()> {
        ws.account_storage("refresh")?
            .delete(PENDING_REFRESH)
            .map_err(|_| "无法清除待核对的续签记录".into())
    }

    fn finish_readback(&self, ws: &Workspace, udid: &str, raw: &[Vec<u8>]) -> Result<String> {
        if self.device != profiles::fingerprint(udid.as_bytes()) {
            return Err("上次续签属于另一台设备；请使用原配对文件读回核对".into());
        }
        let observed: BTreeSet<_> = raw.iter().map(|p| profiles::fingerprint(p)).collect();
        let total = self.profiles.len();
        let verified = self
            .profiles
            .iter()
            .filter(|p| observed.contains(*p))
            .count();
        if total == 0 || verified != total {
            return Err(format!(
                "上次续签未全部确认（{verified}/{total}）；已保留待核对记录，本次未重新安装。"
            )
            .into());
        }
        Self::clear(ws)?;
        Ok(format!(
            "上次续签读回 {verified}/{total} 份新描述文件；本次未重复安装。请核对应用有效期。"
        ))
    }
}

#[derive(Default)]
pub struct RefreshOptions {
    pub all: bool,
    pub app_ids: Vec<String>,
}

fn cli_selection(
    view: &View,
    team: &str,
    options: &RefreshOptions,
    now: SystemTime,
) -> Result<Vec<String>> {
    if !view.inventory_complete || view.profile_parse_failures != 0 {
        return Err("设备清单未完整读取，拒绝续签".into());
    }
    if !options.app_ids.is_empty() {
        managed::select(&view.managed_apps, &options.app_ids, team)?;
        return Ok(options.app_ids.clone());
    }
    let deadline = now + Duration::from_secs(48 * 3600);
    let mut ids = Vec::new();
    for app in view.managed_apps.iter().filter(|a| a.team == team) {
        let expiry = SystemTime::from(plist::Date::from_xml_format(&app.expiration)?);
        if options.all || expiry <= deadline {
            ids.push(app.id.clone());
        }
    }
    Ok(ids)
}

/// The CLI is a thin adapter over the same account, inventory and refresh engine.
pub async fn refresh_cli(root: PathBuf, options: RefreshOptions) -> Result<()> {
    let _instance = storage::reserve_instance().await?;
    let mut engine = Engine::new(Workspace::open(root)?)?;
    if PendingRefresh::read(&engine.ws)?.is_some() {
        engine.inventory().await?;
        let s = lock(&engine.state);
        if !s.inventory_complete || s.profile_parse_failures != 0 {
            return Err("上次续签待核对；设备清单读取不完整，未重试".into());
        }
        println!("RESULT: READBACK_ONLY\n{}", s.message);
        return Ok(());
    }
    // Read the saved scope and device first. Most scheduled runs need no Apple
    // network request at all; a due candidate still requires online validation.
    let start = Instant::now();
    let data = session_cache::load(&engine.ws, None)?;
    let load_ms = start.elapsed().as_millis();
    let team = data.team.clone().ok_or("请先在 Web 选择开发者团队")?;
    engine.inventory().await?;
    let ids = cli_selection(&lock(&engine.state), &team, &options, SystemTime::now())?;
    if ids.is_empty() {
        println!("RESULT: NO_REFRESH_NEEDED\n当前已保存团队没有需要续签的应用");
        return Ok(());
    }
    engine.restore_data(data, load_ms).await?;
    let components = managed::select(&lock(&engine.state).managed_apps, &ids, &team)?.1;
    engine.refresh(ids, team, components, true).await?;
    let s = lock(&engine.state);
    let report = s.refresh_report.as_ref().ok_or("续签结果缺失")?;
    if report.verified_ids.len() != report.total || !s.inventory_complete {
        return Err("描述文件写入已返回，请打开 Web 读回清单核对结果".into());
    }
    println!(
        "RESULT: REFRESH_OK\n{} 个应用，{}/{} 份描述文件已读回核对。实际 App 续签仍待验证。",
        report.app_ids.len(),
        report.verified_ids.len(),
        report.total
    );
    Ok(())
}

struct Engine {
    ws: Workspace,
    state: Shared,
    otp: Otp,
    export: ExportSlot,
    account: Option<Account>,
    signed: Option<Signed>,
}
impl Engine {
    fn new(ws: Workspace) -> Result<Self> {
        let session = session_cache::status(&ws);
        let state = Arc::new(Mutex::new(View {
            instance_id: storage::random_id()?,
            paired: ws.pairing.is_file(),
            session,
            p12_import_ready: ws.p12.is_file(),
            ipa: None,
            message: match session {
                session_cache::CacheState::Legacy => "旧加密会话需要一次性迁移",
                session_cache::CacheState::Invalid => "本地会话异常，请重新登录",
                _ => "就绪",
            }
            .into(),
            ..Default::default()
        }));
        Ok(Self {
            ws,
            state,
            otp: Arc::new(Mutex::new(None)),
            export: Arc::new(Mutex::new(None)),
            account: None,
            signed: None,
        })
    }

    fn complete(&self, result: Result<()>) {
        *lock(&self.otp) = None;
        let mut s = lock(&self.state);
        s.busy = false;
        s.otp = None;
        if let Err(e) = result {
            s.error = true;
            s.message = e.to_string();
        }
    }

    fn remember_account(&mut self, account: Account, message: &str) -> Result<()> {
        // Replace the old session only after Apple has validated the new one.
        account.save_session(&self.ws)?;
        {
            let mut s = lock(&self.state);
            s.logged_in = true;
            s.session = session_cache::CacheState::Saved;
            s.teams = account.teams.iter().map(Team::from).collect();
            s.selected_team = account.selected.clone();
            s.message = message.into();
        }
        self.account = Some(account);
        Ok(())
    }

    async fn restore(&mut self, migration_password: Option<Zeroizing<String>>) -> Result<()> {
        if self.account.is_some() {
            return Err("当前已登录".into());
        }
        self.invalidate();
        self.message(if migration_password.is_some() {
            "正在解密旧会话…"
        } else {
            "正在读取本地会话…"
        });
        let start = Instant::now();
        let data =
            session_cache::load(&self.ws, migration_password.as_deref().map(String::as_str))?;
        drop(migration_password);
        self.restore_data(data, start.elapsed().as_millis()).await
    }

    async fn restore_data(
        &mut self,
        data: session_cache::SessionData,
        load_ms: u128,
    ) -> Result<()> {
        let state = self.state.clone();
        let account = Account::restore_session(&self.ws, data, load_ms, move |message| {
            lock(&state).message = message;
        })
        .await?;
        self.remember_account(account, "已恢复登录，重启时自动验证会话")
    }
    fn message(&self, msg: impl Into<String>) {
        lock(&self.state).message = msg.into();
    }
    fn account(&mut self) -> Result<&mut Account> {
        self.account
            .as_mut()
            .ok_or_else(|| "sign in with Apple ID first".into())
    }
    fn invalidate(&mut self) {
        *lock(&self.export) = None;
        self.signed = None;
        let mut s = lock(&self.state);
        s.p12_export_id = None;
        s.signed = None;
        s.refresh_report = None;
    }
    async fn run(&mut self, command: Command) -> Result<()> {
        match command {
            Command::Pairing(_scratch, path) => {
                self.message("正在校验配对文件格式、证书及私钥…");
                let bytes = Zeroizing::new(std::fs::read(path)?);
                device::validate_pairing(&bytes)?;
                storage::atomic_write(&self.ws.pairing, &bytes)?;
                self.invalidate();
                let mut s = lock(&self.state);
                s.paired = true;
                s.device = None;
                s.apps.clear();
                s.profiles.clear();
                s.managed_apps.clear();
                s.inventory_complete = false;
                s.profile_parse_failures = 0;
                s.message = "配对文件校验通过并已保存。请连接 LocalDevVPN 后验证设备。".into();
            }
            Command::P12(_scratch, path) => {
                std::fs::rename(path, &self.ws.p12)?;
                let mut s = lock(&self.state);
                s.p12_import_ready = true;
                s.message = "P12 已暂存；选择团队并输入密码后确认导入".into();
            }
            Command::Ipa(_scratch, path) => {
                self.message("正在检查 IPA 结构及应用信息…");
                let info = ipa::inspect(&path)?;
                std::fs::rename(path, &self.ws.ipa)?;
                self.signed = None;
                let mut s = lock(&self.state);
                s.ipa = Some(info);
                s.signed = None;
                s.message = "IPA 已导入，尚未签名".into();
            }
            Command::Action(action) => match action {
                Action::Login {
                    email,
                    password,
                    server,
                } => self.login(email, Zeroizing::new(password), server).await?,
                Action::Logout => {
                    session_cache::clear(&self.ws)?;
                    self.account = None;
                    self.invalidate();
                    let mut s = lock(&self.state);
                    s.logged_in = false;
                    s.session = session_cache::CacheState::Missing;
                    s.teams.clear();
                    s.selected_team = None;
                    s.portal = None;
                    s.message = "已退出账号并删除会话；本地签名密钥和配对文件保留".into();
                }
                Action::RestoreSession => self.restore(None).await?,
                Action::MigrateSession { passphrase } => {
                    self.restore(Some(Zeroizing::new(passphrase))).await?
                }
                Action::SelectTeam { team } => {
                    let account = self.account.as_mut().ok_or("请先登录 Apple ID")?;
                    let previous = account.selected.clone();
                    account.choose(&team)?;
                    if let Err(e) = account.save_session(&self.ws) {
                        account.selected = previous;
                        return Err(e);
                    }
                    self.invalidate();
                    let mut s = lock(&self.state);
                    s.selected_team = Some(team);
                    s.portal = None;
                    s.message = "已选择并记住开发者团队".into();
                }
                Action::Portal => {
                    let portal = self.account()?.portal().await?;
                    let mut s = lock(&self.state);
                    s.portal = Some(portal);
                    s.message = "开发者资料已刷新".into();
                }
                Action::ImportCertificate { password, confirm } => {
                    let password = Zeroizing::new(password);
                    if !confirm {
                        return Err("certificate import needs confirmation".into());
                    }
                    let ns = self.account()?.signing_namespace()?;
                    let storage = self.ws.account_storage(&ns)?;
                    let data = Zeroizing::new(
                        std::fs::read(&self.ws.p12).map_err(|_| "upload P12 first")?,
                    );
                    self.account()?
                        .import_p12(&storage, &data, &password)
                        .await?;
                    let removed = std::fs::remove_file(&self.ws.p12).is_ok();
                    self.invalidate();
                    let mut s = lock(&self.state);
                    s.p12_import_ready = !removed;
                    s.message = if removed {
                        "证书与私钥已导入；已清除暂存 P12"
                    } else {
                        "证书已导入；暂存 P12 未能清除"
                    }
                    .into();
                }
                Action::ExportCertificate { password, confirm } => {
                    let password = Zeroizing::new(password);
                    if !confirm {
                        return Err("certificate export needs confirmation".into());
                    }
                    *lock(&self.export) = None;
                    lock(&self.state).p12_export_id = None;
                    let ns = self.account()?.signing_namespace()?;
                    let storage = self.ws.account_storage(&ns)?;
                    let bytes = self.account()?.export_p12(&storage, &password).await?;
                    let id = storage::random_id()?;
                    *lock(&self.export) = Some(Exported {
                        id: id.clone(),
                        bytes,
                        created: Instant::now(),
                    });
                    let mut s = lock(&self.state);
                    s.p12_export_id = Some(id);
                    s.message = "加密 P12 已准备，十分钟内可下载一次".into();
                }
                Action::Inventory => self.inventory().await?,
                Action::Refresh {
                    app_ids,
                    team,
                    component_ids,
                    confirm,
                } => self.refresh(app_ids, team, component_ids, confirm).await?,
                Action::Sign {
                    expected_id,
                    confirm,
                    embed_private_key,
                } => self.sign(expected_id, confirm, embed_private_key).await?,
                Action::Install { id, confirm } => self.install(&id, confirm).await?,
                Action::DiscardSigned => {
                    self.signed = None;
                    let mut s = lock(&self.state);
                    s.signed = None;
                    s.message = "已丢弃本地签名临时产物".into();
                }
            },
        }
        Ok(())
    }
    async fn login(
        &mut self,
        email: String,
        password: Zeroizing<String>,
        server: String,
    ) -> Result<()> {
        if self.account.is_some() {
            return Err("sign out before changing accounts".into());
        }
        self.invalidate();
        self.message("连接 Apple 登录服务…");
        let state = self.state.clone();
        let otp = self.otp.clone();
        let result = Account::login(&self.ws, email, password, server, move |params| {
            let state = state.clone();
            let otp = otp.clone();
            async move {
                let (tx, rx) = oneshot::channel();
                *lock(&otp) = Some(tx);
                {
                    let mut s = lock(&state);
                    s.otp = Some(TwoFactorView::from(&params));
                    s.message = "等待 Apple 双重认证".into();
                }
                let answer = tokio::time::timeout(Duration::from_secs(180), rx)
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or(TwoFactorCallbackResponse::Abort);
                *lock(&otp) = None;
                {
                    let mut s = lock(&state);
                    s.otp = None;
                    s.message = "Apple 验证中…".into();
                }
                Ok(answer)
            }
        })
        .await?;
        self.remember_account(result, "Apple 登录成功；会话已保存")
    }
    async fn inventory(&mut self) -> Result<()> {
        let pending = PendingRefresh::read(&self.ws)?;
        {
            let mut s = lock(&self.state);
            s.device = None;
            s.apps.clear();
            s.profiles.clear();
            s.managed_apps.clear();
            s.profile_parse_failures = 0;
            s.inventory_complete = false;
            s.message = "连接 LocalDevVPN / Lockdown / TLS / Heartbeat…".into();
        }
        let mut d = Session::open(&self.ws.pairing).await?;
        lock(&self.state).device = Some(d.info.clone());
        self.message("设备已连接，读取应用列表…");
        let apps = d
            .apps()
            .await
            .map_err(|e| format!("读取应用列表失败: {e}"))?;
        lock(&self.state).apps = apps;
        self.message("应用已读取，读取描述文件…");
        let raw = d
            .raw_profiles()
            .await
            .map_err(|e| format!("应用已读取；描述文件查询失败: {e}"))?;
        let (profiles, failed) = profiles::parse_all(&raw);
        {
            let mut s = lock(&self.state);
            s.profiles = profiles;
            s.rebuild_managed_apps();
            s.profile_parse_failures = failed;
            s.message = "已读取应用和描述文件，关闭只读会话…".into();
        }
        let udid = d.info.udid.clone();
        d.finish()
            .await
            .map_err(|e| format!("应用及描述文件已读取；会话结束失败: {e}"))?;
        let recovered = if let Some(pending) = pending {
            if failed != 0 {
                return Err("上次续签待核对；存在未解析描述文件，未清除记录".into());
            }
            Some(pending.finish_readback(&self.ws, &udid, &raw)?)
        } else {
            None
        };
        let mut s = lock(&self.state);
        s.inventory_complete = true;
        if let Some(signed) = self.signed.as_mut()
            && let Some(device) = s.device.as_ref()
            && let Some(message) = signed.review_readback(&device.udid, &s.apps)
        {
            s.signed = Some(signed.view.clone());
            s.message = message;
        } else {
            s.message = "自签应用清单已更新；到期时间来自描述文件候选".into();
        }
        if let Some(message) = recovered {
            s.message = message;
        }
        Ok(())
    }
    async fn refresh(
        &mut self,
        app_ids: Vec<String>,
        team: String,
        component_ids: Vec<String>,
        confirm: bool,
    ) -> Result<()> {
        lock(&self.state).refresh_report = None;
        if !confirm {
            return Err("刷新需要明确确认".into());
        }
        if PendingRefresh::read(&self.ws)?.is_some() {
            return Err("上次续签待核对，请先读取设备清单".into());
        }
        if self.account()?.team()?.team_id != team {
            return Err("开发者团队已变化，请刷新列表".into());
        }
        // The cached inventory defines what the user authorized. Never expand
        // that scope from a later device inventory or trust it for actual writes.
        let (udid, ids) = {
            let mut s = lock(&self.state);
            if !s.inventory_complete || s.profile_parse_failures != 0 {
                return Err("设备清单未完整读取，请先刷新列表".into());
            }
            let udid = s.device.as_ref().ok_or("设备尚未验证")?.udid.clone();
            let (selected, ids) = managed::select(&s.managed_apps, &app_ids, &team)?;
            if ids != component_ids {
                return Err("应用或关联描述文件已变化，请重新确认".into());
            }
            s.refresh_report = Some(RefreshReport {
                id: s.task_id,
                app_ids: selected.iter().map(|a| a.id.clone()).collect(),
                app_names: selected.iter().map(|a| a.name.clone()).collect(),
                total: ids.len(),
                profiles: Vec::new(),
                previous_expirations: BTreeMap::new(),
                acknowledged: 0,
                verified_ids: BTreeSet::new(),
                status: "fetching",
                message: "正在获取 Apple 描述文件".into(),
            });
            (udid, ids)
        };
        let result = self.refresh_profiles(&app_ids, &ids, &team, &udid).await;
        let mut s = lock(&self.state);
        if let Err(e) = &result
            && let Some(report) = &mut s.refresh_report
        {
            report.status = "failed";
            report.message = e.to_string();
        }
        result
    }
    fn refresh_phase(&self, status: &'static str, message: impl Into<String>) {
        let message = message.into();
        let mut s = lock(&self.state);
        s.message = message.clone();
        if let Some(report) = &mut s.refresh_report {
            report.status = status;
            report.message = message;
        }
    }
    async fn refresh_profiles(
        &mut self,
        app_ids: &[String],
        ids: &[String],
        team: &str,
        udid: &str,
    ) -> Result<()> {
        // One Apple App-ID query and one current certificate query; do not
        // hold a device heartbeat session open while Apple network calls run.
        let state = self.state.clone();
        self.refresh_phase("fetching", "正在查询 Apple App IDs…");
        let (active, fresh) = tokio::time::timeout(
            Duration::from_secs(240),
            self.account()?.fresh_profiles(ids, move |message| {
                let mut s = lock(&state);
                s.message = message.clone();
                if let Some(r) = &mut s.refresh_report {
                    r.message = message;
                }
            }),
        )
        .await
        .map_err(|_| "Apple 资料获取超过 240 秒；未写入设备，请检查网络")??;
        if fresh.len() != ids.len() {
            return Err("Apple returned an incomplete profile set".into());
        }
        let mut parsed = Vec::new();
        for (id, raw) in ids.iter().zip(&fresh) {
            let p = profiles::parse(raw)?;
            if &p.bundle_id != id || p.team != team {
                return Err("Apple returned wrong App ID/team".into());
            }
            parsed.push(p);
        }
        self.refresh_phase("checking", "重新连接设备，核对配对身份…");
        lock(&self.state).inventory_complete = false;
        let mut d = Session::open(&self.ws.pairing).await?;
        if d.info.udid != udid {
            return Err("设备已变化，拒绝安装描述文件".into());
        }
        self.refresh_phase("checking", "读取当前应用清单…");
        let installed = d.apps().await?;
        self.refresh_phase("checking", "读取当前描述文件并检查证书、权限及有效期…");
        let (old, failed) = profiles::parse_all(&d.raw_profiles().await?);
        if failed != 0 {
            return Err("存在未解析描述文件，拒绝续签".into());
        }
        let groups = managed::apps(&installed, &old, udid);
        let (selected, current_ids) = managed::select(&groups, app_ids, team)?;
        if current_ids != ids {
            return Err("应用或关联描述文件已变化，请重新读取列表".into());
        }
        for (id, new) in ids.iter().zip(&parsed) {
            let candidates = old
                .iter()
                .filter(|p| p.bundle_id == *id && p.team == team)
                .collect::<Vec<_>>();
            profiles::check_renewal(&candidates, new, &active, udid, SystemTime::now())?;
        }
        {
            let mut s = lock(&self.state);
            if let Some(r) = &mut s.refresh_report {
                r.previous_expirations = selected
                    .iter()
                    .flat_map(|a| a.components.iter())
                    .map(|p| (p.bundle_id.clone(), p.expiration.clone()))
                    .collect();
                r.profiles = parsed;
            }
        }
        PendingRefresh::begin(&self.ws, udid, &fresh)?;
        for (i, raw) in fresh.iter().enumerate() {
            self.refresh_phase(
                "installing",
                format!("安装描述文件 {}/{}：{}", i + 1, fresh.len(), ids[i]),
            );
            if let Err(e) = d.install_profile(raw).await {
                return Err(format!(
                    "已收到 {}/{} 份安装成功回执；本次停止，请先读取设备清单，勿直接重试：{e}",
                    i,
                    fresh.len()
                )
                .into());
            }
            if let Some(r) = &mut lock(&self.state).refresh_report {
                r.acknowledged = i + 1;
            }
        }
        // All installs acknowledged. A single final CopyAll verifies the
        // complete batch byte-for-byte, rather than downloading all profiles
        // after every Install. Acknowledgements are not proof of persistence.
        self.refresh_phase("readback", "全部安装请求已返回成功，正在读回核对…");
        let observed = d
            .raw_profiles()
            .await
            .map_err(|e| format!("安装已返回成功，但最终读回失败；请刷新列表核对：{e}"))?;
        let verified_ids: BTreeSet<String> = ids
            .iter()
            .zip(&fresh)
            .filter(|(_, raw)| observed.contains(raw))
            .map(|(id, _)| id.clone())
            .collect();
        let verified = verified_ids.len();
        {
            let mut s = lock(&self.state);
            if let Some(r) = &mut s.refresh_report {
                r.verified_ids = verified_ids;
            }
        }
        if verified != fresh.len() {
            return Err(format!(
                "最终读回仅确认 {}/{} 份新描述文件；请刷新列表检查",
                verified,
                fresh.len()
            )
            .into());
        }
        PendingRefresh::clear(&self.ws)?;
        let (profiles, failed) = profiles::parse_all(&observed);
        let info = d.info.clone();
        self.refresh_phase("closing", "新描述文件已全部读回，正在结束设备会话…");
        let closed = d.finish().await.is_ok();
        {
            let mut s = lock(&self.state);
            s.device = Some(info);
            s.apps = installed;
            s.profiles = profiles;
            s.rebuild_managed_apps();
            s.profile_parse_failures = failed;
            s.inventory_complete = closed && failed == 0;
        }
        self.refresh_phase("verified", if closed && failed == 0 {
            "新描述文件已安装并全部读回。实际 App 续签仍待验证。"
        } else {
            "新描述文件已全部读回，但会话结束或清单解析异常；请重新读取列表。实际 App 续签仍待验证。"
        });
        Ok(())
    }
    async fn sign(
        &mut self,
        expected_id: String,
        confirm: bool,
        embed_private_key: bool,
    ) -> Result<()> {
        if !confirm {
            return Err("explicit signing confirmation required".into());
        }
        self.signed = None;
        lock(&self.state).signed = None;
        let team = self.account()?.team()?.team_id;
        let input = ipa::inspect(&self.ws.ipa)?;
        if input.bundle_id.ends_with(&format!(".{team}")) {
            return Err(
                "input IPA appears already suffixed; use original IPA to avoid duplicate Bundle ID"
                    .into(),
            );
        }
        if expected_id != format!("{}.{}", input.bundle_id, team) {
            return Err("confirmed target bundle identifier mismatch".into());
        }
        self.message("读取设备身份和现有 App…");
        let mut d = Session::open(&self.ws.pairing).await?;
        let info = d.info.clone();
        let apps = d.apps().await?;
        let (old, failed) = profiles::parse_all(&d.raw_profiles().await?);
        d.finish().await?;
        if apps.iter().any(|a| a.id == expected_id) && failed != 0 {
            return Err("unparsed old profiles; cannot safely overwrite".into());
        }
        let scratch = Scratch::new(&self.ws.root)?;
        let path = ipa::extract(&self.ws.ipa, &scratch.0)?;
        let namespace = self.account()?.signing_namespace()?;
        let storage = self.ws.account_storage(&namespace)?;
        let view = self.state.clone();
        self.message("Apple 注册、生成 Profile 和签名；不自动撤销证书…");
        let (path, certificate_fingerprint) = self
            .account()?
            .sign(storage, path, &info, embed_private_key, move |p| {
                lock(&view).message = format!("签名 {:.0}%", p * 100.0)
            })
            .await?;
        let signed = ipa::verify_signed(
            &path,
            &team,
            &info.udid,
            &expected_id,
            &certificate_fingerprint,
        )?;
        ipa::check_overwrite(&expected_id, &signed, &old, &apps)?;
        let view = SignedView {
            id: storage::random_id()?,
            bundle_id: expected_id,
            profiles: signed,
            install_status: InstallStatus::Ready,
        };
        self.signed = Some(Signed {
            view: view.clone(),
            _scratch: scratch,
            path,
            team,
            udid: info.udid,
            certificate_fingerprint,
            created: Instant::now(),
        });
        let mut s = lock(&self.state);
        s.signed = Some(view);
        s.message = "IPA 已签名，等待确认安装；尚未修改设备 App".into();
        Ok(())
    }
    async fn install(&mut self, id: &str, confirm: bool) -> Result<()> {
        if !confirm {
            return Err("explicit install confirmation required".into());
        }
        let signed = self.signed.as_mut().ok_or("请先签名 IPA")?;
        if signed.view.id != id {
            return Err("签名产物已变化，请重新确认".into());
        }
        if signed.created.elapsed() > Duration::from_secs(900) {
            self.signed = None;
            lock(&self.state).signed = None;
            return Err("签名产物已过期，请重新签名".into());
        }
        if signed.view.install_status == InstallStatus::NeedsReadback {
            return Err("上次安装结果未确认，请先读回设备清单".into());
        }
        let team = self.account.as_ref().ok_or("请先登录 Apple ID")?.team()?;
        if team.team_id != signed.team {
            return Err("签名团队已变化，请重新签名".into());
        }
        let mut d = Session::open(&self.ws.pairing).await?;
        if d.info.udid != signed.udid {
            return Err("device changed; install refused".into());
        }
        let apps = d.apps().await?;
        let (old, failed) = profiles::parse_all(&d.raw_profiles().await?);
        if apps.iter().any(|a| a.id == signed.view.bundle_id) && failed != 0 {
            return Err("unparsed old profiles; cannot safely overwrite".into());
        }
        let verified = ipa::verify_signed(
            &signed.path,
            &signed.team,
            &signed.udid,
            &signed.view.bundle_id,
            &signed.certificate_fingerprint,
        )?;
        ipa::check_overwrite(&signed.view.bundle_id, &verified, &old, &apps)?;
        let mut requested = false;
        let apps = match d
            .install_bundle(
                &signed.path,
                &signed.view.bundle_id,
                &storage::random_id()?,
                || {
                    requested = true;
                    lock(&self.state).inventory_complete = false;
                },
                |message| lock(&self.state).message = message,
            )
            .await
        {
            Ok(apps) => apps,
            Err(e) if requested => {
                signed.view.install_status = InstallStatus::NeedsReadback;
                lock(&self.state).signed = Some(signed.view.clone());
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        self.signed = None;
        lock(&self.state).signed = None;
        let profiles = d
            .raw_profiles()
            .await
            .ok()
            .map(|raw| profiles::parse_all(&raw));
        let info = d.info.clone();
        let closed = d.finish().await.is_ok();
        let complete = profiles.is_some() && closed;
        let (profiles, failed) = profiles.unwrap_or_default();
        let mut s = lock(&self.state);
        s.device = Some(info);
        s.apps = apps;
        s.profiles = profiles;
        s.rebuild_managed_apps();
        s.profile_parse_failures = failed;
        s.inventory_complete = complete;
        s.message = if complete {
            "安装服务返回成功，且应用列表已确认；请在 iPhone 验证启动及数据"
        } else {
            "安装已确认，但描述文件读取或会话关闭失败；请刷新设备清单"
        }
        .into();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_only_selects_authorized_team_and_due_apps() {
        fn app(id: &str, team: &str, expiry: &str) -> ManagedApp {
            ManagedApp {
                id: id.into(),
                name: id.into(),
                version: "1".into(),
                team: team.into(),
                expiration: expiry.into(),
                components: vec![managed::Component {
                    bundle_id: id.into(),
                    expiration: expiry.into(),
                    history_count: 1,
                }],
            }
        }
        let now = SystemTime::from(plist::Date::from_xml_format("2027-01-01T00:00:00Z").unwrap());
        let mut view = View {
            inventory_complete: true,
            managed_apps: vec![
                app("due", "TEAM", "2027-01-02T00:00:00Z"),
                app("fresh", "TEAM", "2027-01-05T00:00:00Z"),
                app("other", "OTHER", "2027-01-01T00:00:00Z"),
            ],
            ..Default::default()
        };
        assert_eq!(
            cli_selection(&view, "TEAM", &RefreshOptions::default(), now).unwrap(),
            ["due"]
        );
        assert_eq!(
            cli_selection(
                &view,
                "TEAM",
                &RefreshOptions {
                    all: true,
                    ..Default::default()
                },
                now
            )
            .unwrap(),
            ["due", "fresh"]
        );
        let selected = RefreshOptions {
            app_ids: vec!["fresh".into()],
            all: false,
        };
        assert_eq!(
            cli_selection(&view, "TEAM", &selected, now).unwrap(),
            ["fresh"]
        );
        assert!(cli_selection(&view, "OTHER", &selected, now).is_err());
        view.profile_parse_failures = 1;
        assert!(cli_selection(&view, "TEAM", &RefreshOptions::default(), now).is_err());
    }

    #[test]
    fn interrupted_refresh_records_survive_restart_and_verify_device() {
        let root = Scratch::new(&std::env::temp_dir()).unwrap();
        let ws = Workspace::open(root.0.clone()).unwrap();
        let fresh = vec![b"first-profile".to_vec(), b"second-profile".to_vec()];
        assert!(PendingRefresh::read(&ws).unwrap().is_none());
        PendingRefresh::begin(&ws, "synthetic-device", &fresh).unwrap();
        let reopened = Workspace::open(root.0.clone()).unwrap();
        let pending = PendingRefresh::read(&reopened).unwrap().unwrap();
        assert!(
            pending
                .finish_readback(&reopened, "other-device", &fresh)
                .is_err()
        );
        assert!(PendingRefresh::read(&reopened).unwrap().is_some());
        for verified in 0..fresh.len() {
            let pending = PendingRefresh::read(&reopened).unwrap().unwrap();
            let message = pending
                .finish_readback(&reopened, "synthetic-device", &fresh[..verified])
                .unwrap_err()
                .to_string();
            assert!(message.contains(&format!("{verified}/2")));
            assert!(PendingRefresh::read(&reopened).unwrap().is_some());
        }
        assert!(
            pending
                .finish_readback(&reopened, "synthetic-device", &fresh)
                .unwrap()
                .contains("2/2")
        );
        assert!(PendingRefresh::read(&reopened).unwrap().is_none());
    }

    #[tokio::test]
    async fn failed_automatic_session_restore_preserves_cache() {
        let root = Scratch::new(&std::env::temp_dir()).unwrap();
        let ws = Workspace::open(root.0.clone()).unwrap();
        let data = session_cache::SessionData {
            email: "invalid".into(),
            server: "https://example.invalid".into(),
            team: Some("TEAM".into()),
            token: "synthetic".into(),
            adsid: "synthetic".into(),
            duration: 1,
            expiry: 2,
        };
        session_cache::save(&ws, &data).unwrap();
        let handle = EngineHandle::start(ws).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while handle.with_state(|v| v.busy) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        handle.with_state(|view| {
            assert_eq!(view.task_kind, Some("restore_session"));
            assert_eq!(view.session, session_cache::CacheState::Saved);
            assert!(!view.logged_in);
            assert!(view.error);
        });
        let ws = Workspace::open(root.0.clone()).unwrap();
        assert_eq!(session_cache::load(&ws, None).unwrap().token, data.token);
    }

    #[test]
    fn delayed_or_duplicate_submission_cannot_advance_task() {
        let mut state = View::default();
        assert_eq!(next_task_id(&state, 0).unwrap(), 1);
        state.task_id = 1;
        state.busy = true;
        assert!(next_task_id(&state, 1).is_err());
        state.busy = false;
        assert!(next_task_id(&state, 0).is_err());
        assert_eq!(next_task_id(&state, 1).unwrap(), 2);
        state.task_id = u64::MAX;
        assert!(next_task_id(&state, u64::MAX).is_err());
    }
    #[test]
    fn progress_omits_inventory_and_previous_task_report() {
        let state = View {
            task_id: 2,
            task_request_id: Some("local-test-submission".into()),
            busy: true,
            task_kind: Some("login"),
            refresh_report: Some(RefreshReport {
                id: 1,
                app_ids: vec![],
                app_names: vec![],
                total: 0,
                profiles: vec![],
                previous_expirations: BTreeMap::new(),
                acknowledged: 0,
                verified_ids: BTreeSet::new(),
                status: "verified",
                message: "old".into(),
            }),
            ..Default::default()
        };
        let progress = serde_json::to_value(state.progress()).unwrap();
        assert_eq!(progress["task_id"], 2);
        assert_eq!(progress["task_request_id"], "local-test-submission");
        assert_eq!(progress["busy"], true);
        assert!(progress["refresh_report"].is_null());
        for key in [
            "apps",
            "profiles",
            "managed_apps",
            "portal",
            "teams",
            "device",
        ] {
            assert!(progress.get(key).is_none(), "{key}");
        }
    }

    #[tokio::test]
    async fn unconfirmed_install_blocks_retry_and_keeps_artifact() {
        let root = Scratch::new(&std::env::temp_dir()).unwrap();
        let scratch = Scratch::new(&root.0).unwrap();
        let path = scratch.0.clone();
        let view = SignedView {
            id: "signed-id".into(),
            bundle_id: "example.app".into(),
            profiles: vec![],
            install_status: InstallStatus::NeedsReadback,
        };
        let mut engine = Engine {
            ws: Workspace::open(root.0.clone()).unwrap(),
            state: Arc::new(Mutex::new(View {
                signed: Some(view.clone()),
                ..Default::default()
            })),
            otp: Arc::new(Mutex::new(None)),
            export: Arc::new(Mutex::new(None)),
            account: None,
            signed: Some(Signed {
                view,
                _scratch: scratch,
                path: path.clone(),
                team: "TEAM".into(),
                udid: "device".into(),
                certificate_fingerprint: "synthetic".into(),
                created: Instant::now(),
            }),
        };
        for (id, expected) in [("stale-id", "变化"), ("signed-id", "读回")] {
            let error = engine.install(id, true).await.unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        }
        assert!(path.is_dir());
        assert_eq!(
            lock(&engine.state).signed.as_ref().unwrap().install_status,
            InstallStatus::NeedsReadback
        );
        let signed = engine.signed.as_mut().unwrap();
        assert!(signed.review_readback("other-device", &[]).is_none());
        assert!(signed.review_readback("device", &[]).is_some());
        assert_eq!(
            signed.view.install_status,
            InstallStatus::RetryAfterReadback
        );
        let error = engine.install("signed-id", true).await.unwrap_err();
        assert!(error.to_string().contains("Apple ID"), "{error}");
        assert!(path.is_dir());
    }
}
