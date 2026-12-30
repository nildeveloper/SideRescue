//! A single worker owns all account/device mutations. HTTP threads never access credentials.
use crate::{
    Result,
    account::{Account, PortalView, Registration, Team, TwoFactorView, p12},
    device::{self, App, DeviceInfo, Session},
    ipa::{self, ExtensionMode, InstalledApp, IpaInfo},
    managed::{self, ManagedApp},
    profiles::{self, Profile},
    recovery::{
        CHECK_PENDING_REFRESH, InstallModes, PendingInstalls, PendingRefresh, RefreshReadback,
    },
    session_cache,
    storage::{self, Scratch, Storage, Workspace},
};
use isideload::auth::apple_account::TwoFactorCallbackResponse;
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
    pub already_present_ids: BTreeSet<String>,
    pub verified_ids: BTreeSet<String>,
    pub status: &'static str,
    pub message: String,
}
#[derive(Clone, Serialize)]
pub struct SignedView {
    pub id: String,
    pub bundle_id: String,
    pub profiles: Vec<Profile>,
    pub extension_mode: ExtensionMode,
    pub archive_size: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unsigned_extensions: Vec<String>,
}

#[derive(Serialize)]
pub struct InstallReadback {
    bundle_id: String,
    version: Option<String>,
}

#[derive(Serialize, Default)]
struct Inventory {
    device: Option<DeviceInfo>,
    #[serde(skip_serializing)]
    apps: Vec<App>,
    managed_apps: Vec<ManagedApp>,
    #[serde(rename = "inventory_complete")]
    complete: bool,
    profiles: Vec<Profile>,
    profile_parse_failures: usize,
}

impl Inventory {
    fn set_profiles(
        &mut self,
        ws: &Workspace,
        profiles: Vec<Profile>,
        failed: usize,
    ) -> Result<()> {
        self.profiles = profiles;
        self.profile_parse_failures = failed;
        self.managed_apps.clear();
        if let Some(device) = &self.device {
            self.managed_apps = managed::device_apps(ws, &self.apps, &self.profiles, &device.udid)?;
        }
        Ok(())
    }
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
    #[serde(flatten)]
    inventory: Inventory,
    pub logged_in: bool,
    pub session: session_cache::CacheState,
    pub teams: Vec<Team>,
    pub selected_team: Option<String>,
    pub portal: Option<PortalView>,
    pub otp: Option<TwoFactorView>,
    pub ipa: Option<IpaInfo>,
    pub refresh_report: Option<RefreshReport>,
    pub pending_refresh: Option<RefreshReadback>,
    pub pending_installs: Vec<InstallReadback>,
    pub p12_import_ready: bool,
    pub p12_unprotected: bool,
    pub p12_selected: bool,
    pub p12_export_id: Option<String>,
    pub signed: Option<SignedView>,
}
impl View {
    fn reset_inventory(&mut self) {
        self.inventory = Inventory::default();
        self.pending_refresh = None;
        self.pending_installs.clear();
    }

    fn set_pending_installs(&mut self, pending: &PendingInstalls) {
        self.pending_installs = pending
            .stages
            .keys()
            .map(|id| InstallReadback {
                bundle_id: id.clone(),
                version: self
                    .inventory
                    .apps
                    .iter()
                    .find(|app| &app.id == id)
                    .map(|app| app.version.clone()),
            })
            .collect();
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
    SelectTeam {
        team: String,
    },
    Portal,
    #[serde(alias = "acknowledge_refresh")]
    Inventory {
        #[serde(default, alias = "confirm")]
        acknowledge_partial: bool,
    },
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
        #[serde(default)]
        extension_mode: ExtensionMode,
        #[serde(default)]
        keep_extensions: Option<Vec<String>>,
    },
    Install {
        id: String,
        confirm: bool,
        #[serde(default)]
        retry: bool,
    },
    AcknowledgeInstall {
        bundle_id: String,
        confirm: bool,
    },
    ImportCertificate {
        password: String,
        confirm: bool,
    },
    RestoreSigningIdentity,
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
                Action::SelectTeam { .. } => "select_team",
                Action::Portal => "portal",
                Action::Inventory { .. } => "inventory",
                Action::Refresh { .. } => "refresh",
                Action::Sign { .. } => "sign",
                Action::Install { .. } => "install",
                Action::AcknowledgeInstall { .. } => "acknowledge_install",
                Action::ImportCertificate { .. } => "import_certificate",
                Action::RestoreSigningIdentity => "restore_signing_identity",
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
    startup_cancel: Mutex<Option<oneshot::Sender<()>>>,
}

async fn restore_or_skip(
    restore: impl std::future::Future<Output = Result<()>>,
    skip: oneshot::Receiver<()>,
) -> Option<Result<()>> {
    tokio::select! {
        biased;
        _ = skip => None,
        result = restore => Some(result),
    }
}

impl EngineHandle {
    pub fn start(ws: Workspace) -> Result<Self> {
        // Older releases kept the imported archive outside the staging directory.
        if let Err(error) = std::fs::remove_file(ws.root.join("incoming.ipa"))
            && error.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("[WARN] 无法清理旧 IPA 缓存：{error}");
        }
        let mut engine = Engine::new(ws)?;
        // Only the web server handles staged uploads. CLI refresh must leave them alone.
        let staged = engine.ws.p12.clone();
        if staged.is_file()
            && let Err(e) = engine.stage_p12(&staged)
        {
            eprintln!("[WARN] 无法恢复暂存的 P12：{e}");
        }
        let view = engine.state.clone();
        let otp = engine.otp.clone();
        let export = engine.export.clone();
        let auto_restore = lock(&view).session == session_cache::CacheState::Saved;
        let (skip, cancel_signal) = oneshot::channel();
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
                    let result = rt.block_on(restore_or_skip(
                        engine.run(Command::Action(Action::RestoreSession)),
                        cancel_signal,
                    ));
                    engine.complete(result.unwrap_or_else(|| {
                        engine.message("已跳过自动登录，可稍后重试连接。");
                        Ok(())
                    }));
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
            startup_cancel: Mutex::new(auto_restore.then_some(skip)),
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

    pub fn skip_startup_restore(&self, expected_task_id: u64) -> Result<()> {
        let s = lock(&self.view);
        if !s.busy
            || s.task_id != expected_task_id
            || s.task_kind != Some("restore_session")
            || s.task_request_id.is_some()
        {
            return Err("自动登录任务已变化，请刷新状态".into());
        }
        lock(&self.startup_cancel)
            .take()
            .ok_or("当前没有可跳过的自动登录任务")?
            .send(())
            .map_err(|_| "自动登录任务已经结束".into())
    }
}
struct ImportedIpa {
    archive: ipa::Archive,
    scratch: Scratch,
    info: IpaInfo,
}

impl ImportedIpa {
    fn signing_id(&self, team: &str) -> Result<String> {
        let suffix = format!(".{team}");
        if self.info.bundle_id.ends_with(&suffix) {
            return Err("请导入尚未追加团队后缀的原始 IPA".into());
        }
        Ok(format!("{}{suffix}", self.info.bundle_id))
    }

    fn stage(&mut self, state: &Mutex<View>, keep: Option<&BTreeSet<PathBuf>>) -> Result<PathBuf> {
        lock(state).message = "正在准备 IPA 签名文件…".into();
        let path = self
            .archive
            .stage(&self.scratch.0, keep, |bytes| {
                lock(state).message =
                    format!("正在解码签名文件，已读 {} MiB…", bytes / (1024 * 1024));
            })
            .map_err(|error| format!("准备 IPA 签名文件失败。{error}"))?;
        if ipa::bundle_info(&path)?.bundle_id != self.info.bundle_id {
            return Err("暂存 App 的 Bundle ID 与导入时不一致，请重新导入 IPA".into());
        }
        Ok(path)
    }
}
const SIGNED_INSTALL_WINDOW: Duration = Duration::from_secs(15 * 60);

struct Signed {
    view: SignedView,
    _scratch: Scratch,
    package: ipa::PackedIpa,
    verified: ipa::VerifiedIpa,
    team: String,
    udid: String,
    expires_at: Instant,
}
#[derive(Default)]
pub struct RefreshOptions {
    pub all: bool,
    pub app_ids: Vec<String>,
}

struct RefreshedBatch {
    apps: usize,
    profiles: usize,
    installed: usize,
    inventory_complete: bool,
}

fn cli_batches(
    inventory: &Inventory,
    team: &str,
    options: &RefreshOptions,
    now: SystemTime,
) -> Result<Vec<managed::RefreshBatch>> {
    if !inventory.complete || inventory.profile_parse_failures != 0 {
        return Err("设备清单未完整读取，拒绝续签".into());
    }
    if !options.app_ids.is_empty() {
        return managed::refresh_batches(&inventory.managed_apps, &options.app_ids, team);
    }
    let deadline = now + Duration::from_secs(48 * 3600);
    let mut ids = Vec::new();
    let mut skipped = 0;
    for app in inventory.managed_apps.iter().filter(|a| a.team == team) {
        if options.all
            || SystemTime::from(plist::Date::from_xml_format(&app.expiration)?) <= deadline
        {
            // As in Web's "refresh all", keep other eligible apps independent.
            // Explicit --app requests must still fail for an incomplete set.
            if !app.missing_extensions.is_empty() {
                eprintln!(
                    "[WARN] 已跳过 {}，缺少可核对的扩展描述文件。{}",
                    app.id,
                    app.missing_extensions.join("、")
                );
                skipped += 1;
                continue;
            }
            ids.push(app.id.clone());
        }
    }
    if skipped > 0 && ids.is_empty() {
        return Err(format!("有 {skipped} 个应用缺少扩展描述文件，本次无法完整续签").into());
    }
    managed::refresh_batches(&inventory.managed_apps, &ids, team)
}

/// The CLI is a thin adapter over the same account, inventory and refresh engine.
pub async fn refresh_cli(root: PathBuf, options: RefreshOptions) -> Result<()> {
    let _instance = storage::reserve_instance().await?;
    let mut engine = Engine::new(Workspace::open(root)?)?;
    // Resolve any interrupted write against the authenticated device first.
    match engine.inventory(false).await? {
        Some(RefreshReadback::Partial { message, .. }) => {
            return Err(format!("{message}请在 Web 应用列表确认读回结果。").into());
        }
        Some(RefreshReadback::Waiting { message }) => return Err(message.into()),
        Some(RefreshReadback::Complete { message }) => {
            println!("RESULT: READBACK_ONLY\n{message}");
            return Ok(());
        }
        None => {}
    }
    // Read the saved scope and device first. Most scheduled runs need no Apple
    // network request at all; a due candidate still requires online validation.
    let start = Instant::now();
    let data = session_cache::load(&engine.ws)?;
    let load_ms = start.elapsed().as_millis();
    let team = data.team.clone().ok_or("请先在 Web 选择开发者团队")?;
    let batches = cli_batches(
        &lock(&engine.state).inventory,
        &team,
        &options,
        SystemTime::now(),
    )?;
    for app in &lock(&engine.state).inventory.managed_apps {
        if app.team == team
            && app.extension_mode.is_none()
            && app.shared_extensions.is_none()
            && app.components.len() > 1
            && batches.iter().any(|batch| batch.app_ids.contains(&app.id))
        {
            eprintln!(
                "[WARN] {} 的扩展按 Bundle ID 前缀推断，可能含历史记录",
                app.id
            );
        }
    }
    if batches.is_empty() {
        println!("RESULT: NO_REFRESH_NEEDED\n当前已保存团队没有需要续签的应用");
        return Ok(());
    }
    engine.restore_data(data, load_ms).await?;
    let batch_count = batches.len();
    let (mut apps, mut installed, mut verified) = (0, 0, 0);
    for (index, batch) in batches.into_iter().enumerate() {
        let number = index + 1;
        let report = engine
            .refresh(
                batch.app_ids,
                &team,
                batch.component_ids.into_iter().collect(),
                true,
            )
            .await
            .map_err(|e| format!("第 {number}/{batch_count} 批续签未完成：{e}"))?;
        if !report.inventory_complete {
            return Err(
                format!("第 {number}/{batch_count} 批需核对，请在 Web 读回设备清单").into(),
            );
        }
        apps += report.apps;
        installed += report.installed;
        verified += report.profiles;
        if batch_count > 1 {
            eprintln!(
                "已核对第 {number}/{batch_count} 批（累计 {apps} 个应用、{verified} 份描述文件）"
            );
        }
    }
    println!(
        "RESULT: REFRESH_OK\n已读回核对 {apps} 个应用的 {verified} 份描述文件，本次安装 {installed} 份。实际 App 续签仍待验证。"
    );
    Ok(())
}

struct Engine {
    ws: Workspace,
    state: Shared,
    otp: Otp,
    export: ExportSlot,
    account: Option<Account>,
    plain_p12: Option<Zeroizing<Vec<u8>>>,
    ipa: Option<ImportedIpa>,
    signed: Option<Signed>,
}

impl Engine {
    fn new(ws: Workspace) -> Result<Self> {
        // The Web server and CLI hold the instance socket before opening the engine.
        if let Err(e) = session_cache::remove_interrupted_writes(&ws) {
            eprintln!("[WARN] {e}");
        }
        let session = session_cache::status(&ws);
        let state = Arc::new(Mutex::new(View {
            instance_id: storage::random_id()?,
            paired: ws.pairing.is_file(),
            session,
            message: match session {
                session_cache::CacheState::Invalid => "本地会话不可用，请重新登录 Apple ID",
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
            plain_p12: None,
            ipa: None,
            signed: None,
        })
    }

    fn stage_p12(&mut self, path: &std::path::Path) -> Result<()> {
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.is_file() || meta.len() > 1024 * 1024 {
            return Err("P12 暂存文件无效".into());
        }
        let data = Zeroizing::new(std::fs::read(path)?);
        let plain = p12::has_unprotected_key(&data);
        if plain {
            // Retire any previous upload, including plaintext staged by older versions.
            if let Err(e) = std::fs::remove_file(&self.ws.p12)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                return Err(e.into());
            }
        } else if path != self.ws.p12 {
            std::fs::rename(path, &self.ws.p12)?;
        }
        self.plain_p12 = plain.then_some(data);
        let mut s = lock(&self.state);
        s.p12_import_ready = true;
        s.p12_unprotected = plain;
        Ok(())
    }

    fn take_plain_p12(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        let data = self.plain_p12.take()?;
        let mut s = lock(&self.state);
        s.p12_import_ready = false;
        s.p12_unprotected = false;
        Some(data)
    }

    fn complete(&mut self, result: Result<()>) {
        *lock(&self.otp) = None;
        let expired = self
            .signed
            .as_ref()
            .is_some_and(|signed| signed.expires_at <= Instant::now());
        if expired {
            self.signed = None;
        }
        let mut s = lock(&self.state);
        if expired {
            s.signed = None;
        }
        s.busy = false;
        s.otp = None;
        if let Err(e) = result {
            s.error = true;
            s.message = e.to_string();
        }
    }

    fn activate_account(&mut self, account: Account, message: &str) {
        let p12_selected = account.has_selected_p12(&self.ws);
        {
            let mut s = lock(&self.state);
            s.logged_in = true;
            s.session = session_cache::CacheState::Saved;
            s.teams = account.teams.iter().map(Team::from).collect();
            s.selected_team = account.selected.clone();
            s.portal = None;
            s.p12_selected = p12_selected;
            s.message = message.into();
        }
        self.account = Some(account);
    }

    async fn restore(&mut self) -> Result<()> {
        if self.account.is_some() {
            return Err("当前已登录".into());
        }
        self.invalidate();
        self.message("正在读取本地会话…");
        let start = Instant::now();
        let data = session_cache::load(&self.ws)?;
        self.restore_data(data, start.elapsed().as_millis()).await
    }

    async fn restore_data(
        &mut self,
        data: session_cache::SessionData,
        load_ms: u128,
    ) -> Result<()> {
        let saved_team = data.team.clone();
        let state = self.state.clone();
        let account = Account::restore_session(&self.ws, data, load_ms, move |message| {
            lock(&state).message = message;
        })
        .await?;
        if account.selected != saved_team {
            account.save_session(&self.ws)?;
        }
        self.activate_account(account, "已恢复登录，重启时自动验证会话");
        Ok(())
    }
    fn message(&self, msg: impl Into<String>) {
        lock(&self.state).message = msg.into();
    }
    fn account(&mut self) -> Result<&mut Account> {
        self.account
            .as_mut()
            .ok_or_else(|| "sign in with Apple ID first".into())
    }
    fn signing_storage(&self) -> Result<Storage> {
        let account = self.account.as_ref().ok_or("sign in with Apple ID first")?;
        self.ws.account_storage(&account.signing_namespace()?)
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
                s.reset_inventory();
                s.message = "配对文件校验通过并已保存。请连接 LocalDevVPN 后验证设备。".into();
            }
            Command::P12(_scratch, path) => {
                self.stage_p12(&path)?;
                self.message(if self.plain_p12.is_some() {
                    "P12 已临时保存在内存中。私钥未加密，无需密码，请勿分享原文件。"
                } else {
                    "P12 已暂存，请选择团队并确认导入"
                });
            }
            Command::Ipa(scratch, path) => {
                self.message("正在检查 IPA 结构及应用信息…");
                let (archive, info) = ipa::inspect(&path)?;
                self.ipa = Some(ImportedIpa {
                    archive,
                    scratch,
                    info: info.clone(),
                });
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
                    let cleared = session_cache::clear(&self.ws);
                    let session = session_cache::status(&self.ws);
                    self.account = None;
                    self.invalidate();
                    self.take_plain_p12();
                    let mut s = lock(&self.state);
                    s.logged_in = false;
                    s.session = session;
                    s.teams.clear();
                    s.selected_team = None;
                    s.p12_selected = false;
                    s.portal = None;
                    s.message = "已退出账号并清除本地会话。".into();
                    cleared.map_err(|e| format!("已退出账号。{e}"))?;
                }
                Action::RestoreSession => self.restore().await?,
                Action::SelectTeam { team } => {
                    let account = self.account.as_mut().ok_or("请先登录 Apple ID")?;
                    let previous = account.selected.clone();
                    account.choose(&team)?;
                    if let Err(e) = account.save_session(&self.ws) {
                        account.selected = previous;
                        return Err(e);
                    }
                    let p12_selected = account.has_selected_p12(&self.ws);
                    self.invalidate();
                    let mut s = lock(&self.state);
                    s.selected_team = Some(team);
                    s.p12_selected = p12_selected;
                    s.portal = None;
                    s.message = "已选择并记住开发者团队".into();
                }
                Action::Portal => {
                    let storage = self.signing_storage()?;
                    lock(&self.state).portal = None;
                    let portal = self.account()?.portal(&storage).await?;
                    let mut s = lock(&self.state);
                    s.p12_selected = portal.p12_selected;
                    s.message = if portal.ids.is_some() {
                        "开发者资料已刷新"
                    } else {
                        "证书已刷新，暂时无法读取 App ID 和额度"
                    }
                    .into();
                    s.portal = Some(portal);
                }
                Action::ImportCertificate { password, confirm } => {
                    let password = Zeroizing::new(password);
                    if !confirm {
                        return Err("certificate import needs confirmation".into());
                    }
                    let storage = self.signing_storage()?;
                    let plain = self.plain_p12.is_some();
                    let data = if let Some(data) = self.take_plain_p12() {
                        data
                    } else {
                        Zeroizing::new(std::fs::read(&self.ws.p12).map_err(|_| "upload P12 first")?)
                    };
                    let mut portal = self
                        .account()?
                        .import_p12(&storage, &data, &password)
                        .await?;
                    let removed = plain || std::fs::remove_file(&self.ws.p12).is_ok();
                    self.invalidate();
                    let mut s = lock(&self.state);
                    portal.keep_app_ids(s.portal.take());
                    s.portal = Some(portal);
                    s.p12_selected = true;
                    s.p12_import_ready = !removed;
                    s.message = if removed {
                        "已导入并启用 P12 签名身份"
                    } else {
                        "已导入并启用 P12 签名身份，暂存文件未能清除"
                    }
                    .into();
                }
                Action::RestoreSigningIdentity => {
                    let storage = self.signing_storage()?;
                    let changed = Account::restore_signing_identity(&storage)?;
                    if changed {
                        self.invalidate();
                    }
                    let mut portal = lock(&self.state).portal.clone();
                    if let Some(view) = &mut portal {
                        self.account()?.update_identity(view, &storage);
                    }
                    let mut s = lock(&self.state);
                    s.portal = portal;
                    s.p12_selected = false;
                    s.message = if changed {
                        "已切回原签名身份"
                    } else {
                        "当前已使用原签名身份"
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
                    let storage = self.signing_storage()?;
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
                Action::Inventory {
                    acknowledge_partial,
                } => {
                    self.inventory(acknowledge_partial).await?;
                }
                Action::Refresh {
                    app_ids,
                    team,
                    component_ids,
                    confirm,
                } => {
                    self.refresh(app_ids, &team, component_ids, confirm).await?;
                }
                Action::Sign {
                    expected_id,
                    confirm,
                    embed_private_key,
                    extension_mode,
                    keep_extensions,
                } => {
                    self.sign(
                        expected_id,
                        confirm,
                        embed_private_key,
                        extension_mode,
                        keep_extensions,
                    )
                    .await?
                }
                Action::Install { id, confirm, retry } => self.install(&id, confirm, retry).await?,
                Action::AcknowledgeInstall { bundle_id, confirm } => {
                    self.acknowledge_install(&bundle_id, confirm).await?;
                }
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
        result.save_session(&self.ws)?;
        self.activate_account(result, "Apple 登录成功，会话已保存");
        Ok(())
    }
    async fn inventory(&mut self, acknowledge_partial: bool) -> Result<Option<RefreshReadback>> {
        let expected_device = if acknowledge_partial {
            let s = lock(&self.state);
            match (&s.pending_refresh, &s.inventory.device) {
                (Some(RefreshReadback::Partial { .. }), Some(device)) => Some(device.udid.clone()),
                _ => return Err("请先读取原设备清单，再确认上次续签结果".into()),
            }
        } else {
            None
        };
        {
            let mut s = lock(&self.state);
            s.reset_inventory();
            s.message = "连接 LocalDevVPN / Lockdown / TLS / Heartbeat…".into();
        }
        if !self.ws.pairing.is_file() {
            return Err("请先导入设备配对文件".into());
        }
        let mut d = Session::open(&self.ws.pairing).await?;
        if expected_device
            .as_ref()
            .is_some_and(|id| id != &d.info.udid)
        {
            return Err("设备已变化，请重新读取并确认".into());
        }
        lock(&self.state).inventory.device = Some(d.info.clone());
        self.message("设备已连接，读取应用列表…");
        let apps = d
            .renewal_apps()
            .await
            .map_err(|e| format!("读取应用列表失败: {e}"))?;
        lock(&self.state).inventory.apps = apps;
        self.message("应用已读取，读取描述文件…");
        let raw = d
            .raw_profiles()
            .await
            .map_err(|e| format!("应用已读取；描述文件查询失败: {e}"))?;
        let (profiles, failed) = profiles::parse_all(&raw);
        {
            let mut s = lock(&self.state);
            s.inventory.set_profiles(&self.ws, profiles, failed)?;
            s.message = "已读取应用和描述文件，关闭只读会话…".into();
        }
        let udid = d.info.udid.clone();
        d.finish()
            .await
            .map_err(|e| format!("应用及描述文件已读取；会话结束失败: {e}"))?;
        let recovered = PendingRefresh::read(&self.ws, &udid).and_then(|pending| {
            pending
                .map(|p| p.reconcile(&self.ws, &raw, failed, acknowledge_partial))
                .transpose()
        });
        let readback = recovered.unwrap_or_else(|e| {
            Some(RefreshReadback::Waiting {
                message: e.to_string(),
            })
        });
        let installs = PendingInstalls::read(&self.ws, &udid);
        let mut s = lock(&self.state);
        s.inventory.complete = true;
        s.message = "自签应用清单已更新。到期时间来自描述文件候选。".into();
        match installs {
            Ok(installs) => s.set_pending_installs(&installs),
            Err(e) => s.message = format!("设备清单已读取。安装核对记录读取失败。{e}"),
        }
        if let Some(RefreshReadback::Complete { message }) = &readback {
            s.message = message.clone();
        } else {
            s.pending_refresh = readback.clone();
        }
        if acknowledge_partial
            && let Some(RefreshReadback::Waiting { message }) = &s.pending_refresh
        {
            return Err(message.clone().into());
        }
        Ok(readback)
    }
    async fn refresh(
        &mut self,
        app_ids: Vec<String>,
        team: &str,
        component_ids: Vec<String>,
        confirm: bool,
    ) -> Result<RefreshedBatch> {
        lock(&self.state).refresh_report = None;
        if !confirm {
            return Err("刷新需要明确确认".into());
        }
        if self.account()?.team()?.team_id != team {
            return Err("开发者团队已变化，请刷新列表".into());
        }
        // The cached inventory defines what the user authorized. Never expand
        // that scope from a later device inventory or trust it for actual writes.
        let udid = {
            let s = lock(&self.state);
            let inventory = &s.inventory;
            if !inventory.complete || inventory.profile_parse_failures != 0 {
                return Err("设备清单未完整读取，请先刷新列表".into());
            }
            inventory
                .device
                .as_ref()
                .ok_or("设备尚未验证")?
                .udid
                .clone()
        };
        if PendingRefresh::read(&self.ws, &udid)?.is_some() {
            return Err(CHECK_PENDING_REFRESH.into());
        }
        let ids = {
            let mut s = lock(&self.state);
            let (selected, ids) = managed::select(&s.inventory.managed_apps, &app_ids, team)?;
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
                already_present_ids: BTreeSet::new(),
                verified_ids: BTreeSet::new(),
                status: "fetching",
                message: "正在获取 Apple 描述文件".into(),
            });
            ids
        };
        let result = self.refresh_profiles(&app_ids, &ids, team, &udid).await;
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
    ) -> Result<RefreshedBatch> {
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
            let p =
                profiles::parse(raw).map_err(|e| format!("{id} · 无法解析 Apple 描述文件。{e}"))?;
            if &p.bundle_id != id || p.team != team {
                return Err(format!("{id} · Apple 返回的描述文件与 App ID 或团队不匹配").into());
            }
            parsed.push(p);
        }
        self.refresh_phase("checking", "重新连接设备，核对配对身份…");
        lock(&self.state).inventory.complete = false;
        let mut d = Session::open(&self.ws.pairing).await?;
        if d.info.udid != udid {
            return Err("设备已变化，拒绝安装描述文件".into());
        }
        self.refresh_phase("checking", "读取当前应用清单…");
        let installed = d.renewal_apps().await?;
        self.refresh_phase("checking", "读取当前描述文件并检查证书、权限及有效期…");
        let old_raw = d.raw_profiles().await?;
        let (old, failed) = profiles::parse_all(&old_raw);
        if failed != 0 {
            return Err("存在未解析描述文件，拒绝续签".into());
        }
        let groups = managed::device_apps(&self.ws, &installed, &old, udid)?;
        let (selected, current_ids) = managed::select(&groups, app_ids, team)?;
        if current_ids != ids {
            return Err("应用或关联描述文件已变化，请重新读取列表".into());
        }
        let mut to_install = Vec::new();
        let mut already_present_ids = BTreeSet::new();
        let now = SystemTime::now();
        for ((id, new), raw) in ids.iter().zip(&parsed).zip(&fresh) {
            let owner = selected
                .iter()
                .find(|a| a.components.iter().any(|p| &p.bundle_id == id))
                .and_then(|a| installed.iter().find(|app| app.id == a.id))
                .ok_or("无法确认描述文件所属的应用")?;
            let candidates = managed::renewal_candidates(&old, new, udid, owner);
            let already_present = old_raw.contains(raw);
            profiles::check_renewal(&candidates, new, &active, udid, now, already_present)
                .map_err(|e| format!("{id} · {e}"))?;
            if already_present {
                already_present_ids.insert(id.clone());
            } else {
                to_install.push((id.as_str(), raw.as_slice()));
            }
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
                r.already_present_ids = already_present_ids;
            }
        }
        let observed = if to_install.is_empty() {
            old_raw
        } else {
            PendingRefresh::begin(&self.ws, udid, &to_install)?;
            lock(&self.state).pending_refresh = Some(RefreshReadback::Waiting {
                message: CHECK_PENDING_REFRESH.into(),
            });
            for (index, &(id, raw)) in to_install.iter().enumerate() {
                self.refresh_phase(
                    "installing",
                    format!("安装描述文件 {}/{}，{id}", index + 1, to_install.len()),
                );
                if let Err(e) = d.install_profile(raw).await {
                    return Err(format!(
                        "已收到 {index}/{} 份安装成功回执。请先读回设备清单核对结果。{e}",
                        to_install.len()
                    )
                    .into());
                }
                if let Some(r) = &mut lock(&self.state).refresh_report {
                    r.acknowledged = index + 1;
                }
            }
            // Verify the entire batch with one readback after the install replies.
            self.refresh_phase("readback", "已收到全部安装回执，正在读回核对…");
            d.raw_profiles()
                .await
                .map_err(|e| format!("安装请求已返回。请刷新列表核对结果。读回错误：{e}"))?
        };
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
                "最终读回确认 {}/{} 份描述文件。请刷新列表核对结果。",
                verified,
                fresh.len()
            )
            .into());
        }
        let (profiles, failed) = profiles::parse_all(&observed);
        let info = d.info.clone();
        self.refresh_phase("closing", "描述文件已全部读回，正在结束设备会话…");
        let inventory_complete = d.finish().await.is_ok() && failed == 0;
        {
            let mut s = lock(&self.state);
            s.inventory.device = Some(info);
            s.inventory.apps = installed;
            s.inventory.set_profiles(&self.ws, profiles, failed)?;
            s.inventory.complete = inventory_complete;
        }
        if inventory_complete && !to_install.is_empty() {
            PendingRefresh::clear(&self.ws, udid)?;
            lock(&self.state).pending_refresh = None;
        }
        self.refresh_phase(
            "verified",
            if inventory_complete {
                "描述文件已全部读回核对。实际 App 续签仍待验证。"
            } else {
                "描述文件已全部读回。请重新读取设备清单并核对 App 有效期。"
            },
        );
        Ok(RefreshedBatch {
            apps: selected.len(),
            profiles: verified,
            installed: to_install.len(),
            inventory_complete,
        })
    }
    async fn sign(
        &mut self,
        expected_id: String,
        confirm: bool,
        embed_private_key: bool,
        extension_mode: ExtensionMode,
        keep_extensions: Option<Vec<String>>,
    ) -> Result<()> {
        if !confirm {
            return Err("explicit signing confirmation required".into());
        }
        let team = self.account()?.team()?.team_id;
        let input = self.ipa.as_ref().ok_or("请先导入 IPA")?;
        if expected_id != input.signing_id(&team)? {
            return Err("confirmed target bundle identifier mismatch".into());
        }
        if extension_mode == ExtensionMode::MainProfile {
            if embed_private_key {
                return Err("使用主描述文件时不能嵌入私钥".into());
            }
            if input.info.extensions.is_empty() {
                return Err("此 IPA 没有扩展，无需使用主描述文件共用签名".into());
            }
        }
        if embed_private_key && !input.info.supports_key_embedding {
            return Err("此 IPA 不支持写入签名私钥，请取消勾选后签名".into());
        }
        let keep = input
            .info
            .selection(extension_mode, keep_extensions.as_deref())?;
        let mut input = self.ipa.take().ok_or("请先导入 IPA")?;
        self.signed = None;
        {
            let mut state = lock(&self.state);
            state.ipa = None;
            state.signed = None;
            state.message = "正在读取设备和已安装的 App…".into();
        }
        let mut d = Session::open(&self.ws.pairing).await?;
        let info = d.info.clone();
        let installed =
            InstalledApp::read(&mut d, &self.ws, &team, &expected_id, extension_mode).await?;
        d.finish().await?;
        let staged = input.stage(&self.state, keep.as_ref())?;
        if extension_mode == ExtensionMode::Remove && ipa::bundle_paths(&staged)?.len() != 1 {
            return Err("IPA 含有其他独立签名的子 App，无法只签主 App".into());
        }
        self.message("正在解析 App 和扩展权限…");
        let registration =
            Registration::prepare(&staged, &expected_id, extension_mode, embed_private_key)?;
        if let Some(installed) = &installed {
            installed.preflight(&staged, &team, extension_mode, &registration.plan)?;
        }
        self.message("正在核对开发证书和本地签名私钥…");
        let storage = self.signing_storage()?;
        // Signing may create a key, certificate or App ID. Load a fresh list on the next visit.
        lock(&self.state).portal = None;
        let identity = self.account()?.signing_identity(&storage, true).await?;
        if embed_private_key && identity.machine_id.is_empty() {
            return Err(
                "证书缺少机器标识，无法写入加密 P12。请取消勾选「将签名私钥写入目标 App」".into(),
            );
        }
        self.message("正在读取并计算 IPA 资源哈希…");
        let resource_hashes = input
            .archive
            .hash_resources(&staged, |bytes, total| {
                self.message(format!(
                    "正在读取并计算 IPA 资源哈希 {:.1} / {:.1} MiB…",
                    bytes as f64 / (1024.0 * 1024.0),
                    total as f64 / (1024.0 * 1024.0),
                ));
            })
            .map_err(|error| format!("读取 IPA 资源失败。{error}"))?;
        let view = self.state.clone();
        let (path, certificate_fingerprint, mut plan) = self
            .account()?
            .sign(
                registration,
                identity,
                &info,
                &resource_hashes,
                move |phase| lock(&view).message = format!("正在{phase}…"),
            )
            .await?;
        self.message("正在核对签名后的描述文件和权限…");
        let unsigned_extensions = std::mem::take(&mut plan.unsigned_extensions);
        let signed = ipa::verify_signed(
            &path,
            &team,
            &info.udid,
            &expected_id,
            &certificate_fingerprint,
            plan,
        )?;
        if let Some(installed) = installed {
            signed.check_overwrite(&installed, extension_mode)?;
        }
        self.message("正在生成 IPA 安装包…");
        let scratch = Scratch::new(&self.ws.root)?;
        let package = input
            .archive
            .pack_signed(&path, &resource_hashes, scratch.0.join("signed.ipa"))
            .map_err(|error| format!("生成 IPA 安装包失败。{error}"))?;
        // The verified archive is all that installation and retry need to keep.
        drop(input);
        let view = SignedView {
            id: storage::random_id()?,
            bundle_id: expected_id,
            profiles: signed.profiles.clone(),
            extension_mode,
            archive_size: package.size,
            unsigned_extensions,
        };
        self.signed = Some(Signed {
            view: view.clone(),
            _scratch: scratch,
            package,
            verified: signed,
            team,
            udid: info.udid,
            expires_at: Instant::now() + SIGNED_INSTALL_WINDOW,
        });
        let mut s = lock(&self.state);
        s.signed = Some(view);
        s.message = "IPA 已签名，等待确认安装；尚未修改设备 App".into();
        Ok(())
    }
    async fn install(&mut self, id: &str, confirm: bool, retry: bool) -> Result<()> {
        if !confirm {
            return Err("explicit install confirmation required".into());
        }
        let signed = self
            .signed
            .as_ref()
            .ok_or("当前没有可用的签名包，请导入 IPA 并签名")?;
        if signed.view.id != id {
            return Err("签名产物已变化，请重新确认".into());
        }
        if signed.expires_at <= Instant::now() {
            self.signed = None;
            lock(&self.state).signed = None;
            return Err("签名产物已过期，请重新导入 IPA 后签名".into());
        }
        let udid = signed.udid.clone();
        let bundle_id = signed.view.bundle_id.clone();
        let mut pending = PendingInstalls::read(&self.ws, &udid)?;
        let previous_staging = pending.stages.get(&bundle_id);
        if retry {
            if self.install_readback_device(&bundle_id)? != udid || previous_staging.is_none() {
                return Err("设备或安装记录已变化，请重新读取清单".into());
            }
        } else if previous_staging.is_some() {
            let mut s = lock(&self.state);
            s.inventory.complete = false;
            s.set_pending_installs(&pending);
            return Err("请读回设备清单并确认上次安装结果".into());
        }
        let team = self.account.as_ref().ok_or("请先登录 Apple ID")?.team()?;
        if team.team_id != signed.team {
            return Err("签名团队已变化，请重新签名".into());
        }
        self.message("正在核对签名产物…");
        let now = SystemTime::now();
        if signed
            .verified
            .profiles
            .iter()
            .any(|profile| profile.date <= now)
        {
            return Err("签名产物的描述文件已过期，请重新签名".into());
        }
        self.message("正在连接设备并核对已安装的 App…");
        let mut d = Session::open(&self.ws.pairing).await?;
        if d.info.udid != signed.udid {
            return Err("device changed; install refused".into());
        }
        let installed = InstalledApp::read(
            &mut d,
            &self.ws,
            &signed.team,
            &bundle_id,
            signed.view.extension_mode,
        )
        .await?;
        if let Some(installed) = &installed {
            signed
                .verified
                .check_overwrite(installed, signed.view.extension_mode)?;
        }
        let nonce = storage::random_id()?;
        if let Some(previous_nonce) = previous_staging {
            self.message("正在清理上次安装的暂存…");
            d.cleanup_staging(previous_nonce).await?;
        }
        // Replace the old record only after its staging is cleaned, and persist before any new write.
        pending.stages.insert(bundle_id.clone(), nonce.clone());
        pending.save(&self.ws, &udid)?;
        let mut requested = false;
        let (apps, staging_cleared) = match d
            .install_ipa(
                &signed.package,
                &signed.view.bundle_id,
                installed.as_ref().map(|i| &i.app),
                &nonce,
                || {
                    requested = true;
                    lock(&self.state).inventory.complete = false;
                },
                |message| lock(&self.state).message = message,
            )
            .await
        {
            Ok(result) => result,
            Err(e) => {
                // Before Install is requested the staged copy can be reclaimed immediately.
                let cleared = !requested
                    && d.cleanup_staging(&nonce).await.is_ok()
                    && pending.clear(&self.ws, &udid, &bundle_id).is_ok();
                if let Some(signed) = self.signed.as_mut() {
                    signed.expires_at = Instant::now() + SIGNED_INSTALL_WINDOW;
                }
                let mut s = lock(&self.state);
                if !cleared {
                    s.inventory.device = Some(d.info.clone());
                    s.inventory.complete = false;
                }
                s.set_pending_installs(&pending);
                return Err(e);
            }
        };
        let cleared = staging_cleared && pending.clear(&self.ws, &udid, &bundle_id).is_ok();
        // Only a completed installation followed by a matching device lookup can change renewal scope.
        let receipt = InstallModes::record(
            &self.ws,
            &udid,
            &apps,
            &bundle_id,
            signed.view.extension_mode,
            &signed.verified,
        );
        let signed = self.signed.take();
        lock(&self.state).signed = None;
        let profiles = d
            .raw_profiles()
            .await
            .ok()
            .map(|raw| profiles::parse_all(&raw));
        let info = d.info.clone();
        let closed = d.finish().await.is_ok();
        drop(signed);
        let complete = profiles.is_some() && closed;
        let (profiles, failed) = profiles.unwrap_or_default();
        let mut s = lock(&self.state);
        s.inventory.device = Some(info);
        s.inventory.apps = apps;
        let projection = s.inventory.set_profiles(&self.ws, profiles, failed);
        s.inventory.complete = complete && receipt.is_ok() && projection.is_ok();
        s.set_pending_installs(&pending);
        s.message = if !cleared {
            "安装已确认。请在 iPhone 核对后清理安装暂存。"
        } else if complete {
            "安装服务返回成功，且应用列表已确认；请在 iPhone 验证启动及数据"
        } else {
            "安装已确认，但描述文件读取或会话关闭失败；请刷新设备清单"
        }
        .into();
        if let Err(error) = receipt.and(projection) {
            s.message.push_str(&format!("。{error}"));
        }
        Ok(())
    }

    fn install_readback_device(&self, bundle_id: &str) -> Result<String> {
        let s = lock(&self.state);
        if !s.inventory.complete
            || !s
                .pending_installs
                .iter()
                .any(|install| install.bundle_id == bundle_id)
        {
            return Err("请先读回设备清单并确认上次安装结果".into());
        }
        Ok(s.inventory
            .device
            .as_ref()
            .ok_or("设备尚未验证")?
            .udid
            .clone())
    }

    async fn acknowledge_install(&mut self, bundle_id: &str, confirm: bool) -> Result<()> {
        if !confirm {
            return Err("清理安装暂存需要确认".into());
        }
        let udid = self.install_readback_device(bundle_id)?;
        let mut pending = PendingInstalls::read(&self.ws, &udid)?;
        let nonce = pending
            .stages
            .get(bundle_id)
            .ok_or("安装记录已变化，请重新读取清单")?;
        self.message("正在清理设备上的安装暂存…");
        let mut device = Session::open(&self.ws.pairing).await?;
        if device.info.udid != udid {
            return Err("设备已变化，请重新读取并确认".into());
        }
        device.cleanup_staging(nonce).await?;
        device.finish().await?;
        pending.clear(&self.ws, &udid, bundle_id)?;
        let mut s = lock(&self.state);
        s.set_pending_installs(&pending);
        s.message = "已清理设备上的安装暂存。".into();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn plaintext_p12_is_transient_even_after_failed_import_or_logout() {
        let root = Scratch::new(&std::env::temp_dir()).unwrap();
        let mut engine = Engine::new(Workspace::open(root.0.clone()).unwrap()).unwrap();
        let plain = p12::tests::unprotected_invalid_key();
        std::fs::write(&engine.ws.p12, &plain).unwrap();
        let legacy = engine.ws.p12.clone();
        engine.stage_p12(&legacy).unwrap();
        assert!(!legacy.exists());
        assert!(lock(&engine.state).p12_unprotected);
        engine.account = Some(crate::account::tests::fixture_account(&engine.ws).await);
        for action in [
            Action::ImportCertificate {
                password: String::new(),
                confirm: true,
            },
            Action::Logout,
        ] {
            let scratch = Scratch::new(&root.0).unwrap();
            let path = scratch.0.join("upload");
            std::fs::write(&path, &plain).unwrap();
            std::fs::write(&legacy, b"previous upload").unwrap();
            engine
                .run(Command::P12(scratch, path.clone()))
                .await
                .unwrap();
            assert!(!path.exists() && !legacy.exists());
            assert!(lock(&engine.state).p12_import_ready);
            let logout = matches!(action, Action::Logout);
            assert_eq!(engine.run(Command::Action(action)).await.is_ok(), logout);
            assert!(engine.plain_p12.is_none());
            let state = lock(&engine.state);
            assert!(!state.p12_unprotected && !state.p12_import_ready);
        }
    }

    #[tokio::test]
    async fn failed_sign_releases_the_current_import_and_replaced_imports() {
        let root = Scratch::new(&std::env::temp_dir()).unwrap();
        let ws = Workspace::open(root.0.clone()).unwrap();
        let mut engine = Engine::new(ws).unwrap();
        let mut imports = Vec::new();
        for _ in 0..2 {
            let scratch = Scratch::new(&root.0).unwrap();
            let path = scratch.0.join("upload");
            ipa::tests::write_ipa(&path, 0);
            imports.push(scratch.0.clone());
            engine.run(Command::Ipa(scratch, path)).await.unwrap();
        }
        assert!(!imports[0].exists());
        assert!(imports[1].is_dir());
        engine.account = Some(crate::account::tests::fixture_account(&engine.ws).await);
        for (mode, embed, reason) in [
            (ExtensionMode::MainProfile, false, "没有扩展"),
            (ExtensionMode::MainProfile, true, "嵌入私钥"),
            (ExtensionMode::Separate, true, "不支持写入签名私钥"),
        ] {
            let err = engine
                .sign("com.example.app.TEAM".into(), true, embed, mode, None)
                .await
                .unwrap_err();
            assert!(err.to_string().contains(reason));
        }
        assert!(imports[1].is_dir());
        let error = engine
            .sign(
                "com.example.app.TEAM".into(),
                true,
                false,
                ExtensionMode::Separate,
                None,
            )
            .await
            .unwrap_err();
        // The fixture omits the pairing file, so the attempt fails before contacting a device.
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::NotFound
        );
        assert!(!imports[1].exists());
        assert!(lock(&engine.state).ipa.is_none());
    }

    fn app(id: &str, team: &str, expiry: &str) -> ManagedApp {
        ManagedApp {
            id: id.into(),
            name: id.into(),
            version: "1".into(),
            team: team.into(),
            expiration: expiry.into(),
            extension_mode: None,
            shared_extensions: None,
            missing_extensions: Vec::new(),
            components: vec![managed::Component {
                bundle_id: id.into(),
                expiration: expiry.into(),
                history_count: 1,
            }],
        }
    }

    #[test]
    fn sign_action_accepts_explicit_extension_ids_and_rejects_obsolete_modes() {
        let mut action =
            serde_json::json!({"action":"sign", "expected_id":"test.app.T", "confirm":true});
        assert!(matches!(
            serde_json::from_value::<Action>(action.clone()).unwrap(),
            Action::Sign {
                extension_mode: ExtensionMode::Separate,
                keep_extensions: None,
                ..
            }
        ));
        action["extension_mode"] = "shared".into();
        assert!(serde_json::from_value::<Action>(action.clone()).is_err());
        action["extension_mode"] = "custom".into();
        action["keep_extensions"] = serde_json::json!(["test.app.widget"]);
        assert!(matches!(serde_json::from_value::<Action>(action).unwrap(),
            Action::Sign { extension_mode: ExtensionMode::Custom, keep_extensions: Some(ids), .. } if ids == ["test.app.widget"]));
    }

    #[test]
    fn cli_batches_respect_selection_and_keep_extensions_with_their_apps() {
        let expiration = "2027-01-02T00:00:00Z";
        let now = SystemTime::from(plist::Date::from_xml_format("2027-01-01T00:00:00Z").unwrap());
        let mut inventory = Inventory {
            complete: true,
            managed_apps: (0..17)
                .map(|i| {
                    let id = format!("example.app{i}");
                    let mut app = app(&id, "TEAM", expiration);
                    app.components.push(managed::Component {
                        bundle_id: format!("{id}.extension"),
                        expiration: expiration.into(),
                        history_count: 1,
                    });
                    app
                })
                .collect(),
            ..Default::default()
        };
        let mut app_ids: Vec<_> = inventory
            .managed_apps
            .iter()
            .map(|a| a.id.clone())
            .collect();
        app_ids.push(app_ids[0].clone());
        inventory.managed_apps.extend([
            app("fresh", "TEAM", "2027-01-05T00:00:00Z"),
            app("other", "OTHER", expiration),
        ]);
        let due = RefreshOptions::default();
        let all = RefreshOptions {
            all: true,
            app_ids: vec![],
        };
        let explicit = RefreshOptions {
            all: false,
            app_ids,
        };
        let fresh = RefreshOptions {
            all: false,
            app_ids: vec!["fresh".into()],
        };
        let cases = [
            (&due, &[32, 2][..], false),
            (&all, &[32, 3], true),
            (&explicit, &[32, 2], false),
            (&fresh, &[1], true),
        ];
        for (options, sizes, includes_fresh) in cases {
            let batches = cli_batches(&inventory, "TEAM", options, now).unwrap();
            let counts: Vec<_> = batches
                .iter()
                .map(|batch| batch.component_ids.len())
                .collect();
            assert_eq!(counts, sizes);
            let mut selected = BTreeSet::new();
            for batch in batches {
                let (_, components) =
                    managed::select(&inventory.managed_apps, &batch.app_ids, "TEAM").unwrap();
                assert!(batch.component_ids.iter().eq(components.iter()));
                assert!(batch.app_ids.into_iter().all(|id| selected.insert(id)));
            }
            assert_eq!(selected.contains("fresh"), includes_fresh);
        }
        assert!(cli_batches(&inventory, "OTHER", &fresh, now).is_err());
        inventory.managed_apps[0]
            .missing_extensions
            .push("example.app0.widget".into());
        assert!(cli_batches(&inventory, "TEAM", &explicit, now).is_err());
        for options in [&due, &all] {
            let batches = cli_batches(&inventory, "TEAM", options, now).unwrap();
            let ids = batches
                .into_iter()
                .flat_map(|b| b.app_ids)
                .collect::<Vec<_>>();
            assert!(!ids.contains(&"example.app0".to_owned()));
            assert!(ids.contains(&"example.app1".to_owned()));
        }
        inventory.managed_apps.truncate(1);
        assert!(cli_batches(&inventory, "TEAM", &due, now).is_err());
        inventory.profile_parse_failures = 1;
        assert!(cli_batches(&inventory, "TEAM", &due, now).is_err());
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
        let staged = ws
            .root
            .join("session")
            .join(format!(".tmp-{}", "a".repeat(64)));
        std::fs::write(&staged, b"interrupted synthetic session").unwrap();
        let handle = EngineHandle::start(ws).unwrap();
        assert!(!staged.exists());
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
        assert_eq!(session_cache::load(&ws).unwrap().token, data.token);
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
                already_present_ids: BTreeSet::new(),
                verified_ids: BTreeSet::new(),
                status: "verified",
                message: "old".into(),
            }),
            ..Default::default()
        };
        let progress = serde_json::to_value(state.progress()).unwrap();
        let snapshot = serde_json::to_value(&state).unwrap();
        assert_eq!(snapshot["inventory_complete"], false);
        assert!(snapshot["managed_apps"].is_array());
        assert!(snapshot.get("apps").is_none());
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
    async fn unconfirmed_install_blocks_rebuilt_artifact_after_restart() {
        let root = Scratch::new(&std::env::temp_dir()).unwrap();
        let ws = Workspace::open(root.0.clone()).unwrap();
        let mut pending = PendingInstalls::default();
        pending.stages.insert("example.app".into(), "a".repeat(64));
        pending.save(&ws, "device").unwrap();

        let scratch = Scratch::new(&root.0).unwrap();
        let path = scratch.0.join("signed.ipa");
        let bytes = b"synthetic IPA";
        std::fs::write(&path, bytes).unwrap();
        let view = SignedView {
            id: "new-signed-id".into(),
            bundle_id: "example.app".into(),
            profiles: vec![],
            extension_mode: ExtensionMode::Separate,
            archive_size: bytes.len() as u64,
            unsigned_extensions: Vec::new(),
        };
        let mut engine = Engine::new(Workspace::open(root.0.clone()).unwrap()).unwrap();
        engine.signed = Some(Signed {
            view,
            _scratch: scratch,
            package: ipa::PackedIpa {
                path: path.clone(),
                size: bytes.len() as u64,
                digest: ring::digest::digest(&ring::digest::SHA256, bytes),
            },
            verified: ipa::tests::verified_fixture(),
            team: "TEAM".into(),
            udid: "device".into(),
            expires_at: Instant::now() + SIGNED_INSTALL_WINDOW,
        });
        for (id, confirm, retry, expected) in [
            ("stale-id", true, false, "变化"),
            ("new-signed-id", true, false, "读回"),
            ("new-signed-id", false, true, "confirmation"),
            ("new-signed-id", true, true, "读回"),
        ] {
            let error = engine.install(id, confirm, retry).await.unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        }
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert!(
            engine
                .acknowledge_install("example.app", true)
                .await
                .is_err()
        );
        for (udid, expected) in [
            ("another-device", "设备或安装记录"),
            ("device", "登录 Apple ID"),
        ] {
            {
                let mut state = lock(&engine.state);
                state.inventory.device = Some(DeviceInfo {
                    name: "Fixture".into(),
                    version: "18.0".into(),
                    udid: udid.into(),
                });
                state.inventory.complete = true;
            }
            let error = engine
                .install("new-signed-id", true, true)
                .await
                .unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        }
        engine
            .run(Command::Action(Action::DiscardSigned))
            .await
            .unwrap();
        assert!(!path.exists());
        assert!(
            PendingInstalls::read(&ws, "device")
                .unwrap()
                .stages
                .contains_key("example.app")
        );
    }

    #[tokio::test]
    async fn skip_cancels_only_the_current_startup_restore() {
        let (tx, _rx) = mpsc::sync_channel(1);
        let (skip, signal) = oneshot::channel();
        let handle = EngineHandle {
            view: Arc::new(Mutex::new(View {
                busy: true,
                task_id: 1,
                task_kind: Some("restore_session"),
                ..Default::default()
            })),
            tx,
            otp: Arc::new(Mutex::new(None)),
            export: Arc::new(Mutex::new(None)),
            startup_cancel: Mutex::new(Some(skip)),
        };
        assert!(handle.skip_startup_restore(2).is_err());
        handle.skip_startup_restore(1).unwrap();
        assert!(
            restore_or_skip(std::future::pending(), signal)
                .await
                .is_none()
        );
    }
}
