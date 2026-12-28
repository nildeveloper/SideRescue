//! Loopback-only GUI. Session and optional remembered-browser keys guard private APIs.
use crate::{
    Result, account,
    engine::{self, Action, Command},
    ipa, profiles,
    storage::{self, Scratch, Workspace},
};
use http::{HeaderMap, HeaderValue, Method, Request, Response, header};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    convert::Infallible,
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufWriter},
    sync::Semaphore,
    time::timeout,
};
use zeroize::Zeroizing;

const HOST: &str = storage::LOCAL_ENDPOINT;
const ORIGIN: &str = "http://127.0.0.1:8765";
const PAGE: &str = include_str!("../web/index.html");
const CSS: &str = include_str!("../web/style.css");
const JS: &str = include_str!("../web/app.js");
const JSON_TIMEOUT: Duration = Duration::from_secs(10);
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(110);
const IPA_UPLOAD_TIMEOUT: Duration = Duration::from_secs(440);
type WebResponse = Response<Full<Bytes>>;

fn unique_header<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    let all = headers.get_all(key);
    let mut values = all.iter();
    let first = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(first)
}

const BROWSER_TTL: u64 = 30 * 24 * 60 * 60;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowserRecord {
    digest: String,
    expires: u64,
}

// Explicit opt-in, one origin-scoped browser credential. Only its digest is
// persisted, never the session key or the browser credential in plaintext.
struct BrowserTrust {
    path: PathBuf,
    record: Option<BrowserRecord>,
}
fn unix_seconds() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}
impl BrowserTrust {
    fn load(root: &std::path::Path) -> Self {
        let path = root.join("browser-access.json");
        let record = std::fs::symlink_metadata(&path)
            .ok()
            .filter(|m| m.is_file() && !m.file_type().is_symlink() && m.len() <= 512)
            .and_then(|_| std::fs::read(&path).ok())
            .and_then(|bytes| serde_json::from_slice::<BrowserRecord>(&bytes).ok());
        Self { path, record }
    }
    fn accepts(&self, key: &str) -> bool {
        if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        self.record.as_ref().is_some_and(|record| {
            unix_seconds().is_some_and(|now| now < record.expires)
                && record.digest == profiles::fingerprint(key.as_bytes())
        })
    }
    fn remember(&mut self) -> Result<String> {
        let key = storage::random_id()?;
        let record = BrowserRecord {
            digest: profiles::fingerprint(key.as_bytes()),
            expires: unix_seconds()
                .ok_or("system clock unavailable")?
                .checked_add(BROWSER_TTL)
                .ok_or("invalid expiry")?,
        };
        storage::atomic_write(&self.path, &serde_json::to_vec(&record)?)?;
        self.record = Some(record);
        Ok(key)
    }
    fn forget(&mut self) -> Result<()> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        self.record = None;
        Ok(())
    }
}
fn response(code: u16, kind: &str, body: impl Into<Bytes>) -> WebResponse {
    Response::builder()
        .status(code)
        .header(header::CONTENT_TYPE, kind)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(header::X_FRAME_OPTIONS, "DENY")
        .header(header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        .body(Full::new(body.into()))
        .expect("static HTTP response headers")
}
fn respond(code: u16, body: impl Serialize) -> WebResponse {
    const JSON: &str = "application/json; charset=utf-8";
    match serde_json::to_vec(&body) {
        Ok(bytes) => response(code, JSON, bytes),
        Err(_) => response(500, JSON, r#"{"error":"state serialization failed"}"#),
    }
}

// Encode borrowed state directly, avoiding a full intermediate JSON tree.
#[derive(Serialize)]
struct StateResponse<'a> {
    #[serde(flatten)]
    view: &'a engine::View,
    server: serde_json::Value,
}
fn fail(code: u16, msg: &str) -> WebResponse {
    respond(code, json!({"error":msg}))
}
fn body_timed_out() -> WebResponse {
    let mut res = fail(408, "请求传输超时，请重新提交");
    res.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    res
}
async fn read_json<T: serde::de::DeserializeOwned>(
    headers: &HeaderMap,
    mut body: Incoming,
) -> Result<T> {
    if !unique_header(headers, "content-type")
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
    {
        return Err("expected JSON content type".into());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data() {
            if bytes.len() + data.len() > 64 * 1024 {
                return Err("JSON body too large".into());
            }
            bytes.extend_from_slice(&data);
        }
    }
    Ok(serde_json::from_slice(&bytes).map_err(|_| "invalid request body")?)
}
async fn upload(
    headers: &HeaderMap,
    mut body: Incoming,
    root: &Path,
    limit: u64,
) -> Result<(Scratch, PathBuf)> {
    if unique_header(headers, "content-type") != Some("application/octet-stream") {
        return Err("expected binary upload".into());
    }
    let length = unique_header(headers, "content-length")
        .filter(|_| !headers.contains_key(header::TRANSFER_ENCODING))
        .and_then(|v| v.parse::<u64>().ok())
        .ok_or("upload requires Content-Length")?;
    if length == 0 || length > limit {
        return Err("file exceeds upload size limit".into());
    }
    let scratch = Scratch::new(root)?;
    let path = scratch.0.join("upload");
    let file = tokio::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .await?;
    let mut file = BufWriter::with_capacity(128 * 1024, file);
    let mut size = 0;
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data() {
            size += data.len() as u64;
            if size > length {
                return Err("upload length mismatch".into());
            }
            file.write_all(&data).await?;
        }
    }
    if size != length {
        return Err("upload length mismatch".into());
    }
    file.flush().await?;
    file.get_ref().sync_all().await?;
    Ok((scratch, path))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Otp {
    action: String,
    code: Option<String>,
    number: Option<u32>,
}

// A private fragment URL is available to browsers that support terminal links.
// The Pocket Distro Ports browser can instead use the printed session key.
fn startup_banner(token: &str, interactive: bool) -> String {
    let url = format!("{ORIGIN}/#{token}");
    let mut banner = format!(
        "SideRescue {}\nHTTP server ready: {HOST}\n\n",
        env!("CARGO_PKG_VERSION")
    );
    if interactive {
        banner.push_str(&format!(
            "\x1b]8;;{url}\x07Open SideRescue GUI\x1b]8;;\x07\n\n"
        ));
    }
    banner.push_str(&format!("Open Pocket Distro → Ports → 8765. First-time session key:\n{token}\n\nPrivate URL:\n{url}\n\nChoose Remember this browser to reconnect without copying the key.\nKeep Pocket Distro open; Ctrl-C to stop. Do not share the key.\n"));
    banner
}

struct Web {
    root: PathBuf,
    token: String,
    browser: Mutex<BrowserTrust>,
    engine: engine::EngineHandle,
    start: Instant,
    upload_slot: Semaphore,
}

impl Web {
    fn new(workspace: Workspace) -> Result<Self> {
        Ok(Self {
            root: workspace.root.clone(),
            token: storage::random_id()?,
            browser: Mutex::new(BrowserTrust::load(&workspace.root)),
            engine: engine::EngineHandle::start(workspace)?,
            start: Instant::now(),
            upload_slot: Semaphore::new(1),
        })
    }

    async fn serve_connection(&self, stream: impl AsyncRead + AsyncWrite + Unpin) {
        let _ = http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(15))
            .serve_connection(
                TokioIo::new(stream),
                service_fn(|req| async { Ok::<_, Infallible>(self.handle(req).await) }),
            )
            .await;
    }

    fn status(&self) -> serde_json::Value {
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "uptime": self.start.elapsed().as_secs(),
            "mode": "local",
            "anisette_servers": account::ANIS,
            "ipa_limits": {
                "upload_bytes": ipa::MAX_IPA,
                "unpacked_bytes": ipa::MAX_UNPACKED,
                "upload_timeout_ms": IPA_UPLOAD_TIMEOUT.as_millis(),
            },
        })
    }

    fn authorized(&self, key: &str) -> bool {
        key == self.token || self.browser.lock().unwrap().accepts(key)
    }

    async fn handle(&self, req: Request<Incoming>) -> WebResponse {
        let (request, body) = req.into_parts();
        let headers = &request.headers;
        let origin = match unique_header(headers, "host") {
            Some(HOST) => ORIGIN,
            Some("localhost:8765") => "http://localhost:8765",
            _ => return fail(403, "invalid Host"),
        };
        let method = request.method;
        let route = request.uri.path_and_query().map_or("", |uri| uri.as_str());
        match (&method, route) {
            (&Method::GET, "/") => return response(200, "text/html; charset=utf-8", PAGE),
            (&Method::GET, "/style.css") => return response(200, "text/css; charset=utf-8", CSS),
            (&Method::GET, "/app.js") => {
                return response(200, "application/javascript; charset=utf-8", JS);
            }
            (&Method::GET, "/api/status") => return respond(200, self.status()),
            _ => {}
        }
        let Some(key) =
            unique_header(headers, "x-siderescue-token").filter(|key| self.authorized(key))
        else {
            return fail(401, "private session token required");
        };
        if method == Method::GET && route == "/api/state" {
            let server = self.status();
            return self
                .engine
                .with_state(|view| respond(200, StateResponse { view, server }));
        }
        if method == Method::GET && route == "/api/progress" {
            return self.engine.with_state(|view| respond(200, view.progress()));
        }
        if method == Method::GET
            && let Some(id) = route.strip_prefix("/api/export/certificate/")
        {
            return match self.engine.take_export(id) {
                Ok(bytes) => {
                    let mut res = response(200, "application/x-pkcs12", bytes);
                    res.headers_mut().insert(
                        header::CONTENT_DISPOSITION,
                        HeaderValue::from_static("attachment; filename=SideRescue.p12"),
                    );
                    res
                }
                Err(e) => fail(400, &e.to_string()),
            };
        }
        if method != Method::POST {
            return fail(405, "method not allowed");
        }
        if unique_header(headers, "origin") != Some(origin) {
            return fail(403, "invalid Origin");
        }
        if route == "/api/browser/remember" {
            if key != self.token {
                return fail(403, "需要终端会话密钥才能重新信任浏览器");
            }
            return match self.browser.lock().unwrap().remember() {
                Ok(key) => respond(200, json!({"key":key})),
                Err(_) => fail(500, "无法保存浏览器信任"),
            };
        }
        if route == "/api/browser/forget" {
            return match self.browser.lock().unwrap().forget() {
                Ok(()) => respond(200, json!({"forgotten":true})),
                Err(_) => fail(500, "无法取消浏览器信任"),
            };
        }
        let instance = unique_header(headers, "x-siderescue-instance");
        if !self
            .engine
            .with_state(|state| instance == Some(state.instance_id.as_str()))
        {
            return fail(409, "服务已重启或任务状态过期，请重新同步并确认操作");
        }
        let Some(base) = unique_header(headers, "x-siderescue-task-base")
            .and_then(|value| value.parse::<u64>().ok())
        else {
            return fail(400, "missing or invalid task state");
        };
        if route == "/api/restore/skip" {
            return match self.engine.skip_startup_restore(base) {
                Ok(()) => respond(202, json!({"accepted":true})),
                Err(e) => fail(409, &e.to_string()),
            };
        }
        if route == "/api/otp" {
            let Ok(input) = timeout(JSON_TIMEOUT, read_json::<Otp>(headers, body)).await else {
                return body_timed_out();
            };
            if !self.authorized(key) {
                return fail(401, "private session token required");
            }
            let result = input.and_then(|input| {
                let response =
                    account::response(&input.action, input.code.as_deref(), input.number)?;
                self.engine.otp(response, base)
            });
            return match result {
                Ok(()) => respond(202, json!({"accepted":true})),
                Err(e) => fail(400, &e.to_string()),
            };
        }
        let Some(request_id) = unique_header(headers, "x-siderescue-request-id")
            .filter(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        else {
            return fail(400, "请求编号无效，请重新加载页面");
        };
        if !self.engine.can_submit(base) {
            return fail(409, "任务状态已变化，请核对后重新确认");
        }
        let command = if route == "/api/action" {
            let Ok(action) = timeout(JSON_TIMEOUT, read_json::<Action>(headers, body)).await else {
                return body_timed_out();
            };
            action.map(Command::Action)
        } else {
            let (limit, deadline, command): (u64, Duration, fn(Scratch, PathBuf) -> Command) =
                match route {
                    "/api/upload/pairing" => (1024 * 1024, UPLOAD_TIMEOUT, Command::Pairing),
                    "/api/upload/certificate" => (1024 * 1024, UPLOAD_TIMEOUT, Command::P12),
                    "/api/upload/ipa" => (ipa::MAX_IPA, IPA_UPLOAD_TIMEOUT, Command::Ipa),
                    _ => return fail(404, "not found"),
                };
            let Ok(_slot) = self.upload_slot.try_acquire() else {
                return fail(409, "已有文件正在上传，请稍后重试");
            };
            let Ok(file) = timeout(deadline, upload(headers, body, &self.root, limit)).await else {
                return body_timed_out();
            };
            file.map(|(scratch, path)| command(scratch, path))
        };
        if !self.authorized(key) {
            return fail(401, "private session token required");
        }
        if !self.engine.can_submit(base) {
            return fail(409, "任务状态已变化，请核对后重新确认");
        }
        match command.and_then(|command| self.engine.submit(command, base, request_id)) {
            Ok(id) => respond(
                202,
                json!({"accepted":true,"task_id":id,"task_request_id":request_id}),
            ),
            Err(e) => fail(400, &e.to_string()),
        }
    }
}

pub async fn serve(root: PathBuf) -> Result<()> {
    let listener = storage::reserve_instance().await?;
    let workspace = Workspace::open(root)?;
    // Only the process that holds the instance socket can reclaim staging files.
    if Scratch::remove_stale(&workspace.root).is_err() {
        eprintln!("[WARN] Some stale SideRescue work directories could not be removed");
    }
    let web = Arc::new(Web::new(workspace)?);
    {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(startup_banner(&web.token, stdout.is_terminal()).as_bytes())?;
        stdout.flush()?;
    }
    let connections = Arc::new(Semaphore::new(16));
    loop {
        let (socket, _) = listener.accept().await?;
        let Ok(slot) = connections.clone().try_acquire_owned() else {
            continue;
        };
        let web = web.clone();
        tokio::spawn(async move {
            let _slot = slot;
            web.serve_connection(socket).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, DuplexStream, duplex};

    fn connection(web: Arc<Web>) -> DuplexStream {
        let (client, server) = duplex(8192);
        tokio::spawn(async move { web.serve_connection(server).await });
        client
    }

    async fn exchange(web: &Arc<Web>, request: &str) -> String {
        let mut client = connection(web.clone());
        client.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        client.read_to_string(&mut answer).await.unwrap();
        answer
    }

    #[tokio::test(start_paused = true)]
    async fn unfinished_upload_has_a_deadline_and_leaves_state_available() {
        let root = Scratch::new(&std::env::temp_dir()).unwrap();
        let web = Arc::new(Web::new(Workspace::open(root.0.clone()).unwrap()).unwrap());
        let instance = web.engine.with_state(|state| state.instance_id.clone());
        let request_id = "a".repeat(32);
        let headers = format!(
            "Host: {HOST}\r\nOrigin: {ORIGIN}\r\nConnection: close\r\nX-SideRescue-Token: {}\r\nX-SideRescue-Instance: {instance}\r\nX-SideRescue-Task-Base: 0\r\nX-SideRescue-Request-Id: {request_id}\r\n",
            web.token
        );
        let mut uploading = connection(web.clone());
        let upload = format!(
            "POST /api/upload/certificate HTTP/1.1\r\n{headers}Content-Type: application/octet-stream\r\nContent-Length: 3\r\n\r\n"
        );
        let partial = format!("{upload}a");
        uploading.write_all(partial.as_bytes()).await.unwrap();
        for _ in 0..20 {
            if web.upload_slot.available_permits() == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(web.upload_slot.available_permits(), 0);

        let status = exchange(&web, &format!("GET /api/state HTTP/1.1\r\n{headers}\r\n")).await;
        assert!(status.starts_with("HTTP/1.1 200"), "{status}");
        assert!(status.contains(r#""task_id":0"#));
        let second = exchange(&web, &format!("{upload}abc")).await;
        assert!(second.starts_with("HTTP/1.1 409"), "{second}");

        let mut expired = String::new();
        uploading.read_to_string(&mut expired).await.unwrap();
        assert!(expired.starts_with("HTTP/1.1 408"), "{expired}");
        assert_eq!(web.upload_slot.available_permits(), 1);
        assert!(!root.0.join("incoming.p12").exists());

        let stale = format!("{upload}abc").replace(&instance, "old-instance");
        assert!(exchange(&web, &stale).await.starts_with("HTTP/1.1 409"));
        let submitted = exchange(&web, &format!("{upload}abc")).await;
        assert!(submitted.starts_with("HTTP/1.1 202"), "{submitted}");
        assert!(submitted.contains(&format!(r#""task_request_id":"{request_id}""#)));
        let deadline = Instant::now() + Duration::from_secs(2);
        while web.engine.with_state(|state| state.busy) {
            assert!(Instant::now() < deadline, "staging task did not complete");
            std::thread::sleep(Duration::from_millis(1));
        }
        web.engine.with_state(|state| {
            assert!(state.p12_import_ready && !state.error);
            assert_eq!(state.task_request_id.as_deref(), Some(request_id.as_str()));
        });
        assert_eq!(std::fs::read(root.0.join("incoming.p12")).unwrap(), b"abc");
    }

    #[test]
    fn interactive_banner_links_to_exact_private_url() {
        let token = "a".repeat(64);
        let url = format!("{ORIGIN}/#{token}");
        let banner = startup_banner(&token, true);
        let link = format!("\x1b]8;;{url}\x07Open SideRescue GUI\x1b]8;;\x07");
        assert!(banner.contains(&link));
        assert!(banner.lines().any(|line| line == url));
    }

    #[test]
    fn redirected_banner_has_plain_private_url_without_control_codes() {
        let token = "b".repeat(64);
        let url = format!("{ORIGIN}/#{token}");
        let banner = startup_banner(&token, false);
        assert!(!banner.contains(['\x1b', '\x07']));
        assert_eq!(banner.lines().filter(|line| *line == url).count(), 1);
    }
    #[test]
    fn remembered_browser_persists_expires_and_can_be_revoked() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let mut trust = BrowserTrust::load(&dir.0);
        assert!(!trust.accepts(&"a".repeat(64)));
        let first = trust.remember().unwrap();
        assert!(trust.accepts(&first));
        assert!(
            !std::fs::read_to_string(&trust.path)
                .unwrap()
                .contains(&first)
        );
        let mut reopened = BrowserTrust::load(&dir.0);
        assert!(reopened.accepts(&first));
        let second = reopened.remember().unwrap();
        assert_ne!(first, second);
        assert!(!reopened.accepts(&first));
        assert!(reopened.accepts(&second));
        reopened.record.as_mut().unwrap().expires = 0;
        assert!(!reopened.accepts(&second));
        reopened.forget().unwrap();
        assert!(!BrowserTrust::load(&dir.0).accepts(&second));
    }
}
