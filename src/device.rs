//! Classic Lockdown transport for the local VPN peer. No RSD or remote pairing.
use crate::{Result, ipa::PackedIpa, profiles};
use idevice::{
    Idevice, IdeviceError,
    afc::{AfcClient, errors::AfcError, opcode::AfcFopenMode},
};
use isideload::sideload::entitlements::DataAccessGroups;
use plist::{Dictionary, Value};
use rustls::{
    ClientConfig, DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::TlsConnector;

const PEER: &str = "10.7.0.1";
const PORT: u16 = 62078;
const MAX_FRAME: usize = 32 * 1024 * 1024;
const IO: Duration = Duration::from_secs(30);
const AFC_WRITE_CHUNK: usize = 1024 * 1024;
const UPLOAD_REPORT_BYTES: u64 = 4 * 1024 * 1024;
type Socket = Box<dyn idevice::ReadWrite>;

pub async fn bounded<T, E: std::fmt::Display>(
    stage: &str,
    f: impl std::future::Future<Output = std::result::Result<T, E>>,
) -> Result<T> {
    match timeout(IO, f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(format!("{stage}: {e}").into()),
        Err(_) => Err(format!("{stage}: timeout").into()),
    }
}

fn dict(pairs: &[(&str, &str)]) -> Dictionary {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), Value::String(v.to_string())))
        .collect()
}
fn text<'a>(d: &'a Dictionary, key: &str) -> Result<&'a str> {
    d.get(key)
        .and_then(Value::as_string)
        .ok_or_else(|| format!("Missing {key}").into())
}
fn check(d: &Dictionary) -> Result<()> {
    if d.contains_key("Error") || d.contains_key("ErrorCode") {
        return Err("Device rejected request (see device state)".into());
    }
    Ok(())
}
async fn send(s: &mut Socket, d: Dictionary) -> Result<()> {
    // Write the length and XML together: fewer virtual socket writes/TLS records.
    let mut bytes = vec![0; 4];
    Value::Dictionary(d).to_writer_xml(&mut bytes)?;
    let size = bytes.len() - 4;
    if size == 0 || size > MAX_FRAME {
        return Err("request too large".into());
    }
    bytes[..4].copy_from_slice(&(size as u32).to_be_bytes());
    s.write_all(&bytes).await?;
    s.flush().await?;
    Ok(())
}
async fn receive(s: &mut Socket) -> Result<Dictionary> {
    let size = s.read_u32().await? as usize;
    if size == 0 || size > MAX_FRAME {
        return Err("invalid plist frame length".into());
    }
    let mut buf = vec![0; size];
    s.read_exact(&mut buf).await?;
    let d: Dictionary = plist::from_bytes(&buf)?;
    check(&d)?;
    Ok(d)
}
async fn exchange(s: &mut Socket, d: Dictionary) -> Result<Dictionary> {
    send(s, d).await?;
    receive(s).await
}
async fn tcp(port: u16) -> Result<Socket> {
    if port == 0 {
        return Err("invalid service port".into());
    }
    #[cfg(all(test, target_os = "macos"))]
    if std::env::var_os("SIDERESCUE_USB_TEST_PAIRING").is_some() {
        return bounded("USB test transport", usb_validation::connect(port)).await;
    }
    let socket = bounded("TCP", TcpStream::connect((PEER, port))).await?;
    // Small request/response frames are latency-sensitive. Some hosts may
    // not implement this socket option; the connection still works.
    let _ = socket.set_nodelay(true);
    Ok(Box::new(socket))
}

#[derive(Debug)]
struct DevicePin {
    leaf: CertificateDer<'static>,
    algorithms: WebPkiSupportedAlgorithms,
}
impl ServerCertVerifier for DevicePin {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if cert.as_ref() == self.leaf.as_ref() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "paired device certificate mismatch".into(),
            ))
        }
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(msg, cert, sig, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(msg, cert, sig, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[derive(Clone)]
struct Pairing {
    host: String,
    buid: String,
    udid: Option<String>,
    tls: Arc<ClientConfig>,
    leaf: CertificateDer<'static>,
}
fn certificate(bytes: &[u8]) -> Result<CertificateDer<'static>> {
    if bytes.starts_with(b"-----") {
        Ok(CertificateDer::from_pem_slice(bytes)?)
    } else {
        Ok(CertificateDer::from(bytes.to_vec()))
    }
}
fn pairing(bytes: &[u8]) -> Result<Pairing> {
    if bytes.len() > 1024 * 1024 {
        return Err("pairing file too large".into());
    }
    let d: Dictionary = plist::from_bytes(bytes).map_err(|_| "invalid pairing plist")?;
    if !d.contains_key("DeviceCertificate")
        && ["identifier", "public_key", "private_key"]
            .iter()
            .all(|k| d.contains_key(k))
    {
        return Err(
            "当前仅支持传统 Lockdown 配对文件，暂不支持 Remote Pairing（RPPairing）".into(),
        );
    }
    let data = |k: &str| -> Result<&[u8]> {
        match d.get(k) {
            Some(Value::Data(b)) => Ok(b),
            Some(Value::String(s)) => Ok(s.as_bytes()),
            _ => Err(format!("Missing {k}").into()),
        }
    };
    let leaf = certificate(data("DeviceCertificate")?)?;
    let host_cert = certificate(data("HostCertificate")?)?;
    let key_bytes = data("HostPrivateKey")?;
    let key = if key_bytes.starts_with(b"-----") {
        PrivateKeyDer::from_pem_slice(key_bytes)?
    } else {
        PrivateKeyDer::try_from(key_bytes.to_vec()).map_err(|_| "invalid host private key")?
    };
    let provider = Arc::new(crate::crypto_provider());
    let verifier = Arc::new(DevicePin {
        leaf: leaf.clone(),
        algorithms: provider.signature_verification_algorithms,
    });
    // Matches the successful read-only real iOS 17.3.1 USB TLS probe.
    let mut tls = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![host_cert], key)?;
    tls.enable_sni = false;
    tls.resumption = rustls::client::Resumption::disabled();
    Ok(Pairing {
        host: text(&d, "HostID")?.into(),
        buid: text(&d, "SystemBUID")?.into(),
        udid: d.get("UDID").and_then(Value::as_string).map(str::to_owned),
        tls: Arc::new(tls),
        leaf,
    })
}
pub fn validate_pairing(bytes: &[u8]) -> Result<()> {
    pairing(bytes).map(|_| ())
}
async fn secure(socket: Socket, p: &Pairing, stage: &str) -> Result<Socket> {
    let tls = bounded(
        stage,
        TlsConnector::from(p.tls.clone()).connect(ServerName::try_from("Device")?, socket),
    )
    .await?;
    let conn = tls.get_ref().1;
    if !conn
        .peer_certificates()
        .and_then(|chain| chain.first())
        .is_some_and(|cert| cert.as_ref() == p.leaf.as_ref())
    {
        return Err(format!("{stage}: paired device certificate mismatch").into());
    }
    #[cfg(test)]
    println!(
        "[PASS] {stage}: {:?} {:?}",
        conn.protocol_version(),
        conn.negotiated_cipher_suite().map(|c| c.suite())
    );
    Ok(Box::new(tls))
}
pub async fn probe() -> Result<()> {
    let mut socket = tcp(PORT).await?;
    let d = bounded(
        "QueryType",
        exchange(
            &mut socket,
            dict(&[("Label", "SideRescue"), ("Request", "QueryType")]),
        ),
    )
    .await?;
    if text(&d, "Type")? != "com.apple.mobile.lockdown" {
        return Err("unexpected Lockdown type".into());
    }
    println!("[PASS] TCP {PEER}:{PORT}\n[PASS] Lockdown QueryType\nRESULT: PROBE_OK");
    Ok(())
}

struct Heartbeat {
    rx: watch::Receiver<Option<u64>>,
    task: JoinHandle<()>,
}
impl Heartbeat {
    fn start(mut socket: Socket) -> Self {
        let (tx, rx) = watch::channel(Some(0));
        let task = tokio::spawn(async move {
            let mut count = 0;
            loop {
                let result: Result<()> = async {
                    let d = bounded("Marco", receive(&mut socket)).await?;
                    let command = d.get("Command").and_then(Value::as_string);
                    if command.is_some_and(|c| c != "Marco")
                        || d.get("Interval")
                            .and_then(Value::as_unsigned_integer)
                            .is_none()
                    {
                        return Err("heartbeat rejected".into());
                    }
                    bounded("Polo", send(&mut socket, dict(&[("Command", "Polo")]))).await?;
                    Ok(())
                }
                .await;
                if result.is_err() {
                    let _ = tx.send(None);
                    break;
                }
                count += 1;
                if tx.send(Some(count)).is_err() {
                    break;
                }
            }
        });
        Self { rx, task }
    }
    fn count(&self) -> Result<u64> {
        self.rx
            .borrow()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "Heartbeat lost").into())
    }
    async fn after(&mut self, n: u64) -> Result<u64> {
        let state = timeout(
            IO + Duration::from_secs(10),
            self.rx.wait_for(|s| s.is_none_or(|x| x > n)),
        )
        .await??;
        state.ok_or_else(|| "Heartbeat lost".into())
    }
    async fn guard<T>(&self, f: impl std::future::Future<Output = Result<T>>) -> Result<T> {
        self.count()?;
        let mut rx = self.rx.clone();
        tokio::select! {
            biased;
            _ = rx.wait_for(|s| s.is_none()) => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Heartbeat lost; operation outcome may be uncertain",
            ).into()),
            result=f=>result,
        }
    }
}
impl Drop for Heartbeat {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone, Serialize)]
pub struct DeviceInfo {
    pub version: String,
    pub name: String,
    #[serde(skip_serializing)]
    pub udid: String,
}
#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct App {
    pub id: String,
    pub name: String,
    pub version: String,
    pub team: Option<String>,
    pub development: Option<bool>,
    pub application_identifier: Option<String>,
    #[serde(skip)]
    pub access_groups: Option<DataAccessGroups>,
    #[serde(skip)]
    pub plugins: PluginSignatures,
}

// The signed identifier is enough for renewal. Overwrites additionally require
// readable development entitlements for each extension, never just its profile.
pub(crate) type PluginAccess = BTreeMap<String, Option<DataAccessGroups>>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum PluginSignatures {
    #[default]
    Unavailable,
    Empty,
    Incomplete,
    Known {
        shared: PluginAccess,
        independent: PluginAccess,
    },
}

impl PluginSignatures {
    fn needs_browse(&self, for_overwrite: bool) -> bool {
        match self {
            Self::Known {
                shared,
                independent,
            } => {
                for_overwrite
                    && shared
                        .values()
                        .chain(independent.values())
                        .any(Option::is_none)
            }
            _ => true,
        }
    }

    fn supplement(&mut self, other: Self, for_overwrite: bool) {
        // A second inventory may contain more detail. Never replace a known
        // signing scope or previously observed permissions with conflicting data.
        let agrees = |before: &PluginAccess, after: &PluginAccess| {
            before.len() == after.len()
                && before.iter().all(|(id, old)| {
                    after
                        .get(id)
                        .is_some_and(|new| new.is_some() && (old.is_none() || old == new))
                })
        };
        let use_other = match (&*self, &other) {
            // A malformed list may include additional extensions that the
            // other query omitted. Renewal can still use a complete identity list.
            (Self::Incomplete, _) if for_overwrite => false,
            (Self::Empty, Self::Incomplete) if for_overwrite => true,
            (
                Self::Known {
                    shared,
                    independent,
                },
                Self::Known {
                    shared: s,
                    independent: i,
                },
            ) => agrees(shared, s) && agrees(independent, i),
            (Self::Unavailable, _) | (_, Self::Known { .. }) => true,
            _ => false,
        };
        if use_other {
            *self = other;
        }
    }
}

const PLUGIN_KEYS: [&str; 2] = ["PluginKitPlugins", "PlugInKitPlugins"];

fn plugin_records(app: &Dictionary) -> Option<&Value> {
    PLUGIN_KEYS.iter().find_map(|key| app.get(key))
}

impl App {
    pub(crate) fn read_plugins(&self, records: &Value) -> PluginSignatures {
        self.parse_plugins(records)
            .unwrap_or(PluginSignatures::Incomplete)
    }

    fn parse_plugins(&self, records: &Value) -> Option<PluginSignatures> {
        let entries: Vec<_> = match records {
            Value::Array(list) => list.iter().map(|v| (None, v)).collect(),
            Value::Dictionary(map) => map.iter().map(|(k, v)| (Some(k.as_str()), v)).collect(),
            _ => return None,
        };
        if entries.is_empty() {
            return Some(PluginSignatures::Empty);
        }
        let parent = self.application_identifier.as_deref()?;
        let (prefix, id) = parent.split_once('.')?;
        let team = self.team.as_deref()?;
        if id != self.id || prefix.is_empty() || prefix.contains('*') {
            return None;
        }
        let mut shared = PluginAccess::new();
        let mut independent = PluginAccess::new();
        // A partially decoded list must not silently omit other targets.
        for (key, value) in entries {
            let plugin = value.as_dictionary()?;
            let info = plugin.get("InfoPlist").and_then(Value::as_dictionary);
            let child = match plugin
                .get("CFBundleIdentifier")
                .or_else(|| info?.get("CFBundleIdentifier"))
            {
                Some(id) => id.as_string()?,
                None => key?,
            };
            let claims = plugin
                .get("Entitlements")
                .or_else(|| plugin.get("entitlements"))?
                .as_dictionary()?;
            let signed = claims.get("application-identifier")?.as_string()?;
            let teams = [
                plugin.get("TeamIdentifier"),
                claims.get("com.apple.developer.team-identifier"),
            ];
            if !child
                .strip_prefix(id)
                .is_some_and(|s| s.starts_with('.') && s.len() > 1)
                || child.contains('*')
                || shared.contains_key(child)
                || independent.contains_key(child)
                || teams
                    .into_iter()
                    .flatten()
                    .any(|v| v.as_string() != Some(team))
            {
                return None;
            }
            let targets = if signed == parent {
                &mut shared
            } else if signed.split_once('.') == Some((prefix, child)) {
                &mut independent
            } else {
                return None;
            };
            // Some iOS versions only return the application-identifier. Do
            // not mistake that summary for a signature with no access groups.
            let groups = if teams.iter().any(Option::is_some)
                && claims.get("get-task-allow").and_then(Value::as_boolean) == Some(true)
            {
                DataAccessGroups::read(claims).ok()
            } else {
                None
            };
            targets.insert(child.to_owned(), groups);
        }
        Some(PluginSignatures::Known {
            shared,
            independent,
        })
    }
}

pub struct Session {
    socket: Socket,
    pairing: Pairing,
    id: String,
    hb: Heartbeat,
    pub info: DeviceInfo,
}
async fn start_service(socket: &mut Socket, name: &str) -> Result<Dictionary> {
    timeout(
        IO,
        exchange(
            socket,
            dict(&[
                ("Request", "StartService"),
                ("Label", "SideRescue"),
                ("Service", name),
            ]),
        ),
    )
    .await
    .map_err(|_| format!("StartService {name}: timeout"))?
    .map_err(|error| {
        let kind = error
            .downcast_ref::<io::Error>()
            .map_or(io::ErrorKind::Other, io::Error::kind);
        io::Error::new(kind, format!("StartService {name}: {error}")).into()
    })
}
fn service_disconnected(error: &(dyn std::error::Error + 'static)) -> bool {
    error.downcast_ref::<io::Error>().is_some_and(|error| {
        matches!(
            error.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::NotConnected
        )
    })
}
async fn service(socket: &mut Socket, p: &Pairing, name: &str) -> Result<Socket> {
    let d = start_service(socket, name).await?;
    let port = d
        .get("Port")
        .and_then(Value::as_unsigned_integer)
        .and_then(|v| u16::try_from(v).ok())
        .ok_or("invalid service port")?;
    let connection = tcp(port).await.map_err(|e| format!("{name}: {e}"))?;
    if d.get("EnableServiceSSL").and_then(Value::as_boolean) == Some(true) {
        secure(connection, p, &format!("{name} paired TLS")).await
    } else {
        Ok(connection)
    }
}
async fn get_value(socket: &mut Socket, key: &str) -> Result<String> {
    let d = bounded(
        "GetValue",
        exchange(
            socket,
            dict(&[
                ("Label", "SideRescue"),
                ("Request", "GetValue"),
                ("Key", key),
            ]),
        ),
    )
    .await?;
    Ok(text(&d, "Value")?.into())
}
impl Session {
    pub async fn open(path: &Path) -> Result<Self> {
        Self::open_paired(pairing(&std::fs::read(path)?)?).await
    }
    async fn open_paired(pairing: Pairing) -> Result<Self> {
        timeout(Duration::from_secs(90), async {
            match Self::connect(pairing.clone()).await {
                Err(error) if service_disconnected(error.as_ref()) => Self::connect(pairing).await,
                result => result,
            }
        })
        .await
        .map_err(|_| "连接设备超时（90 秒），请检查 LocalDevVPN、配对及前台状态")?
    }
    async fn connect(p: Pairing) -> Result<Self> {
        let mut socket = tcp(PORT).await?;
        let query = bounded(
            "QueryType",
            exchange(
                &mut socket,
                dict(&[("Label", "SideRescue"), ("Request", "QueryType")]),
            ),
        )
        .await?;
        if text(&query, "Type")? != "com.apple.mobile.lockdown" {
            return Err("unexpected Lockdown type".into());
        }
        let response = bounded(
            "StartSession",
            exchange(
                &mut socket,
                dict(&[
                    ("Request", "StartSession"),
                    ("Label", "SideRescue"),
                    ("HostID", &p.host),
                    ("SystemBUID", &p.buid),
                ]),
            ),
        )
        .await?;
        let id = text(&response, "SessionID")?.to_owned();
        if response.get("EnableSessionSSL").and_then(Value::as_boolean) != Some(true) {
            return Err("Lockdown TLS required".into());
        }
        let mut socket = secure(socket, &p, "Lockdown paired TLS").await?;
        let mut hb =
            Heartbeat::start(service(&mut socket, &p, "com.apple.mobile.heartbeat").await?);
        hb.after(0)
            .await
            .map_err(|e| format!("initial Heartbeat: {e}"))?;
        let version = get_value(&mut socket, "ProductVersion").await?;
        let udid = get_value(&mut socket, "UniqueDeviceID").await?;
        if p.udid.as_ref().is_some_and(|v| v != &udid) {
            return Err("paired device UDID mismatch".into());
        }
        let name = get_value(&mut socket, "DeviceName").await?;
        hb.count()?;
        Ok(Self {
            socket,
            pairing: p,
            id,
            hb,
            info: DeviceInfo {
                version,
                name,
                udid,
            },
        })
    }
    async fn service(&mut self, name: &str) -> Result<Socket> {
        let error = match self
            .hb
            .guard(service(&mut self.socket, &self.pairing, name))
            .await
        {
            Err(error) if service_disconnected(error.as_ref()) => error,
            result => return result,
        };
        // Reopen a disconnected Lockdown session before returning a service socket to the caller.
        let renewed = Self::open_paired(self.pairing.clone())
            .await
            .map_err(|retry| format!("{error}。重连设备失败：{retry}"))?;
        if renewed.info.udid != self.info.udid {
            return Err("重连后的设备已变化，请重新确认".into());
        }
        *self = renewed;
        self.hb
            .guard(service(&mut self.socket, &self.pairing, name))
            .await
    }
    pub async fn raw_profiles(&mut self) -> Result<Vec<Vec<u8>>> {
        let mut socket = self.service("com.apple.misagent").await?;
        self.hb
            .guard(async {
                let mut d = bounded(
                    "CopyAll",
                    exchange(
                        &mut socket,
                        dict(&[("MessageType", "CopyAll"), ("ProfileType", "Provisioning")]),
                    ),
                )
                .await?;
                status_zero(&d)?;
                let Some(Value::Array(payload)) = d.remove("Payload") else {
                    return Err("missing profile payload".into());
                };
                payload
                    .into_iter()
                    .map(|v| match v {
                        Value::Data(bytes) => Ok(bytes),
                        _ => Err("invalid profile data".into()),
                    })
                    .collect()
            })
            .await
    }
    pub async fn install_profile(&mut self, raw: &[u8]) -> Result<()> {
        let mut socket = self.service("com.apple.misagent").await?;
        let mut req = dict(&[("MessageType", "Install"), ("ProfileType", "Provisioning")]);
        req.insert("Profile".into(), Value::Data(raw.to_vec()));
        let result = self
            .hb
            .guard(bounded("Install profile", exchange(&mut socket, req)))
            .await;
        status_zero(
            &result
                .map_err(|_| "Profile install outcome uncertain; inspect device before retry")?,
        )?;
        // The caller verifies the entire acknowledged batch with one CopyAll.
        Ok(())
    }
    async fn lookup_apps(&mut self, attributes: &[&str]) -> Result<Dictionary> {
        let mut socket = self.service("com.apple.mobile.installation_proxy").await?;
        let req = app_request("Lookup", attributes);
        let mut d = self
            .hb
            .guard(bounded("Lookup apps", exchange(&mut socket, req)))
            .await?;
        match d.remove("LookupResult") {
            Some(Value::Dictionary(apps)) => Ok(apps),
            _ => Err("missing app inventory".into()),
        }
    }

    pub(crate) async fn is_installed(&mut self, id: &str) -> Result<bool> {
        let apps = self.lookup_apps(&["CFBundleIdentifier"]).await?;
        Ok(apps.keys().any(|key| key.eq_ignore_ascii_case(id)))
    }

    pub async fn apps(&mut self) -> Result<Vec<App>> {
        self.app_inventory(false).await
    }

    async fn app_inventory(&mut self, plugins: bool) -> Result<Vec<App>> {
        let mut attributes = vec![
            "CFBundleIdentifier",
            "CFBundleDisplayName",
            "CFBundleName",
            "CFBundleShortVersionString",
            "TeamIdentifier",
            "Entitlements",
        ];
        if plugins {
            attributes.extend(PLUGIN_KEYS);
        }
        let apps = match self.lookup_apps(&attributes).await {
            Err(_) if plugins => {
                // Retry the original field set if the device rejects optional attributes.
                attributes.truncate(attributes.len() - PLUGIN_KEYS.len());
                self.lookup_apps(&attributes).await?
            }
            result => result?,
        };
        let mut result = Vec::new();
        for (id, v) in &apps {
            let Some(a) = v.as_dictionary() else { continue };
            let name = a
                .get("CFBundleDisplayName")
                .or_else(|| a.get("CFBundleName"))
                .and_then(Value::as_string)
                .unwrap_or(id);
            let version = a
                .get("CFBundleShortVersionString")
                .and_then(Value::as_string)
                .unwrap_or("");
            let entitlements = a.get("Entitlements").and_then(Value::as_dictionary);
            let team = a
                .get("TeamIdentifier")
                .and_then(Value::as_string)
                .or_else(|| {
                    entitlements
                        .and_then(|e| e.get("com.apple.developer.team-identifier"))
                        .and_then(Value::as_string)
                })
                .map(str::to_owned);
            let mut app = App {
                id: id.clone(),
                name: name.into(),
                version: version.into(),
                team,
                development: entitlements
                    .and_then(|e| e.get("get-task-allow"))
                    .and_then(Value::as_boolean),
                application_identifier: entitlements
                    .and_then(|e| e.get("application-identifier"))
                    .and_then(Value::as_string)
                    .map(str::to_owned),
                access_groups: entitlements.and_then(|e| DataAccessGroups::read(e).ok()),
                plugins: PluginSignatures::Unavailable,
            };
            if let Some(records) = plugin_records(a) {
                app.plugins = app.read_plugins(records);
            }
            result.push(app);
        }
        result.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(result)
    }
    // Try Browse as an optional second source. Never add or remove apps from Lookup.
    async fn browse_plugins(&mut self, apps: &mut [App], for_overwrite: bool) -> Result<()> {
        let mut socket = self.service("com.apple.mobile.installation_proxy").await?;
        let mut entries = self
            .hb
            .guard(bounded(
                "Browse extensions",
                read_plugin_pages(&mut socket, apps),
            ))
            .await?;
        for app in apps {
            if let Some(plugins) = entries.remove(&app.id)
                && app.development != Some(false)
            {
                app.plugins.supplement(plugins, for_overwrite);
            }
        }
        Ok(())
    }

    async fn supplement_plugins(&mut self, apps: &mut [App], for_overwrite: bool) {
        if apps.iter().any(|a| {
            a.development == Some(true)
                && a.application_identifier.is_some()
                && a.plugins.needs_browse(for_overwrite)
        }) {
            // Query once per inventory, never once per application.
            let _ = self.browse_plugins(apps, for_overwrite).await;
        }
    }

    pub(crate) async fn installed_target(&mut self, id: &str) -> Result<Option<App>> {
        let mut apps = self.app_inventory(true).await?;
        apps.retain(|app| app.id.eq_ignore_ascii_case(id));
        if apps.iter().any(|app| app.id != id) {
            return Err("设备上存在仅大小写不同的 Bundle ID，拒绝覆盖安装".into());
        }
        self.supplement_plugins(&mut apps, true).await;
        Ok(apps.pop())
    }

    pub async fn renewal_apps(&mut self) -> Result<Vec<App>> {
        let mut apps = self.app_inventory(true).await?;
        self.supplement_plugins(&mut apps, false).await;
        Ok(apps)
    }

    pub async fn finish(mut self) -> Result<()> {
        // The initial Marco/Polo is required before opening other services.
        // Do not wait for another heartbeat interval just to close a session.
        self.hb.count()?;
        bounded(
            "StopSession",
            exchange(
                &mut self.socket,
                dict(&[
                    ("Request", "StopSession"),
                    ("Label", "SideRescue"),
                    ("SessionID", &self.id),
                ]),
            ),
        )
        .await?;
        Ok(())
    }
    pub async fn install_ipa(
        &mut self,
        archive: &PackedIpa,
        expected_id: &str,
        installed: Option<&App>,
        nonce: &str,
        on_request: impl FnOnce(),
        mut progress: impl FnMut(String),
    ) -> Result<(Vec<App>, bool)> {
        let metadata = tokio::fs::symlink_metadata(&archive.path).await?;
        if !metadata.is_file() || metadata.len() != archive.size {
            return Err("签好的 IPA 已变化，请重新签名".into());
        }
        let mut input = tokio::fs::File::open(&archive.path).await?;
        let upload_progress = |bytes: u64| {
            format!(
                "上传 IPA 到设备 {:.1} / {:.1} MiB…",
                bytes as f64 / (1024.0 * 1024.0),
                archive.size as f64 / (1024.0 * 1024.0),
            )
        };
        progress(upload_progress(0));
        let remote = staging_path(nonce)?;
        // Existing recovery records still identify this owned staging directory.
        let package_path = format!("{remote}/signed.ipa");
        let socket = self.service("com.apple.afc").await?;
        let mut afc = AfcClient::new(Idevice::new(socket, "SideRescue"));
        let _ = bounded("PublicStaging", afc.mk_dir("/PublicStaging")).await;
        self.hb
            .guard(bounded("create staging", afc.mk_dir(remote.clone())))
            .await?;
        self.hb
            .guard(async {
                // This is the maximum payload idevice sends in one acknowledged AFC Write.
                let mut buffer = vec![0; AFC_WRITE_CHUNK];
                let mut remaining = archive.size;
                let mut last_report = 0;
                let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
                let mut file = bounded(
                    "AFC open",
                    afc.open(package_path.clone(), AfcFopenMode::WrOnly),
                )
                .await?;
                while remaining > 0 {
                    let bytes = remaining.min(AFC_WRITE_CHUNK as u64);
                    let chunk = &mut buffer[..bytes as usize];
                    input.read_exact(chunk).await?;
                    digest.update(chunk);
                    bounded("AFC write", file.write_entire(chunk)).await?;
                    remaining -= bytes;
                    let uploaded = archive.size - remaining;
                    if uploaded - last_report >= UPLOAD_REPORT_BYTES || remaining == 0 {
                        progress(upload_progress(uploaded));
                        last_report = uploaded;
                    }
                }
                bounded("AFC close", file.close()).await?;
                if input.read(&mut buffer[..1]).await? != 0
                    || digest.finish().as_ref() != archive.digest.as_ref()
                {
                    return Err("上传的 IPA 与签名产物不一致，请重新签名".into());
                }
                if bounded("AFC stat", afc.get_file_info(package_path.clone()))
                    .await?
                    .size as u64
                    != archive.size
                {
                    return Err("uploaded file length mismatch".into());
                }
                Ok(())
            })
            .await?;
        // An installation outside SideRescue may have finished during a long upload.
        progress("上传完成，正在复核目标 App…".into());
        let changed = match installed {
            None => self.is_installed(expected_id).await?,
            Some(previous) => self.installed_target(expected_id).await?.as_ref() != Some(previous),
        };
        if changed {
            return Err("上传期间目标 App 或签名权限已变化，已停止安装。请重新核对设备清单".into());
        }
        progress("上传完成，正在连接安装服务…".into());
        let mut proxy = self.service("com.apple.mobile.installation_proxy").await?;
        progress("请求安装，期间请勿退出".into());
        let mut req = dict(&[("Command", "Install"), ("PackagePath", &package_path)]);
        req.insert(
            "ClientOptions".into(),
            Value::Dictionary(dict(&[("PackageType", "Developer")])),
        );
        let install = self
            .hb
            .guard(async {
                // From here a failed send may still have reached the device.
                on_request();
                bounded("send install", send(&mut proxy, req)).await?;
                loop {
                    let d = bounded("install status", receive(&mut proxy)).await?;
                    if d.get("Status").and_then(Value::as_string) == Some("Complete") {
                        return Ok(());
                    }
                    if let Some(p) = d
                        .get("PercentComplete")
                        .and_then(Value::as_unsigned_integer)
                    {
                        progress(format!("安装 {p}%"));
                    }
                }
            })
            .await;
        if install.is_err() {
            return Err(
                "Install not confirmed; staging retained, inspect device before retry".into(),
            );
        }
        let staging_cleared = remove_staging(&mut afc, remote).await.is_ok();
        drop(afc);
        let apps = self
            .renewal_apps()
            .await
            .map_err(|e| format!("安装已返回完成，但应用清单读回失败，请刷新清单：{e}"))?;
        if !apps.iter().any(|a| a.id == expected_id) {
            return Err("Installation returned Complete, but app not found in inventory".into());
        }
        Ok((apps, staging_cleared))
    }

    pub async fn cleanup_staging(&mut self, nonce: &str) -> Result<()> {
        let remote = staging_path(nonce)?;
        let socket = self.service("com.apple.afc").await?;
        let mut afc = AfcClient::new(Idevice::new(socket, "SideRescue"));
        self.hb.guard(remove_staging(&mut afc, remote)).await
    }
}

fn app_request(command: &str, attributes: &[&str]) -> Dictionary {
    let mut options = dict(&[("ApplicationType", "User")]);
    options.insert(
        "ReturnAttributes".into(),
        Value::Array(
            attributes
                .iter()
                .map(|s| Value::String((*s).into()))
                .collect(),
        ),
    );
    let mut request = dict(&[("Command", command)]);
    request.insert("ClientOptions".into(), Value::Dictionary(options));
    request
}

async fn read_plugin_pages(
    socket: &mut Socket,
    apps: &[App],
) -> Result<BTreeMap<String, PluginSignatures>> {
    let attrs = ["CFBundleIdentifier", PLUGIN_KEYS[0], PLUGIN_KEYS[1]];
    send(socket, app_request("Browse", &attrs)).await?;
    let known: BTreeMap<_, _> = apps.iter().map(|a| (a.id.as_str(), a)).collect();
    let mut plugins = BTreeMap::new();
    loop {
        let mut response = receive(socket).await?;
        let done = response.get("Status").and_then(Value::as_string) == Some("Complete");
        match response.remove("CurrentList") {
            Some(Value::Array(list)) => {
                for value in list {
                    let Some(item) = value.as_dictionary() else {
                        continue;
                    };
                    let Some(records) = plugin_records(item) else {
                        continue;
                    };
                    let Some(app) = item
                        .get("CFBundleIdentifier")
                        .and_then(Value::as_string)
                        .and_then(|id| known.get(id))
                    else {
                        continue;
                    };
                    if plugins
                        .insert(app.id.clone(), app.read_plugins(records))
                        .is_some()
                    {
                        return Err("重复的扩展信息".into());
                    }
                }
            }
            None if done => {}
            _ => return Err("缺少扩展信息列表".into()),
        }
        if done {
            return Ok(plugins);
        }
    }
}

fn staging_path(nonce: &str) -> Result<String> {
    if nonce.len() != 64
        || !nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("安装暂存记录标识无效".into());
    }
    Ok(format!("/PublicStaging/SideRescue-{nonce}.app"))
}

async fn remove_staging(afc: &mut AfcClient, remote: String) -> Result<()> {
    bounded("cleanup staging", async {
        match afc.remove_all(remote).await {
            Err(IdeviceError::Afc(AfcError::ObjectNotFound)) => Ok(()),
            result => result,
        }
    })
    .await
}
fn status_zero(d: &Dictionary) -> Result<()> {
    if d.get("Status").and_then(Value::as_unsigned_integer) == Some(0) {
        Ok(())
    } else {
        Err("misagent did not return Status=0".into())
    }
}
fn plugin_counts(apps: &[App]) -> String {
    let (mut absent, mut empty, mut partial, mut complete, mut shared, mut independent) =
        (0, 0, 0, 0, 0, 0);
    for app in apps {
        match &app.plugins {
            PluginSignatures::Unavailable => absent += 1,
            PluginSignatures::Empty => empty += 1,
            PluginSignatures::Incomplete => partial += 1,
            PluginSignatures::Known {
                shared: n,
                independent: ids,
            } => {
                complete += 1;
                shared += n.len();
                independent += ids.len();
            }
        }
    }
    format!(
        "apps={} unavailable={absent} empty={empty} incomplete={partial} identified_apps={complete} shared_extensions={shared} independent_extensions={independent}",
        apps.len()
    )
}

pub async fn inspect(path: PathBuf, command: &str) -> Result<()> {
    if !path.try_exists()? {
        return Err("未找到配对文件，请先在 Web 导入配对文件或指定已有文件路径".into());
    }
    let mut session = Session::open(&path).await?;
    println!(
        "[PASS] Paired Lockdown TLS and Heartbeat; iOS {}",
        session.info.version
    );
    let result = match command {
        "extensions" => {
            let mut apps = session.app_inventory(true).await?;
            println!("Lookup {}", plugin_counts(&apps));
            if session.browse_plugins(&mut apps, false).await.is_ok() {
                println!("Lookup + Browse {}", plugin_counts(&apps));
            } else {
                println!("[WARN] Browse 未完整返回，保留 Lookup 结果");
            }
            if apps
                .iter()
                .any(|a| matches!(a.plugins, PluginSignatures::Known { .. }))
            {
                "EXTENSION_IDENTITIES_OBSERVED"
            } else {
                "NO_EXTENSION_IDENTITIES_OBSERVED"
            }
        }
        "profiles" => {
            let raw = session.raw_profiles().await?;
            let (parsed, failed) = profiles::parse_all(&raw);
            println!(
                "[PASS] CopyAll: {} profiles; parsed {}, failed {}",
                raw.len(),
                parsed.len(),
                failed
            );
            for p in &parsed {
                println!("{} | {}", p.bundle_id, p.expiration);
            }
            if failed != 0 {
                return Err("some profiles could not be parsed".into());
            }
            "PROFILES_OK"
        }
        "apps" => {
            let apps = session.apps().await?;
            println!("[PASS] Lookup apps: {}", apps.len());
            for app in apps {
                println!("{} | {} | {}", app.name, app.id, app.version);
            }
            "APPS_OK"
        }
        "device" => {
            let n = session.hb.count()?;
            session.hb.after(n).await?;
            "DEVICE_OK"
        }
        _ => return Err("invalid device inspection command".into()),
    };
    session.finish().await?;
    println!("RESULT: {result}");
    Ok(())
}

// Test-only USB transport: exercise the exact production protocol and TLS
// implementation against an already trusted physical iPhone. Never linked
// into the mobile release or used for account or device writes.
#[cfg(all(test, target_os = "macos"))]
mod usb_validation {
    use super::*;
    use tokio::net::UnixStream;

    async fn mux(s: &mut UnixStream, mut req: Dictionary) -> Result<Dictionary> {
        req.insert(
            "ClientVersionString".into(),
            Value::String("SideRescue validation".into()),
        );
        req.insert(
            "ProgName".into(),
            Value::String("SideRescue validation".into()),
        );
        req.insert("kLibUSBMuxVersion".into(), Value::Integer(3u64.into()));
        let mut bytes = Vec::new();
        Value::Dictionary(req).to_writer_xml(&mut bytes)?;
        s.write_u32_le((16 + bytes.len()) as u32).await?;
        s.write_u32_le(1).await?;
        s.write_u32_le(8).await?;
        s.write_u32_le(1).await?;
        s.write_all(&bytes).await?;
        let n = s.read_u32_le().await?;
        let version = s.read_u32_le().await?;
        let kind = s.read_u32_le().await?;
        let tag = s.read_u32_le().await?;
        if !(16..=1024 * 1024).contains(&n) || version != 1 || kind != 8 || tag != 1 {
            return Err("invalid usbmuxd reply".into());
        }
        let mut raw = vec![0; (n - 16) as usize];
        s.read_exact(&mut raw).await?;
        Ok(plist::from_bytes(&raw)?)
    }
    pub(super) async fn connect(port: u16) -> Result<Socket> {
        let mut list = UnixStream::connect("/var/run/usbmuxd").await?;
        let response = mux(&mut list, dict(&[("MessageType", "ListDevices")])).await?;
        let devices = response
            .get("DeviceList")
            .and_then(Value::as_array)
            .ok_or("missing USB list")?;
        let usb: Vec<_> = devices
            .iter()
            .filter_map(Value::as_dictionary)
            .filter(|d| {
                d.get("Properties")
                    .and_then(Value::as_dictionary)
                    .and_then(|p| p.get("ConnectionType"))
                    .and_then(Value::as_string)
                    == Some("USB")
            })
            .collect();
        if usb.len() != 1 {
            return Err("USB validation needs exactly one connected device".into());
        }
        let id = usb[0]
            .get("DeviceID")
            .and_then(Value::as_unsigned_integer)
            .ok_or("missing USB device ID")?;
        drop(list);
        let mut connection = UnixStream::connect("/var/run/usbmuxd").await?;
        let mut req = dict(&[("MessageType", "Connect")]);
        req.insert("DeviceID".into(), Value::Integer(id.into()));
        req.insert(
            "PortNumber".into(),
            Value::Integer(u64::from(port.to_be()).into()),
        );
        let reply = mux(&mut connection, req).await?;
        if reply.get("Number").and_then(Value::as_unsigned_integer) != Some(0) {
            return Err(format!("usbmuxd refused device port {port}").into());
        }
        Ok(Box::new(connection))
    }

    #[tokio::test]
    #[ignore = "requires explicit USB test pairing and a trusted connected iPhone"]
    async fn real_device_read_only_inventory() {
        let path = PathBuf::from(
            std::env::var_os("SIDERESCUE_USB_TEST_PAIRING")
                .expect("explicit existing USB pairing path required"),
        );
        let mut session = Session::open(&path).await.expect("paired session");
        println!("[PASS] Lockdown + Heartbeat; iOS {}", session.info.version);
        let apps = session
            .renewal_apps()
            .await
            .expect("installation_proxy inventory");
        assert!(!apps.is_empty(), "expected nonempty app inventory");
        println!("[PASS] {}", plugin_counts(&apps));
        let raw = session.raw_profiles().await.expect("misagent inventory");
        let (parsed, failed) = profiles::parse_all(&raw);
        println!(
            "[PASS] CopyAll: {} profiles, {} parsed, {} unparsed",
            raw.len(),
            parsed.len(),
            failed
        );
        session.finish().await.expect("StopSession");
        println!("RESULT: USB_INVENTORY_OK");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn installed_parent() -> App {
        App {
            id: "org.example.app".into(),
            name: "private-name".into(),
            version: "1".into(),
            team: Some("TEAM".into()),
            development: Some(true),
            application_identifier: Some("PREFIX.org.example.app".into()),
            access_groups: None,
            plugins: Default::default(),
        }
    }

    fn plugin(child: &str, signed: &str) -> Value {
        let mut p = dict(&[("CFBundleIdentifier", child)]);
        p.insert(
            "Entitlements".into(),
            Value::Dictionary(dict(&[
                ("application-identifier", signed),
                ("com.apple.developer.team-identifier", "TEAM"),
            ])),
        );
        Value::Dictionary(p)
    }

    #[test]
    fn reads_plugin_identity_from_arrays_and_maps_without_guessing_incomplete_entries() {
        let mut app = installed_parent();
        let widget = plugin("org.example.app.widget", "PREFIX.org.example.app");
        let share = plugin("org.example.app.share", "PREFIX.org.example.app.share");
        app.plugins = app.read_plugins(&Value::Array(vec![widget.clone(), share]));
        assert_eq!(
            app.plugins,
            PluginSignatures::Known {
                shared: PluginAccess::from([("org.example.app.widget".into(), None)]),
                independent: PluginAccess::from([("org.example.app.share".into(), None)])
            }
        );
        let summary = plugin_counts(std::slice::from_ref(&app));
        assert!(summary.contains("identified_apps=1 shared_extensions=1 independent_extensions=1"));
        assert!(!summary.contains("org.example") && !summary.contains("private-name"));
        let claims = dict(&[("application-identifier", "PREFIX.org.example.app.widget")]);
        let raw = Value::Dictionary(Dictionary::from_iter([(
            "org.example.app.widget",
            Value::Dictionary(Dictionary::from_iter([(
                "entitlements",
                Value::Dictionary(claims),
            )])),
        )]));
        assert_eq!(
            app.read_plugins(&raw),
            PluginSignatures::Known {
                shared: PluginAccess::new(),
                independent: PluginAccess::from([("org.example.app.widget".into(), None)])
            }
        );
        assert_eq!(
            app.read_plugins(&Value::Array(vec![])),
            PluginSignatures::Empty
        );
        for invalid in [
            Value::Dictionary(dict(&[("CFBundleIdentifier", "org.example.app.other")])),
            plugin("org.example.app.share", "BAD.org.example.app.share"),
            plugin("org.example.app.share", "PREFIX.org.example.app.other"),
            plugin("org.example.app2.share", "PREFIX.org.example.app"),
            widget.clone(),
        ] {
            assert_eq!(
                app.read_plugins(&Value::Array(vec![widget.clone(), invalid])),
                PluginSignatures::Incomplete
            );
        }
        app.team = Some("FOREIGN".into());
        assert_eq!(
            app.read_plugins(&Value::Array(vec![widget])),
            PluginSignatures::Incomplete
        );
    }

    #[tokio::test]
    async fn browse_enriches_only_lookup_apps_and_requires_the_last_page() {
        for complete in [true, false] {
            let apps = [installed_parent()];
            let (client, server) = tokio::io::duplex(8192);
            let mut client: Socket = Box::new(client);
            let mut server: Socket = Box::new(server);
            let (_, result) = tokio::join!(
                async move {
                    let req = receive(&mut server).await.unwrap();
                    assert_eq!(text(&req, "Command").unwrap(), "Browse");
                    for id in ["unknown", "org.example.app"] {
                        let mut app = dict(&[("CFBundleIdentifier", id)]);
                        app.insert(
                            "PlugInKitPlugins".into(),
                            Value::Array(vec![plugin(
                                "org.example.app.widget",
                                "PREFIX.org.example.app",
                            )]),
                        );
                        let mut page = dict(&[("Status", "BrowsingApplications")]);
                        page.insert(
                            "CurrentList".into(),
                            Value::Array(vec![Value::Dictionary(app)]),
                        );
                        send(&mut server, page).await.unwrap();
                    }
                    if complete {
                        send(&mut server, dict(&[("Status", "Complete")]))
                            .await
                            .unwrap();
                    }
                },
                read_plugin_pages(&mut client, &apps)
            );
            if complete {
                let plugins = result.unwrap();
                assert_eq!(plugins.len(), 1);
                assert_eq!(
                    plugins["org.example.app"],
                    PluginSignatures::Known {
                        shared: PluginAccess::from([("org.example.app.widget".into(), None)]),
                        independent: PluginAccess::new()
                    }
                );
            } else {
                assert!(result.is_err());
            }
        }
    }

    #[test]
    fn overwrite_can_use_richer_browse_claims_only_for_the_same_plugin_identities() {
        let app = installed_parent();
        let child = "org.example.app.widget";
        let parent = "PREFIX.org.example.app";
        let read = |id: &str, signed: &str, group: Value| {
            let mut record = plugin(id, signed);
            let ent = record
                .as_dictionary_mut()
                .unwrap()
                .get_mut("Entitlements")
                .unwrap()
                .as_dictionary_mut()
                .unwrap();
            ent.insert("get-task-allow".into(), true.into());
            ent.insert("keychain-access-groups".into(), group);
            app.read_plugins(&Value::Array(vec![record]))
        };
        let groups = Value::Array(vec!["PREFIX.shared".into()]);
        let mut partial = app.read_plugins(&Value::Array(vec![plugin(child, parent)]));
        assert!(!partial.needs_browse(false));
        assert!(partial.needs_browse(true));
        for incompatible in [
            read("org.example.app.other", parent, groups.clone()),
            read(child, "PREFIX.org.example.app.widget", groups.clone()),
            read(child, parent, "malformed".into()),
        ] {
            partial.supplement(incompatible, true);
            assert!(partial.needs_browse(true));
        }
        let complete = read(child, parent, groups);
        let mut incomplete =
            app.read_plugins(&Value::Array(vec![plugin(child, parent), false.into()]));
        incomplete.supplement(complete.clone(), true);
        assert_eq!(incomplete, PluginSignatures::Incomplete);
        let mut empty = PluginSignatures::Empty;
        empty.supplement(incomplete.clone(), true);
        assert_eq!(empty, PluginSignatures::Incomplete);
        incomplete.supplement(complete.clone(), false);
        assert_eq!(incomplete, complete);
        partial.supplement(complete.clone(), true);
        assert!(!partial.needs_browse(true));
        partial.supplement(
            read(child, parent, Value::Array(vec!["PREFIX.other".into()])),
            true,
        );
        assert_eq!(partial, complete);
    }

    #[test]
    fn staging_cleanup_paths_use_owned_nonces() {
        let nonce = "a".repeat(64);
        assert_eq!(
            staging_path(&nonce).unwrap(),
            format!("/PublicStaging/SideRescue-{nonce}.app")
        );
        assert!(staging_path("existing.app").is_err());
    }

    #[tokio::test]
    async fn framing_rejects_oversize() {
        let (client, mut server) = tokio::io::duplex(4096);
        let mut client: Socket = Box::new(client);
        server.write_u32((MAX_FRAME + 1) as u32).await.unwrap();
        assert!(receive(&mut client).await.is_err());
    }
    #[tokio::test]
    async fn framed_write_round_trips() {
        let (client, server) = tokio::io::duplex(4096);
        let mut client: Socket = Box::new(client);
        let mut server: Socket = Box::new(server);
        let request = dict(&[("Command", "Polo")]);
        send(&mut client, request.clone()).await.unwrap();
        assert_eq!(receive(&mut server).await.unwrap(), request);
    }

    #[tokio::test]
    async fn only_transport_disconnects_are_retryable_start_service_failures() {
        let name = "com.apple.mobile.installation_proxy";
        for rejected in [false, true] {
            let (client, server) = tokio::io::duplex(4096);
            let mut client: Socket = Box::new(client);
            let mut server: Socket = Box::new(server);
            let (_, result) = tokio::join!(
                async move {
                    let request = receive(&mut server).await.unwrap();
                    assert_eq!(text(&request, "Service").unwrap(), name);
                    if rejected {
                        send(&mut server, dict(&[("Error", "InvalidService")]))
                            .await
                            .unwrap();
                    }
                },
                start_service(&mut client, name),
            );
            let error = result.unwrap_err();
            assert!(error.to_string().contains(name));
            assert_eq!(service_disconnected(error.as_ref()), !rejected);
        }
    }

    #[tokio::test]
    async fn heartbeat_loss_is_a_transport_disconnect() {
        let (tx, rx) = watch::channel(Some(1));
        let heartbeat = Heartbeat {
            rx,
            task: tokio::spawn(std::future::pending()),
        };
        let error = heartbeat
            .guard(async {
                tx.send(None).unwrap();
                std::future::pending::<Result<()>>().await
            })
            .await
            .unwrap_err();
        assert!(service_disconnected(error.as_ref()));

        let error = heartbeat
            .guard::<()>(async { panic!("service started after the heartbeat was lost") })
            .await
            .unwrap_err();
        assert!(service_disconnected(error.as_ref()));
    }

    #[test]
    fn rejects_invalid_pairing() {
        assert!(validate_pairing(b"not a plist").is_err());
    }
    #[test]
    fn rejects_remote_pairing_with_clear_message() {
        let mut d = Dictionary::new();
        d.insert("identifier".into(), Value::String("test".into()));
        d.insert("public_key".into(), Value::Data(vec![0; 32]));
        d.insert("private_key".into(), Value::Data(vec![0; 32]));
        let mut bytes = Vec::new();
        Value::Dictionary(d).to_writer_xml(&mut bytes).unwrap();
        assert!(
            validate_pairing(&bytes)
                .unwrap_err()
                .to_string()
                .contains("RPPairing")
        );
    }
    #[test]
    fn status_must_be_zero() {
        assert!(status_zero(&Dictionary::new()).is_err());
    }
    #[test]
    fn device_pin_is_exact() {
        let pin = DevicePin {
            leaf: CertificateDer::from(vec![1, 2, 3]),
            algorithms: crate::crypto_provider().signature_verification_algorithms,
        };
        let name = ServerName::try_from("Device").unwrap();
        assert!(
            pin.verify_server_cert(
                &CertificateDer::from(vec![1, 2, 3]),
                &[],
                &name,
                &[],
                UnixTime::since_unix_epoch(Duration::ZERO)
            )
            .is_ok()
        );
        assert!(
            pin.verify_server_cert(
                &CertificateDer::from(vec![1, 2, 4]),
                &[],
                &name,
                &[],
                UnixTime::since_unix_epoch(Duration::ZERO)
            )
            .is_err()
        );
    }
}
