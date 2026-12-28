//! Bounded IPA extraction into a private staging directory.
use crate::{Result, managed, profiles};
use plist::{Dictionary, Value};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zip::ZipArchive;

pub const MAX_IPA: u64 = 512 * 1024 * 1024;
pub const MAX_UNPACKED: u64 = 2 * 1024 * 1024 * 1024;
const MAX_FILES: usize = 20000;
#[derive(Clone, Serialize)]
pub struct IpaInfo {
    pub bundle_id: String,
    pub name: String,
    pub version: String,
    pub extensions: usize,
}
fn info(d: &Dictionary, extensions: usize) -> Result<IpaInfo> {
    let id = d
        .get("CFBundleIdentifier")
        .and_then(Value::as_string)
        .ok_or("missing bundle identifier")?;
    if id.is_empty()
        || id.len() > 255
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
        || id.split('.').any(str::is_empty)
    {
        return Err("invalid bundle identifier".into());
    }
    let get = |k: &str| {
        d.get(k)
            .and_then(Value::as_string)
            .unwrap_or("")
            .to_string()
    };
    let name = d
        .get("CFBundleDisplayName")
        .or_else(|| d.get("CFBundleName"))
        .and_then(Value::as_string)
        .unwrap_or(id);
    Ok(IpaInfo {
        bundle_id: id.into(),
        name: name.into(),
        version: get("CFBundleShortVersionString"),
        extensions,
    })
}
fn zip(path: &Path) -> Result<ZipArchive<fs::File>> {
    if fs::metadata(path)?.len() > MAX_IPA {
        return Err(format!("IPA exceeds {} MiB", MAX_IPA / (1024 * 1024)).into());
    }
    let archive = ZipArchive::new(fs::File::open(path)?)?;
    if archive.len() > MAX_FILES {
        return Err("IPA exceeds file count limit".into());
    }
    Ok(archive)
}
fn is_main_info(path: &Path) -> bool {
    let parts = path.iter().collect::<Vec<_>>();
    parts.len() == 3
        && parts[0] == "Payload"
        && parts[1].to_string_lossy().ends_with(".app")
        && parts[2] == "Info.plist"
}
fn checked_entry(entry: &zip::read::ZipFile<'_, fs::File>) -> Result<PathBuf> {
    let p = entry.enclosed_name().ok_or("unsafe ZIP path")?;
    if p.as_os_str().is_empty()
        || p.to_string_lossy().contains('\\')
        || p.iter().any(|c| c == ".." || c == ".")
    {
        return Err("unsafe ZIP path".into());
    }
    if entry
        .unix_mode()
        .is_some_and(|m| !matches!(m & 0o170000, 0 | 0o100000 | 0o040000))
    {
        return Err("symbolic link or special ZIP entry unsupported".into());
    }
    Ok(p)
}
pub fn inspect(path: &Path) -> Result<IpaInfo> {
    let mut z = zip(path)?;
    let mut main = None;
    let mut extensions = 0;
    let mut total = 0u64;
    let mut names = BTreeSet::new();
    for i in 0..z.len() {
        let mut e = z.by_index(i)?;
        let p = checked_entry(&e)?;
        if !names.insert(p.clone()) {
            return Err("duplicate ZIP entry".into());
        }
        total = total.checked_add(e.size()).ok_or("ZIP size overflow")?;
        if total > MAX_UNPACKED {
            return Err(
                format!("IPA exceeds {} MiB unpacked", MAX_UNPACKED / (1024 * 1024)).into(),
            );
        }
        if is_main_info(&p) {
            if main.is_some() || e.size() > 1024 * 1024 {
                return Err("ambiguous or oversized main Info.plist".into());
            }
            let mut data = Vec::new();
            e.by_ref().take(1024 * 1024 + 1).read_to_end(&mut data)?;
            if data.len() > 1024 * 1024 {
                return Err("oversized Info.plist".into());
            }
            main = Some(plist::from_bytes::<Dictionary>(&data)?);
        } else if p.file_name().is_some_and(|n| n == "Info.plist")
            && p.parent()
                .and_then(Path::extension)
                .is_some_and(|e| e == "appex")
        {
            extensions += 1;
        }
    }
    info(&main.ok_or("IPA has no main app")?, extensions)
}
pub fn extract(path: &Path, root: &Path) -> Result<PathBuf> {
    inspect(path)?;
    let mut z = zip(path)?;
    let mut main = None;
    let mut total = 0u64;
    for i in 0..z.len() {
        let mut e = z.by_index(i)?;
        let relative = checked_entry(&e)?;
        if relative.iter().next().is_none_or(|n| n != "Payload") {
            continue;
        }
        if is_main_info(&relative) {
            main = relative.parent().map(|p| root.join(p));
        }
        let out = root.join(&relative);
        if e.is_dir() {
            fs::create_dir_all(&out)?;
            continue;
        }
        fs::create_dir_all(out.parent().ok_or("bad archive path")?)?;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&out)?;
        let limit = MAX_UNPACKED
            .checked_sub(total)
            .ok_or("archive size overflow")?;
        let copied = std::io::copy(&mut e.by_ref().take(limit + 1), &mut f)?;
        if copied != e.size() || copied > limit {
            return Err("ZIP extraction size mismatch".into());
        }
        total += copied;
        f.flush()?;
        if let Some(m) = e.unix_mode() {
            fs::set_permissions(&out, fs::Permissions::from_mode(0o600 | (m & 0o111)))?;
        }
    }
    main.ok_or_else(|| "missing extracted app".into())
}
pub fn bundle_info(path: &Path) -> Result<IpaInfo> {
    let d: Dictionary = plist::from_file(path.join("Info.plist"))?;
    info(&d, 0)
}
pub fn verify_signed(
    root: &Path,
    team: &str,
    udid: &str,
    expected: &str,
    certificate_fingerprint: &str,
) -> Result<Vec<profiles::Profile>> {
    fn visit(
        path: &Path,
        team: &str,
        udid: &str,
        certificate_fingerprint: &str,
        out: &mut Vec<profiles::Profile>,
    ) -> Result<()> {
        let ext = path.extension().and_then(|v| v.to_str());
        if matches!(ext, Some("app" | "appex")) {
            let id = bundle_info(path)?.bundle_id;
            let p = profiles::parse(&fs::read(path.join("embedded.mobileprovision"))?)?;
            if p.team != team
                || p.bundle_id != id
                || !p.development
                || !p.devices.contains(udid)
                || p.date <= std::time::SystemTime::now()
            {
                return Err(format!("signed bundle {id} profile mismatch").into());
            }
            if !p.certs.contains(certificate_fingerprint) {
                return Err(
                    format!("profile for {id} does not allow the signing certificate").into(),
                );
            }
            out.push(p);
        }
        for e in fs::read_dir(path)? {
            let e = e?;
            let ty = e.file_type()?;
            if ty.is_symlink() || (!ty.is_file() && !ty.is_dir()) {
                return Err("signed bundle contains unsupported filesystem entry".into());
            }
            if ty.is_dir() {
                visit(&e.path(), team, udid, certificate_fingerprint, out)?;
            }
        }
        Ok(())
    }
    if bundle_info(root)?.bundle_id != expected {
        return Err("signed bundle identifier does not equal confirmed target".into());
    }
    let mut out = Vec::new();
    visit(root, team, udid, certificate_fingerprint, &mut out)?;
    if out.is_empty() {
        return Err("signed app contains no profiles".into());
    }
    Ok(out)
}
pub fn check_overwrite(
    expected: &str,
    signed: &[profiles::Profile],
    old: &[profiles::Profile],
    installed: &[crate::device::App],
) -> Result<()> {
    let Some(app) = installed.iter().find(|a| a.id == expected) else {
        return Ok(());
    };
    let main = signed
        .iter()
        .find(|p| p.bundle_id == expected)
        .ok_or("signed app is missing its main profile")?;
    let profile_identifier = main
        .entitlements
        .get("application-identifier")
        .and_then(Value::as_string);
    if !managed::matches_main(app, main)
        || app
            .application_identifier
            .as_deref()
            .is_some_and(|id| Some(id) != profile_identifier)
    {
        return Err("已安装 App 的签名团队或应用标识不兼容，拒绝覆盖安装".into());
    }
    for p in signed {
        let prior = old
            .iter()
            .filter(|o| o.bundle_id == p.bundle_id && o.team == p.team)
            .collect::<Vec<_>>();
        if prior.is_empty()
            || prior
                .iter()
                .any(|o| o.entitlements != p.entitlements || o.prefixes != p.prefixes)
        {
            return Err(format!("existing app/extension {} permissions cannot be proven compatible; refusing overwrite",p.bundle_id).into());
        }
    }
    let root_prefix = format!("{expected}.");
    for p in old.iter().filter(|p| p.bundle_id.starts_with(&root_prefix)) {
        if !signed.iter().any(|s| s.bundle_id == p.bundle_id) {
            return Err("existing extension would be removed; refusing overwrite".into());
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        device::App,
        profiles::tests::{sample, synthetic_cms},
        storage::Scratch,
    };
    use std::time::{Duration, SystemTime};
    #[test]
    fn reject_bad_id() {
        let mut d = Dictionary::new();
        d.insert("CFBundleIdentifier".into(), Value::String("a/b".into()));
        assert!(info(&d, 0).is_err());
    }
    #[test]
    fn exact_payload() {
        assert!(is_main_info(Path::new("Payload/Cost.app/Info.plist")));
        assert!(!is_main_info(Path::new(
            "Payload/Cost.app/PlugIns/X.appex/Info.plist"
        )));
    }

    #[test]
    fn signed_profile_must_include_the_certificate_used() {
        let temp = Scratch::new(&std::env::temp_dir()).unwrap();
        let bundle = temp.0.join("Example.app");
        fs::create_dir(&bundle).unwrap();
        let id = "com.example.app";
        let mut info = Dictionary::new();
        info.insert("CFBundleIdentifier".into(), id.into());
        plist::to_file_xml(bundle.join("Info.plist"), &info).unwrap();
        let mut profile = sample();
        let expiry = SystemTime::now() + Duration::from_secs(3600);
        profile.insert("ExpirationDate".into(), Value::Date(expiry.into()));
        fs::write(
            bundle.join("embedded.mobileprovision"),
            synthetic_cms(&profile),
        )
        .unwrap();
        let cert = profiles::fingerprint(&[1, 2, 3]);
        let other = profiles::fingerprint(&[4, 5, 6]);
        assert!(verify_signed(&bundle, "TEAM", "UDID", id, &cert).is_ok());
        assert!(verify_signed(&bundle, "TEAM", "UDID", id, &other).is_err());
    }

    #[test]
    fn overwrite_rejects_a_conflicting_installed_identity() {
        let mut profile = profiles::parse(&synthetic_cms(&sample())).unwrap();
        profile.prefixes.insert("OTHER".into());
        let mut app = App {
            id: profile.bundle_id.clone(),
            name: "Example".into(),
            version: "1".into(),
            team: Some("TEAM".into()),
            development: Some(true),
            application_identifier: Some("TEAM.com.example.app".into()),
        };
        let candidates = std::slice::from_ref(&profile);
        let accepts =
            |app| check_overwrite(&profile.bundle_id, candidates, candidates, &[app]).is_ok();
        assert!(accepts(app.clone()));
        app.team = Some("OTHER".into());
        assert!(!accepts(app.clone()));
        app.team = None;
        app.application_identifier = Some("OTHER.com.example.app".into());
        assert!(!accepts(app.clone()));
        app.application_identifier = None;
        assert!(accepts(app));
    }
}
