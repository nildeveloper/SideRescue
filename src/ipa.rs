//! Bounded IPA extraction into a private staging directory.
use crate::{Result, managed, profiles, wildcard};
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};
use zip::ZipArchive;

pub const MAX_IPA: u64 = 512 * 1024 * 1024;
pub const MAX_UNPACKED: u64 = 2 * 1024 * 1024 * 1024;
const MAX_FILES: usize = 20000;
const MAX_INFO_PLIST: u64 = 1024 * 1024;
const EXTRACT_CHUNK: u64 = 4 * 1024 * 1024;

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionMode {
    #[default]
    Separate,
    Shared,
    Remove,
}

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
fn checked_entry(
    entry: &zip::read::ZipFile<'_, fs::File>,
    names: &mut BTreeSet<PathBuf>,
    unpacked: &mut u64,
) -> Result<PathBuf> {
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
    if !names.insert(p.clone()) {
        return Err("duplicate ZIP entry".into());
    }
    *unpacked = unpacked
        .checked_add(entry.size())
        .ok_or("ZIP size overflow")?;
    if *unpacked > MAX_UNPACKED {
        return Err(format!("IPA exceeds {} MiB unpacked", MAX_UNPACKED / (1024 * 1024)).into());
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
        let p = checked_entry(&e, &mut names, &mut total)?;
        if is_main_info(&p) {
            if main.is_some() || e.size() > MAX_INFO_PLIST {
                return Err("ambiguous or oversized main Info.plist".into());
            }
            let mut data = Vec::new();
            e.by_ref().take(MAX_INFO_PLIST + 1).read_to_end(&mut data)?;
            if data.len() as u64 > MAX_INFO_PLIST {
                return Err("oversized Info.plist".into());
            }
            main = Some(plist::from_bytes::<Dictionary>(&data)?);
        } else if p.starts_with("Payload")
            && p.file_name().is_some_and(|n| n == "Info.plist")
            && p.parent()
                .and_then(Path::extension)
                .is_some_and(|e| e == "appex")
        {
            extensions += 1;
        }
    }
    info(&main.ok_or("IPA has no main app")?, extensions)
}
pub fn extract(path: &Path, root: &Path, mut progress: impl FnMut(u64)) -> Result<PathBuf> {
    let mut z = zip(path)?;
    let mut main = None;
    let mut names = BTreeSet::new();
    let mut unpacked = 0;
    let mut written = 0;
    let mut last_report = 0;
    for i in 0..z.len() {
        let mut e = z.by_index(i)?;
        let relative = checked_entry(&e, &mut names, &mut unpacked)?;
        if relative.iter().next().is_none_or(|n| n != "Payload") {
            continue;
        }
        let size = e.size();
        if is_main_info(&relative) {
            if main.is_some() || size > MAX_INFO_PLIST {
                return Err("ambiguous or oversized main Info.plist".into());
            }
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
        let mut input = e.by_ref().take(size + 1);
        let mut copied = 0;
        loop {
            let bytes = std::io::copy(&mut input.by_ref().take(EXTRACT_CHUNK), &mut f)?;
            copied += bytes;
            written += bytes;
            if written - last_report >= EXTRACT_CHUNK {
                progress(written);
                last_report = written;
            }
            if bytes < EXTRACT_CHUNK {
                break;
            }
        }
        if copied != size {
            return Err("ZIP extraction size mismatch".into());
        }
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

pub fn bundle_executable(path: &Path, info: &Dictionary) -> Result<PathBuf> {
    let name = info
        .get("CFBundleExecutable")
        .and_then(Value::as_string)
        .ok_or("应用缺少可执行文件名称")?;
    let mut components = Path::new(name).components();
    if !matches!((components.next(), components.next()), (Some(Component::Normal(part)), None) if part == name)
    {
        return Err("应用的可执行文件名称不是单一文件名".into());
    }
    let executable = path.join(name);
    if !fs::symlink_metadata(&executable)?.is_file() {
        return Err("应用的可执行文件不是常规文件".into());
    }
    Ok(executable)
}

pub fn validate_signing_paths(root: &Path) -> Result<()> {
    let mut pending = vec![root.to_owned()];
    while let Some(path) = pending.pop() {
        let info_path = path.join("Info.plist");
        if !fs::symlink_metadata(&info_path)?.is_file() {
            return Err("签名组件的 Info.plist 不是常规文件".into());
        }
        let info = plist::from_file(&info_path)?;
        bundle_executable(&path, &info)?;
        // Traverse the same nested bundles as the signing library.
        for directory in ["Frameworks", "PlugIns"] {
            let directory = path.join(directory);
            match fs::symlink_metadata(&directory) {
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => return Err("签名组件目录无效".into()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            }
            for child in fs::read_dir(directory)? {
                let child = child?;
                if child.file_type()?.is_dir() && child.path().join("Info.plist").exists() {
                    pending.push(child.path());
                }
            }
        }
    }
    Ok(())
}

pub fn bundle_paths(root: &Path) -> Result<Vec<PathBuf>> {
    let mut pending = vec![root.to_owned()];
    let mut bundles = Vec::new();
    while let Some(path) = pending.pop() {
        if matches!(
            path.extension().and_then(|ext| ext.to_str()),
            Some("app" | "appex")
        ) {
            bundles.push(path.clone());
        }
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                pending.push(entry.path());
            } else if !kind.is_file() {
                return Err("IPA 含有不支持的文件类型".into());
            }
        }
    }
    Ok(bundles)
}

pub fn remove_extensions(root: &Path) -> Result<()> {
    for path in bundle_paths(root)?.into_iter().rev() {
        if path.extension().is_some_and(|ext| ext == "appex") {
            fs::remove_dir_all(path)?;
        }
    }
    Ok(())
}

pub fn verify_signed(
    root: &Path,
    team: &str,
    udid: &str,
    expected: &str,
    certificate_fingerprint: &str,
    shared: Option<&wildcard::Proof>,
) -> Result<Vec<profiles::Profile>> {
    if bundle_info(root)?.bundle_id != expected {
        return Err("signed bundle identifier does not equal confirmed target".into());
    }
    let mut out = Vec::new();
    let mut ids = BTreeSet::new();
    for path in bundle_paths(root)? {
        let id = bundle_info(&path)?.bundle_id;
        let raw = fs::read(path.join("embedded.mobileprovision"))?;
        let p = profiles::parse(&raw)?;
        let authorized = match shared {
            Some(proof) => p.bundle_id == proof.profile_id && wildcard::covers(&p.bundle_id, &id),
            None => p.bundle_id == id,
        };
        if p.team != team
            || !authorized
            || !p.development
            || !p.devices.contains(udid)
            || p.date <= std::time::SystemTime::now()
        {
            return Err(format!("signed bundle {id} profile mismatch").into());
        }
        if !p.certs.contains(certificate_fingerprint) {
            return Err(format!("profile for {id} does not allow the signing certificate").into());
        }
        if let Some(proof) = shared {
            proof.verify_bundle(&path, &id, &raw)?;
            if !ids.insert(id) {
                return Err("签名产物含有重复的 Bundle ID".into());
            }
        }
        if shared.is_none() || out.is_empty() {
            out.push(p);
        }
    }
    if let Some(proof) = shared {
        proof.check_targets(&ids)?;
    }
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
    extension_mode: ExtensionMode,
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
    if extension_mode != ExtensionMode::Remove
        && old.iter().any(|p| {
            p.bundle_id.starts_with(&root_prefix)
                && !signed.iter().any(|s| s.bundle_id == p.bundle_id)
        })
    {
        return Err("existing extension would be removed; refusing overwrite".into());
    }
    Ok(())
}
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        device::App,
        profiles::tests::{sample, synthetic_cms},
        storage::Scratch,
    };
    use std::time::{Duration, SystemTime};

    pub(crate) fn write_ipa(path: &Path, payload_bytes: u64) {
        let mut archive = zip::ZipWriter::new(fs::File::create(path).unwrap());
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        archive
            .start_file("Payload/Example.app/Info.plist", options)
            .unwrap();
        let mut info = Dictionary::new();
        info.insert("CFBundleIdentifier".into(), "com.example.app".into());
        plist::to_writer_xml(&mut archive, &info).unwrap();
        if payload_bytes > 0 {
            archive
                .start_file("Payload/Example.app/payload", options)
                .unwrap();
            std::io::copy(&mut std::io::repeat(0).take(payload_bytes), &mut archive).unwrap();
        }
        archive.finish().unwrap();
    }

    #[test]
    fn extraction_reports_progress_inside_a_large_entry() {
        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let path = scratch.0.join("fixture.ipa");
        let size = EXTRACT_CHUNK + 1;
        write_ipa(&path, size);
        let mut progress = Vec::new();
        let bundle = extract(&path, &scratch.0, |bytes| progress.push(bytes)).unwrap();
        assert_eq!(bundle_info(&bundle).unwrap().bundle_id, "com.example.app");
        assert_eq!(fs::metadata(bundle.join("payload")).unwrap().len(), size);
        assert!(progress.iter().any(|bytes| *bytes >= EXTRACT_CHUNK));
    }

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
    fn signing_checks_executable_names_in_nested_frameworks() {
        let root = Scratch::new(&std::env::temp_dir()).unwrap();
        let bundle = root.0.join("Example.app");
        let framework = bundle.join("Frameworks/Helper.framework");
        fs::create_dir_all(&framework).unwrap();
        let mut info = Dictionary::new();
        info.insert("CFBundleExecutable".into(), "Binary".into());
        for path in [&bundle, &framework] {
            plist::to_file_xml(path.join("Info.plist"), &info).unwrap();
            fs::write(path.join("Binary"), b"fixture").unwrap();
        }
        validate_signing_paths(&bundle).unwrap();
        info.insert("CFBundleExecutable".into(), "Resources/Binary".into());
        plist::to_file_xml(framework.join("Info.plist"), &info).unwrap();
        let error = validate_signing_paths(&bundle).unwrap_err().to_string();
        assert!(error.contains("单一文件名"), "{error}");
    }

    #[test]
    fn removing_extensions_keeps_the_main_bundle_and_other_resources() {
        let root = Scratch::new(&std::env::temp_dir()).unwrap();
        let bundle = root.0.join("Example.app");
        for directory in [
            "PlugIns/Widget.appex",
            "Extensions/Share.appex",
            "Frameworks/Helpers.framework",
        ] {
            fs::create_dir_all(bundle.join(directory)).unwrap();
        }
        fs::write(bundle.join("asset.dat"), b"resource").unwrap();
        remove_extensions(&bundle).unwrap();
        assert!(!bundle.join("PlugIns/Widget.appex").exists());
        assert!(!bundle.join("Extensions/Share.appex").exists());
        assert!(bundle.join("Frameworks/Helpers.framework").is_dir());
        assert_eq!(fs::read(bundle.join("asset.dat")).unwrap(), b"resource");
    }

    #[test]
    fn declared_removal_only_relaxes_the_existing_extension_preservation_check() {
        let main = profiles::parse(&synthetic_cms(&sample())).unwrap();
        let mut extension = main.clone();
        extension.bundle_id = format!("{}.widget", main.bundle_id);
        let old = [main.clone(), extension];
        let mut app = App {
            id: main.bundle_id.clone(),
            name: "Example".into(),
            version: "1".into(),
            team: Some("TEAM".into()),
            development: Some(true),
            application_identifier: None,
        };
        let signed = std::slice::from_ref(&main);
        assert!(
            check_overwrite(
                &main.bundle_id,
                signed,
                &old,
                std::slice::from_ref(&app),
                ExtensionMode::Separate
            )
            .is_err()
        );
        assert!(
            check_overwrite(
                &main.bundle_id,
                signed,
                &old,
                std::slice::from_ref(&app),
                ExtensionMode::Remove
            )
            .is_ok()
        );
        app.team = Some("OTHER".into());
        assert!(
            check_overwrite(&main.bundle_id, signed, &old, &[app], ExtensionMode::Remove).is_err()
        );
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
        assert!(verify_signed(&bundle, "TEAM", "UDID", id, &cert, None).is_ok());
        assert!(verify_signed(&bundle, "TEAM", "UDID", id, &other, None).is_err());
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
        let accepts = |app| {
            check_overwrite(
                &profile.bundle_id,
                candidates,
                candidates,
                &[app],
                ExtensionMode::Separate,
            )
            .is_ok()
        };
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
