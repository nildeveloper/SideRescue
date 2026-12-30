//! IPA signing input and packing with bounded reads from the original archive.
use crate::{
    Result,
    device::{App, PluginAccess, PluginSignatures, Session},
    macho_entitlements, managed, profiles,
    recovery::InstallModes,
    storage::Workspace,
};
use apple_codesign_quick::bundle::ResourceHashes;
use isideload::sideload::{
    application::{Application, SpecialApp},
    entitlements::{self, DataAccessGroups},
};
use plist::{Dictionary, Value};
use ring::digest::{Context, Digest, SHA256};
use serde::{Deserialize, Serialize};
use sha1::{Digest as _, Sha1};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};
use zip::{
    CompressionMethod, DateTime, ZipArchive, ZipWriter, read::ZipFileEntry,
    write::SimpleFileOptions,
};

pub const MAX_IPA: u64 = 512 * 1024 * 1024;
pub const MAX_UNPACKED: u64 = 2 * 1024 * 1024 * 1024;
const MAX_FILES: usize = 20000;
const MAX_INFO_PLIST: u64 = 1024 * 1024;
const PROGRESS_CHUNK: u64 = 4 * 1024 * 1024;
const ZIP_BUFFER: usize = 128 * 1024;

pub struct Archive {
    zip: ZipArchive<ZipReader>,
    entries: Vec<ArchiveEntry>,
    app: PathBuf,
    staged: BTreeSet<usize>,
}

struct ArchiveEntry {
    relative: PathBuf,
    index: usize,
    size: Option<u64>,
    execute: u32,
    canonical_name: bool,
}

impl ArchiveEntry {
    fn in_signing_bundle(&self) -> bool {
        self.relative.parent().is_some_and(|parent| {
            parent.as_os_str().is_empty()
                || matches!(
                    parent.extension().and_then(|ext| ext.to_str()),
                    Some("app" | "appex")
                )
                || matches!(
                    parent
                        .parent()
                        .and_then(Path::file_name)
                        .and_then(|name| name.to_str()),
                    Some("Frameworks" | "PlugIns" | "Extensions")
                )
        })
    }

    fn is_bundle_info(&self) -> bool {
        self.relative
            .file_name()
            .is_some_and(|name| name == "Info.plist")
            && self.in_signing_bundle()
    }

    fn stage_by_name(&self) -> bool {
        let name = self.relative.file_name().and_then(|name| name.to_str());
        !self.canonical_name
            || self.is_bundle_info()
            || self.relative.extension().is_some_and(|ext| ext == "dylib")
            || matches!(name, Some("embedded.mobileprovision" | "CodeResources"))
            // Keep files at reserved directory paths visible to the existing layout checks.
            || matches!(name, Some("Frameworks" | "PlugIns" | "Extensions" | "_CodeSignature"))
                && self.in_signing_bundle()
    }

    fn skip_before_signing(&self, keep: Option<&BTreeSet<PathBuf>>) -> bool {
        if self.size.is_some()
            && (self.relative == Path::new("embedded.mobileprovision")
                || self.relative == Path::new("_CodeSignature/CodeResources"))
        {
            return true;
        }
        // Test complete directory components. A resource named "*.appex" isn't a bundle.
        keep.is_some_and(|kept| {
            self.relative
                .ancestors()
                .skip(usize::from(self.size.is_some()))
                .any(|dir| dir.extension().is_some_and(|ext| ext == "appex") && !kept.contains(dir))
        })
    }
}

pub(crate) struct PackedIpa {
    pub path: PathBuf,
    pub size: u64,
    pub digest: Digest,
}

struct PackageWriter {
    file: fs::File,
    digest: Context,
    size: u64,
}

impl Write for PackageWriter {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let count = self.file.write(input)?;
        self.digest.update(&input[..count]);
        self.size += count as u64;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

struct ZipReadProgress<F> {
    progress: F,
    buffer: Vec<u8>,
    bytes: u64,
    reported: u64,
}

impl<F: FnMut(u64)> ZipReadProgress<F> {
    fn new(progress: F) -> Self {
        Self {
            progress,
            buffer: vec![0; ZIP_BUFFER],
            bytes: 0,
            reported: 0,
        }
    }

    fn read_entry(
        &mut self,
        reader: impl Read,
        size: u64,
        mut consume: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> Result<()> {
        let mut reader = reader.take(size + 1);
        let mut remaining = size;
        loop {
            let count = match reader.read(&mut self.buffer) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if count == 0 {
                break;
            }
            remaining = remaining
                .checked_sub(count as u64)
                .ok_or("ZIP entry size mismatch")?;
            consume(&self.buffer[..count])?;
            self.bytes += count as u64;
            if self.bytes - self.reported >= PROGRESS_CHUNK {
                (self.progress)(self.bytes);
                self.reported = self.bytes;
            }
        }
        if remaining != 0 {
            return Err("ZIP entry size mismatch".into());
        }
        Ok(())
    }

    fn finish(mut self) {
        if self.bytes > self.reported {
            (self.progress)(self.bytes);
        }
    }
}

struct ZipReader {
    reader: BufReader<fs::File>,
    position: u64,
}

impl Read for ZipReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let length = self.reader.read(output)?;
        self.position += length as u64;
        Ok(length)
    }
}

impl Seek for ZipReader {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        // ZIP seeks from each local header to its payload. Keep nearby seeks in the buffer.
        let relative = match from {
            SeekFrom::Start(position) => {
                i64::try_from(i128::from(position) - i128::from(self.position))
                    .ok()
                    .map(|offset| (offset, position))
            }
            SeekFrom::Current(offset) => self
                .position
                .checked_add_signed(offset)
                .map(|position| (offset, position)),
            SeekFrom::End(_) => None,
        };
        if let Some((offset, position)) = relative {
            self.reader.seek_relative(offset)?;
            self.position = position;
        } else {
            self.position = self.reader.seek(from)?;
        }
        Ok(self.position)
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionMode {
    #[default]
    Separate,
    MainProfile,
    Custom,
    Remove,
}

#[derive(Clone, Serialize)]
pub struct IpaInfo {
    pub bundle_id: String,
    pub name: String,
    pub version: String,
    pub extensions: Vec<ExtensionInfo>,
    pub supports_key_embedding: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub main_profile_blocker: Option<&'static str>,
}

const SPECIAL_PROFILE: &str = "此工具依赖专用签名配置，请使用各自注册";
const DIRECT_PLUGINS_ONLY: &str = "目前只能保留主 App 的 PlugIns 目录下的直接扩展";

#[derive(Clone, Serialize)]
pub struct ExtensionInfo {
    pub bundle_id: String,
    pub name: String,
    #[serde(skip)]
    path: PathBuf,
}

impl IpaInfo {
    // Only paths discovered in the validated ZIP may be retained. Never accept a client path.
    pub fn selection(
        &self,
        mode: ExtensionMode,
        keep: Option<&[String]>,
    ) -> Result<Option<BTreeSet<PathBuf>>> {
        if mode == ExtensionMode::MainProfile
            && let Some(reason) = self.main_profile_blocker
        {
            return Err(reason.into());
        }
        match (mode, keep) {
            (ExtensionMode::Custom, Some(ids)) if !ids.is_empty() => {
                let requested: BTreeSet<_> = ids.iter().collect();
                let paths: BTreeSet<_> = self
                    .extensions
                    .iter()
                    .filter(|ext| requested.contains(&ext.bundle_id))
                    .map(|ext| ext.path.clone())
                    .collect();
                if requested.len() != ids.len() || paths.len() != ids.len() {
                    return Err("扩展选择重复或已变化，请重新选择".into());
                }
                if paths
                    .iter()
                    .any(|p| p.parent() != Some(Path::new("PlugIns")))
                {
                    return Err(DIRECT_PLUGINS_ONLY.into());
                }
                Ok(Some(paths))
            }
            (ExtensionMode::Custom, _) => Err("请勾选要保留的扩展，或选择移除全部扩展".into()),
            (_, Some(_)) => Err("只有自定义模式可指定保留的扩展".into()),
            (ExtensionMode::Remove, None) => Ok(Some(BTreeSet::new())),
            _ => Ok(None),
        }
    }
}
pub(crate) fn bundle_identifier(d: &Dictionary) -> Result<&str> {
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
    Ok(id)
}

fn info(d: &Dictionary) -> Result<IpaInfo> {
    let id = bundle_identifier(d)?;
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
        extensions: Vec::new(),
        supports_key_embedding: false,
        main_profile_blocker: None,
    })
}
fn is_main_info(path: &Path) -> bool {
    let mut parts = path.iter();
    parts.next().is_some_and(|p| p == "Payload")
        && parts
            .next()
            .is_some_and(|p| p.as_encoded_bytes().ends_with(b".app"))
        && parts.next().is_some_and(|p| p == "Info.plist")
        && parts.next().is_none()
}
fn checked_entry(
    entry: &ZipFileEntry<'_>,
    names: &mut BTreeSet<PathBuf>,
    unpacked: &mut u64,
) -> Result<PathBuf> {
    if entry.encrypted()
        || !matches!(
            entry.compression(),
            CompressionMethod::Stored | CompressionMethod::Deflated
        )
    {
        return Err("unsupported ZIP compression or encryption".into());
    }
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
    Ok(p.components().collect())
}
pub fn inspect(path: &Path) -> Result<(Archive, IpaInfo)> {
    let file = fs::File::open(path)?;
    if file.metadata()?.len() > MAX_IPA {
        return Err(format!("IPA exceeds {} MiB", MAX_IPA / (1024 * 1024)).into());
    }
    let mut zip = ZipArchive::new(ZipReader {
        reader: BufReader::with_capacity(ZIP_BUFFER, file),
        position: 0,
    })?;
    if zip.metadata().has_duplicate_names() {
        return Err("duplicate ZIP entry".into());
    }
    if zip.len() > MAX_FILES {
        return Err("IPA exceeds file count limit".into());
    }
    let mut entries = Vec::new();
    let mut main = None;
    let mut total = 0u64;
    let mut names = BTreeSet::new();
    for i in 0..zip.len() {
        let e = zip.by_index_data(i)?;
        let p = checked_entry(&e, &mut names, &mut total)?;
        if !p.starts_with("Payload") {
            continue;
        }
        if is_main_info(&p) {
            if main.is_some() || e.is_dir() || e.size() > MAX_INFO_PLIST {
                return Err("ambiguous or oversized main Info.plist".into());
            }
            main = Some((
                i,
                p.parent().ok_or("missing main app directory")?.to_owned(),
            ));
        }
        entries.push(ArchiveEntry {
            index: i,
            size: (!e.is_dir()).then(|| e.size()),
            execute: e.unix_mode().unwrap_or_default() & 0o111,
            canonical_name: p
                .to_str()
                .is_some_and(|name| name.as_bytes() == e.name_raw()),
            relative: p,
        });
    }
    let (index, app) = main.ok_or("IPA has no main app")?;
    let mut read_info = |index| -> Result<IpaInfo> {
        let mut data = Vec::new();
        zip.by_index(index)?
            .take(MAX_INFO_PLIST + 1)
            .read_to_end(&mut data)?;
        if data.len() as u64 > MAX_INFO_PLIST {
            return Err("oversized Info.plist".into());
        }
        info(&plist::from_bytes(&data)?)
    };
    let mut info = read_info(index)?;
    entries.retain_mut(|entry| {
        if let Ok(relative) = entry.relative.strip_prefix(&app) {
            entry.relative = relative.to_owned();
            true
        } else {
            false
        }
    });
    // Only inspect framework metadata for LiveContainer. A framework alone
    // should never prompt an unrelated host to receive a signing key.
    let special = SpecialApp::from_bundle_id(&info.bundle_id);
    if special.is_some() {
        info.main_profile_blocker = Some(SPECIAL_PROFILE);
    }
    info.supports_key_embedding = match special {
        Some(SpecialApp::LiveContainer) => {
            let mut budget = 8 * MAX_INFO_PLIST;
            entries
                .iter()
                .filter_map(|entry| {
                    let path = &entry.relative;
                    if path.file_name()? != "Info.plist"
                        || path.parent()?.parent()? != Path::new("Frameworks")
                    {
                        return None;
                    }
                    budget = budget.checked_sub(entry.size?)?;
                    read_info(entry.index).ok()
                })
                .any(|f| f.bundle_id == SpecialApp::SIDESTORE_ID)
        }
        Some(tool) => tool.supports_key_embedding(),
        None => false,
    };
    let mut ids = BTreeSet::new();
    let mut metadata_bytes = 0;
    for entry in &entries {
        let Some(path) = entry.relative.parent() else {
            continue;
        };
        if entry.relative.file_name().is_none_or(|n| n != "Info.plist")
            || path.extension().is_none_or(|ext| ext != "appex")
        {
            continue;
        }
        metadata_bytes += entry.size.ok_or("无效的扩展 Info.plist")?;
        if metadata_bytes > 8 * MAX_INFO_PLIST {
            return Err("扩展 Info.plist 总大小超过 8 MiB".into());
        }
        let ext = read_info(entry.index)?;
        if !ids.insert(ext.bundle_id.clone()) {
            return Err("IPA 包含重复的扩展 Bundle ID".into());
        }
        if path.parent() != Some(Path::new("PlugIns")) {
            info.main_profile_blocker = Some(DIRECT_PLUGINS_ONLY);
        }
        info.extensions.push(ExtensionInfo {
            name: ext.name.chars().take(128).collect(),
            bundle_id: ext.bundle_id,
            path: path.to_owned(),
        });
    }
    info.extensions
        .sort_by(|a, b| a.bundle_id.cmp(&b.bundle_id));
    Ok((
        Archive {
            zip,
            entries,
            app,
            staged: BTreeSet::new(),
        },
        info,
    ))
}
impl Archive {
    pub(crate) fn bundle_path(&self, root: &Path) -> PathBuf {
        root.join(&self.app)
    }

    pub fn stage(
        &mut self,
        root: &Path,
        keep: Option<&BTreeSet<PathBuf>>,
        progress: impl FnMut(u64),
    ) -> Result<PathBuf> {
        // One selection governs staging, resource hashing and raw ZIP copying.
        self.entries
            .retain(|entry| !entry.skip_before_signing(keep));
        let bundle = self.bundle_path(root);
        let mut stream = ZipReadProgress::new(progress);
        let files: BTreeSet<_> = self
            .entries
            .iter()
            .filter(|entry| entry.size.is_some())
            .map(|entry| entry.relative.as_path())
            .collect();
        let mut directories = BTreeSet::new();
        let mut executables = BTreeSet::new();
        self.staged.clear();
        for entry in &self.entries {
            let directory = if entry.size.is_none() {
                entry.relative.as_path()
            } else {
                entry.relative.parent().ok_or("bad archive path")?
            };
            if !directories.contains(directory) {
                for parent in directory
                    .ancestors()
                    .take_while(|path| directories.insert(*path))
                {
                    if files.contains(parent) {
                        return Err("ZIP path is both a file and a directory".into());
                    }
                }
                if directories.len() > MAX_FILES {
                    return Err("too many bundle directories".into());
                }
                fs::create_dir_all(bundle.join(directory))?;
            }
            if let Some(size) = entry.size
                && entry.stage_by_name()
            {
                stage_file(&mut self.zip, entry, size, &bundle, &mut stream)?;
                self.staged.insert(entry.index);
                if entry.is_bundle_info()
                    && let Ok(info) =
                        plist::from_file::<_, Dictionary>(bundle.join(&entry.relative))
                    && let Ok(name) = executable_name(&info)
                {
                    executables.insert(directory.join(name));
                }
            }
        }
        for entry in &self.entries {
            if let Some(size) = entry.size
                && executables.contains(&entry.relative)
                && !self.staged.contains(&entry.index)
            {
                stage_file(&mut self.zip, entry, size, &bundle, &mut stream)?;
                self.staged.insert(entry.index);
            }
        }
        if directories.len().saturating_sub(1) + self.staged.len() > MAX_FILES {
            return Err("too many bundle entries".into());
        }
        stream.finish();
        Ok(bundle)
    }

    pub(crate) fn hash_resources(
        &mut self,
        bundle: &Path,
        mut progress: impl FnMut(u64, u64),
    ) -> Result<ResourceHashes> {
        let entries = self.entries.iter().filter_map(|entry| {
            let size = entry.size?;
            (!self.staged.contains(&entry.index)).then_some((entry, size))
        });
        let total = entries.clone().map(|(_, size)| size).sum();
        let mut stream = ZipReadProgress::new(|bytes| progress(bytes, total));
        let mut resources = ResourceHashes::new();
        for (entry, size) in entries {
            // Match the signer's SHA-1 backend so ARM64 can use SHA instructions.
            let mut sha1 = Sha1::new();
            let mut sha256 = Context::new(&SHA256);
            stream.read_entry(self.zip.by_index(entry.index)?, size, |chunk| {
                sha1.update(chunk);
                sha256.update(chunk);
                Ok(())
            })?;
            resources.insert(
                bundle.join(&entry.relative),
                (sha1.finalize().into(), sha256.finish().as_ref().try_into()?),
            );
        }
        stream.finish();
        Ok(resources)
    }

    pub(crate) fn pack_signed(
        &mut self,
        bundle: &Path,
        resources: &ResourceHashes,
        output: PathBuf,
    ) -> Result<PackedIpa> {
        let staged = bundle_entries(bundle)?;
        let originals: Vec<_> = self
            .entries
            .iter()
            .filter(|entry| {
                retains_original(&staged, &entry.relative)
                    && resources.contains_key(&bundle.join(&entry.relative))
            })
            .collect();
        let total_size: u64 = staged
            .values()
            .copied()
            .flatten()
            .chain(originals.iter().filter_map(|entry| entry.size))
            .sum();
        if total_size > MAX_UNPACKED || staged.len() + originals.len() > MAX_FILES {
            return Err("签名 IPA 超过解包大小或文件数量上限".into());
        }

        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&output)?;
        // Streaming ZIP headers let us checksum the bytes as they are written.
        let writer = PackageWriter {
            file,
            digest: Context::new(&SHA256),
            size: 0,
        };
        let mut zip = ZipWriter::new_stream(BufWriter::with_capacity(ZIP_BUFFER, writer));
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for (relative, size) in staged {
            let path = self.app.join(&relative);
            let target = path.to_str().ok_or("non-UTF8 signed ZIP path")?;
            let Some(size) = size else {
                zip.add_directory(target, options.unix_permissions(0o755))?;
                continue;
            };
            let input =
                BufReader::with_capacity(ZIP_BUFFER, fs::File::open(bundle.join(relative))?);
            let mode = 0o644 | (input.get_ref().metadata()?.permissions().mode() & 0o111);
            // Keep rewritten files stored to avoid a compression pass in Pocket.
            zip.start_file(target, options.unix_permissions(mode))?;
            if io::copy(&mut input.take(size + 1), &mut zip)? != size {
                return Err("签名目标在打包期间大小发生变化".into());
            }
        }
        for entry in originals {
            let original = self.zip.by_index_raw(entry.index)?;
            let modified = original.last_modified().unwrap_or_else(DateTime::default);
            zip.raw_copy_file_touch(original, modified, Some(0o644 | entry.execute))?;
        }
        let writer = zip
            .finish()?
            .into_inner()
            .into_inner()
            .map_err(|error| error.into_error())?;
        Ok(PackedIpa {
            path: output,
            size: writer.size,
            digest: writer.digest.finish(),
        })
    }
}

fn stage_file(
    zip: &mut ZipArchive<ZipReader>,
    entry: &ArchiveEntry,
    size: u64,
    bundle: &Path,
    stream: &mut ZipReadProgress<impl FnMut(u64)>,
) -> Result<()> {
    let mode = 0o600 | entry.execute;
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(bundle.join(&entry.relative))?;
    if file.metadata()?.permissions().mode() & 0o777 != mode {
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    let mut output = BufWriter::with_capacity(size.min(ZIP_BUFFER as u64) as usize, file);
    stream.read_entry(zip.by_index(entry.index)?, size, |chunk| {
        output.write_all(chunk)
    })?;
    output.flush()?;
    Ok(())
}

fn retains_original(staged: &BTreeMap<PathBuf, Option<u64>>, path: &Path) -> bool {
    !staged.contains_key(path)
        && path.parent().is_some_and(|parent| {
            parent.as_os_str().is_empty() || staged.get(parent) == Some(&None)
        })
}

fn bundle_entries(root: &Path) -> Result<BTreeMap<PathBuf, Option<u64>>> {
    let mut directories = vec![root.to_owned()];
    let mut entries = BTreeMap::new();
    let mut total = 0u64;
    while let Some(directory) = directories.pop() {
        for item in fs::read_dir(directory)? {
            let item = item?;
            let path = item.path();
            let kind = item.file_type()?;
            let relative = path.strip_prefix(root)?;
            if relative.to_str().is_none_or(|name| name.contains('\\')) {
                return Err("invalid bundle path".into());
            }
            if entries.len() >= MAX_FILES {
                return Err("too many bundle entries".into());
            }
            let size = if kind.is_file() {
                let size = item.metadata()?.len();
                total = total.checked_add(size).ok_or("size overflow")?;
                if total > MAX_UNPACKED {
                    return Err(
                        format!("bundle exceeds {} MiB", MAX_UNPACKED / (1024 * 1024)).into(),
                    );
                }
                Some(size)
            } else if kind.is_dir() {
                directories.push(path.clone());
                None
            } else {
                return Err("symbolic links or special files are not supported".into());
            };
            entries.insert(relative.to_owned(), size);
        }
    }
    Ok(entries)
}

pub fn bundle_info(path: &Path) -> Result<IpaInfo> {
    let d: Dictionary = plist::from_file(path.join("Info.plist"))?;
    info(&d)
}

fn executable_name(info: &Dictionary) -> Result<&str> {
    let name = info
        .get("CFBundleExecutable")
        .and_then(Value::as_string)
        .ok_or("应用缺少可执行文件名称")?;
    let mut components = Path::new(name).components();
    if !matches!((components.next(), components.next()), (Some(Component::Normal(part)), None) if part == name)
    {
        return Err("应用的可执行文件名称不是单一文件名".into());
    }
    Ok(name)
}

pub fn bundle_executable(path: &Path, info: &Dictionary) -> Result<PathBuf> {
    let executable = path.join(executable_name(info)?);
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

pub(crate) fn signing_application(root: &Path, mode: ExtensionMode) -> Result<Application> {
    validate_signing_paths(root)?;
    let app = Application::new(root.to_owned()).map_err(|_| "无法读取主 App 和扩展的签名信息")?;
    let extensions = app.bundle.app_extensions();
    if mode == ExtensionMode::Remove && !extensions.is_empty() {
        return Err("IPA 含有当前无法安全移除的扩展，不能按仅主 App 签名".into());
    }

    // The developer API provisions the direct extensions of the main app.
    // The signer reaches those extensions through PlugIns.
    let plugins = root.join("PlugIns");
    let signable: BTreeSet<_> = extensions
        .iter()
        .map(|ext| ext.bundle_dir.as_path())
        .filter(|path| path.parent() == Some(plugins.as_path()))
        .collect();
    let children: Vec<_> = bundle_paths(root)?
        .into_iter()
        .filter(|path| path != root)
        .collect();
    if children.len() != extensions.len()
        || children.iter().any(|path| {
            !signable.contains(path.as_path()) || path.extension().is_none_or(|ext| ext != "appex")
        })
    {
        return Err("此 IPA 含有当前签名器无法签装的扩展或嵌套 App，请移除后重试".into());
    }
    if mode == ExtensionMode::MainProfile && app.get_special_app().is_some() {
        return Err(SPECIAL_PROFILE.into());
    }
    if matches!(mode, ExtensionMode::MainProfile | ExtensionMode::Custom) && children.is_empty() {
        return Err("没有可保留的扩展，请重新选择".into());
    }
    Ok(app)
}

/// Read original claims before the signer changes IDs and Mach-O signatures.
#[derive(Default, Clone)]
pub(crate) struct ProfilePlan {
    pub main_profile: bool,
    pub requests: Option<BTreeMap<String, Dictionary>>,
    pub unsigned_extensions: Vec<String>,
}

impl ProfilePlan {
    pub fn prepare(app: &Application, expected: &str, mode: ExtensionMode) -> Result<Self> {
        let main = bundle_identifier(&app.bundle.app_info)?;
        let mut requests = BTreeMap::new();
        let mut unsigned_extensions = Vec::new();
        // Dedicated signers (notably LiveContainer/LiveProcess) manage their own shared groups.
        if app.get_special_app().is_some() {
            return Ok(Self::default());
        }
        for ext in app.bundle.app_extensions() {
            let original = bundle_identifier(&ext.app_info)?;
            let suffix = original
                .strip_prefix(main)
                .filter(|suffix| suffix.starts_with('.') && suffix.len() > 1)
                .ok_or("扩展的 Bundle ID 与主 App 不匹配")?;
            let id = format!("{expected}{suffix}");
            if id.len() > 255 || requests.contains_key(&id) {
                return Err("签名目标的 Bundle ID 重复或过长".into());
            }
            let exe = bundle_executable(&ext.bundle_dir, &ext.app_info)?;
            let claims = macho_entitlements::read_original(&exe)
                .map_err(|err| format!("无法核对扩展 {original} 的原始权限。{err}"))?
                .unwrap_or_else(|| {
                    // No original claims to carry over. for_extension will add
                    // only the selected profile's basic development identity.
                    unsigned_extensions.push(original.to_owned());
                    Dictionary::new()
                });
            requests.insert(id, claims);
        }
        Ok(Self {
            main_profile: mode == ExtensionMode::MainProfile,
            requests: Some(requests),
            unsigned_extensions,
        })
    }
}

#[cfg(test)]
pub fn remove_extensions(root: &Path) -> Result<()> {
    for path in bundle_paths(root)?.into_iter().rev() {
        if path.extension().is_some_and(|ext| ext == "appex") {
            fs::remove_dir_all(path)?;
        }
    }
    Ok(())
}

pub struct VerifiedIpa {
    pub profiles: Vec<profiles::Profile>,
    pub(crate) extensions: BTreeMap<String, DataAccessGroups>,
    main_access_groups: DataAccessGroups,
}

pub fn verify_signed(
    root: &Path,
    team: &str,
    udid: &str,
    expected: &str,
    certificate_fingerprint: &str,
    plan: ProfilePlan,
) -> Result<VerifiedIpa> {
    let mut profiles = Vec::new();
    let mut extensions = BTreeMap::new();
    let mut main_access_groups = None;
    let mut main_profile = None;
    for path in bundle_paths(root)? {
        let details: Dictionary = plist::from_file(path.join("Info.plist"))?;
        let id = bundle_identifier(&details)?.to_owned();
        if path == root && id != expected {
            return Err("signed bundle identifier does not equal confirmed target".into());
        }
        let child = path != root;
        if child
            && (id == expected
                || extensions.contains_key(&id)
                || path.parent() != Some(root.join("PlugIns").as_path())
                || path.extension().is_none_or(|ext| ext != "appex"))
        {
            return Err("签名产物含有重复或不支持的签名目标".into());
        }
        let raw = fs::read(path.join("embedded.mobileprovision"))?;
        let claims = macho_entitlements::read(&bundle_executable(&path, &details)?)
            .map_err(|error| format!("无法读取签名目标 {id} 的实际权限。{error}"))?;
        let reuse = child && plan.main_profile;
        if reuse && main_profile.as_ref() != Some(&raw) {
            return Err(format!("扩展 {id} 没有使用与主 App 相同的描述文件").into());
        }
        let p = profiles::parse(&raw)?;
        if p.team != team
            || p.entitlements
                .get("com.apple.developer.team-identifier")
                .is_some_and(|v| v.as_string() != Some(team))
            || p.bundle_id != if reuse { expected } else { &id }
            || !p.development
            || !p.devices.contains(udid)
            || p.date <= std::time::SystemTime::now()
        {
            return Err(format!("signed bundle {id} profile mismatch").into());
        }
        if !p.certs.contains(certificate_fingerprint) {
            return Err(format!("profile for {id} does not allow the signing certificate").into());
        }
        let groups = DataAccessGroups::read(&claims)
            .map_err(|error| format!("签名目标 {id} 的组权限格式无效。{error}"))?;
        for key in [
            "application-identifier",
            "com.apple.developer.team-identifier",
        ] {
            if claims.get(key) != p.entitlements.get(key) {
                return Err(format!("签名目标 {id} 的 {key} 与描述文件不一致").into());
            }
        }
        groups
            .verify_profile(&p.entitlements)
            .map_err(|error| format!("签名目标 {id} 的组权限校验失败。{error}"))?;
        if child {
            if let Some(requests) = &plan.requests {
                let original = requests.get(&id).ok_or("出现未选择的扩展")?;
                if claims != entitlements::for_extension(&p.entitlements, original)? {
                    return Err(format!("扩展 {id} 的实际签名权限与预期不一致").into());
                }
            }
            extensions.insert(id, groups);
        } else {
            if plan.main_profile {
                if claims
                    .get("com.apple.developer.team-identifier")
                    .and_then(Value::as_string)
                    != Some(team)
                    || claims != entitlements::for_signing(&p.entitlements, None)?
                {
                    return Err("主 App 的签名权限与主描述文件不一致".into());
                }
                main_profile = Some(raw);
            }
            main_access_groups = Some(groups);
        }
        if !reuse {
            profiles.push(p);
        }
    }
    if plan
        .requests
        .as_ref()
        .is_some_and(|r| r.keys().ne(extensions.keys()))
        || (plan.main_profile && extensions.is_empty())
    {
        return Err("签名后的扩展列表与签名前不一致".into());
    }
    Ok(VerifiedIpa {
        profiles,
        extensions,
        main_access_groups: main_access_groups.ok_or("签名产物缺少主 App 的权限")?,
    })
}

pub(crate) fn installed_access(app: &App) -> Result<(&str, &DataAccessGroups)> {
    let identifier = app
        .application_identifier
        .as_deref()
        .ok_or("设备清单缺少已安装 App 的签名标识，拒绝覆盖安装")?;
    let groups = app
        .access_groups
        .as_ref()
        .ok_or("设备清单缺少已安装 App 的实际签名组权限，拒绝覆盖安装")?;
    Ok((identifier, groups))
}

struct OverwriteAccess<'a> {
    identifier: &'a str,
    main: &'a DataAccessGroups,
    extensions: Option<&'a PluginAccess>,
}

fn overwrite_readback<'a, 'id>(
    app: &'a App,
    team: &str,
    old: &[profiles::Profile],
    targets: impl ExactSizeIterator<Item = &'id String>,
    extension_mode: ExtensionMode,
) -> Result<OverwriteAccess<'a>> {
    let (identifier, main) = installed_access(app)?;
    if !old
        .iter()
        .any(|p| p.team == team && p.development && managed::matches_main(app, p))
    {
        return Err("无法核对已安装 App 的团队、签名标识和旧描述文件，拒绝覆盖安装".into());
    }
    let extensions = match &app.plugins {
        _ if extension_mode == ExtensionMode::Remove && targets.len() == 0 => None,
        PluginSignatures::Known {
            shared,
            independent,
        } => {
            if app.team.as_deref() != Some(team) || app.development != Some(true) {
                return Err("无法核对已安装 App 的开发签名团队，已停止覆盖".into());
            }
            let groups = match extension_mode {
                ExtensionMode::MainProfile if independent.is_empty() => shared,
                ExtensionMode::Separate | ExtensionMode::Custom if shared.is_empty() => independent,
                _ => {
                    return Err(
                        "新旧扩展的签名模式不同，请保持原来的主描述文件或各自注册方式".into(),
                    );
                }
            };
            if groups.is_empty() || groups.keys().ne(targets) {
                return Err("新旧扩展的 Bundle ID 列表不同，无法安全覆盖。请核对保留的扩展".into());
            }
            if let Some((id, _)) = groups.iter().find(|(_, access)| access.is_none()) {
                return Err(format!("设备未返回扩展 {id} 的完整签名组权限，已停止覆盖").into());
            }
            Some(groups)
        }
        PluginSignatures::Incomplete => {
            return Err("设备返回的扩展签名信息不完整，已停止覆盖".into());
        }
        _ => {
            if targets.len() != 0 || extension_mode == ExtensionMode::MainProfile {
                return Err("设备清单无法核对已安装扩展的实际签名组权限，已停止覆盖".into());
            }
            let root_prefix = format!("{}.", app.id);
            if old.iter().any(|p| p.bundle_id.starts_with(&root_prefix)) {
                return Err("旧描述文件显示可能存在扩展，无法确认是否会移除，已停止覆盖".into());
            }
            None
        }
    };
    Ok(OverwriteAccess {
        identifier,
        main,
        extensions,
    })
}

pub(crate) struct InstalledApp {
    pub app: App,
    profiles: Vec<profiles::Profile>,
}

impl InstalledApp {
    pub(crate) async fn read(
        device: &mut Session,
        ws: &Workspace,
        team: &str,
        id: &str,
        mode: ExtensionMode,
    ) -> Result<Option<Self>> {
        // Keep the common fresh-install path on the lightweight ID-only lookup.
        if mode == ExtensionMode::MainProfile && !device.is_installed(id).await? {
            return Ok(None);
        }
        let Some(app) = device.installed_target(id).await? else {
            if mode == ExtensionMode::MainProfile {
                return Err("目标 App 的安装状态已变化，请重新读取设备清单".into());
            }
            return Ok(None);
        };
        if mode != ExtensionMode::Remove && !matches!(app.plugins, PluginSignatures::Known { .. }) {
            let modes = InstallModes::read(ws, &device.info.udid)?;
            Self::protect_extensions(&app, &modes, team)?;
        }
        let raw_profiles = device.raw_profiles().await?;
        let (mut profiles, failed) = profiles::parse_all(&raw_profiles);
        if failed != 0 {
            return Err("设备上有无法解析的旧描述文件，无法安全覆盖安装".into());
        }
        profiles.retain(|p| p.devices.contains(&device.info.udid));
        Ok(Some(Self { app, profiles }))
    }

    fn protect_extensions(app: &App, modes: &InstallModes, team: &str) -> Result<()> {
        // A receipt can warn of hidden extensions but cannot prove their permissions.
        if matches!(app.plugins, PluginSignatures::Incomplete)
            || modes.get(app, team).is_some_and(|m| m.has_extensions())
        {
            return Err("已安装的 App 含有扩展，无法核对扩展的实际组权限，已停止覆盖安装".into());
        }
        Ok(())
    }

    pub(crate) fn preflight(
        &self,
        root: &Path,
        team: &str,
        mode: ExtensionMode,
        plan: &ProfilePlan,
    ) -> Result<()> {
        let empty = BTreeMap::new();
        // Dedicated signers have no ordinary extension plan.
        if plan.requests.is_none() && mode != ExtensionMode::Remove && bundle_paths(root)?.len() > 1
        {
            return Err("专用签名配置无法核对已安装扩展的实际权限，已停止覆盖".into());
        }
        let targets = plan.requests.as_ref().unwrap_or(&empty).keys();
        overwrite_readback(&self.app, team, &self.profiles, targets, mode)?;
        Ok(())
    }
}

impl VerifiedIpa {
    pub(crate) fn check_overwrite(
        &self,
        installed: &InstalledApp,
        mode: ExtensionMode,
    ) -> Result<()> {
        self.check_compatibility(&installed.app, &installed.profiles, mode)
    }

    fn check_compatibility(
        &self,
        app: &App,
        old: &[profiles::Profile],
        extension_mode: ExtensionMode,
    ) -> Result<()> {
        let main = self
            .profiles
            .iter()
            .find(|p| p.bundle_id == app.id)
            .ok_or("签名产物缺少目标 App 的主描述文件")?;
        let access =
            overwrite_readback(app, &main.team, old, self.extensions.keys(), extension_mode)?;
        let profile_identifier = main
            .entitlements
            .get("application-identifier")
            .and_then(Value::as_string);
        if !managed::matches_main(app, main) || Some(access.identifier) != profile_identifier {
            return Err("已安装 App 的签名团队或应用标识不兼容，拒绝覆盖安装".into());
        }
        if !access
            .main
            .same_effective_groups(&self.main_access_groups, access.identifier)
        {
            return Err(
                "已安装 App 的钥匙串组或 App Group 与新签名不同，拒绝覆盖安装以保护原数据".into(),
            );
        }
        if let Some(installed) = access.extensions {
            let (prefix, _) = access
                .identifier
                .split_once('.')
                .ok_or("主 App 签名标识无效")?;
            for (id, groups) in &self.extensions {
                // verify_signed verified the Mach-O application-identifier against
                // this exact profile. A shared extension uses the parent's ID.
                let identifier = if extension_mode == ExtensionMode::MainProfile {
                    if self.profiles.len() != 1 {
                        return Err("签名产物没有共用主描述文件".into());
                    }
                    access.identifier
                } else {
                    let identifier = self
                        .profiles
                        .iter()
                        .find(|p| p.bundle_id == *id && p.team == main.team)
                        .and_then(|p| p.entitlements.get("application-identifier"))
                        .and_then(Value::as_string)
                        .filter(|value| value.split_once('.') == Some((prefix, id.as_str())))
                        .ok_or_else(|| format!("扩展 {id} 的签名身份不同，已停止覆盖"))?;
                    if !old.iter().any(|p| {
                        p.development
                            && p.team == main.team
                            && p.bundle_id == *id
                            && p.entitlements
                                .get("application-identifier")
                                .and_then(Value::as_string)
                                == Some(identifier)
                    }) {
                        return Err(
                            format!("未找到扩展 {id} 对应的旧开发描述文件，已停止覆盖").into()
                        );
                    }
                    identifier
                };
                if !installed
                    .get(id)
                    .and_then(Option::as_ref)
                    .is_some_and(|g| g.same_effective_groups(groups, identifier))
                {
                    return Err(format!(
                        "扩展 {id} 的钥匙串组或 App Group 已变化，已停止覆盖以保护原数据"
                    )
                    .into());
                }
            }
        }
        if old
            .iter()
            .filter(|p| p.bundle_id == app.id && p.team == main.team)
            .any(|p| p.entitlements != main.entitlements || p.prefixes != main.prefixes)
        {
            return Err("新旧主描述文件的权限或签名前缀不一致，已停止覆盖".into());
        }
        Ok(())
    }
}
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        profiles::tests::{sample, synthetic_cms},
        storage::Scratch,
    };
    use std::time::{Duration, SystemTime};

    pub(crate) fn write_extension_fixture(path: &Path) {
        for (folder, id) in [
            (path.to_owned(), "com.example.app"),
            (path.join("PlugIns/Widget.appex"), "com.example.app.widget"),
        ] {
            fs::create_dir_all(&folder).unwrap();
            let info = Dictionary::from_iter([
                ("CFBundleIdentifier", id),
                ("CFBundleExecutable", "Binary"),
            ]);
            plist::to_file_xml(folder.join("Info.plist"), &info).unwrap();
            let mut claims = group_claims(&["SOURCE.com.example.shared"], &[]);
            claims.insert(
                "application-identifier".into(),
                format!("SOURCE.{id}").into(),
            );
            macho_entitlements::write_signed_fixture(&folder.join("Binary"), id, "SOURCE", &claims);
        }
    }

    pub(crate) fn empty_groups() -> DataAccessGroups {
        DataAccessGroups::read(&Dictionary::new()).unwrap()
    }

    pub(crate) fn verified_fixture() -> VerifiedIpa {
        VerifiedIpa {
            profiles: Vec::new(),
            extensions: BTreeMap::new(),
            main_access_groups: empty_groups(),
        }
    }

    fn group_claims(keychain: &[&str], app_groups: &[&str]) -> Dictionary {
        [
            ("keychain-access-groups", keychain),
            ("com.apple.security.application-groups", app_groups),
        ]
        .into_iter()
        .map(|(key, groups)| {
            (
                key.to_owned(),
                Value::Array(groups.iter().map(|group| (*group).into()).collect()),
            )
        })
        .collect()
    }

    fn installed_app(profile: &profiles::Profile, claims: &Dictionary) -> App {
        App {
            id: profile.bundle_id.clone(),
            name: "Example".into(),
            version: "1".into(),
            team: Some(profile.team.clone()),
            development: Some(true),
            application_identifier: profile.entitlements["application-identifier"]
                .as_string()
                .map(str::to_owned),
            access_groups: Some(DataAccessGroups::read(claims).unwrap()),
            plugins: Default::default(),
        }
    }

    fn plugin_claims(app: &App, child: &str, claims: &Dictionary) -> PluginSignatures {
        let entry = Dictionary::from_iter([
            ("CFBundleIdentifier", Value::String(child.into())),
            ("Entitlements", Value::Dictionary(claims.clone())),
        ]);
        app.read_plugins(&Value::Array(vec![Value::Dictionary(entry)]))
    }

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
    fn key_embedding_requires_a_supported_tool_or_embedded_sidestore() {
        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let path = scratch.0.join("tool.ipa");
        let side = "com.SideStore.SideStore";
        let lc = "com.kdt.livecontainer";
        for (main, framework, expected) in [
            ("com.example.app", None, false),
            ("com.example.app", Some(("SideStore", side)), false),
            ("com.rileytestut.AltStore", None, true),
            ("app.stik.store", None, true),
            (side, None, true),
            (lc, None, false),
            (lc, Some(("SideStore", "com.example.framework")), false),
            (lc, Some(("Embedded", side)), true),
        ] {
            let mut zip = ZipWriter::new(fs::File::create(&path).unwrap());
            let options = SimpleFileOptions::default();
            let mut add = |dir: &str, id: &str| {
                zip.start_file(format!("Payload/Tool.app/{dir}Info.plist"), options)
                    .unwrap();
                let info = Dictionary::from_iter([("CFBundleIdentifier", id)]);
                plist::to_writer_xml(&mut zip, &info).unwrap();
            };
            add("", main);
            if let Some((name, id)) = framework {
                add(&format!("Frameworks/{name}.framework/"), id);
            }
            zip.finish().unwrap();
            let (_, info) = inspect(&path).unwrap();
            assert_eq!(
                info.supports_key_embedding, expected,
                "{main} {framework:?}"
            );
            assert_eq!(
                info.selection(ExtensionMode::MainProfile, None).is_err(),
                main != "com.example.app"
            );
            assert!(info.selection(ExtensionMode::Separate, None).is_ok());
        }
    }

    #[test]
    fn resource_hashing_reports_progress_without_staging_a_large_entry() {
        use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};

        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let path = scratch.0.join("fixture.ipa");
        let size = PROGRESS_CHUNK + ZIP_BUFFER as u64 + 1;
        write_ipa(&path, size);
        let mut progress = Vec::new();
        let (mut archive, info) = inspect(&path).unwrap();
        assert_eq!(info.bundle_id, "com.example.app");
        let bundle = archive.stage(&scratch.0, None, |_| {}).unwrap();
        assert_eq!(bundle_info(&bundle).unwrap().bundle_id, "com.example.app");
        let resources = archive
            .hash_resources(&bundle, |bytes, total| {
                assert_eq!(total, size);
                progress.push(bytes);
            })
            .unwrap();
        let data = vec![0; size as usize];
        let (sha1, sha256) = &resources[&bundle.join("payload")];
        assert_eq!(
            sha1.as_slice(),
            digest(&SHA1_FOR_LEGACY_USE_ONLY, &data).as_ref()
        );
        assert_eq!(sha256.as_slice(), digest(&SHA256, &data).as_ref());
        assert!(!bundle.join("payload").exists());
        assert!(
            progress
                .iter()
                .any(|bytes| (PROGRESS_CHUNK..size).contains(bytes))
        );
        assert_eq!(progress.last(), Some(&size));
    }

    #[test]
    fn staging_skips_removed_extensions_and_replaced_main_signature_files() {
        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let source_path = scratch.0.join("original.ipa");
        let mut source = ZipWriter::new(fs::File::create(&source_path).unwrap());
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        let info = Dictionary::from_iter([
            ("CFBundleIdentifier", "com.example.app"),
            ("CFBundleExecutable", "Executable"),
        ]);
        let mut info_bytes = Vec::new();
        plist::to_writer_binary(&mut info_bytes, &info).unwrap();
        for (name, bytes) in [
            ("Info.plist", info_bytes.as_slice()),
            ("Executable", b"main binary".as_slice()),
            ("embedded.mobileprovision", b"old profile".as_slice()),
            ("_CodeSignature/CodeResources", b"old seal".as_slice()),
            (
                "PlugIns/Widget.appex/Widget.dylib",
                b"old extension binary".as_slice(),
            ),
            (
                "PlugIns/Widget.appex/asset",
                b"old extension asset".as_slice(),
            ),
            ("asset", b"resource".as_slice()),
        ] {
            source
                .start_file(format!("Payload/Example.app/{name}"), options)
                .unwrap();
            source.write_all(bytes).unwrap();
        }
        source.finish().unwrap();

        let (mut archive, _) = inspect(&source_path).unwrap();
        let mut prepared_bytes = 0;
        let bundle = archive
            .stage(&scratch.0, Some(&BTreeSet::new()), |bytes| {
                prepared_bytes = bytes
            })
            .unwrap();
        assert_eq!(
            prepared_bytes,
            (info_bytes.len() + b"main binary".len()) as u64
        );
        assert!(!bundle.join("embedded.mobileprovision").exists());
        assert!(!bundle.join("_CodeSignature/CodeResources").exists());
        assert!(!bundle.join("PlugIns/Widget.appex").exists());
        let hashes = archive.hash_resources(&bundle, |_, _| {}).unwrap();
        assert_eq!(hashes.keys().collect::<Vec<_>>(), [&bundle.join("asset")]);
    }

    #[test]
    fn custom_selection_excludes_the_entire_extension_from_staging_hashing_and_packing() {
        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let fixture = scratch.0.join("Fixture.app");
        write_extension_fixture(&fixture);
        let source_path = scratch.0.join("original.ipa");
        let mut source = ZipWriter::new(fs::File::create(&source_path).unwrap());
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for path in [
            "Info.plist",
            "Binary",
            "PlugIns/Widget.appex/Info.plist",
            "PlugIns/Widget.appex/Binary",
        ] {
            source
                .start_file(format!("Payload/Example.app/{path}"), options)
                .unwrap();
            source
                .write_all(&fs::read(fixture.join(path)).unwrap())
                .unwrap();
        }
        source
            .start_file(
                "Payload/Example.app/PlugIns/Share.appex/Info.plist",
                options,
            )
            .unwrap();
        plist::to_writer_binary(
            &mut source,
            &Dictionary::from_iter([
                ("CFBundleIdentifier", "com.example.app.share"),
                ("CFBundleDisplayName", "Share"),
                ("CFBundleExecutable", "Bad"),
            ]),
        )
        .unwrap();
        for path in [
            "Share.appex/Bad",
            "Share.appex/Bad.dylib",
            "Share.appex/res",
            "Widget.appex/res",
        ] {
            source
                .start_file(format!("Payload/Example.app/PlugIns/{path}"), options)
                .unwrap();
            source.write_all(b"example").unwrap();
        }
        source.finish().unwrap();
        let (mut archive, info) = inspect(&source_path).unwrap();
        assert_eq!(info.extensions.len(), 2);
        assert_eq!(info.extensions[0].name, "Share");
        let widget = "com.example.app.widget".to_owned();
        for bad in [
            vec![],
            vec!["../Widget.appex".into()],
            vec![widget.clone(), widget.clone()],
        ] {
            assert!(info.selection(ExtensionMode::Custom, Some(&bad)).is_err());
        }
        let keep = Some(std::slice::from_ref(&widget));
        assert!(info.selection(ExtensionMode::Separate, keep).is_err());
        let paths = info.selection(ExtensionMode::Custom, keep).unwrap();
        let bundle = archive.stage(&scratch.0, paths.as_ref(), |_| {}).unwrap();
        assert!(!bundle.join("PlugIns/Share.appex").exists());
        let app = signing_application(&bundle, ExtensionMode::Custom).unwrap();
        let plan =
            ProfilePlan::prepare(&app, "com.example.app.TEAM", ExtensionMode::Custom).unwrap();
        assert!(!plan.main_profile);
        assert_eq!(
            plan.requests.unwrap().into_keys().collect::<Vec<_>>(),
            ["com.example.app.TEAM.widget"]
        );
        let hashes = archive.hash_resources(&bundle, |_, _| {}).unwrap();
        assert_eq!(
            hashes.keys().collect::<Vec<_>>(),
            [&bundle.join("PlugIns/Widget.appex/res")]
        );
        let package = archive
            .pack_signed(&bundle, &hashes, scratch.0.join("result.ipa"))
            .unwrap();
        let mut packed = ZipArchive::new(fs::File::open(package.path).unwrap()).unwrap();
        assert!(
            !packed
                .file_names()
                .any(|name| name.unwrap().contains("Share.appex"))
        );
        assert!(
            packed
                .by_name("Payload/Example.app/PlugIns/Widget.appex/res")
                .is_ok()
        );
    }

    #[test]
    fn packing_reuses_only_unchanged_deflated_resources() {
        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let source_path = scratch.0.join("original.ipa");
        let mut source = ZipWriter::new(fs::File::create(&source_path).unwrap());
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        let mut info = Dictionary::new();
        info.insert("CFBundleIdentifier".into(), "com.example.app".into());
        source
            .start_file("Payload/Example.app/Info.plist", options)
            .unwrap();
        plist::to_writer_xml(&mut source, &info).unwrap();
        let untouched = "Payload/Example.app/resource.txt";
        let adjusted = "Payload/Example.app/adjusted.txt";
        let removed = "Payload/Example.app/PlugIns/Removed.appex/removed.txt";
        for name in [untouched, adjusted, removed] {
            source.start_file(name, options).unwrap();
            source.write_all(b"original resource").unwrap();
        }
        source.finish().unwrap();

        let (mut archive, _) = inspect(&source_path).unwrap();
        let bundle = archive.stage(&scratch.0, None, |_| {}).unwrap();
        let resources = archive.hash_resources(&bundle, |_, _| {}).unwrap();
        assert_eq!(resources.len(), 3);
        fs::write(bundle.join("adjusted.txt"), b"modified resource").unwrap();
        remove_extensions(&bundle).unwrap();
        let package = archive
            .pack_signed(&bundle, &resources, scratch.0.join("signed.ipa"))
            .unwrap();
        let output = fs::read(&package.path).unwrap();
        assert_eq!(package.size, output.len() as u64);
        assert_eq!(
            package.digest.as_ref(),
            ring::digest::digest(&SHA256, &output).as_ref()
        );

        let file_data = |bytes: &[u8]| {
            let mut zip = ZipArchive::new(io::Cursor::new(bytes)).unwrap();
            let entry = zip.by_name(untouched).unwrap();
            let start = entry.data_start().unwrap() as usize;
            bytes[start..start + entry.compressed_size() as usize].to_vec()
        };
        assert_eq!(
            file_data(&fs::read(source_path).unwrap()),
            file_data(&output)
        );
        let mut packed = ZipArchive::new(io::Cursor::new(output)).unwrap();
        assert!(packed.by_name(removed).is_err());
        let mut changed = packed.by_name(adjusted).unwrap();
        assert_eq!(changed.compression(), CompressionMethod::Stored);
        let mut content = String::new();
        changed.read_to_string(&mut content).unwrap();
        assert_eq!(content, "modified resource");
    }

    #[test]
    fn archive_resources_match_directory_signatures_for_nested_bundles() {
        use apple_codesign_quick::{BundleSigningSettings, sign_bundle};

        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let directory = scratch.0.join("reference.app");
        let extension = "PlugIns/Widget.appex";
        let framework = "Frameworks/Helper.framework";
        let main_id = "com.example.app";
        let extension_id = "com.example.app.Widget";
        let mut settings = BundleSigningSettings::new("TEAM", Dictionary::new(), None);
        for (relative, id) in [
            ("", main_id),
            (extension, extension_id),
            (framework, "com.example.helper"),
        ] {
            let bundle = directory.join(relative);
            fs::create_dir_all(bundle.join("en.lproj")).unwrap();
            fs::create_dir_all(bundle.join("_CodeSignature")).unwrap();
            let info = Dictionary::from_iter([
                ("CFBundleIdentifier", id),
                ("CFBundleExecutable", "Executable"),
            ]);
            plist::to_file_xml(bundle.join("Info.plist"), &info).unwrap();
            macho_entitlements::write_signed_fixture(
                &bundle.join("Executable"),
                id,
                "TEAM",
                &Dictionary::new(),
            );
            fs::write(bundle.join("en.lproj/fixture.strings"), id).unwrap();
            fs::write(
                bundle.join("_CodeSignature/CodeResources"),
                b"old resource seal",
            )
            .unwrap();
        }
        settings.entitlements_by_bundle_id.insert(
            extension_id.into(),
            group_claims(&["TEAM.com.example.app.Widget"], &[]),
        );
        let library = "Frameworks/Helper.dylib";
        macho_entitlements::write_signed_fixture(
            &directory.join(library),
            library,
            "TEAM",
            &Dictionary::new(),
        );
        let replaced = "fixture.bin";
        fs::write(directory.join(replaced), b"original payload").unwrap();
        let replaced_by_dir = "replaced-by-directory";
        fs::write(directory.join(replaced_by_dir), b"another original payload").unwrap();

        let source_path = scratch.0.join("source.ipa");
        let mut source = ZipWriter::new(fs::File::create(&source_path).unwrap());
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        let app = "Payload/Example.app";
        for (relative, size) in bundle_entries(&directory).unwrap() {
            if size.is_some() {
                source
                    .start_file(format!("{app}/{}", relative.display()), options)
                    .unwrap();
                io::copy(
                    &mut fs::File::open(directory.join(relative)).unwrap(),
                    &mut source,
                )
                .unwrap();
            }
        }
        source.finish().unwrap();

        let (mut archive, _) = inspect(&source_path).unwrap();
        let bundle = archive.stage(&scratch.0, None, |_| {}).unwrap();
        let hashes = archive.hash_resources(&bundle, |_, _| {}).unwrap();
        assert_eq!(hashes.len(), 5);
        assert!(hashes.keys().all(|path| !path.exists()));
        fs::remove_file(directory.join(replaced_by_dir)).unwrap();
        for bundle in [&directory, &bundle] {
            fs::write(bundle.join(replaced), b"rewritten payload").unwrap();
            fs::create_dir(bundle.join(replaced_by_dir)).unwrap();
        }
        sign_bundle(&directory, &settings).unwrap();
        settings.resource_hashes = Some(&hashes);
        sign_bundle(&bundle, &settings).unwrap();

        let package = archive
            .pack_signed(&bundle, &hashes, scratch.0.join("signed.ipa"))
            .unwrap();
        let mut output = ZipArchive::new(fs::File::open(package.path).unwrap()).unwrap();
        let expected = bundle_entries(&directory).unwrap();
        assert_eq!(output.len(), expected.len());
        for (relative, size) in expected {
            if size.is_some() {
                let mut contents = Vec::new();
                output
                    .by_name(&format!("{app}/{}", relative.display()))
                    .unwrap()
                    .read_to_end(&mut contents)
                    .unwrap();
                assert_eq!(
                    contents,
                    fs::read(directory.join(&relative)).unwrap(),
                    "{}",
                    relative.display()
                );
            }
        }
    }

    #[test]
    fn a_corrupt_archive_resource_is_rejected_before_reusing_compressed_bytes() {
        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let path = scratch.0.join("corrupt.ipa");
        write_ipa(&path, 32);
        let start = ZipArchive::new(fs::File::open(&path).unwrap())
            .unwrap()
            .by_name("Payload/Example.app/payload")
            .unwrap()
            .data_start()
            .unwrap();
        let mut file = OpenOptions::new().write(true).open(&path).unwrap();
        file.seek(SeekFrom::Start(start)).unwrap();
        file.write_all(&[1]).unwrap();
        drop(file);
        let (mut archive, _) = inspect(&path).unwrap();
        let bundle = archive.stage(&scratch.0, None, |_| {}).unwrap();
        assert!(archive.hash_resources(&bundle, |_, _| {}).is_err());
    }

    #[test]
    fn staging_keeps_invalid_signing_containers_visible_to_validation() {
        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let path = scratch.0.join("invalid-layout.ipa");
        let mut source = ZipWriter::new(fs::File::create(&path).unwrap());
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let info = Dictionary::from_iter([
            ("CFBundleIdentifier", "com.example.app"),
            ("CFBundleExecutable", "Executable"),
        ]);
        source
            .start_file("Payload/Example.app/Info.plist", options)
            .unwrap();
        plist::to_writer_binary(&mut source, &info).unwrap();
        for name in ["Executable", "Frameworks"] {
            source
                .start_file(format!("Payload/Example.app/{name}"), options)
                .unwrap();
            source.write_all(b"fixture").unwrap();
        }
        source.finish().unwrap();
        let (mut archive, _) = inspect(&path).unwrap();
        let bundle = archive.stage(&scratch.0, None, |_| {}).unwrap();
        assert!(bundle.join("Frameworks").is_file());
        assert!(validate_signing_paths(&bundle).is_err());
    }

    #[test]
    fn pack_inventory_accepts_bundles_within_the_extraction_limit() {
        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let size = 600 * 1024 * 1024;
        fs::File::create(scratch.0.join("large-resource"))
            .unwrap()
            .set_len(size)
            .unwrap();
        let entries = bundle_entries(&scratch.0).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[Path::new("large-resource")], Some(size));
    }

    #[test]
    fn reject_bad_id() {
        let mut d = Dictionary::new();
        d.insert("CFBundleIdentifier".into(), Value::String("a/b".into()));
        assert!(info(&d).is_err());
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
    fn signing_rejects_unprovisioned_extensions_during_preparation() {
        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let root = scratch.0.join("Example.app");
        let extension = root.join("Extensions/Widget.appex");
        for (path, id) in [(&root, "example.app"), (&extension, "example.app.Widget")] {
            fs::create_dir_all(path).unwrap();
            let info = Dictionary::from_iter([
                ("CFBundleIdentifier", id),
                ("CFBundleExecutable", "Executable"),
            ]);
            plist::to_file_binary(path.join("Info.plist"), &info).unwrap();
            fs::write(path.join("Executable"), b"fixture").unwrap();
        }
        let reason = signing_application(&root, ExtensionMode::Separate)
            .err()
            .expect("unsupported extension should fail during preparation")
            .to_string();
        assert!(reason.contains("无法签装"), "{reason}");
        fs::rename(root.join("Extensions"), root.join("PlugIns")).unwrap();
        assert!(signing_application(&root, ExtensionMode::Separate).is_ok());
        let mut app = signing_application(&root, ExtensionMode::MainProfile).unwrap();
        app.bundle.app_extensions_mut()[0].set_bundle_identifier("example.app2.Widget");
        assert!(
            ProfilePlan::prepare(&app, "example.app.TEAM", ExtensionMode::MainProfile).is_err()
        );
        remove_extensions(&root).unwrap();
        assert!(signing_application(&root, ExtensionMode::MainProfile).is_err());
        assert!(signing_application(&root, ExtensionMode::Remove).is_ok());
    }

    #[test]
    fn shared_extensions_are_protected_without_a_child_profile() {
        let root = Scratch::new(&std::env::temp_dir()).unwrap();
        let ws = Workspace::open(root.0.clone()).unwrap();
        let main = profiles::parse(&synthetic_cms(&sample())).unwrap();
        let mut app = installed_app(&main, &main.entitlements);
        let empty = InstallModes::default();
        assert!(InstalledApp::protect_extensions(&app, &empty, &main.team).is_ok());
        app.plugins = PluginSignatures::Incomplete;
        assert!(InstalledApp::protect_extensions(&app, &empty, &main.team).is_err());
        app.plugins = PluginSignatures::Unavailable;
        let mut signed = verified_fixture();
        signed.profiles.push(main.clone());
        signed
            .extensions
            .insert(format!("{}.widget", app.id), empty_groups());
        InstallModes::record(
            &ws,
            "UDID",
            std::slice::from_ref(&app),
            &app.id,
            ExtensionMode::MainProfile,
            &signed,
        )
        .unwrap();
        let saved = InstallModes::read(&ws, "UDID").unwrap();
        assert!(InstalledApp::protect_extensions(&app, &saved, &main.team).is_err());
        assert!(InstalledApp::protect_extensions(&app, &saved, "OTHER").is_ok());
    }

    #[test]
    fn declared_removal_only_relaxes_the_existing_extension_preservation_check() {
        let main = profiles::parse(&synthetic_cms(&sample())).unwrap();
        let mut extension = main.clone();
        extension.bundle_id = format!("{}.widget", main.bundle_id);
        let old = [main.clone(), extension];
        let mut app = installed_app(&main, &main.entitlements);
        let signed = VerifiedIpa {
            profiles: vec![main.clone()],
            extensions: BTreeMap::new(),
            main_access_groups: DataAccessGroups::read(&main.entitlements).unwrap(),
        };
        assert!(
            signed
                .check_compatibility(&app, &old, ExtensionMode::Separate)
                .is_err()
        );
        assert!(
            signed
                .check_compatibility(&app, &old, ExtensionMode::Remove)
                .is_ok()
        );
        app.team = Some("OTHER".into());
        assert!(
            signed
                .check_compatibility(&app, &old, ExtensionMode::Remove)
                .is_err()
        );
    }

    #[test]
    fn extension_claims_respect_original_requests_and_the_current_profile() {
        const KEYCHAIN: &str = "keychain-access-groups";
        const GROUPS: &str = "com.apple.security.application-groups";
        let mut allowed = group_claims(
            &["PREFIX.*", "com.apple.token"],
            &["group.app.TEAM", "group.parent.TEAM"],
        );
        allowed.insert(
            "application-identifier".into(),
            "PREFIX.com.app.TEAM".into(),
        );
        allowed.insert("com.apple.developer.team-identifier".into(), "TEAM".into());
        allowed.insert("get-task-allow".into(), true.into());
        allowed.insert("parent-only".into(), true.into());
        allowed.insert(
            "capabilities".into(),
            Value::Array(vec!["one".into(), "two".into()]),
        );
        let mut requested = group_claims(
            &["OLD.shared", "com.apple.token", "OLD.shared"],
            &["group.app", "group.unavailable"],
        );
        requested.insert(
            "capabilities".into(),
            Value::Array(vec!["two".into(), "three".into()]),
        );
        requested.insert("unavailable".into(), true.into());
        let claims = entitlements::for_extension(&allowed, &requested).unwrap();
        for key in [
            "application-identifier",
            "com.apple.developer.team-identifier",
            "get-task-allow",
        ] {
            assert_eq!(claims[key], allowed[key]);
        }
        assert_eq!(
            claims[KEYCHAIN],
            Value::Array(vec!["PREFIX.shared".into(), "com.apple.token".into()])
        );
        assert_eq!(claims[GROUPS], Value::Array(vec!["group.app.TEAM".into()]));
        assert_eq!(claims["capabilities"], Value::Array(vec!["two".into()]));
        assert!(!claims.contains_key("parent-only") && !claims.contains_key("unavailable"));
        let basic = entitlements::for_extension(&allowed, &Dictionary::new()).unwrap();
        assert_eq!(basic.len(), 3);
        let wildcard =
            entitlements::for_extension(&allowed, &group_claims(&["OLD.*"], &[])).unwrap();
        assert_eq!(
            wildcard[KEYCHAIN],
            Value::Array(vec!["PREFIX.com.app.TEAM".into()])
        );
        allowed.insert(
            KEYCHAIN.into(),
            Value::Array(vec!["PREFIX.com.app.TEAM".into()]),
        );
        assert!(entitlements::for_extension(&allowed, &requested).is_err());
    }

    #[test]
    fn unsigned_extension_gets_only_basic_claims_and_requires_a_signed_output() {
        use apple_codesign_quick::{BundleSigningSettings, sign_bundle};

        let main = "com.example.app.TEAM";
        let child = "com.example.app.TEAM.widget";
        let profile_for = |id: &str| {
            let mut profile = sample();
            profile.insert(
                "ExpirationDate".into(),
                Value::Date((SystemTime::now() + Duration::from_secs(3600)).into()),
            );
            let claims = profile
                .get_mut("Entitlements")
                .unwrap()
                .as_dictionary_mut()
                .unwrap();
            claims.insert("application-identifier".into(), format!("TEAM.{id}").into());
            claims.insert("com.apple.developer.team-identifier".into(), "TEAM".into());
            claims.extend(group_claims(&["TEAM.*"], &["group.example.TEAM"]));
            claims.insert("parent-only".into(), true.into());
            (claims.clone(), synthetic_cms(&profile))
        };
        let (parent, raw) = profile_for(main);
        let cert = profiles::fingerprint(&[1, 2, 3]);
        for mode in [
            ExtensionMode::Separate,
            ExtensionMode::Custom,
            ExtensionMode::MainProfile,
        ] {
            let temp = Scratch::new(&std::env::temp_dir()).unwrap();
            let bundle = temp.0.join("Example.app");
            write_extension_fixture(&bundle);
            let exe = bundle.join("PlugIns/Widget.appex/Binary");
            fs::write(&exe, macho_entitlements::unsigned_fixture()).unwrap();
            let mut app = signing_application(&bundle, mode).unwrap();
            let plan = ProfilePlan::prepare(&app, main, mode).unwrap();
            assert_eq!(plan.unsigned_extensions, ["com.example.app.widget"]);
            let request = &plan.requests.as_ref().unwrap()[child];
            assert!(request.is_empty());
            let (allowed, child_raw) = if plan.main_profile {
                (parent.clone(), raw.clone())
            } else {
                profile_for(child)
            };
            let basic = entitlements::for_extension(&allowed, request).unwrap();
            assert_eq!(basic.len(), 3);
            for key in [
                "application-identifier",
                "com.apple.developer.team-identifier",
                "get-task-allow",
            ] {
                assert_eq!(basic[key], allowed[key]);
            }
            app.update_bundle_id("com.example.app", main).unwrap();
            app.bundle.write_info().unwrap();
            app.bundle.app_extensions()[0].write_info().unwrap();
            let mut settings = BundleSigningSettings::new(
                "TEAM",
                entitlements::for_signing(&parent, None).unwrap(),
                None,
            );
            settings.embedded_mobileprovision = Some(&raw);
            settings
                .embedded_mobileprovisions_by_bundle_id
                .insert(child.into(), &child_raw);
            settings
                .entitlements_by_bundle_id
                .insert(child.into(), basic.clone());
            sign_bundle(&bundle, &settings).unwrap();
            assert_eq!(macho_entitlements::read(&exe).unwrap(), basic);
            let signed = verify_signed(&bundle, "TEAM", "UDID", main, &cert, plan.clone()).unwrap();
            let mut app = installed_app(
                &signed.profiles[0],
                &entitlements::for_signing(&parent, None).unwrap(),
            );
            app.plugins = plugin_claims(&app, child, &basic);
            let mut installed = InstalledApp {
                app,
                profiles: signed.profiles.clone(),
            };
            installed.preflight(&bundle, "TEAM", mode, &plan).unwrap();
            signed.check_overwrite(&installed, mode).unwrap();
            let switched = if mode == ExtensionMode::MainProfile {
                ExtensionMode::Separate
            } else {
                ExtensionMode::MainProfile
            };
            assert!(
                installed
                    .preflight(&bundle, "TEAM", switched, &plan)
                    .is_err()
            );
            assert!(signed.check_overwrite(&installed, switched).is_err());
            if !plan.main_profile {
                installed.profiles.retain(|p| p.bundle_id == main);
                assert!(signed.check_overwrite(&installed, mode).is_err());
            }
            fs::write(&exe, macho_entitlements::unsigned_fixture()).unwrap();
            assert!(verify_signed(&bundle, "TEAM", "UDID", main, &cert, plan).is_err());
        }
    }

    #[test]
    fn main_profile_preserves_extension_ids_with_one_profile_and_per_target_claims() {
        use apple_codesign_quick::{BundleSigningSettings, sign_bundle};

        let temp = Scratch::new(&std::env::temp_dir()).unwrap();
        let bundle = temp.0.join("Example.app");
        let extension = bundle.join("PlugIns/Widget.appex");
        write_extension_fixture(&bundle);
        let main = "com.example.app.TEAM";
        let child = "com.example.app.TEAM.widget";
        let mut app = signing_application(&bundle, ExtensionMode::MainProfile).unwrap();
        let plan = ProfilePlan::prepare(&app, main, ExtensionMode::MainProfile).unwrap();
        assert!(plan.unsigned_extensions.is_empty());
        let request = &plan.requests.as_ref().unwrap()[child];
        app.update_bundle_id("com.example.app", main).unwrap();
        app.bundle.write_info().unwrap();
        app.bundle.app_extensions()[0].write_info().unwrap();

        let mut profile = sample();
        profile.insert(
            "ExpirationDate".into(),
            Value::Date((SystemTime::now() + Duration::from_secs(3600)).into()),
        );
        let allowed = profile
            .get_mut("Entitlements")
            .unwrap()
            .as_dictionary_mut()
            .unwrap();
        allowed.insert(
            "application-identifier".into(),
            format!("TEAM.{main}").into(),
        );
        allowed.insert("com.apple.developer.team-identifier".into(), "TEAM".into());
        allowed.extend(group_claims(&["TEAM.*"], &["group.com.example.app.TEAM"]));
        let claims = entitlements::for_signing(allowed, None).unwrap();
        let child_claims = entitlements::for_extension(allowed, request).unwrap();
        assert_ne!(claims, child_claims);
        assert_eq!(
            child_claims["keychain-access-groups"],
            Value::Array(vec!["TEAM.com.example.shared".into()])
        );
        assert!(!child_claims.contains_key("com.apple.security.application-groups"));
        let raw = synthetic_cms(&profile);
        let mut settings = BundleSigningSettings::new("TEAM", claims.clone(), None);
        settings.embedded_mobileprovision = Some(&raw);
        settings
            .embedded_mobileprovisions_by_bundle_id
            .insert(child.into(), &raw);
        settings
            .entitlements_by_bundle_id
            .insert(child.into(), child_claims.clone());
        sign_bundle(&bundle, &settings).unwrap();

        let cert = profiles::fingerprint(&[1, 2, 3]);
        let plan = || plan.clone();
        let verify = |mode| verify_signed(&bundle, "TEAM", "UDID", main, &cert, mode);
        let signed = verify(plan()).unwrap();
        assert_eq!(signed.profiles.len(), 1);
        assert!(signed.extensions.contains_key(child));
        assert!(verify(ProfilePlan::default()).is_err());
        assert!(verify_signed(&bundle, "TEAM", "OTHER", main, &cert, plan()).is_err());
        assert!(verify_signed(&bundle, "TEAM", "UDID", main, "other", plan()).is_err());
        let mut installed = InstalledApp {
            app: installed_app(&signed.profiles[0], &claims),
            profiles: signed.profiles.clone(),
        };
        assert!(
            signed
                .check_overwrite(&installed, ExtensionMode::MainProfile)
                .is_err()
        );
        let mode = ExtensionMode::MainProfile;
        installed.app.plugins = plugin_claims(&installed.app, child, &child_claims);
        installed.preflight(&bundle, "TEAM", mode, &plan()).unwrap();
        signed.check_overwrite(&installed, mode).unwrap();
        // Neither a cached profile nor its wildcard authorization may mask a
        // change in the extension's actual default keychain or App Groups.
        for different in [
            group_claims(&["TEAM.com.example.shared", "TEAM.extra"], &[]),
            group_claims(&["TEAM.*"], &[]),
            group_claims(
                &["TEAM.com.example.shared"],
                &["group.com.example.app.TEAM"],
            ),
            group_claims(&[], &[]),
        ] {
            let mut changed = child_claims.clone();
            changed.extend(different);
            installed.app.plugins = plugin_claims(&installed.app, child, &changed);
            let err = signed.check_overwrite(&installed, mode).unwrap_err();
            assert!(err.to_string().contains("钥匙串"), "{err}");
        }
        let mut summary = child_claims.clone();
        summary.remove("get-task-allow");
        installed.app.plugins = plugin_claims(&installed.app, child, &summary);
        assert!(installed.preflight(&bundle, "TEAM", mode, &plan()).is_err());
        assert!(signed.check_overwrite(&installed, mode).is_err());
        installed.app.plugins =
            plugin_claims(&installed.app, &format!("{main}.new"), &child_claims);
        assert!(installed.preflight(&bundle, "TEAM", mode, &plan()).is_err());
        assert!(signed.check_overwrite(&installed, mode).is_err());

        let embedded = extension.join("embedded.mobileprovision");
        profile.insert("UUID".into(), "different".into());
        fs::write(&embedded, synthetic_cms(&profile)).unwrap();
        assert!(verify(plan()).is_err());
        fs::write(&embedded, &raw).unwrap();
        let mut changed = child_claims;
        changed.insert("extra-capability".into(), Value::Boolean(true));
        macho_entitlements::write_signed_fixture(
            &extension.join("Binary"),
            child,
            "TEAM",
            &changed,
        );
        assert!(verify(plan()).is_err());
        remove_extensions(&bundle).unwrap();
        assert!(verify(plan()).is_err());
    }

    #[test]
    fn signed_profiles_must_authorize_the_certificate_and_concrete_groups() {
        let temp = Scratch::new(&std::env::temp_dir()).unwrap();
        let bundle = temp.0.join("Example.app");
        let extension = bundle.join("PlugIns/Widget.appex");
        fs::create_dir_all(&extension).unwrap();
        let main_id = "com.example.app";
        let extension_id = "com.example.app.widget";
        let expiry = SystemTime::now() + Duration::from_secs(3600);
        for (path, id) in [(&bundle, main_id), (&extension, extension_id)] {
            let mut info = Dictionary::new();
            info.insert("CFBundleIdentifier".into(), id.into());
            info.insert("CFBundleExecutable".into(), "Binary".into());
            plist::to_file_xml(path.join("Info.plist"), &info).unwrap();

            let identifier = format!("TEAM.{id}");
            let mut profile = sample();
            profile.insert("ExpirationDate".into(), Value::Date(expiry.into()));
            let allowed = profile
                .get_mut("Entitlements")
                .unwrap()
                .as_dictionary_mut()
                .unwrap();
            allowed.insert("application-identifier".into(), identifier.clone().into());
            allowed.extend(group_claims(&["TEAM.*"], &["group.com.example.app"]));
            let mut claims = allowed.clone();
            claims.extend(group_claims(&[&identifier], &["group.com.example.app"]));
            macho_entitlements::write_signed_fixture(&path.join("Binary"), id, "TEAM", &claims);
            fs::write(
                path.join("embedded.mobileprovision"),
                synthetic_cms(&profile),
            )
            .unwrap();
        }
        let cert = profiles::fingerprint(&[1, 2, 3]);
        let other = profiles::fingerprint(&[4, 5, 6]);
        let verify = |fp| {
            verify_signed(&bundle, "TEAM", "UDID", main_id, fp, ProfilePlan::default()).is_ok()
        };
        assert!(verify(&cert));
        assert!(!verify(&other));

        let executable = extension.join("Binary");
        let mut claims = macho_entitlements::read(&executable).unwrap();
        for group in ["TEAM.*", "OTHER.shared"] {
            claims.extend(group_claims(&[group], &["group.com.example.app"]));
            macho_entitlements::write_signed_fixture(&executable, extension_id, "TEAM", &claims);
            assert!(!verify(&cert), "{group}");
        }
    }

    #[test]
    fn overwrite_requires_the_installed_identity_and_matching_data_access() {
        let mut profile = profiles::parse(&synthetic_cms(&sample())).unwrap();
        profile.prefixes.insert("OTHER".into());
        let id = "TEAM.com.example.app";
        let app_groups = &["group.com.example.app"];
        profile
            .entitlements
            .extend(group_claims(&["TEAM.*"], app_groups));
        let candidate_groups = group_claims(&[id, "TEAM.shared"], app_groups);
        let mut app = installed_app(&profile, &candidate_groups);
        let signed = VerifiedIpa {
            profiles: vec![profile.clone()],
            extensions: BTreeMap::new(),
            main_access_groups: DataAccessGroups::read(&candidate_groups).unwrap(),
        };
        let accepts = |app| {
            signed
                .check_compatibility(
                    &app,
                    std::slice::from_ref(&profile),
                    ExtensionMode::Separate,
                )
                .is_ok()
        };
        assert!(accepts(app.clone()));
        for different in [
            group_claims(&["TEAM.*"], app_groups),
            group_claims(&["TEAM.shared", id], app_groups),
            group_claims(&[id, "TEAM.shared"], &[]),
        ] {
            assert!(!accepts(installed_app(&profile, &different)));
        }
        let mut unknown = app.clone();
        unknown.access_groups = None;
        assert!(!accepts(unknown));
        app.team = Some("OTHER".into());
        assert!(!accepts(app.clone()));
        app.team = None;
        app.application_identifier = Some("OTHER.com.example.app".into());
        assert!(!accepts(app.clone()));
        app.application_identifier = None;
        assert!(!accepts(app));
    }

    #[test]
    fn implicit_default_group_is_equivalent_to_explicit_application_identifier() {
        let mut profile = profiles::parse(&synthetic_cms(&sample())).unwrap();
        profile.entitlements.extend(group_claims(&["TEAM.*"], &[]));
        let signed = VerifiedIpa {
            profiles: vec![profile.clone()],
            extensions: BTreeMap::new(),
            main_access_groups: DataAccessGroups::read(&group_claims(
                &["TEAM.com.example.app"],
                &[],
            ))
            .unwrap(),
        };
        let app = installed_app(&profile, &Dictionary::new());
        assert!(
            signed
                .check_compatibility(
                    &app,
                    std::slice::from_ref(&profile),
                    ExtensionMode::Separate
                )
                .is_ok()
        );
    }

    #[test]
    fn overwrite_preflight_rejects_unverifiable_nested_apps_before_signing() {
        let profile = profiles::parse(&synthetic_cms(&sample())).unwrap();
        let app = installed_app(&profile, &Dictionary::new());
        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let bundle = scratch.0.join("Example.app");
        fs::create_dir_all(bundle.join("Watch/Companion.app")).unwrap();
        let installed = InstalledApp {
            app,
            profiles: vec![profile.clone()],
        };
        let reason = installed
            .preflight(
                &bundle,
                &profile.team,
                ExtensionMode::Separate,
                &ProfilePlan::default(),
            )
            .unwrap_err()
            .to_string();
        assert!(reason.contains("无法核对已安装扩展"), "{reason}");
    }
}
