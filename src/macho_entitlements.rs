//! Read signing entitlements without loading the entire executable.
use crate::Result;
use apple_codesign_quick::signature::{
    CSMAGIC_EMBEDDED_DER_ENTITLEMENTS, CSMAGIC_EMBEDDED_ENTITLEMENTS, CSMAGIC_EMBEDDED_SIGNATURE,
    CSSLOT_DER_ENTITLEMENTS, CSSLOT_ENTITLEMENTS, der_entitlements,
};
use plist::Dictionary;
use std::{fs::File, os::unix::fs::FileExt, path::Path};

const MAX_METADATA: u64 = 1024 * 1024;
const LC_CODE_SIGNATURE: u32 = 0x1d;

#[derive(Clone, Copy)]
struct Region<'a> {
    file: &'a File,
    offset: u64,
    size: u64,
}

impl<'a> Region<'a> {
    fn sub(self, offset: u64, size: u64) -> Result<Self> {
        if offset > self.size || size > self.size - offset {
            return Err("Mach-O 元数据越过文件范围".into());
        }
        Ok(Self {
            file: self.file,
            offset: self.offset + offset,
            size,
        })
    }

    fn read(self, offset: u64, size: u64) -> Result<Vec<u8>> {
        let region = self.sub(offset, size)?;
        if size > MAX_METADATA {
            return Err("Mach-O 元数据过大".into());
        }
        let mut data = vec![0; size as usize];
        self.file.read_exact_at(&mut data, region.offset)?;
        Ok(data)
    }
}

fn word(bytes: &[u8], index: usize, little: bool) -> Result<u32> {
    let word = bytes.get(index..index + 4).ok_or("Mach-O 元数据不完整")?;
    let word: [u8; 4] = word.try_into()?;
    Ok(if little {
        u32::from_le_bytes(word)
    } else {
        u32::from_be_bytes(word)
    })
}

pub fn read(path: &Path) -> Result<Dictionary> {
    read_original(path)?.ok_or_else(|| "签名后的可执行文件缺少代码签名".into())
}

/// Only an absent signature command is optional on input. A damaged signature
/// or conflicting slices must never be treated as an empty permission request.
pub(crate) fn read_original(path: &Path) -> Result<Option<Dictionary>> {
    let file = File::open(path)?;
    let bytes = Region {
        file: &file,
        offset: 0,
        size: file.metadata()?.len(),
    };
    let header = bytes.read(0, 8)?;
    let arch_size = match word(&header, 0, false)? {
        0xcafe_babe => 20,
        0xcafe_babf => 32,
        _ => return read_slice(bytes),
    };
    let arches = word(&header, 4, false)? as u64;
    let table = bytes.read(8, arches * arch_size)?;
    let mut entitlements = None;
    for arch in table.chunks_exact(arch_size as usize) {
        let (offset, size) = if arch_size == 20 {
            (
                u64::from(word(arch, 8, false)?),
                u64::from(word(arch, 12, false)?),
            )
        } else {
            (
                u64::from_be_bytes(arch[8..16].try_into()?),
                u64::from_be_bytes(arch[16..24].try_into()?),
            )
        };
        let current = read_slice(bytes.sub(offset, size)?)?;
        if entitlements
            .as_ref()
            .is_some_and(|previous| previous != &current)
        {
            return Err("不同架构的代码签名权限不一致".into());
        }
        entitlements = Some(current);
    }
    entitlements.ok_or_else(|| "Mach-O 缺少架构".into())
}

fn read_slice(bytes: Region<'_>) -> Result<Option<Dictionary>> {
    let header = bytes.read(0, 28)?;
    let (little, header_size) = match word(&header, 0, false)? {
        0xfeed_face => (false, 28),
        0xfeed_facf => (false, 32),
        0xcefa_edfe => (true, 28),
        0xcffa_edfe => (true, 32),
        _ => return Err("无法识别应用可执行文件格式".into()),
    };
    let count = word(&header, 16, little)?;
    let commands = bytes.read(header_size, u64::from(word(&header, 20, little)?))?;
    let mut offset = 0;
    let mut signature = None;
    for _ in 0..count {
        let command = word(&commands, offset, little)?;
        let size = word(&commands, offset + 4, little)? as usize;
        if size < 8 || size > commands.len() - offset {
            return Err("Mach-O 加载指令长度无效".into());
        }
        if command == LC_CODE_SIGNATURE {
            if size < 16 || signature.is_some() {
                return Err("Mach-O 代码签名位置不明确".into());
            }
            signature = Some(bytes.sub(
                u64::from(word(&commands, offset + 8, little)?),
                u64::from(word(&commands, offset + 12, little)?),
            )?);
        }
        offset += size;
    }
    if offset != commands.len() {
        return Err("Mach-O 加载指令总长度不一致".into());
    }
    if let Some(signature) = signature {
        return read_signature(signature).map(Some);
    }
    // Reject missing prerequisites before requesting certificates or App IDs.
    let prefix = bytes.read(0, header_size + offset as u64 + 16)?;
    if !apple_codesign_quick::macho::can_add_code_signature(prefix, bytes.size) {
        return Err("扩展未签名且缺少补签所需的文件结构或空间，请更换 IPA 或移除此扩展".into());
    }
    Ok(None)
}

fn read_signature(signature: Region<'_>) -> Result<Dictionary> {
    let header = signature.read(0, 12)?;
    if word(&header, 0, false)? != CSMAGIC_EMBEDDED_SIGNATURE {
        return Err("无法识别 Mach-O 代码签名".into());
    }
    let signature = signature.sub(0, u64::from(word(&header, 4, false)?))?;
    let table_size = u64::from(word(&header, 8, false)?) * 8;
    let mut xml = None;
    let mut der = None;
    for entry in signature.read(12, table_size)?.as_chunks::<8>().0 {
        let (slot, magic) = match word(entry, 0, false)? {
            CSSLOT_ENTITLEMENTS => (&mut xml, CSMAGIC_EMBEDDED_ENTITLEMENTS),
            CSSLOT_DER_ENTITLEMENTS => (&mut der, CSMAGIC_EMBEDDED_DER_ENTITLEMENTS),
            _ => continue,
        };
        let offset = u64::from(word(entry, 4, false)?);
        let header = signature.read(offset, 8)?;
        let size = u64::from(word(&header, 4, false)?);
        if slot.is_some()
            || offset < 12 + table_size
            || size < 8
            || word(&header, 0, false)? != magic
        {
            return Err("代码签名权限块无效".into());
        }
        *slot = Some(signature.read(offset + 8, size - 8)?);
    }
    let entitlements = xml
        .as_deref()
        .map(plist::from_bytes::<Dictionary>)
        .transpose()?;
    let entitlements = entitlements.unwrap_or_default();
    if let Some(der) = der
        && der_entitlements(&entitlements)? != der
    {
        return Err("无法确认 DER 和 plist 声明了相同的签名权限".into());
    }
    Ok(entitlements)
}

#[cfg(test)]
pub(crate) fn unsigned_fixture() -> Vec<u8> {
    let mut data = vec![0; 512];
    // Thin ARM64 Mach-O with two segments and space for a new signature command.
    for (offset, value) in [
        (0, 0xfeed_facfu32),
        (4, 0x0100_000c),
        (12, 2),
        (16, 2),
        (20, 144),
        (32, 0x19),
        (36, 72),
        (104, 0x19),
        (108, 72),
    ] {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    data[40..46].copy_from_slice(b"__TEXT");
    data[64..72].copy_from_slice(&16384u64.to_le_bytes());
    data[80..88].copy_from_slice(&512u64.to_le_bytes());
    data[112..122].copy_from_slice(b"__LINKEDIT");
    data[144..152].copy_from_slice(&512u64.to_le_bytes());
    data
}

#[cfg(test)]
pub(crate) fn write_signed_fixture(path: &Path, id: &str, team: &str, claims: &Dictionary) {
    use apple_codesign_quick::{MachOSigningConfig, sign_macho_data};

    let data = unsigned_fixture();
    let config = MachOSigningConfig::new(id, team, claims, None);
    std::fs::write(path, sign_macho_data(path, &data, &config).unwrap()).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Scratch;
    use std::fs;

    #[test]
    fn damaged_or_unusable_macho_is_not_an_unsigned_input() {
        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let path = scratch.0.join("extension");
        let mut data = unsigned_fixture();
        fs::write(&path, &data).unwrap();
        assert_eq!(read_original(&path).unwrap(), None);
        assert!(read(&path).is_err());
        data[176] = 1; // No padding for a new load command.
        fs::write(&path, data).unwrap();
        assert!(read_original(&path).is_err());
        write_signed_fixture(&path, "example.app.widget", "TEAM", &Dictionary::new());
        let mut signed = fs::read(&path).unwrap();
        let start = word(&signed, 184, true).unwrap() as usize;
        signed[start] ^= 1;
        fs::write(&path, &signed).unwrap();
        assert!(read_original(&path).is_err());
        fs::write(&path, &signed[..start]).unwrap();
        assert!(read_original(&path).is_err());
    }

    #[test]
    fn zero_filled_section_is_not_load_command_padding() {
        use apple_codesign_quick::{MachOSigningConfig, sign_macho_data};
        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let path = scratch.0.join("extension");
        let claims = Dictionary::new();
        let config = MachOSigningConfig::new("example.app.widget", "TEAM", &claims, None);
        let mut data = unsigned_fixture();
        // Insert one file-backed section before __LINKEDIT. Commands now end at 256.
        data.copy_within(104..176, 184);
        data[104..184].fill(0);
        data[20..24].copy_from_slice(&224u32.to_le_bytes());
        data[36..40].copy_from_slice(&152u32.to_le_bytes());
        data[96..100].copy_from_slice(&1u32.to_le_bytes());
        data[144..152].copy_from_slice(&16u64.to_le_bytes());
        for start in [256u32, 264, 272] {
            data[152..156].copy_from_slice(&start.to_le_bytes());
            fs::write(&path, &data).unwrap();
            assert_eq!(read_original(&path).is_ok(), start == 272);
            assert_eq!(sign_macho_data(&path, &data, &config).is_ok(), start == 272);
        }
    }

    #[test]
    fn universal_binary_cannot_mix_unsigned_and_signed_slices() {
        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let path = scratch.0.join("extension");
        write_signed_fixture(&path, "example.app.widget", "TEAM", &Dictionary::new());
        let signed = fs::read(&path).unwrap();
        let unsigned = unsigned_fixture();
        let mut fat = vec![0; 48];
        for (pos, value) in [
            (0, 0xcafe_babeu32),
            (4, 2),
            (16, 48),
            (20, unsigned.len() as u32),
            (36, 48 + unsigned.len() as u32),
            (40, signed.len() as u32),
        ] {
            fat[pos..pos + 4].copy_from_slice(&value.to_be_bytes());
        }
        fat.extend(unsigned);
        fat.extend(signed);
        fs::write(&path, fat).unwrap();
        assert!(
            read_original(&path)
                .unwrap_err()
                .to_string()
                .contains("不同架构")
        );
    }
}
