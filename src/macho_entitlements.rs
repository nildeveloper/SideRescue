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

fn read_slice(bytes: Region<'_>) -> Result<Dictionary> {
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
    read_signature(signature.ok_or("可执行文件缺少原始代码签名")?)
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
pub(crate) fn write_signed_fixture(path: &Path, id: &str, team: &str, claims: &Dictionary) {
    use apple_codesign_quick::{MachOSigningConfig, sign_macho_data};

    let mut data = vec![0; 512];
    // Thin ARM64 Mach-O header, two segments and a code signature command.
    for (offset, value) in [
        (0, 0xfeed_facfu32),
        (4, 0x0100_000c),
        (12, 2),
        (16, 3),
        (20, 160),
        (32, 0x19),
        (36, 72),
        (104, 0x19),
        (108, 72),
        (176, 0x1d),
        (180, 16),
        (184, 512),
    ] {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    data[40..46].copy_from_slice(b"__TEXT");
    data[64..72].copy_from_slice(&16384u64.to_le_bytes());
    data[80..88].copy_from_slice(&512u64.to_le_bytes());
    data[112..122].copy_from_slice(b"__LINKEDIT");
    data[144..152].copy_from_slice(&512u64.to_le_bytes());
    let config = MachOSigningConfig::new(id, team, claims, None);
    std::fs::write(path, sign_macho_data(path, &data, &config).unwrap()).unwrap();
}
