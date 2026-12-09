//! Extract only CMS SignedData encapsulated content (BER/DER), not arbitrary embedded XML.
//! The Apple portal and iOS are the authenticity boundaries; this parser does not verify CMS signatures.
use crate::Result;
use plist::{Dictionary, Value};
use serde::Serialize;
use std::{collections::BTreeSet, time::SystemTime};

const MAX: usize = 4 * 1024 * 1024;
const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];

struct Node<'a> {
    tag: u8,
    body: &'a [u8],
}
fn node<'a>(input: &mut &'a [u8], depth: usize) -> Result<Node<'a>> {
    if depth > 32 || input.len() < 2 {
        return Err("malformed CMS TLV".into());
    }
    let bytes = *input;
    let tag = bytes[0];
    let mut cursor = 1;
    if tag & 0x1f == 0x1f {
        loop {
            let b = *bytes.get(cursor).ok_or("truncated tag")?;
            cursor += 1;
            if cursor > 8 {
                return Err("long tag".into());
            }
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    let len = *bytes.get(cursor).ok_or("missing CMS length")?;
    cursor += 1;
    if len == 0x80 {
        if tag & 0x20 == 0 {
            return Err("indefinite primitive".into());
        }
        let start = &bytes[cursor..];
        let mut rest = start;
        loop {
            if rest.starts_with(&[0, 0]) {
                let body = &start[..start.len() - rest.len()];
                *input = &rest[2..];
                return Ok(Node { tag, body });
            }
            node(&mut rest, depth + 1)?;
        }
    }
    let length = if len < 0x80 {
        len as usize
    } else {
        let n = (len & 0x7f) as usize;
        if n == 0 || n > 4 || cursor + n > bytes.len() {
            return Err("invalid CMS length".into());
        }
        let mut value = 0usize;
        for b in &bytes[cursor..cursor + n] {
            value = value
                .checked_mul(256)
                .and_then(|v| v.checked_add(*b as usize))
                .ok_or("length overflow")?;
        }
        cursor += n;
        value
    };
    let end = cursor.checked_add(length).ok_or("length overflow")?;
    if end > bytes.len() {
        return Err("truncated CMS content".into());
    }
    *input = &bytes[end..];
    Ok(Node {
        tag,
        body: &bytes[cursor..end],
    })
}
fn take<'a>(input: &mut &'a [u8], tag: u8) -> Result<&'a [u8]> {
    let n = node(input, 0)?;
    if n.tag != tag {
        return Err("unexpected CMS tag".into());
    }
    Ok(n.body)
}
fn octets(n: Node<'_>, out: &mut Vec<u8>, depth: usize) -> Result<()> {
    if depth > 32 {
        return Err("nested CMS octets".into());
    }
    match n.tag {
        4 => {
            if out.len() + n.body.len() > MAX {
                return Err("CMS content too large".into());
            }
            out.extend_from_slice(n.body);
        }
        0x24 => {
            let mut rest = n.body;
            while !rest.is_empty() {
                octets(node(&mut rest, depth + 1)?, out, depth + 1)?;
            }
        }
        _ => return Err("CMS content is not an OCTET STRING".into()),
    }
    Ok(())
}
fn decode(raw: &[u8]) -> Result<Dictionary> {
    if raw.len() > MAX {
        return Err("profile exceeds 4 MiB".into());
    }
    let mut all = raw;
    let mut outer = take(&mut all, 0x30)?;
    if !all.is_empty() || take(&mut outer, 6)? != SIGNED_DATA {
        return Err("not CMS SignedData".into());
    }
    let mut wrapper = take(&mut outer, 0xa0)?;
    if !outer.is_empty() {
        return Err("trailing CMS content".into());
    }
    let mut signed = take(&mut wrapper, 0x30)?;
    if !wrapper.is_empty() {
        return Err("trailing CMS wrapper".into());
    }
    take(&mut signed, 2)?;
    take(&mut signed, 0x31)?;
    let mut encapsulated = take(&mut signed, 0x30)?;
    if take(&mut encapsulated, 6)? != DATA {
        return Err("unexpected CMS content type".into());
    }
    let mut data = take(&mut encapsulated, 0xa0)?;
    let mut content = Vec::new();
    octets(node(&mut data, 0)?, &mut content, 0)?;
    if !data.is_empty() || !encapsulated.is_empty() {
        return Err("trailing CMS eContent".into());
    }
    Ok(plist::from_bytes(&content)?)
}
fn strings(d: &Dictionary, key: &str) -> Result<BTreeSet<String>> {
    let a = d
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing {key}"))?;
    a.iter()
        .map(|v| {
            v.as_string()
                .map(str::to_owned)
                .ok_or_else(|| format!("invalid {key}").into())
        })
        .collect()
}
pub fn fingerprint(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
#[derive(Clone, Serialize)]
pub struct Profile {
    pub uuid: String,
    pub team: String,
    pub bundle_id: String,
    pub expiration: String,
    pub certs: BTreeSet<String>,
    #[serde(skip_serializing)]
    pub devices: BTreeSet<String>,
    #[serde(skip_serializing)]
    pub prefixes: BTreeSet<String>,
    #[serde(skip_serializing)]
    pub entitlements: Dictionary,
    #[serde(skip_serializing)]
    pub date: SystemTime,
    pub development: bool,
}
pub fn parse(raw: &[u8]) -> Result<Profile> {
    from_plist(&decode(raw)?)
}
fn from_plist(d: &Dictionary) -> Result<Profile> {
    let s = |k: &str| {
        d.get(k)
            .and_then(Value::as_string)
            .map(str::to_owned)
            .ok_or_else(|| format!("missing {k}"))
    };
    let uuid = s("UUID")?;
    let teams = strings(d, "TeamIdentifier")?;
    if teams.len() != 1 {
        return Err("ambiguous profile team".into());
    }
    let team = teams.into_iter().next().ok_or("missing team")?;
    let prefixes = strings(d, "ApplicationIdentifierPrefix")?;
    let entitlements = d
        .get("Entitlements")
        .and_then(Value::as_dictionary)
        .ok_or("missing entitlements")?
        .clone();
    let id = entitlements
        .get("application-identifier")
        .and_then(Value::as_string)
        .ok_or("missing application-identifier")?;
    let (prefix, bundle) = id.split_once('.').ok_or("invalid app identifier")?;
    if !prefixes.contains(prefix) || bundle.is_empty() {
        return Err("invalid profile prefix or bundle".into());
    }
    let bundle_id = bundle.to_owned();
    let date = d
        .get("ExpirationDate")
        .and_then(Value::as_date)
        .ok_or("missing expiration")?;
    let certs = d
        .get("DeveloperCertificates")
        .and_then(Value::as_array)
        .ok_or("missing developer certificates")?
        .iter()
        .map(|v| v.as_data().map(fingerprint).ok_or("invalid certificate"))
        .collect::<std::result::Result<BTreeSet<_>, _>>()?;
    let devices = if d.contains_key("ProvisionedDevices") {
        strings(d, "ProvisionedDevices")?
    } else {
        BTreeSet::new()
    };
    let development = entitlements
        .get("get-task-allow")
        .and_then(Value::as_boolean)
        == Some(true);
    Ok(Profile {
        uuid,
        team,
        bundle_id,
        expiration: date.to_xml_format(),
        date: date.into(),
        certs,
        devices,
        prefixes,
        entitlements,
        development,
    })
}
pub fn parse_all(raw: &[Vec<u8>]) -> (Vec<Profile>, usize) {
    let mut entries: Vec<_> = raw.iter().filter_map(|b| parse(b).ok()).collect();
    entries.sort_by(|a, b| a.bundle_id.cmp(&b.bundle_id).then(b.date.cmp(&a.date)));
    let failed = raw.len() - entries.len();
    (entries, failed)
}
// An already-present profile must match the downloaded profile byte for byte.
pub fn check_renewal(
    old: &[&Profile],
    new: &Profile,
    active: &BTreeSet<String>,
    udid: &str,
    now: SystemTime,
    already_present: bool,
) -> Result<()> {
    if old.is_empty()
        || !new.development
        || new.bundle_id.contains('*')
        || !new.devices.contains(udid)
        || new.date <= now
        || new.certs.is_empty()
    {
        return Err(
            "new profile is not a current exact development profile for this device".into(),
        );
    }
    for p in old {
        if p.team != new.team
            || p.bundle_id != new.bundle_id
            || p.prefixes != new.prefixes
            || !p.development
            || !p.devices.contains(udid)
            || p.entitlements != new.entitlements
            || p.certs.is_empty()
            || !p.certs.is_subset(&new.certs)
            || !p.certs.is_subset(active)
        {
            return Err("candidate profile certificate/team/entitlement mismatch; full signing may be required".into());
        }
        if !already_present && (new.date <= p.date || new.uuid == p.uuid) {
            return Err("Apple did not issue a newer profile".into());
        }
    }
    Ok(())
}
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8)
        } else {
            out.extend_from_slice(&[0x82, (body.len() >> 8) as u8, body.len() as u8]);
        }
        out.extend(body);
        out
    }
    pub(crate) fn sample() -> Dictionary {
        let mut d = Dictionary::new();
        d.insert("UUID".into(), Value::String("old".into()));
        for (k, v) in [
            ("TeamIdentifier", "TEAM"),
            ("ApplicationIdentifierPrefix", "TEAM"),
            ("ProvisionedDevices", "UDID"),
        ] {
            d.insert(k.into(), Value::Array(vec![Value::String(v.into())]));
        }
        d.insert(
            "DeveloperCertificates".into(),
            Value::Array(vec![Value::Data(vec![1, 2, 3])]),
        );
        d.insert(
            "ExpirationDate".into(),
            Value::Date(plist::Date::from_xml_format("2027-01-01T00:00:00Z").unwrap()),
        );
        let mut e = Dictionary::new();
        e.insert(
            "application-identifier".into(),
            Value::String("TEAM.com.example.app".into()),
        );
        e.insert("get-task-allow".into(), Value::Boolean(true));
        d.insert("Entitlements".into(), Value::Dictionary(e));
        d
    }
    pub(crate) fn synthetic_cms(profile: &Dictionary) -> Vec<u8> {
        let mut xml = Vec::new();
        plist::to_writer_xml(&mut xml, profile).unwrap();
        let mut enc = tlv(6, DATA);
        enc.extend(tlv(0xa0, &tlv(4, &xml)));
        let mut signed = tlv(2, &[1]);
        signed.extend(tlv(0x31, &[]));
        signed.extend(tlv(0x30, &enc));
        let mut outer = tlv(6, SIGNED_DATA);
        outer.extend(tlv(0xa0, &tlv(0x30, &signed)));
        tlv(0x30, &outer)
    }
    #[test]
    fn cms_only() {
        assert_eq!(
            parse(&synthetic_cms(&sample())).unwrap().bundle_id,
            "com.example.app"
        );
        let mut xml = Vec::new();
        plist::to_writer_xml(&mut xml, &sample()).unwrap();
        assert!(parse(&xml).is_err());
    }
    #[test]
    fn ber_indefinite() {
        let mut data: &[u8] = &[0x30, 0x80, 4, 1, 42, 0, 0];
        assert_eq!(node(&mut data, 0).unwrap().body, &[4, 1, 42]);
        assert!(data.is_empty());
    }
    #[test]
    fn renewal_strict() {
        let old = from_plist(&sample()).unwrap();
        let mut d = sample();
        d.insert("UUID".into(), Value::String("new".into()));
        d.insert(
            "ExpirationDate".into(),
            Value::Date(plist::Date::from_xml_format("2027-01-08T00:00:00Z").unwrap()),
        );
        let mut new = from_plist(&d).unwrap();
        let now = SystemTime::UNIX_EPOCH;
        assert!(check_renewal(&[&old], &new, &old.certs, "UDID", now, false).is_ok());
        assert!(check_renewal(&[&old], &old, &old.certs, "UDID", now, false).is_err());
        assert!(check_renewal(&[&old], &old, &old.certs, "UDID", now, true).is_ok());
        assert!(check_renewal(&[&old], &old, &BTreeSet::new(), "UDID", now, true).is_err());
        new.entitlements
            .insert("extra".into(), Value::Boolean(true));
        assert!(check_renewal(&[&old], &new, &old.certs, "UDID", now, false).is_err());
    }
}
