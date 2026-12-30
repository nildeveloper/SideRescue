//! Decode an import locally. The account must still match the exact certificate
//! and public key against active development certificates before saving anything.
use crate::{Result, profiles};
use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy};
use pkcs12::{
    AuthenticatedSafe, CertBag, PKCS_12_CERT_BAG_OID, PKCS_12_KEY_BAG_OID, PKCS_12_X509_CERT_OID,
    Pfx,
    cms::{
        content_info::ContentInfo,
        der::{AnyRef, Decode, Tag, TagNumber, Tagged, oid::db::rfc5911::ID_DATA},
    },
    safe_bag::SafeContents,
};
use rsa::{RsaPrivateKey, pkcs1::EncodeRsaPublicKey, pkcs8::DecodePrivateKey};
use x509_cert::{Certificate, der::Decode as _};
use zeroize::Zeroizing;

const INVALID: &str = "P12 格式无效或密码错误";
const NO_KEY: &str = "未识别到签名私钥，请导出包含私钥的完整 P12（Export Full）";
const MANY_KEYS: &str = "P12 包含多个签名身份，请单独导出一张证书及其私钥";
const BAG_VALUE: Tag = Tag::ContextSpecific {
    constructed: true,
    number: TagNumber(0),
};

pub(super) struct Imported {
    pub key: RsaPrivateKey,
    pub fingerprint: String,
}

// Classify SideStore uploads for transient storage. Import always checks the file again.
pub(crate) fn has_unprotected_key(data: &[u8]) -> bool {
    matches!(plain_bags(data), Ok(Some(bags)) if bags.iter().any(|b| b.bag_id == PKCS_12_KEY_BAG_OID))
}

pub(super) fn parse(data: &[u8], password: &str) -> Result<Imported> {
    if data.is_empty() || data.len() > 1024 * 1024 || password.len() > 1024 {
        return Err("P12 文件大小或密码长度不符合要求".into());
    }
    // CodeSignKit's PKCS12Builder omits localKeyId on both bags. The keystore
    // drops such keys even in Raw mode. Only handle fully unprotected Data
    // safes here. MACs and encrypted bags always go through the strict reader.
    if let Some(bags) = plain_bags(data)? {
        let mut key = None;
        let mut certs = Vec::new();
        for bag in bags {
            let value = Zeroizing::new(bag.bag_value);
            let field = AnyRef::from_der(&value).map_err(|_| INVALID)?;
            if field.tag() != BAG_VALUE {
                return Err(INVALID.into());
            }
            match bag.bag_id {
                PKCS_12_KEY_BAG_OID => {
                    if key.is_some() {
                        return Err(MANY_KEYS.into());
                    }
                    key = Some(Zeroizing::new(field.value().to_vec()));
                }
                PKCS_12_CERT_BAG_OID => {
                    let cert = CertBag::from_der(field.value()).map_err(|_| INVALID)?;
                    if cert.cert_id != PKCS_12_X509_CERT_OID {
                        return Err(INVALID.into());
                    }
                    certs.push(cert.cert_value);
                }
                _ => return Err("不支持的 P12 条目，请单独导出一个签名身份".into()),
            }
        }
        return identify(&key.ok_or(NO_KEY)?, certs.iter().map(|c| c.as_bytes()));
    }
    let store =
        KeyStore::from_pkcs12(data, password, Pkcs12ImportPolicy::Strict).map_err(|_| INVALID)?;
    let mut chains = store.entries().filter_map(|(_, e)| match e {
        KeyStoreEntry::PrivateKeyChain(chain) => Some(chain),
        _ => None,
    });
    let chain = chains.next().ok_or(NO_KEY)?;
    if chains.next().is_some() {
        return Err(MANY_KEYS.into());
    }
    let leaf = chain.certs().first().ok_or("P12 缺少签名证书")?;
    identify(chain.key().as_der(), [leaf.as_der()])
}

fn plain_bags(data: &[u8]) -> Result<Option<SafeContents>> {
    let pfx = Pfx::from_der(data).map_err(|_| INVALID)?;
    let is_data =
        |info: &ContentInfo| info.content_type == ID_DATA && info.content.tag() == Tag::OctetString;
    if pfx.mac_data.is_some() || !is_data(&pfx.auth_safe) {
        return Ok(None);
    }
    let safes = AuthenticatedSafe::from_der(pfx.auth_safe.content.value()).map_err(|_| INVALID)?;
    let mut bags = Vec::new();
    for safe in safes {
        if !is_data(&safe) {
            return Ok(None);
        }
        bags.extend(SafeContents::from_der(safe.content.value()).map_err(|_| INVALID)?);
    }
    if bags
        .iter()
        .any(|b| b.bag_id == pkcs12::PKCS_12_PKCS8_KEY_BAG_OID)
    {
        return Ok(None);
    }
    Ok(Some(bags))
}

fn identify<'a>(key: &[u8], certs: impl IntoIterator<Item = &'a [u8]>) -> Result<Imported> {
    let key = RsaPrivateKey::from_pkcs8_der(key).map_err(|_| "P12 需要有效的 RSA 私钥")?;
    key.validate().map_err(|_| "P12 中的 RSA 私钥无效")?;
    let public = key.to_public_key().to_pkcs1_der()?;
    let mut matched = None;
    for der in certs {
        let cert = Certificate::from_der(der).map_err(|_| "P12 中的证书无效")?;
        let spki = cert.tbs_certificate.subject_public_key_info;
        if spki.subject_public_key.as_bytes() == Some(public.as_bytes()) {
            if matched.is_some() {
                return Err("P12 中有多张证书匹配该私钥，请单独导出目标证书".into());
            }
            matched = Some(profiles::fingerprint(der));
        }
    }
    let fingerprint = matched.ok_or("P12 缺少与私钥匹配的签名证书")?;
    Ok(Imported { key, fingerprint })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use isideload::sideload::cert_identity::{APPLE_ROOT, CertificateIdentity};
    use pkcs12::cms::der::{Any, Encode, asn1::OctetString, oid::ObjectIdentifier};
    use rsa::{pkcs1v15::SigningKey, pkcs8::EncodePrivateKey, sha2::Sha256};
    use x509_cert::{
        builder::{Builder, CertificateBuilder, Profile},
        der::Encode as _,
        time::Validity,
    };

    pub(crate) fn fixture() -> CertificateIdentity {
        let key = RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 1024).unwrap();
        let signer = SigningKey::<Sha256>::new(key.clone());
        let certificate = CertificateBuilder::new(
            Profile::Root,
            1u32.into(),
            Validity::from_now(std::time::Duration::from_secs(3600)).unwrap(),
            "CN=SideRescue Test".parse().unwrap(),
            x509_cert::spki::SubjectPublicKeyInfoOwned::from_key(key.to_public_key()).unwrap(),
            &signer,
        )
        .unwrap()
        .build()
        .unwrap();
        CertificateIdentity {
            machine_id: "fixture".into(),
            machine_name: "SideStore".into(),
            private_key: key,
            certificate,
        }
    }

    // CodeSignKit PKCS12Builder writes one attribute-free bag per Data safe.
    fn data_info(bytes: Vec<u8>) -> ContentInfo {
        ContentInfo {
            content_type: ID_DATA,
            content: Any::new(Tag::OctetString, bytes).unwrap(),
        }
    }

    fn bag(id: ObjectIdentifier, inner: &[u8]) -> ContentInfo {
        let fields = vec![
            Any::encode_from(&id).unwrap(),
            Any::new(BAG_VALUE, inner).unwrap(),
        ];
        data_info(vec![fields].to_der().unwrap())
    }

    fn cert(der: &[u8]) -> ContentInfo {
        let bag_value = CertBag {
            cert_id: PKCS_12_X509_CERT_OID,
            cert_value: OctetString::new(der).unwrap(),
        };
        bag(PKCS_12_CERT_BAG_OID, &bag_value.to_der().unwrap())
    }

    fn archive(safes: Vec<ContentInfo>) -> Vec<u8> {
        Pfx {
            version: pkcs12::pfx::Version::V3,
            auth_safe: data_info(safes.to_der().unwrap()),
            mac_data: None,
        }
        .to_der()
        .unwrap()
    }

    pub(crate) fn unprotected_invalid_key() -> Vec<u8> {
        archive(vec![bag(PKCS_12_KEY_BAG_OID, &[0x30, 0])])
    }

    #[test]
    fn sidestore_without_local_key_id() {
        let id = fixture();
        let der = id.certificate.to_der().unwrap();
        let key = bag(
            PKCS_12_KEY_BAG_OID,
            id.private_key.to_pkcs8_der().unwrap().as_bytes(),
        );
        let bytes = archive(vec![key.clone(), cert(&der)]);
        assert!(has_unprotected_key(&bytes));
        for password in ["", "test"] {
            let imported = parse(&bytes, password).unwrap();
            assert!(imported.key == id.private_key);
            assert_eq!(imported.fingerprint, profiles::fingerprint(&der));
        }
        let chain = archive(vec![cert(APPLE_ROOT), cert(&der), key.clone()]);
        assert_eq!(
            parse(&chain, "").unwrap().fingerprint,
            profiles::fingerprint(&der)
        );
        for (bags, reason) in [
            (vec![cert(&der)], NO_KEY),
            (vec![key.clone(), key.clone(), cert(&der)], MANY_KEYS),
            (vec![key.clone(), cert(APPLE_ROOT)], "匹配"),
            (vec![key, cert(&der), cert(&der)], "多张"),
        ] {
            assert!(
                parse(&archive(bags), "")
                    .err()
                    .unwrap()
                    .to_string()
                    .contains(reason)
            );
        }
    }

    #[tokio::test]
    async fn protected_archive_requires_the_correct_password_and_intact_mac() {
        let id = fixture();
        let bytes = id.as_p12("fixture-password").await.unwrap();
        assert!(!has_unprotected_key(&bytes));
        let imported = parse(&bytes, "fixture-password").unwrap();
        assert!(imported.key == id.private_key);
        assert_eq!(
            imported.fingerprint,
            profiles::fingerprint(&id.certificate.to_der().unwrap())
        );
        assert!(parse(&bytes, "wrong").is_err());
        let mut damaged = Pfx::from_der(&bytes).unwrap();
        damaged.mac_data.as_mut().unwrap().mac.digest = OctetString::new([0; 32]).unwrap();
        assert!(parse(&damaged.to_der().unwrap(), "fixture-password").is_err());

        // A MAC is binding even when the bags themselves are unencrypted.
        let key = bag(
            PKCS_12_KEY_BAG_OID,
            id.private_key.to_pkcs8_der().unwrap().as_bytes(),
        );
        let plain = archive(vec![key, cert(&id.certificate.to_der().unwrap())]);
        damaged.auth_safe = Pfx::from_der(&plain).unwrap().auth_safe;
        let bytes = damaged.to_der().unwrap();
        assert!(!has_unprotected_key(&bytes));
        assert!(parse(&bytes, "fixture-password").is_err());
    }
}
