use std::collections::BTreeMap;

use apple_codesign_quick::{
    BundleSigningSettings, ProvisioningProfile, RustCryptoCmsSigner, bundle::ResourceHashes,
    sign_bundle,
};

use rootcause::prelude::*;
use tracing::warn;

use crate::{
    dev::{app_ids::Profile, teams::DeveloperTeam},
    sideload::{
        application::{Application, SpecialApp},
        cert_identity::CertificateIdentity,
        entitlements,
    },
};

pub async fn sign<F, Fut>(
    app: &mut Application,
    cert_identity: &CertificateIdentity,
    main_provisioning_profile: &Profile,
    all_profiles: &[(String, Profile)],
    special: &Option<SpecialApp>,
    team: &DeveloperTeam,
    progress_callback: Option<F>,
    resource_hashes: Option<&ResourceHashes>,
    extension_requests: Option<&BTreeMap<String, plist::Dictionary>>,
) -> Result<(), Report>
where
    F: Fn(f32) -> Fut,
    Fut: Future<Output = ()>,
{
    let profile = ProvisioningProfile::parse(main_provisioning_profile.encoded_profile.as_ref())?;
    let certificate_chain = cert_identity.profile_to_certificate_chain(&profile)?;

    let signer = RustCryptoCmsSigner::new(
        cert_identity.private_key.clone(),
        cert_identity.certificate.clone(),
        certificate_chain,
    );
    if let Some(callback) = &progress_callback {
        callback(0.4).await;
    }

    let shared_keychain = if matches!(
        special,
        Some(SpecialApp::SideStoreLc) | Some(SpecialApp::LiveContainer)
    ) {
        Some(livecontainer_keychain_groups(&team.team_id))
    } else {
        None
    };
    let live_process = shared_keychain.as_ref().and_then(|_| {
        all_profiles
            .iter()
            .find(|(id, _)| id.ends_with("LiveProcess"))
            .map(|(id, _)| id)
    });
    if shared_keychain.is_some() && live_process.is_none() {
        warn!("Could not find LiveProcess profile");
    }

    let entitlements =
        entitlements::for_signing(profile.entitlements(), shared_keychain.as_deref())
            .map_err(|error| report!(error))?;
    let mut settings = BundleSigningSettings::new(&team.team_id, entitlements, Some(&signer));
    settings.resource_hashes = resource_hashes;
    settings.embedded_mobileprovision = Some(main_provisioning_profile.encoded_profile.as_ref());

    settings.embedded_mobileprovisions_by_bundle_id = all_profiles
        .iter()
        .map(|(bundle_id, data)| (bundle_id.clone(), data.encoded_profile.as_ref()))
        .collect::<BTreeMap<_, _>>();
    settings.entitlements_by_bundle_id = all_profiles
        .iter()
        .map(|(bundle_id, data)| {
            let profile = ProvisioningProfile::parse(data.encoded_profile.as_ref())?;
            let shared = shared_keychain
                .as_deref()
                .filter(|_| Some(bundle_id) == live_process);
            let claims = match extension_requests {
                Some(requests) if shared.is_none() => {
                    let requested = requests
                        .get(bundle_id)
                        .ok_or_else(|| report!("Missing original extension entitlements"))?;
                    entitlements::for_extension(profile.entitlements(), requested)
                }
                _ => entitlements::for_signing(profile.entitlements(), shared),
            }
            .map_err(|error| report!(error))?;
            Ok((bundle_id.clone(), claims))
        })
        .collect::<Result<_, Report>>()?;

    if let Some(callback) = &progress_callback {
        callback(0.5).await;
    }

    Ok(sign_bundle(&app.bundle.bundle_dir, &settings)?)
}

fn livecontainer_keychain_groups(team: &str) -> Vec<String> {
    let base = format!("{team}.com.kdt.livecontainer.shared");
    std::iter::once(base.clone())
        .chain((1..128).map(|number| format!("{base}.{number}")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist::{Dictionary, Value};

    #[test]
    fn livecontainer_and_liveprocess_keep_explicit_shared_groups() {
        let groups = livecontainer_keychain_groups("TEAM");
        assert_eq!(groups.len(), 128);
        assert_eq!(groups[0], "TEAM.com.kdt.livecontainer.shared");
        assert_eq!(groups[127], "TEAM.com.kdt.livecontainer.shared.127");

        let mut profile = Dictionary::new();
        profile.insert(
            "keychain-access-groups".into(),
            Value::Array(vec!["TEAM.*".into()]),
        );
        for id in [
            "TEAM.com.kdt.livecontainer",
            "TEAM.com.kdt.livecontainer.LiveProcess",
        ] {
            profile.insert("application-identifier".into(), id.into());
            let signed = entitlements::for_signing(&profile, Some(&groups)).unwrap();
            let signed_groups: Vec<_> = signed["keychain-access-groups"]
                .as_array()
                .unwrap()
                .iter()
                .map(|group| group.as_string().unwrap())
                .collect();
            assert_eq!(signed_groups, groups);
        }
        profile.insert(
            "keychain-access-groups".into(),
            Value::Array(vec!["OTHER.*".into()]),
        );
        assert!(entitlements::for_signing(&profile, Some(&groups)).is_err());
    }
}
