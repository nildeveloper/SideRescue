//! Conservative projection of installed apps and device profiles. A matching
//! profile is evidence of a development-signing candidate, not proof of the
//! installed executable's signer or effective expiry.
use crate::{
    Result,
    device::{App, PluginSignatures},
    ipa::ExtensionMode,
    profiles::{self, Profile},
    recovery::InstallModes,
    storage::Workspace,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const REFRESH_LIMIT: usize = 32;

#[derive(Clone, Serialize)]
pub struct Component {
    pub bundle_id: String,
    pub expiration: String,
    pub history_count: usize,
}
#[derive(Clone, Serialize)]
pub struct ManagedApp {
    pub id: String,
    pub name: String,
    pub version: String,
    pub team: String,
    pub extension_mode: Option<ExtensionMode>,
    // Some(0) means iOS reported independent extensions only. None means
    // this projection used a saved installation or the legacy prefix rule.
    pub shared_extensions: Option<usize>,
    pub missing_extensions: Vec<String>,
    pub components: Vec<Component>,
    pub expiration: String,
}

fn eligible(p: &Profile, udid: &str) -> bool {
    p.development && !p.bundle_id.contains('*') && !p.certs.is_empty() && p.devices.contains(udid)
}
fn child_of(id: &str, parent: &str) -> bool {
    id.strip_prefix(parent)
        .is_some_and(|tail| tail.starts_with('.') && tail.len() > 1)
}
fn matches_identity(app: &App, p: &Profile) -> bool {
    app.development != Some(false)
        && app.team.as_ref().is_none_or(|t| t == &p.team)
        && app.application_identifier.as_ref().is_none_or(|id| {
            let Some((prefix, bundle)) = id.split_once('.') else {
                return false;
            };
            bundle == app.id
                && p.prefixes.contains(prefix)
                && p.entitlements
                    .get("application-identifier")
                    .and_then(plist::Value::as_string)
                    .and_then(|value| value.split_once('.'))
                    == Some((prefix, p.bundle_id.as_str()))
        })
}

pub(crate) fn matches_main(app: &App, p: &Profile) -> bool {
    p.bundle_id == app.id && matches_identity(app, p)
}

pub(crate) fn renewal_candidates<'a>(
    profiles: &'a [Profile],
    new: &Profile,
    udid: &str,
    owner: &App,
) -> Vec<&'a Profile> {
    profiles
        .iter()
        .filter(|p| {
            p.bundle_id == new.bundle_id
                && p.team == new.team
                && eligible(p, udid)
                && matches_identity(owner, p)
        })
        .collect()
}

pub fn device_apps(
    ws: &Workspace,
    installed: &[App],
    profiles: &[Profile],
    udid: &str,
) -> Result<Vec<ManagedApp>> {
    Ok(apps(
        installed,
        profiles,
        udid,
        &InstallModes::read(ws, udid)?,
    ))
}

fn apps(apps: &[App], profiles: &[Profile], udid: &str, modes: &InstallModes) -> Vec<ManagedApp> {
    let eligible_profiles: Vec<_> = profiles.iter().filter(|p| eligible(p, udid)).collect();
    let mut result = Vec::new();
    for app in apps {
        let teams: BTreeSet<_> = eligible_profiles
            .iter()
            .filter(|p| matches_main(app, p))
            .map(|p| p.team.as_str())
            .collect();
        if teams.len() != 1 {
            continue;
        }
        let team = *teams.first().unwrap();
        let saved = modes.get(app, team);
        let (expected, shared_extensions, extension_mode) = match &app.plugins {
            PluginSignatures::Known {
                shared,
                independent,
            } => {
                let mode = match (shared.len(), independent.is_empty()) {
                    (_, true) => Some(ExtensionMode::MainProfile),
                    (0, _)
                        if saved.is_some_and(|s| {
                            s.mode == ExtensionMode::Custom && s.registered().eq(independent.keys())
                        }) =>
                    {
                        Some(ExtensionMode::Custom)
                    }
                    (0, _) => Some(ExtensionMode::Separate),
                    _ => None, // Mixed signing identities cannot be described by a single installation mode.
                };
                (
                    Some(independent.keys().collect::<BTreeSet<_>>()),
                    Some(shared.len()),
                    mode,
                )
            }
            _ => (
                saved.map(|s| s.registered().collect()),
                None,
                saved.map(|s| s.mode),
            ),
        };
        let mut groups: BTreeMap<&str, Vec<&Profile>> = BTreeMap::new();
        for &p in &eligible_profiles {
            if p.team != team || !matches_identity(app, p) {
                continue;
            }
            // A descendant of a separately installed app must never be treated
            // as an extension of this app. Prefix matching is only a candidate.
            let belongs = p.bundle_id == app.id
                || (child_of(&p.bundle_id, &app.id)
                    && expected
                        .as_ref()
                        .is_none_or(|ids| ids.contains(&p.bundle_id))
                    && !apps.iter().any(|other| {
                        other.id != app.id
                            && child_of(&other.id, &app.id)
                            && (p.bundle_id == other.id || child_of(&p.bundle_id, &other.id))
                    }));
            if belongs {
                groups.entry(&p.bundle_id).or_default().push(p);
            }
        }
        let missing_extensions = expected
            .into_iter()
            .flatten()
            .filter(|id| !groups.contains_key(id.as_str()))
            .cloned()
            .collect();
        let mut components = Vec::new();
        let mut earliest: Option<&Profile> = None;
        for (id, candidates) in groups {
            let newest = profiles::latest(&candidates)
                .max_by_key(|p| p.date)
                .unwrap();
            if earliest.is_none_or(|p| newest.date < p.date) {
                earliest = Some(newest);
            }
            components.push(Component {
                bundle_id: id.into(),
                expiration: newest.expiration.clone(),
                history_count: candidates.len(),
            });
        }
        if let Some(earliest) = earliest {
            result.push(ManagedApp {
                id: app.id.clone(),
                name: app.name.clone(),
                version: app.version.clone(),
                team: team.into(),
                extension_mode,
                shared_extensions,
                missing_extensions,
                components,
                expiration: earliest.expiration.clone(),
            });
        }
    }
    result.sort_by(|a, b| a.expiration.cmp(&b.expiration).then(a.name.cmp(&b.name)));
    result
}

fn find_app<'a>(apps: &'a [ManagedApp], id: &str, team: &str) -> Result<&'a ManagedApp> {
    let app = apps
        .iter()
        .find(|app| app.id == id && app.team == team)
        .ok_or("应用已变化或不属于当前团队，请刷新列表")?;
    if !app.missing_extensions.is_empty() {
        return Err(format!(
            "应用 {id} 缺少可核对的扩展描述文件，无法完整续签。{}",
            app.missing_extensions.join("、")
        )
        .into());
    }
    Ok(app)
}

pub fn select<'a>(
    apps: &'a [ManagedApp],
    ids: &[String],
    team: &str,
) -> Result<(Vec<&'a ManagedApp>, Vec<String>)> {
    if ids.is_empty() || ids.len() > REFRESH_LIMIT {
        return Err("请选择 1–32 个自签应用".into());
    }
    let mut selected = Vec::new();
    let mut components = BTreeSet::new();
    for id in ids.iter().collect::<BTreeSet<_>>() {
        let app = find_app(apps, id, team)?;
        components.extend(app.components.iter().map(|p| p.bundle_id.clone()));
        selected.push(app);
    }
    if components.is_empty() || components.len() > REFRESH_LIMIT {
        return Err("单次最多处理 32 个 App/扩展描述文件，请分批刷新".into());
    }
    Ok((selected, components.into_iter().collect()))
}

#[derive(Default)]
pub struct RefreshBatch {
    pub app_ids: Vec<String>,
    pub component_ids: BTreeSet<String>,
}

pub fn refresh_batches(
    apps: &[ManagedApp],
    ids: &[String],
    team: &str,
) -> Result<Vec<RefreshBatch>> {
    let mut batches = Vec::new();
    let mut batch = RefreshBatch::default();
    let mut seen = BTreeSet::new();
    for id in ids.iter().filter(|id| seen.insert(id.as_str())) {
        let app = find_app(apps, id, team)?;
        let app_components: BTreeSet<_> =
            app.components.iter().map(|p| p.bundle_id.clone()).collect();
        if app_components.is_empty() || app_components.len() > REFRESH_LIMIT {
            return Err(format!("应用 {id} 的描述文件数量超出单批范围（1–32 份）").into());
        }
        if batch.app_ids.len() == REFRESH_LIMIT
            || batch.component_ids.union(&app_components).count() > REFRESH_LIMIT
        {
            batches.push(std::mem::take(&mut batch));
        }
        batch.app_ids.push(id.clone());
        batch.component_ids.extend(app_components);
    }
    if !batch.app_ids.is_empty() {
        batches.push(batch);
    }
    Ok(batches)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};
    fn app(id: &str, team: Option<&str>, development: Option<bool>) -> App {
        App {
            id: id.into(),
            name: id.into(),
            version: "1".into(),
            team: team.map(str::to_owned),
            development,
            application_identifier: None,
            access_groups: None,
            plugins: Default::default(),
        }
    }
    fn profile(id: &str, team: &str, n: u64) -> Profile {
        Profile {
            uuid: format!("{id}-{team}-{n}"),
            team: team.into(),
            bundle_id: id.into(),
            expiration: format!("2027-01-{n:02}T00:00:00Z"),
            certs: BTreeSet::from(["cert".into()]),
            devices: BTreeSet::from(["device".into()]),
            prefixes: BTreeSet::from([team.into()]),
            entitlements: plist::Dictionary::from_iter([(
                "application-identifier",
                format!("{team}.{id}"),
            )]),
            date: UNIX_EPOCH + Duration::from_secs(n),
            created: None,
            development: true,
        }
    }
    #[test]
    fn filters_and_groups_without_orphans_or_independent_apps() {
        let installed = vec![
            app("test.app", Some("T"), Some(true)),
            app("test.app.other", Some("T"), Some(true)),
            app("store", Some("T"), Some(false)),
            app("normal", None, None),
        ];
        let mut p = vec![
            profile("test.app", "T", 1),
            profile("test.app", "T", 8),
            profile("test.app.widget", "T", 6),
            profile("test.app.other", "T", 4),
            profile("test.app.other.widget", "T", 3),
            profile("store", "T", 5),
            profile("uninstalled", "T", 8),
            profile("test.app.widget", "X", 9),
        ];
        let mut unrelated = profile("test.app.foreign", "T", 9);
        unrelated.devices = BTreeSet::from(["other".into()]);
        p.push(unrelated);
        let found = apps(&installed, &p, "device", &InstallModes::default());
        assert_eq!(found.len(), 2);
        let main = found.iter().find(|a| a.id == "test.app").unwrap();
        assert_eq!(
            main.components
                .iter()
                .map(|p| p.bundle_id.as_str())
                .collect::<Vec<_>>(),
            vec!["test.app", "test.app.widget"]
        );
        assert_eq!(main.components[0].history_count, 2);
        assert_eq!(main.expiration, "2027-01-06T00:00:00Z");
        assert_eq!(
            select(&found, &["test.app".into()], "T").unwrap().1.len(),
            2
        );
        assert!(select(&found, &["test.app".into()], "X").is_err());
        assert!(select(&found, &["uninstalled".into()], "T").is_err());
    }
    #[test]
    fn confirmed_install_scope_survives_restart_and_drives_both_refresh_paths() {
        let root = crate::storage::Scratch::new(&std::env::temp_dir()).unwrap();
        let ws = Workspace::open(root.0.clone()).unwrap();
        let mut installed = [app("test.app", Some("T"), Some(true))];
        installed[0].application_identifier = Some("T.test.app".into());
        let mut main = profile("test.app", "T", 8);
        main.entitlements
            .insert("application-identifier".into(), "T.test.app".into());
        let profiles = [
            main,
            profile("test.app.widget", "T", 6),
            profile("test.app.old", "T", 1),
        ];
        let ids = ["test.app".to_owned()];
        let mut signed = crate::ipa::tests::verified_fixture();

        for mode in [
            ExtensionMode::Separate,
            ExtensionMode::MainProfile,
            ExtensionMode::Remove,
            ExtensionMode::Custom,
        ] {
            let own_profile = matches!(mode, ExtensionMode::Separate | ExtensionMode::Custom);
            signed.profiles = profiles[..if own_profile { 2 } else { 1 }].to_vec();
            signed.extensions = if mode == ExtensionMode::Remove {
                BTreeMap::new()
            } else {
                BTreeMap::from([("test.app.widget".into(), crate::ipa::tests::empty_groups())])
            };
            InstallModes::record(&ws, "device", &installed, &ids[0], mode, &signed).unwrap();
            let reopened = Workspace::open(root.0.clone()).unwrap();
            let found = device_apps(&reopened, &installed, &profiles, "device").unwrap();
            assert_eq!(found[0].extension_mode, Some(mode));
            assert_eq!(
                found[0].expiration,
                profiles[usize::from(own_profile)].expiration
            );
            let web = select(&found, &ids, "T").unwrap().1;
            let cli = refresh_batches(&found, &ids, "T").unwrap();
            assert_eq!(
                web,
                signed
                    .profiles
                    .iter()
                    .map(|p| p.bundle_id.clone())
                    .collect::<Vec<_>>()
            );
            assert_eq!(cli[0].component_ids, web.into_iter().collect());
        }
        // A failed readback must not replace the last confirmed selection.
        assert!(
            InstallModes::record(&ws, "device", &[], &ids[0], ExtensionMode::Remove, &signed)
                .is_err()
        );
        let missing = device_apps(&ws, &installed, &profiles[..1], "device").unwrap();
        assert_eq!(missing[0].missing_extensions, ["test.app.widget"]);
        assert!(select(&missing, &ids, "T").is_err());
        assert!(refresh_batches(&missing, &ids, "T").is_err());
        let mut independent = installed.to_vec();
        independent.push(app("test.app.widget", Some("T"), Some(true)));
        let found = device_apps(&ws, &independent, &profiles, "device").unwrap();
        assert!(select(&found, &ids, "T").is_err());
        assert!(select(&found, &["test.app.widget".into()], "T").is_ok());
        assert!(
            InstallModes::read(&ws, "second")
                .unwrap()
                .get(&installed[0], "T")
                .is_none()
        );
        assert!(
            InstallModes::read(&ws, "device")
                .unwrap()
                .get(&installed[0], "OTHER")
                .is_none()
        );
        installed[0].version = "2".into();
        let legacy = device_apps(&ws, &installed, &profiles, "device").unwrap();
        assert_eq!(legacy[0].extension_mode, None);
        assert_eq!(legacy[0].components.len(), 3);
    }

    #[test]
    fn device_signing_overrides_saved_mode_and_ignores_stale_extension_profiles() {
        let root = crate::storage::Scratch::new(&std::env::temp_dir()).unwrap();
        let ws = Workspace::open(root.0.clone()).unwrap();
        let mut installed = app("test.app", Some("T"), Some(true));
        installed.application_identifier = Some("T.test.app".into());
        let ids = [installed.id.clone()];
        let mut previous = profile("test.app", "T", 21);
        previous.created = Some(UNIX_EPOCH);
        let mut main = profile("test.app", "T", 8);
        main.created = Some(UNIX_EPOCH + Duration::from_secs(3600));
        let profiles = [
            previous,
            main,
            profile("test.app.widget", "T", 1),
            profile("test.app.share", "T", 5),
        ];
        let mut signed = crate::ipa::tests::verified_fixture();
        signed.profiles = vec![profiles[1].clone(), profiles[2].clone()];
        signed
            .extensions
            .insert("test.app.widget".into(), crate::ipa::tests::empty_groups());
        InstallModes::record(
            &ws,
            "device",
            std::slice::from_ref(&installed),
            &ids[0],
            ExtensionMode::Separate,
            &signed,
        )
        .unwrap();
        let project = |app: &App, profiles: &[Profile]| {
            device_apps(&ws, std::slice::from_ref(app), profiles, "device").unwrap()
        };

        installed.plugins = PluginSignatures::Known {
            shared: BTreeMap::from([
                ("test.app.widget".into(), None),
                ("test.app.share".into(), None),
            ]),
            independent: BTreeMap::new(),
        };
        let shared = project(&installed, &profiles);
        assert_eq!(shared[0].shared_extensions, Some(2));
        assert_eq!(shared[0].extension_mode, Some(ExtensionMode::MainProfile));
        assert_eq!(shared[0].expiration, profiles[1].expiration);
        assert_eq!(shared[0].components[0].history_count, 2);
        assert_eq!(select(&shared, &ids, "T").unwrap().1, ids);
        assert_eq!(
            refresh_batches(&shared, &ids, "T").unwrap()[0]
                .component_ids
                .len(),
            1
        );
        installed.plugins = PluginSignatures::Known {
            shared: BTreeMap::from([("test.app.widget".into(), None)]),
            independent: BTreeMap::from([("test.app.share".into(), None)]),
        };
        let mixed = project(&installed, &profiles);
        assert_eq!(mixed[0].extension_mode, None);
        assert_eq!(mixed[0].expiration, profiles[3].expiration);
        assert_eq!(
            select(&mixed, &ids, "T").unwrap().1,
            ["test.app", "test.app.share"]
        );
        assert_eq!(
            refresh_batches(&mixed, &ids, "T").unwrap()[0].component_ids,
            BTreeSet::from(["test.app".into(), "test.app.share".into()])
        );
        assert!(select(&project(&installed, &profiles[..3]), &ids, "T").is_err());
        installed.plugins = PluginSignatures::Incomplete;
        let fallback = project(&installed, &profiles);
        assert_eq!(fallback[0].shared_extensions, None);
        assert_eq!(
            select(&fallback, &ids, "T").unwrap().1,
            ["test.app", "test.app.widget"]
        );
    }

    #[test]
    fn unknown_team_needs_unique_exact_development_profile() {
        let installed = vec![
            app("test.app", None, None),
            app("wildcard.only", None, None),
        ];
        let p = vec![
            profile("test.app", "T", 1),
            profile("test.app", "X", 2),
            profile("wildcard.*", "T", 4),
        ];
        assert!(apps(&installed, &p, "device", &InstallModes::default()).is_empty());
        assert_eq!(
            apps(&installed, &p[..1], "device", &InstallModes::default()).len(),
            1
        );
    }
    #[test]
    fn rejects_explicit_application_identifier_mismatch() {
        let mut installed = app("test.app", Some("T"), Some(true));
        installed.application_identifier = Some("X.test.app".into());
        assert!(
            apps(
                &[installed],
                &[profile("test.app", "T", 1)],
                "device",
                &InstallModes::default()
            )
            .is_empty()
        );
    }

    #[test]
    fn renewal_excludes_profiles_incompatible_with_known_device_or_app_identity() {
        let mut installed = app("test.app", Some("T"), Some(true));
        installed.application_identifier = Some("T.test.app".into());
        let current = profile("test.app", "T", 1);
        let mut other_device = profile("test.app", "T", 2);
        other_device.devices = BTreeSet::from(["other-device".into()]);
        let mut other_prefix = profile("test.app", "T", 3);
        other_prefix.prefixes = BTreeSet::from(["OTHER".into()]);
        let mut other_key = profile("test.app", "T", 4);
        other_key.certs = BTreeSet::from(["other-cert".into()]);
        let profiles = [current, other_device, other_prefix, other_key];

        let candidates = renewal_candidates(&profiles, &profiles[0], "device", &installed);
        assert_eq!(
            candidates
                .iter()
                .map(|p| p.uuid.as_str())
                .collect::<Vec<_>>(),
            ["test.app-T-1", "test.app-T-4"]
        );
        installed.application_identifier = None;
        assert_eq!(
            renewal_candidates(&profiles, &profiles[0], "device", &installed).len(),
            3
        );
    }
}
