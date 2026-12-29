//! Conservative projection of installed apps and device profiles. A matching
//! profile is evidence of a development-signing candidate, not proof of the
//! installed executable's signer or effective expiry.
use crate::{Result, device::App, profiles::Profile};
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
pub(crate) fn matches_main(app: &App, p: &Profile) -> bool {
    p.bundle_id == app.id
        && app.development != Some(false)
        && app.team.as_ref().is_none_or(|t| t == &p.team)
        && app.application_identifier.as_ref().is_none_or(|id| {
            id.split_once('.')
                .is_some_and(|(prefix, bundle)| bundle == app.id && p.prefixes.contains(prefix))
        })
}

pub(crate) fn renewal_candidates<'a>(
    profiles: &'a [Profile],
    new: &Profile,
    udid: &str,
    app: Option<&App>,
) -> Vec<&'a Profile> {
    profiles
        .iter()
        .filter(|p| {
            p.bundle_id == new.bundle_id
                && p.team == new.team
                // An explicit device list for a development profile rules out
                // profiles for other devices. Keep ambiguous records for validation.
                && (!p.development || p.devices.is_empty() || p.devices.contains(udid))
                && app.is_none_or(|app| matches_main(app, p))
        })
        .collect()
}

pub fn apps(apps: &[App], profiles: &[Profile], udid: &str) -> Vec<ManagedApp> {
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
        let mut groups: BTreeMap<&str, Vec<&Profile>> = BTreeMap::new();
        for &p in &eligible_profiles {
            if p.team != team {
                continue;
            }
            // A descendant of a separately installed app must never be treated
            // as an extension of this app. Prefix matching is only a candidate.
            let belongs = matches_main(app, p)
                || (child_of(&p.bundle_id, &app.id)
                    && !apps.iter().any(|other| {
                        other.id != app.id
                            && child_of(&other.id, &app.id)
                            && (p.bundle_id == other.id || child_of(&p.bundle_id, &other.id))
                    }));
            if belongs {
                groups.entry(&p.bundle_id).or_default().push(p);
            }
        }
        let mut components = Vec::new();
        let mut earliest: Option<&Profile> = None;
        for (id, candidates) in groups {
            let newest = *candidates.iter().max_by_key(|p| p.date).unwrap();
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
                components,
                expiration: earliest.expiration.clone(),
            });
        }
    }
    result.sort_by(|a, b| a.expiration.cmp(&b.expiration).then(a.name.cmp(&b.name)));
    result
}

fn find_app<'a>(apps: &'a [ManagedApp], id: &str, team: &str) -> Result<&'a ManagedApp> {
    apps.iter()
        .find(|app| app.id == id && app.team == team)
        .ok_or_else(|| "应用已变化或不属于当前团队，请刷新列表".into())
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
            entitlements: plist::Dictionary::new(),
            date: UNIX_EPOCH + Duration::from_secs(n),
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
        let found = apps(&installed, &p, "device");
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
        assert!(apps(&installed, &p, "device").is_empty());
        assert_eq!(apps(&installed, &p[..1], "device").len(), 1);
    }
    #[test]
    fn rejects_explicit_application_identifier_mismatch() {
        let mut installed = app("test.app", Some("T"), Some(true));
        installed.application_identifier = Some("X.test.app".into());
        assert!(apps(&[installed], &[profile("test.app", "T", 1)], "device").is_empty());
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

        let candidates = renewal_candidates(&profiles, &profiles[0], "device", Some(&installed));
        assert_eq!(
            candidates
                .iter()
                .map(|p| p.uuid.as_str())
                .collect::<Vec<_>>(),
            ["test.app-T-1", "test.app-T-4"]
        );
        assert_eq!(
            renewal_candidates(&profiles, &profiles[0], "device", None).len(),
            3
        );
    }
}
