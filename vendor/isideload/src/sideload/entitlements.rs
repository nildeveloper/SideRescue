use plist::{Dictionary, Value};
use std::collections::BTreeSet;

const KEYCHAIN_GROUPS: &str = "keychain-access-groups";
const APP_GROUPS: &str = "com.apple.security.application-groups";

#[derive(Debug, thiserror::Error)]
pub enum DataAccessGroupError {
    #[error("{0} 的组列表格式无效")]
    InvalidGroupList(&'static str),
    #[error("{0} 包含签名不能声明的通配组，或超出了描述文件授权")]
    UnauthorizedGroup(&'static str),
    #[error("描述文件缺少用于生成具体钥匙串组的应用标识")]
    MissingConcreteAppId,
    #[error("描述文件未授权此应用使用任何具体钥匙串组")]
    NoConcreteKeychainGroup,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataAccessGroups {
    keychain: Vec<String>,
    app_groups: Vec<String>,
}

impl DataAccessGroups {
    pub fn read(entitlements: &Dictionary) -> Result<Self, DataAccessGroupError> {
        fn groups(
            entitlements: &Dictionary,
            key: &'static str,
        ) -> Result<Vec<String>, DataAccessGroupError> {
            let Some(value) = entitlements.get(key) else {
                return Ok(Vec::new());
            };
            let array = value
                .as_array()
                .ok_or(DataAccessGroupError::InvalidGroupList(key))?;
            array
                .iter()
                .map(|group| {
                    group
                        .as_string()
                        .filter(|group| !group.is_empty())
                        .map(str::to_owned)
                        .ok_or(DataAccessGroupError::InvalidGroupList(key))
                })
                .collect()
        }

        Ok(Self {
            keychain: groups(entitlements, KEYCHAIN_GROUPS)?,
            app_groups: groups(entitlements, APP_GROUPS)?,
        })
    }

    pub fn verify_profile(&self, profile: &Dictionary) -> Result<(), DataAccessGroupError> {
        let allowed = Self::read(profile)?;
        for (key, claims, rules) in [
            (KEYCHAIN_GROUPS, &self.keychain, &allowed.keychain),
            (APP_GROUPS, &self.app_groups, &allowed.app_groups),
        ] {
            if claims
                .iter()
                .any(|claim| !rules.iter().any(|rule| permits_group(rule, claim)))
            {
                return Err(DataAccessGroupError::UnauthorizedGroup(key));
            }
        }
        Ok(())
    }

    pub fn same_effective_groups(&self, other: &Self, app_id: &str) -> bool {
        self.app_groups == other.app_groups
            && self
                .effective_keychain_groups(app_id)
                .eq(other.effective_keychain_groups(app_id))
    }

    fn effective_keychain_groups<'a>(&'a self, app_id: &'a str) -> impl Iterator<Item = &'a str> {
        let mut seen = BTreeSet::new();
        // iOS uses the first group as the default and places the app ID before App Groups.
        self.keychain
            .iter()
            .map(String::as_str)
            .chain(std::iter::once(app_id))
            .chain(self.app_groups.iter().map(String::as_str))
            .filter(move |group| seen.insert(*group))
    }
}

fn permits_group(rule: &str, group: &str) -> bool {
    !group.is_empty()
        && !group.contains('*')
        && (rule == group
            || rule.strip_suffix(".*").is_some_and(|prefix| {
                !prefix.is_empty()
                    && !prefix.contains('*')
                    && group
                        .strip_prefix(prefix)
                        .and_then(|suffix| suffix.strip_prefix('.'))
                        .is_some_and(|suffix| !suffix.is_empty())
            }))
}

/// Limit the extension to its original requests under the selected profile.
pub fn for_extension(
    profile: &Dictionary,
    requested: &Dictionary,
) -> Result<Dictionary, DataAccessGroupError> {
    let (identity, prefix) = profile
        .get("application-identifier")
        .and_then(Value::as_string)
        .filter(|id| !id.contains('*'))
        .and_then(|id| {
            id.split_once('.')
                .filter(|(prefix, bundle)| !prefix.is_empty() && !bundle.is_empty())
                .map(|(prefix, _)| (id, prefix))
        })
        .ok_or(DataAccessGroupError::MissingConcreteAppId)?;
    let team = profile
        .get("com.apple.developer.team-identifier")
        .and_then(Value::as_string)
        .unwrap_or(prefix);
    let allowed = DataAccessGroups::read(profile)?;
    let original = DataAccessGroups::read(requested)?;
    let mut result = Dictionary::new();
    for (key, value) in profile {
        let claim = match key.as_str() {
            KEYCHAIN_GROUPS | APP_GROUPS => continue,
            "application-identifier" | "com.apple.developer.team-identifier" | "get-task-allow" => {
                value.clone()
            }
            _ => match (requested.get(key), value) {
                (Some(Value::Array(wanted)), Value::Array(allowed)) => {
                    let names: Vec<_> = wanted
                        .iter()
                        .filter(|v| allowed.contains(v))
                        .cloned()
                        .collect();
                    if names.is_empty() {
                        continue;
                    }
                    Value::Array(names)
                }
                (Some(original), _) if original == value => value.clone(),
                (Some(Value::String(_)), Value::String(_)) if key == "aps-environment" => {
                    value.clone()
                }
                _ => continue,
            },
        };
        result.insert(key.clone(), claim);
    }
    // Keep the original ordering (the first group is the default), using only the new prefix.
    let mut keychain = Vec::new();
    for group in original.keychain {
        let Some((source, suffix)) = group.split_once('.') else {
            return Err(DataAccessGroupError::InvalidGroupList(KEYCHAIN_GROUPS));
        };
        if source.is_empty() || suffix.is_empty() {
            return Err(DataAccessGroupError::InvalidGroupList(KEYCHAIN_GROUPS));
        }
        let name = if group == "com.apple.token" {
            group
        } else if suffix == "*" {
            identity.to_owned()
        } else {
            format!("{prefix}.{suffix}")
        };
        if !keychain.contains(&name) {
            keychain.push(name);
        }
    }
    let groups: Vec<_> = allowed
        .app_groups
        .into_iter()
        .filter(|group| {
            original
                .app_groups
                .iter()
                .any(|old| group == old || *group == format!("{old}.{team}"))
        })
        .collect();
    for (key, names) in [(KEYCHAIN_GROUPS, keychain), (APP_GROUPS, groups)] {
        if !names.is_empty() {
            result.insert(
                key.into(),
                Value::Array(names.into_iter().map(Value::String).collect()),
            );
        }
    }
    DataAccessGroups::read(&result)?.verify_profile(profile)?;
    Ok(result)
}

pub fn for_signing(
    profile: &Dictionary,
    shared_keychain: Option<&[String]>,
) -> Result<Dictionary, DataAccessGroupError> {
    let mut entitlements = profile.clone();
    let allowed = DataAccessGroups::read(profile)?;

    let keychain = if let Some(groups) = shared_keychain {
        Some(groups.to_vec())
    } else if allowed.keychain.iter().any(|group| group.contains('*')) {
        let app_id = profile
            .get("application-identifier")
            .and_then(Value::as_string)
            .filter(|id| {
                id.split_once('.').is_some_and(|(prefix, bundle)| {
                    !prefix.is_empty() && !bundle.is_empty() && !id.contains('*')
                })
            })
            .ok_or(DataAccessGroupError::MissingConcreteAppId)?;
        let mut groups = Vec::new();
        for rule in &allowed.keychain {
            let group = if rule.contains('*') {
                if !permits_group(rule, app_id) {
                    continue;
                }
                app_id
            } else {
                rule
            };
            if !groups.iter().any(|existing| existing == group) {
                groups.push(group.to_owned());
            }
        }
        if groups.is_empty() {
            return Err(DataAccessGroupError::NoConcreteKeychainGroup);
        }
        Some(groups)
    } else {
        None
    };

    if let Some(groups) = keychain {
        entitlements.insert(
            KEYCHAIN_GROUPS.into(),
            Value::Array(groups.into_iter().map(Value::String).collect()),
        );
    }
    DataAccessGroups::read(&entitlements)?.verify_profile(profile)?;
    Ok(entitlements)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(id: &str) -> Dictionary {
        [
            ("application-identifier".to_owned(), id.into()),
            (
                KEYCHAIN_GROUPS.to_owned(),
                Value::Array(vec![
                    "PREFIX.*".into(),
                    "com.apple.token".into(),
                    "OTHER.*".into(),
                ]),
            ),
            (
                APP_GROUPS.to_owned(),
                Value::Array(vec!["group.example.app".into()]),
            ),
        ]
        .into_iter()
        .collect()
    }

    #[test]
    fn each_target_uses_its_own_concrete_application_identifier() {
        for id in ["PREFIX.example.app", "PREFIX.example.app.widget"] {
            let profile = profile(id);
            let signed = for_signing(&profile, None).unwrap();
            let groups = DataAccessGroups::read(&signed).unwrap();
            assert_eq!(groups.keychain, [id, "com.apple.token"]);
            assert_eq!(groups.app_groups, ["group.example.app"]);
            assert_eq!(
                profile[KEYCHAIN_GROUPS].as_array().unwrap()[0].as_string(),
                Some("PREFIX.*")
            );
        }
    }

    #[test]
    fn signing_rejects_wildcards_or_groups_outside_the_profile() {
        let profile = profile("PREFIX.example.app");
        for group in [
            "PREFIX.*",
            "FOREIGN.example.shared",
            "PREFIXOTHER.example.app",
            "PREFIX.",
        ] {
            assert!(
                for_signing(&profile, Some(&[group.into()])).is_err(),
                "{group}"
            );
        }
        let mut changed = for_signing(&profile, None).unwrap();
        changed.insert(
            APP_GROUPS.into(),
            Value::Array(vec!["group.foreign.app".into()]),
        );
        assert!(
            DataAccessGroups::read(&changed)
                .unwrap()
                .verify_profile(&profile)
                .is_err()
        );
    }
}
