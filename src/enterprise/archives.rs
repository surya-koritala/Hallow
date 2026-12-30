// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! Which stored logs a person may read: the folders their groups write to (`[cold_tap]`), from the
//! settings sent to them and from what their machines report.

use crate::config::HallowConfig;
use crate::control::worker::ArchivePlace;
use crate::enterprise::auth::{AuthError, Principal, Role};
use serde_json::{Value, json};

/// The folders all groups write to.
#[derive(Debug, Default)]
pub struct Archives(Vec<(String, ArchivePlace)>);

/// One spelling for each folder. `None` for an address that can point somewhere else than it says.
fn tidy(source: &str) -> Option<String> {
    let (scheme, path) = source.trim().split_once("://")?;
    let path = path.trim_end_matches('/');
    let mut parts = path.split('/');
    if scheme.eq_ignore_ascii_case("file") {
        parts.next().filter(|first| first.is_empty())?;
    }
    if parts.any(|part| matches!(part, "" | "." | "..")) {
        return None;
    }
    Some(format!("{}://{path}", scheme.to_ascii_lowercase()))
}

/// Whether `inner` is the folder `outer` or inside it.
fn holds(outer: &str, inner: &str) -> bool {
    inner
        .strip_prefix(outer)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

impl Archives {
    /// Take in the settings of one version of `group`.
    pub fn add_settings(&mut self, group: &str, toml: &str) {
        if let Ok(cfg) = HallowConfig::from_toml_str(toml)
            && let Some(place) = ArchivePlace::of(&cfg.cold_tap)
        {
            self.add(group, place);
        }
    }

    /// Take in a folder that a machine of `group` writes to.
    pub fn add(&mut self, group: &str, place: ArchivePlace) {
        let Some(source) = tidy(&place.source) else {
            return;
        };
        let entry = (group.to_owned(), ArchivePlace { source, ..place });
        if !self.0.contains(&entry) {
            self.0.push(entry);
        }
    }

    /// The folder at `asked`, when `who` may read it. Admins may read any folder.
    ///
    /// # Errors
    /// Returns 403 for a folder that no group of `who` writes to, or that another group uses too.
    pub fn open(&self, who: &Principal, asked: &ArchivePlace) -> Result<ArchivePlace, AuthError> {
        let admin = who.role == Role::Admin;
        let refuse = |why: &str| Err(AuthError::Forbidden(why.to_owned()));
        let Some(source) = tidy(&asked.source) else {
            return if admin {
                Ok(asked.clone())
            } else {
                refuse("this address is not a folder of your groups")
            };
        };
        let known = self
            .0
            .iter()
            .filter(|(group, place)| who.sees(group) && holds(&place.source, &source))
            .max_by_key(|(_, place)| place.source.len());
        if admin {
            let typed = !asked.region.is_empty() || !asked.endpoint.is_empty();
            return Ok(match known {
                Some((_, place)) if !typed => ArchivePlace {
                    source: asked.source.clone(),
                    ..place.clone()
                },
                _ => asked.clone(),
            });
        }
        let Some((_, place)) = known else {
            return refuse("your groups do not store logs there. Ask an admin for access");
        };
        let shared = self.0.iter().find(|(group, other)| {
            !who.sees(group) && (holds(&other.source, &source) || holds(&source, &other.source))
        });
        if shared.is_some() {
            return refuse(
                "another group stores its logs in this folder too, so only people who see both \
                 groups can read it. Give each group its own folder",
            );
        }
        Ok(ArchivePlace {
            source,
            ..place.clone()
        })
    }

    /// The groups that write to the folder `source`, or that it is in.
    pub fn groups_of(&self, source: &str) -> Vec<String> {
        let source = tidy(source).unwrap_or_default();
        let holds = self.0.iter().filter(|(_, own)| holds(&own.source, &source));
        holds.map(|(group, _)| group.clone()).collect()
    }

    /// The folders `who` can pick from.
    pub fn json(&self, who: &Principal) -> Value {
        let mut out: Vec<Value> = Vec::new();
        for (group, place) in &self.0 {
            if who.sees(group) && self.open(who, place).is_ok() {
                let item = json!({
                    "group": group,
                    "source": place.source,
                    "region": place.region,
                    "endpoint": place.endpoint,
                    "allow_http": place.allow_http,
                });
                if !out.contains(&item) {
                    out.push(item);
                }
            }
        }
        json!({ "archives": out })
    }

    /// Leave out the saved searches or alerts in `answer` that read folders `who` may not read.
    pub fn only_readable(&self, who: &Principal, answer: String) -> String {
        if who.role == Role::Admin {
            return answer;
        }
        let Ok(mut body) = serde_json::from_str::<Value>(&answer) else {
            return json!({}).to_string();
        };
        for list in ["queries", "alerts"] {
            if let Some(items) = body.get_mut(list).and_then(Value::as_array_mut) {
                items.retain(|item| {
                    let source = item["source"].as_str().unwrap_or_default().to_owned();
                    let place = ArchivePlace {
                        source,
                        ..ArchivePlace::default()
                    };
                    self.open(who, &place).is_ok()
                });
            }
        }
        body.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn person(role: Role, groups: &[&str]) -> Principal {
        Principal {
            subject: "ana".to_owned(),
            role,
            groups: groups.iter().map(|&g| g.to_owned()).collect(),
            auth_method: "password".to_owned(),
        }
    }

    fn at(source: &str) -> ArchivePlace {
        ArchivePlace {
            source: source.to_owned(),
            ..ArchivePlace::default()
        }
    }

    fn archives(of: &[(&str, &str)]) -> Archives {
        let mut all = Archives::default();
        for (group, source) in of {
            all.add_settings(
                group,
                &format!(
                    "[cold_tap]\nenabled = true\ndestination = \"{source}\"\nregion = \"eu-west-1\"\n"
                ),
            );
        }
        all
    }

    #[test]
    fn people_read_only_the_folders_of_their_groups() {
        let all = archives(&[
            ("web", "s3://logs/web"),
            ("web", "s3://logs/web"),
            ("pay", "s3://logs/pay/"),
        ]);
        let ana = person(Role::Editor, &["web"]);
        for ok in [
            "s3://logs/web",
            "S3://logs/web/",
            "s3://logs/web/logs/year=2026",
        ] {
            let place = all.open(&ana, &at(ok)).unwrap();
            assert_eq!(place.region, "eu-west-1");
        }
        for no in [
            "s3://logs/pay",
            "s3://logs",
            "s3://logs/web-old",
            "s3://logs/web/../pay",
            "s3://logs/web//../pay",
            "file:///etc",
            "file://logs/web",
            "",
        ] {
            assert!(all.open(&ana, &at(no)).is_err(), "{no}");
        }
        // Nobody can send the request, signed with the leader's keys, to their own server.
        let elsewhere = ArchivePlace {
            endpoint: "http://10.0.0.9".to_owned(),
            allow_http: true,
            ..at("s3://logs/web")
        };
        let place = all.open(&ana, &elsewhere).unwrap();
        assert_eq!((place.endpoint.as_str(), place.allow_http), ("", false));
        assert_eq!(
            all.json(&ana),
            json!({"archives": [{
                "group": "web",
                "source": "s3://logs/web",
                "region": "eu-west-1",
                "endpoint": "",
                "allow_http": false,
            }]})
        );
    }

    #[test]
    fn a_folder_two_groups_share_needs_both_groups() {
        // An editor cannot reach another team's logs by naming its folder in their own settings.
        let all = archives(&[
            ("web", "s3://logs/web"),
            ("web", "s3://logs/pay/2026"),
            ("web", "gs://all"),
            ("pay", "s3://logs/pay"),
            ("pay", "gs://all/pay"),
        ]);
        let ana = person(Role::Editor, &["web"]);
        assert!(all.open(&ana, &at("s3://logs/pay/2026")).is_err());
        assert!(all.open(&ana, &at("gs://all")).is_err());
        assert!(all.open(&ana, &at("gs://all/web")).is_ok());
        let both = person(Role::Viewer, &["web", "pay"]);
        assert!(all.open(&both, &at("s3://logs/pay/2026")).is_ok());
        assert!(all.open(&both, &at("gs://all")).is_ok());
    }

    #[test]
    fn admins_read_any_folder_and_lists_show_only_readable_ones() {
        let all = archives(&[("web", "s3://logs/web")]);
        let boss = person(Role::Admin, &["*"]);
        assert_eq!(
            all.open(&boss, &at("s3://logs/web")).unwrap().region,
            "eu-west-1"
        );
        let typed = ArchivePlace {
            endpoint: "http://minio:9000".to_owned(),
            ..at("s3://logs/web")
        };
        assert_eq!(all.open(&boss, &typed).unwrap(), typed);
        assert_eq!(all.open(&boss, &at("file:///tmp/x")).unwrap().region, "");

        let saved =
            r#"{"queries":[{"id":"1","source":"s3://logs/web"},{"id":"2","source":"s3://other"}]}"#;
        assert_eq!(all.only_readable(&boss, saved.to_owned()), saved);
        let ana = person(Role::Viewer, &["*"]);
        let shown: Value =
            serde_json::from_str(&all.only_readable(&ana, saved.to_owned())).unwrap();
        assert_eq!(
            shown["queries"],
            json!([{"id": "1", "source": "s3://logs/web"}])
        );
        assert_eq!(all.only_readable(&ana, "oops".to_owned()), "{}");
        // Settings that are off or broken name no folder.
        let mut none = Archives::default();
        none.add_settings(
            "web",
            "[cold_tap]\nenabled = false\ndestination = \"s3://logs\"\n",
        );
        none.add_settings("web", "not toml");
        assert!(none.0.is_empty());
    }
}
