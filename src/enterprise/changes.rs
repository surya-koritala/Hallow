// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! Changing the settings of a group: look at what it does first, then send it.

use crate::control::change::{
    ChangeError, ChangeRequest, FROM_LEADER, LEFT_OUT, Mode, NOWHERE, Plan, hide_secrets,
};
use crate::destinations::{DestinationsConfig, push_json_str};
use crate::enterprise::auth::Principal;
use crate::enterprise::fleet::FleetManager;
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// The settings of a group, and the machines that have them.
#[derive(Debug, Clone, Default)]
pub(super) struct GroupNow {
    /// Version that all machines get. 0 when nothing was sent yet.
    pub(super) active: u64,
    /// Version that only some machines get, and their share.
    pub(super) trial: Option<(u64, u8)>,
    pub(super) config_toml: String,
    pub(super) machines: usize,
    /// Destinations that the machines use and no leader told them.
    pub(super) own: BTreeSet<String>,
    /// Parts of the settings that the machines have in their own files.
    pub(super) own_parts: BTreeSet<String>,
}

impl FleetManager {
    /// The settings that a group has now, without tokens and passwords.
    ///
    /// # Errors
    /// Returns a [`ChangeError`] if there is no such group.
    pub fn settings_json(&self, group: &str) -> Result<String, ChangeError> {
        let now = self.group_now(group)?;
        let mut out = String::from("{\"mode\":\"leader\",\"group\":");
        push_json_str(&mut out, group);
        let _ = write!(
            out,
            ",\"version\":{},\"machines\":{},\"config_toml\":",
            now.active, now.machines
        );
        push_json_str(&mut out, &hide_secrets(&now.config_toml));
        if let Some((version, pct)) = now.trial {
            let _ = write!(out, ",\"canary_version\":{version},\"canary_pct\":{pct}");
        }
        out.push('}');
        Ok(out)
    }

    /// What a change would do, without doing it.
    ///
    /// # Errors
    /// Returns a [`ChangeError`] if the settings would not work or are not the ones looked at.
    pub fn plan_json(&self, req: &ChangeRequest) -> Result<String, ChangeError> {
        let (plan, now) = self.plan_change(req)?;
        let mut out = String::from("{\"mode\":\"leader\",\"group\":");
        push_json_str(&mut out, req.group());
        let _ = write!(
            out,
            ",\"based_on\":{},\"machines\":{},",
            now.active, now.machines
        );
        plan.write_json(&mut out);
        out.push('}');
        Ok(out)
    }

    fn plan_change(&self, req: &ChangeRequest) -> Result<(Plan, GroupNow), ChangeError> {
        let now = self.group_now(req.group())?;
        if let Some(seen) = req.based_on
            && seen != now.active
        {
            return Err(moved_on(req.group(), now.active));
        }
        let mut plan = match req.version {
            Some(version) => {
                if !(req.config_toml.is_empty() && req.pack.is_empty()) {
                    return Err(ChangeError::Wrong(
                        "send a version, a pack or settings, only one of them".to_owned(),
                    ));
                }
                let all = ChangeRequest {
                    config_toml: self.version_text(req.group(), version)?,
                    mode: Some(Mode::Replace),
                    ..Default::default()
                };
                all.plan(&now.config_toml, Mode::Replace)?
            }
            None => req.plan(&now.config_toml, Mode::Replace)?,
        };
        let touched = plan.sections();

        let elsewhere: Vec<String> = touched
            .iter()
            .filter(|s| !FROM_LEADER.contains(&s.as_str()))
            .map(|s| format!("[{s}]"))
            .collect();
        if !elsewhere.is_empty() {
            plan.warnings.push(format!(
                "{} is only read from each machine's own file, so this does not change it.",
                elsewhere.join(", ")
            ));
        }
        // Destinations and sources stand next to each other, other parts do not.
        let had: toml::Table = toml::from_str(&plan.before).unwrap_or_default();
        let replaced: Vec<String> = touched
            .iter()
            .filter(|part| FROM_LEADER.contains(&part.as_str()) && !had.contains_key(*part))
            .filter(|part| !["destinations", "sources"].contains(&part.as_str()))
            .filter(|part| now.own_parts.contains(*part))
            .map(|part| format!("[{part}]"))
            .collect();
        if !replaced.is_empty() {
            plan.warnings.push(format!(
                "Machines have {} in their own files too. What is here takes its place.",
                replaced.join(", ")
            ));
        }
        if touched.contains("destinations") {
            let after = destinations_in(&plan.after).destinations;
            let mut stay = Vec::new();
            for name in &now.own {
                plan.warnings
                    .push(match after.iter().find(|d| d.name == *name) {
                        None => {
                            stay.push(name.as_str());
                            continue;
                        }
                        Some(d) if d.enabled => format!(
                            "Machines have {name} in their own files too. This one takes its place."
                        ),
                        Some(_) => {
                            format!("Machines have {name} in their own files. This stops it.")
                        }
                    });
            }
            if !stay.is_empty() {
                plan.warnings.retain(|w| w != NOWHERE && w != LEFT_OUT);
                plan.kept.push(format!(
                    "Machines keep sending to {} too, from their own files.",
                    stay.join(", ")
                ));
            }
        }
        if let Some((version, pct)) = now.trial
            && req.version != Some(version)
        {
            plan.warnings.push(format!(
                "Version {version} is on {pct}% of the machines now. This ends that."
            ));
        }
        if now.machines == 0 {
            plan.warnings
                .push("No machine is in this group yet. The first ones get this.".to_owned());
        }
        Ok((plan, now))
    }

    /// Make a change: a new version, on all machines or on some first.
    ///
    /// # Errors
    /// Returns a [`ChangeError`] if the change is not possible, or if someone else was faster.
    pub fn apply_change(
        &self,
        who: &Principal,
        req: &ChangeRequest,
    ) -> Result<(u64, String), ChangeError> {
        req.check_can_send()?;
        let (plan, now) = self.plan_change(req)?;
        let group = req.group();
        let mut out = String::from("{\"applied\":true,\"mode\":\"leader\",\"group\":");
        push_json_str(&mut out, group);
        if !req.pack.is_empty() {
            out.push_str(",\"installed\":true,\"pack_id\":");
            push_json_str(&mut out, &req.pack);
        }
        // The same settings once more, such as from a script that runs every hour.
        if plan.before == plan.after && now.active > 0 && now.trial.is_none() {
            let _ = write!(
                out,
                ",\"unchanged\":true,\"version\":{0},\"active_version\":{0},\"canary_version\":0,\"canary_pct\":0}}",
                now.active
            );
            return Ok((0, out));
        }
        let version = if let Some(version) = req.version {
            version
        } else {
            let bundle = self.upload_bundle_local(who, group, &plan.after, &req.title())?;
            out.push_str(",\"sha256\":");
            push_json_str(&mut out, &bundle.sha256);
            bundle.version
        };
        let share = req.canary_pct.unwrap_or(100);
        let (active, trial, pct) =
            self.deploy_if_still(who, group, version, share, Some(now.active))?;
        let _ = write!(
            out,
            ",\"version\":{version},\"active_version\":{active},\"canary_version\":{trial},\"canary_pct\":{pct}}}"
        );
        Ok((version, out))
    }
}

pub(super) fn moved_on(group: &str, active: u64) -> ChangeError {
    ChangeError::Conflict(format!(
        "someone sent version {active} to the group '{group}' in the meantime. Look at it, then \
         make your change again."
    ))
}

/// The destinations in the settings of a group.
pub(super) fn destinations_in(text: &str) -> DestinationsConfig {
    let settings = toml::from_str::<toml::Table>(text).unwrap_or_default();
    let list = settings.get("destinations").cloned();
    list.and_then(|d| d.try_into().ok()).unwrap_or_default()
}
