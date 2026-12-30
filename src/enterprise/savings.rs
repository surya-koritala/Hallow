// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! What the machines of each group save, and what people pay for their destinations.

use crate::control::savings::{GroupSavings, Price, SavingsReport, savings_json};
use crate::enterprise::accounts::save_private;
use crate::enterprise::auth::{Action, Principal};
use crate::enterprise::fleet::FleetManager;
use crate::enterprise::health::{Refusal, read_body};
use http::{Method, Request};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{PoisonError, RwLock};

pub(super) const SAVINGS_PATH: &str = "/api/v1/savings";
/// The prices that people chose, here and in the shared storage.
pub(super) const DESTINATION_PRICES_FILE: &str = "destination_prices.json";

/// What a destination of a group asks for logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PriceOf {
    group: String,
    destination: String,
    #[serde(flatten)]
    price: Price,
}

#[derive(Debug, Default)]
pub(super) struct DestinationPrices(RwLock<Vec<PriceOf>>);

impl DestinationPrices {
    /// The prices that were stored here before.
    pub(super) fn stored(dir: Option<&Path>) -> Result<Self, String> {
        let prices = Self::default();
        if let Some(Ok(raw)) = dir.map(|dir| std::fs::read(dir.join(DESTINATION_PRICES_FILE))) {
            let read = prices.replace(&raw);
            read.map_err(|e| format!("{DESTINATION_PRICES_FILE}: {e}"))?;
        }
        Ok(prices)
    }

    pub(super) fn replace(&self, raw: &[u8]) -> Result<(), String> {
        let all = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = all;
        Ok(())
    }

    fn of(&self, group: &str, destination: &str) -> Option<Price> {
        let all = self.0.read().unwrap_or_else(PoisonError::into_inner);
        let mut all = all.iter();
        let found = all.find(|p| p.group == group && p.destination == destination);
        found.map(|p| p.price)
    }

    /// Use this price from now on. Gives all of them, to be stored.
    fn set(&self, price: PriceOf) -> Result<String, String> {
        let mut all = self.0.write().unwrap_or_else(PoisonError::into_inner);
        all.retain(|p| (&p.group, &p.destination) != (&price.group, &price.destination));
        all.push(price);
        serde_json::to_string(&*all).map_err(|e| e.to_string())
    }
}

/// Whether `path` is answered here.
pub(super) fn is_ours(path: &str) -> bool {
    path.strip_prefix(SAVINGS_PATH)
        .is_some_and(|rest| matches!(rest, "" | "/prices"))
}

pub(super) async fn answer(
    req: Request<Incoming>,
    fleet: &FleetManager,
    peer_cert: Option<&[u8]>,
) -> Result<Option<String>, Refusal> {
    let headers = req.headers().clone();
    let may = |action, group: Option<&str>| {
        fleet
            .auth
            .authorize_with_peer_cert(&headers, peer_cert, action, group)
    };
    let is_price = req.uri().path() != SAVINGS_PATH;
    match (req.method(), is_price) {
        (&Method::GET, false) => {
            let who = may(Action::Read, None)?;
            Ok(Some(savings_json(&fleet.savings(&who))))
        }
        (&Method::PUT, true) => {
            may(Action::Read, None)?;
            let body = read_body(req).await?;
            let price: PriceOf = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
            let who = may(Action::Edit, Some(&price.group))?;
            let (group, name) = (price.group.clone(), price.destination.clone());
            let json = fleet.destination_prices.set(price)?;
            if let Some(ref dir) = fleet.data_dir {
                save_private(&dir.join(DESTINATION_PRICES_FILE), json.as_bytes())?;
            }
            if let Some(ref ha) = fleet.ha {
                ha.save_state(DESTINATION_PRICES_FILE, json).await?;
            }
            let audit = &fleet.audit;
            audit.record(&who, "savings.price", &name, "ok", &group);
            Ok(Some("{\"ok\":true}".to_owned()))
        }
        _ => {
            may(Action::Read, None)?;
            Ok(None)
        }
    }
}

impl FleetManager {
    /// What the groups that `who` sees save.
    fn savings(&self, who: &Principal) -> Vec<GroupSavings> {
        let mut groups: BTreeMap<String, (Vec<SavingsReport>, bool)> = BTreeMap::new();
        if let Ok(fleet) = self.inner.read() {
            for machine in fleet.workers.values().filter(|w| who.sees(&w.hb.group)) {
                let (reports, has_old) = groups.entry(machine.hb.group.clone()).or_default();
                reports.extend(machine.hb.savings.clone());
                *has_old |= machine.hb.savings.is_none();
            }
        }
        let of = |(group, (reports, has_old)): (&String, &(Vec<SavingsReport>, bool))| {
            let mut savings = GroupSavings::of(group, reports);
            if *has_old {
                // Machines before 0.30 do not know the functions in these rules.
                savings.kinds.clear();
            }
            for got in &mut savings.destinations {
                got.price = self
                    .destination_prices
                    .of(group, &got.name)
                    .unwrap_or(got.price);
            }
            savings
        };
        groups.iter().map(of).collect()
    }
}
