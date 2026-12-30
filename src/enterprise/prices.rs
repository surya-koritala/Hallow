// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! What models cost. People type it in, or look it up in the open price list of `LiteLLM` (MIT).

use crate::agents::ModelPrice;
use crate::control::parse_query_params;
use crate::enterprise::accounts::save_private;
use crate::enterprise::auth::Action;
use crate::enterprise::fleet::FleetManager;
use crate::enterprise::health::{Refusal, read_body};
use crate::enterprise::upgrades::download;
use crate::sources::unix_now_ns;
use crate::tls::HallowHttpClient;
use http::{Method, Request};
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

/// The prices that people chose, here and in the shared storage.
pub(super) const PRICES_FILE: &str = "model_prices.json";
/// Prices, and `/listed` for those of the open list.
pub(super) const PRICES_PATH: &str = "/api/v1/agents/prices";

pub(super) const PRICE_LIST: &str =
    "https://raw.githubusercontent.com/BerriAI/litellm/main/model_prices_and_context_window.json";
const MAX_BYTES: usize = 64 * 1024 * 1024;
const FRESH: Duration = Duration::from_hours(24);

/// An entry of the list, in dollars per token. Only what is needed, and whatever type it has.
#[derive(Debug, Deserialize)]
struct Listed {
    input_cost_per_token: Option<Value>,
    cache_read_input_token_cost: Option<Value>,
    output_cost_per_token: Option<Value>,
}

/// Dollars per million tokens: input, cached input, output.
type Price = (f64, Option<f64>, f64);
type List = BTreeMap<String, Price>;

/// The price list. It is read when it is needed, and kept for a day.
#[derive(Debug)]
pub(super) struct Prices {
    /// An address or a file.
    source: String,
    client: HallowHttpClient,
    list: tokio::sync::Mutex<(u64, List)>,
}

impl Prices {
    pub(super) fn new(source: &str, client: HallowHttpClient) -> Self {
        Self {
            source: source.trim().to_owned(),
            client,
            list: tokio::sync::Mutex::default(),
        }
    }

    /// The prices of those of the `models` (separated by commas) that are in the list.
    pub(super) async fn look_up(&self, models: &str) -> Result<Value, String> {
        let mut list = self.list.lock().await;
        let now = unix_now_ns() / 1_000_000_000;
        if list.1.is_empty() || now.saturating_sub(list.0) > FRESH.as_secs() {
            let raw = if self.source.contains("://") {
                download(&self.client, &self.source, MAX_BYTES).await
            } else {
                let read = tokio::fs::read(&self.source).await;
                read.map(Into::into).map_err(|e| e.to_string())
            };
            let read = raw.and_then(|raw| read_list(&raw));
            *list = (now, read.map_err(|why| format!("{}: {why}", self.source))?);
        }
        let models = models.split(',').map(str::trim).filter(|m| !m.is_empty());
        let found = models.filter_map(|model| {
            let (name, (input, cached_input, output)) = find(&list.1, model)?;
            Some(json!({
                "model": model,
                "listed_as": name,
                "input": input,
                "cached_input": cached_input,
                "output": output,
            }))
        });
        Ok(json!({ "prices": found.collect::<Vec<_>>(), "source": self.source }))
    }
}

/// Prices as they are stored and sent.
pub(super) fn read_prices(raw: &[u8]) -> Result<Vec<ModelPrice>, String> {
    let prices: Vec<ModelPrice> = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
    prices.iter().try_for_each(ModelPrice::check)?;
    Ok(prices)
}

/// The prices that were stored here before.
pub(super) fn stored_prices(dir: Option<&Path>) -> Result<Vec<ModelPrice>, String> {
    match dir.map(|dir| std::fs::read(dir.join(PRICES_FILE))) {
        Some(Ok(raw)) => read_prices(&raw).map_err(|e| format!("{PRICES_FILE}: {e}")),
        _ => Ok(Vec::new()),
    }
}

pub(super) async fn answer(
    req: Request<Incoming>,
    fleet: &FleetManager,
    peer_cert: Option<&[u8]>,
) -> Result<Option<String>, Refusal> {
    let action = match *req.method() {
        Method::GET if req.uri().path() == PRICES_PATH => Action::Read,
        _ => Action::Edit,
    };
    let auth = &fleet.auth;
    let who = auth.authorize_with_peer_cert(req.headers(), peer_cert, action, None)?;
    let asked = parse_query_params(req.uri().query());
    let is_listed = req.uri().path().ends_with("/listed");
    let answer = match (req.method(), is_listed) {
        (&Method::GET, true) => {
            let models = asked.get("models").map_or("", String::as_str);
            fleet.prices.look_up(models).await?
        }
        (&Method::GET, false) => json!({ "prices": fleet.history.prices() }),
        (&Method::PUT, false) => {
            let prices = read_prices(&read_body(req).await?)?;
            let json = serde_json::to_string(&prices).map_err(|e| e.to_string())?;
            if let Some(ref dir) = fleet.data_dir {
                save_private(&dir.join(PRICES_FILE), json.as_bytes())?;
            }
            let detail = format!("models={}", prices.len());
            fleet.history.set_prices(prices);
            if let Some(ref ha) = fleet.ha {
                ha.save_state(PRICES_FILE, json).await?;
            }
            let audit = &fleet.audit;
            audit.record(&who, "agents.prices", "fleet", "ok", &detail);
            json!({ "ok": true })
        }
        _ => return Ok(None),
    };
    Ok(Some(answer.to_string()))
}

fn read_list(raw: &[u8]) -> Result<List, String> {
    let all: BTreeMap<String, Listed> = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
    let a_million = |cost: Option<Value>| {
        let usd = cost?.as_f64()?;
        // (rounded, because a price per token is not exact)
        Some((usd * 1e12).round() / 1e6)
    };
    let mut list = List::new();
    for (name, of) in all {
        if let Some(input) = a_million(of.input_cost_per_token) {
            let output = a_million(of.output_cost_per_token).unwrap_or(0.0);
            let cached = a_million(of.cache_read_input_token_cost);
            list.insert(name.to_ascii_lowercase(), (input, cached, output));
        }
    }
    if list.is_empty() {
        return Err("it has no prices".to_owned());
    }
    Ok(list)
}

/// The entry for a model. A name can be without its provider, or have a date that the list lacks.
fn find<'a>(list: &'a List, model: &str) -> Option<(&'a str, Price)> {
    let model = model.to_ascii_lowercase();
    let known = |name: &str| list.get_key_value(name).map(|(k, v)| (k.as_str(), *v));
    let short = |name: &str| name.rsplit('/').next().map(str::to_owned);
    let bare = short(&model)?;
    known(&model)
        .or_else(|| known(&bare))
        .or_else(|| {
            // Others sell it too: only when all of them ask the same.
            let mut same = list
                .iter()
                .filter(|(name, _)| short(name).as_ref() == Some(&bare));
            let (name, price) = same.next()?;
            let agree = same.all(|(_, other)| other == price);
            agree.then_some((name.as_str(), *price))
        })
        .or_else(|| known(undated(&bare)?))
}

/// `small-3` for `small-3-2026-11-02`, `small-3-20261102` and `small-3-latest`.
fn undated(model: &str) -> Option<&str> {
    let has_eight_digits = |date: &str| date.bytes().filter(u8::is_ascii_digit).count() == 8;
    model.strip_suffix("-latest").or_else(|| {
        [8, 10].into_iter().find_map(|len| {
            let (name, date) = model.split_at_checked(model.len().checked_sub(len)?)?;
            name.strip_suffix('-').filter(|_| has_eight_digits(date))
        })
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::tls::build_http_client;

    const LIST: &str = r#"{
        "sample_spec": {"input_cost_per_token": 0.0, "max_tokens": "set to max tokens"},
        "small-3": {
            "input_cost_per_token": 3e-07,
            "cache_read_input_token_cost": 3e-08,
            "output_cost_per_token": 1.2e-06,
            "mode": "chat"
        },
        "cloud/open-70b": {"input_cost_per_token": 1e-06, "output_cost_per_token": 2e-06},
        "other/open-70b": {"input_cost_per_token": 1e-06, "output_cost_per_token": 2e-06},
        "cloud/open-8b": {"input_cost_per_token": 1e-07, "output_cost_per_token": 2e-07},
        "other/open-8b": {"input_cost_per_token": 2e-07, "output_cost_per_token": 2e-07},
        "drawing": {"output_cost_per_image": 0.04},
        "odd": {"input_cost_per_token": "ask us"}
    }"#;

    #[test]
    fn a_model_is_found_under_the_names_it_has_in_spans() {
        let list = read_list(LIST.as_bytes()).unwrap();
        let small = ("small-3", (0.3, Some(0.03), 1.2));
        for name in [
            "small-3",
            "Small-3",
            "provider/small-3",
            "small-3-2026-11-02",
            "small-3-20261102",
            "small-3-latest",
        ] {
            assert_eq!(find(&list, name), Some(small), "{name}");
        }
        // Everyone asks the same for one, and not for the other.
        let open = find(&list, "open-70b").map(|(_, price)| price);
        assert_eq!(open, Some((1.0, None, 2.0)));
        for unknown in ["open-8b", "small-31", "small", "drawing", "odd", ""] {
            assert_eq!(find(&list, unknown), None, "{unknown}");
        }
        assert!(read_list(b"{}").is_err());
        assert!(read_list(b"<html>").is_err());
    }

    #[tokio::test]
    async fn the_list_can_be_a_file() {
        let path = std::env::temp_dir().join(format!("hallow-prices-{}", std::process::id()));
        std::fs::write(&path, LIST).unwrap();
        let client = build_http_client(&crate::config::ClientTlsConfig::default(), false).unwrap();
        let prices = Prices::new(&path.display().to_string(), client.clone());
        let found = prices.look_up("small-3, drawing").await.unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(found["prices"].as_array().unwrap().len(), 1);
        assert_eq!(found["prices"][0]["cached_input"], 0.03);
        // It is kept.
        assert!(prices.look_up("small-3").await.is_ok());

        let nowhere = Prices::new("/no/such/file", client);
        let error = nowhere.look_up("small-3").await.unwrap_err();
        assert!(error.starts_with("/no/such/file: "), "{error}");
    }
}
