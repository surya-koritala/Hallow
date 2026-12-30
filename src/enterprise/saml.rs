// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! Company login with SAML 2.0, for login servers without `OpenID` Connect.
//!
//! The protocol itself (signatures, times, audience, encryption) is done by the `samael` crate.

use crate::config::ClientTlsConfig;
use crate::enterprise::oidc::{
    CompanyRole, CompanyUser, allow, check_settings, fetch, provider_label, values,
};
use crate::tls::{HallowHttpClient, build_http_client, full_error};
use samael::attribute::Attribute;
use samael::prelude::*;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::fs;

/// Where the login server can read who Hallow is.
pub const METADATA_PATH: &str = "/api/v1/auth/saml/metadata";
/// Where the login server sends people back to.
pub const ANSWER_PATH: &str = "/api/v1/auth/saml/acs";
/// Attributes that often hold a readable name, for login servers whose own name for a person is
/// only a random text.
const NAMES: [&str; 5] = ["email", "mail", "emailaddress", "username", "uid"];

/// `[auth.saml]`: the company login with SAML.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SamlConfig {
    /// The login server's metadata: an address or a file.
    pub metadata: String,
    /// What the login server calls Hallow. Empty = the address of Hallow's own metadata.
    pub entity_id: String,
    /// Text on the sign-in button.
    pub name: String,
    /// Attribute with the person's name. Empty = the name the login server gives (`NameID`).
    pub user: String,
    /// Who gets which role. The first rule that fits counts. Nobody else gets in.
    pub roles: Vec<CompanyRole>,
    /// Hallow's own certificate and key, for login servers that want signed requests or send
    /// encrypted answers.
    pub cert_path: String,
    pub key_path: String,
    /// Allow a metadata address without HTTPS. For tests only.
    pub allow_http: bool,
    pub tls: ClientTlsConfig,
}

impl Default for SamlConfig {
    fn default() -> Self {
        Self {
            metadata: String::new(),
            entity_id: String::new(),
            name: "Company login".to_owned(),
            user: String::new(),
            roles: Vec::new(),
            cert_path: String::new(),
            key_path: String::new(),
            allow_http: false,
            tls: ClientTlsConfig::default(),
        }
    }
}

impl SamlConfig {
    /// Whether this login is set up.
    pub fn enabled(&self) -> bool {
        !self.metadata.trim().is_empty()
    }

    fn own_key(&self) -> Result<Option<SigningCredentials>, String> {
        if self.cert_path.is_empty() && self.key_path.is_empty() {
            return Ok(None);
        }
        let read = |path: &str| fs::read(path).map_err(|e| format!("cannot read '{path}': {e}"));
        let key = PrivateKey::from_pem(&read(&self.key_path)?);
        let cert = Certificate::from_pem(&read(&self.cert_path)?);
        key.and_then(|key| SigningCredentials::new(key, cert?))
            .map(Some)
            .map_err(|e| format!("cert_path and key_path: {}", full_error(&e)))
    }
}

/// Someone the login server let in.
#[derive(Debug, PartialEq, Eq)]
pub struct Answered {
    pub user: CompanyUser,
    /// Name of this answer. It must not be used a second time `until_ns`.
    pub id: String,
    pub until_ns: u64,
}

/// The company login with SAML, ready to use.
#[derive(Debug)]
pub struct SamlLogin {
    cfg: SamlConfig,
    hallow: SpConfig,
    /// People open Hallow with HTTPS.
    pub https: bool,
    client: HallowHttpClient,
}

impl SamlLogin {
    /// Prepare the login, or `None` when it is not set up.
    ///
    /// # Errors
    /// Returns what is wrong with the settings.
    pub fn new(cfg: &SamlConfig, public_url: &str) -> Result<Option<Self>, String> {
        if !cfg.enabled() {
            return Ok(None);
        }
        let public_url = public_url.trim().trim_end_matches('/');
        check_settings("[auth.saml]", public_url, &cfg.roles)?;
        let wrong = |e: String| format!("[auth.saml] {e}");
        if cfg.metadata.trim().starts_with("http://") && !cfg.allow_http {
            return Err(wrong("metadata has to start with https://".to_owned()));
        }
        let entity_id = match cfg.entity_id.trim() {
            "" => format!("{public_url}{METADATA_PATH}"),
            id => id.to_owned(),
        };
        let mut hallow = ServiceProvider::builder(entity_id, format!("{public_url}{ANSWER_PATH}"));
        if let Some(own) = cfg.own_key().map_err(wrong)? {
            let read =
                DecryptionConfig::from_credentials(&own).map_err(|e| wrong(full_error(&e)))?;
            hallow = hallow
                .signing_credentials(own)
                .authn_requests_signed(true)
                .decryption(read);
        }
        let login = Self {
            cfg: cfg.clone(),
            hallow: hallow.build_config().map_err(|e| wrong(full_error(&e)))?,
            https: public_url.starts_with("https://"),
            client: build_http_client(&cfg.tls, false).map_err(|e| wrong(e.to_string()))?,
        };
        if !login.is_address() {
            login.server_from_file().map_err(wrong)?;
        }
        Ok(Some(login))
    }

    /// Text on the sign-in button.
    pub fn name(&self) -> &str {
        provider_label(&self.cfg.metadata, &self.cfg.name)
    }

    /// Who Hallow is, for the login server. It has no end date, because many login servers read
    /// it only once.
    ///
    /// # Errors
    /// Returns a message if it cannot be written.
    pub fn metadata(&self) -> Result<String, String> {
        let mut about = self.hallow.metadata().map_err(|e| full_error(&e))?;
        about.valid_until = None;
        for part in &mut about.sp_sso_descriptors {
            part.valid_until = None;
        }
        about.to_xml_document().map_err(|e| full_error(&e))
    }

    fn is_address(&self) -> bool {
        let place = self.cfg.metadata.trim();
        place.starts_with("https://") || place.starts_with("http://")
    }

    fn server_from(&self, xml: &str) -> Result<ServiceProvider, String> {
        EntityDescriptor::from_xml(xml.trim_start_matches('\u{feff}'))
            .map_err(|e| full_error(&e))
            .and_then(|about| self.hallow.with_idp(about).map_err(|e| full_error(&e)))
            .map_err(|e| format!("cannot use the login server's metadata: {e}"))
    }

    fn server_from_file(&self) -> Result<ServiceProvider, String> {
        let path = self.cfg.metadata.trim();
        let xml = fs::read_to_string(path).map_err(|e| format!("cannot read '{path}': {e}"))?;
        self.server_from(&xml)
    }

    /// The metadata is read fresh for each sign-in, so a new signing key just works.
    async fn server(&self) -> Result<ServiceProvider, String> {
        if !self.is_address() {
            return self.server_from_file();
        }
        let request = http::Request::get(self.cfg.metadata.trim())
            .body(Vec::new())
            .map_err(|e| format!("bad metadata address: {e}"))?;
        let raw = fetch(&self.client, request)
            .await
            .map_err(|e| format!("cannot reach the company login: {e}"))?;
        self.server_from(&String::from_utf8_lossy(&raw))
    }

    /// Start a sign-in: where to send the browser, and the request to remember for the way back.
    ///
    /// # Errors
    /// Returns a message if the login server cannot be reached.
    pub async fn start(&self, relay: &str) -> Result<(String, String), String> {
        let server = self.server().await?;
        let address = server
            .idp_sso_url(Binding::HttpRedirect)
            .ok_or("the login server's metadata has no HTTP-Redirect address")?;
        let request = server
            .make_authn_request(address)
            .map_err(|e| full_error(&e))?;
        let url = server
            .redirect_authn_request(&request, relay)
            .map_err(|e| full_error(&e))?;
        Ok((url, request.id))
    }

    /// Finish a sign-in with what the login server sent back for this request.
    ///
    /// # Errors
    /// Returns why the person does not get in.
    pub async fn finish(&self, answer: &str, request: &str) -> Result<Answered, String> {
        let server = self.server().await?;
        let checked = server
            .parse_post_response(answer, ExpectedRequest::One(request))
            .map_err(|e| {
                format!(
                    "the company login's answer is not valid: {}",
                    full_error(&e)
                )
            })?;
        let format = checked.subject_name_id_format();
        let given = checked
            .subject_name_id()
            .map(str::trim)
            .filter(|n| !n.is_empty() && format != Some(NameIdFormat::Transient.uri()));
        let claims = claims_of(checked.attributes());
        let named = |attribute: &str| {
            let found = values(&claims, attribute);
            found.into_iter().find(|v| !v.is_empty())
        };
        let readable = if !self.cfg.user.is_empty() {
            named(&self.cfg.user)
        } else if given.is_none() || format == Some(NameIdFormat::Persistent.uri()) {
            NAMES.iter().find_map(|n| named(n))
        } else {
            None
        };
        let Some(lasting) = given.or(readable) else {
            return Err(
                "the company login sent no lasting name for this person. Set `user` in \
                        [auth.saml] to an attribute that has one."
                    .to_owned(),
            );
        };
        let issuer = server.idp_entity_id();
        let until = u64::try_from(checked.replay_until().as_second()).unwrap_or(0);
        Ok(Answered {
            user: allow(
                &self.cfg.roles,
                &claims,
                readable.unwrap_or(lasting),
                format!("{issuer}|{lasting}"),
            )?,
            id: format!("{issuer}|{}", checked.assertion_id()),
            until_ns: until.saturating_mul(1_000_000_000),
        })
    }
}

/// Attributes by their full name, their friendly name and the last part of a long name, so
/// `http://schemas.example.com/claims/groups` is also `groups`.
fn claims_of<'a>(attributes: impl Iterator<Item = &'a Attribute>) -> Value {
    let mut all = Map::new();
    for attribute in attributes {
        let found: Vec<Value> = attribute
            .values
            .iter()
            .filter_map(|v| v.value.as_deref())
            .map(|v| Value::from(v.trim()))
            .collect();
        let names: BTreeSet<&str> = [
            Some(attribute.name.as_str()),
            attribute.friendly_name.as_deref(),
            attribute.name.rsplit('/').next(),
        ]
        .into_iter()
        .flatten()
        .collect();
        for name in names {
            let list = all.entry(name).or_insert_with(|| Value::Array(Vec::new()));
            if let Value::Array(list) = list {
                list.extend(found.iter().cloned());
            }
        }
    }
    Value::Object(all)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::enterprise::auth::Role;

    #[test]
    fn wrong_settings_stop_the_start_with_a_reason() {
        let good = SamlConfig {
            metadata: "https://login.example.com/metadata".to_owned(),
            roles: vec![CompanyRole {
                value: "platform".to_owned(),
                role: Role::Admin,
                ..CompanyRole::default()
            }],
            ..SamlConfig::default()
        };
        let url = "https://hallow.example.com/";
        let login = SamlLogin::new(&good, url).unwrap().unwrap();
        assert!(login.https);
        let about = login.metadata().unwrap();
        assert!(about.contains("https://hallow.example.com/api/v1/auth/saml/acs"));
        assert!(!about.contains("validUntil"));
        assert!(
            SamlLogin::new(&SamlConfig::default(), "")
                .unwrap()
                .is_none()
        );

        let with = |change: fn(&mut SamlConfig)| {
            let mut cfg = good.clone();
            change(&mut cfg);
            SamlLogin::new(&cfg, url).unwrap_err()
        };
        assert!(
            SamlLogin::new(&good, "")
                .unwrap_err()
                .contains("public_url")
        );
        assert!(with(|c| c.roles.clear()).contains("[auth.saml] needs at least one rule"));
        assert!(with(|c| c.metadata = "http://login.example.com".to_owned()).contains("https://"));
        assert!(with(|c| c.metadata = "/no/such/file".to_owned()).contains("cannot read"));
        assert!(with(|c| c.metadata = "Cargo.toml".to_owned()).contains("cannot use"));
        assert!(with(|c| c.key_path = "/no/such/key".to_owned()).contains("cannot read"));
        assert!(
            with(|c| {
                c.key_path = "Cargo.toml".to_owned();
                c.cert_path = "Cargo.toml".to_owned();
            })
            .contains("cert_path and key_path")
        );
    }
}
