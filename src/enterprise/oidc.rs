// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! Company login with `OpenID` Connect: Okta, Microsoft Entra, Google, Keycloak and others.
//!
//! The protocol itself (discovery, PKCE, signatures, nonce) is done by the `openidconnect` crate.

use crate::config::{ClientTlsConfig, LogLevel};
use crate::control::base64url_decode;
use crate::enterprise::auth::Role;
use crate::obslog::log_event;
use crate::sources::resolve_secret;
use crate::tls::{HallowHttpClient, build_http_client, full_error};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use openidconnect::core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata};
use openidconnect::{
    AccessTokenHash, AuthorizationCode, ClientId, ClientSecret, CsrfToken, HttpRequest,
    HttpResponse, IssuerUrl, Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier,
    RedirectUrl, Scope, TokenResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

const MAX_ANSWER_BYTES: usize = 2 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(15);

/// Where the company login sends people back to.
pub const CALLBACK_PATH: &str = "/api/v1/auth/oidc/callback";

/// `[auth.oidc]`: the company login.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OidcConfig {
    /// Address of the login server, such as `https://example.okta.com`.
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub client_secret_env: String,
    /// Text on the sign-in button.
    pub name: String,
    pub scopes: Vec<String>,
    /// Who gets which role. The first rule that fits counts. Nobody else gets in.
    pub roles: Vec<CompanyRole>,
    /// Allow a login server without HTTPS. For tests only.
    pub allow_http: bool,
    pub tls: ClientTlsConfig,
}

/// One rule: people with this value in this claim get this role.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CompanyRole {
    /// Name of the claim. Dots go into nested claims, such as `realm_access.roles`.
    pub claim: String,
    /// The value to look for. `*` is any value.
    pub value: String,
    pub role: Role,
    pub groups: Vec<String>,
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            issuer: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            client_secret_env: String::new(),
            name: "Company login".to_owned(),
            scopes: vec!["email".to_owned(), "profile".to_owned()],
            roles: Vec::new(),
            allow_http: false,
            tls: ClientTlsConfig::default(),
        }
    }
}

impl Default for CompanyRole {
    fn default() -> Self {
        Self {
            claim: "groups".to_owned(),
            value: String::new(),
            role: Role::Viewer,
            groups: vec!["*".to_owned()],
        }
    }
}

impl OidcConfig {
    /// Whether the company login is set up.
    pub fn enabled(&self) -> bool {
        !self.issuer.trim().is_empty()
    }

    /// Check the settings when the leader starts, not when the first person signs in.
    ///
    /// # Errors
    /// Returns what is missing.
    pub fn check(&self, public_url: &str) -> Result<(), String> {
        if !self.enabled() {
            return Ok(());
        }
        if self.client_id.trim().is_empty() {
            return Err("[auth.oidc] needs a client_id".to_owned());
        }
        if !self.issuer.trim().starts_with("https://") && !self.allow_http {
            return Err("[auth.oidc] issuer has to start with https://".to_owned());
        }
        check_settings("[auth.oidc]", public_url, &self.roles)
    }
}

/// Check what every company login needs. `section` is where the settings are.
///
/// # Errors
/// Returns what is missing.
pub(super) fn check_settings(
    section: &str,
    public_url: &str,
    roles: &[CompanyRole],
) -> Result<(), String> {
    if !public_url.starts_with("https://") && !public_url.starts_with("http://") {
        return Err(
            "[auth] public_url is needed for the company login: the address people open, such as \
             https://hallow.example.com"
                .to_owned(),
        );
    }
    if roles.is_empty() {
        return Err(format!(
            "{section} needs at least one rule in roles, or nobody gets in"
        ));
    }
    if roles
        .iter()
        .any(|r| r.role == Role::Machine || r.claim.is_empty() || r.value.is_empty())
    {
        return Err(format!(
            "every rule in {section} roles needs a claim, a value and a role for people"
        ));
    }
    Ok(())
}

fn role_for<'a>(roles: &'a [CompanyRole], claims: &Value) -> Option<&'a CompanyRole> {
    roles.iter().find(|rule| {
        if rule.claim == "email" && claims.get("email_verified") == Some(&Value::Bool(false)) {
            return false;
        }
        let want = rule.value.trim_start_matches('/');
        values(claims, &rule.claim)
            .iter()
            .any(|v| !v.is_empty() && (want == "*" || v.trim_start_matches('/') == want))
    })
}

/// Whether the claims do not say yet which rule is the first that fits: none does, one before it asks
/// for a claim that is not there, or nobody says whether the e-mail address is checked.
fn lacks_claims(roles: &[CompanyRole], claims: &Value) -> bool {
    role_for(roles, claims).is_none_or(|fits| {
        let by_mail = fits.claim == "email" && claims.get("email_verified").is_none();
        by_mail || !open_rules(roles, claims).is_empty()
    })
}

/// The rules before the one that fits which ask for a claim that is not there.
fn open_rules<'a>(roles: &'a [CompanyRole], claims: &Value) -> Vec<&'a CompanyRole> {
    let fits = role_for(roles, claims);
    let is_fit = |rule: &CompanyRole| fits.is_some_and(|fits| std::ptr::eq(rule, fits));
    let before = roles.iter().take_while(|rule| !is_fit(rule));
    before
        .filter(|rule| values(claims, &rule.claim).iter().all(|v| v.is_empty()))
        .collect()
}

/// Whether the claims alone give a role, and none of the rules that are still open gives less. An
/// e-mail address only counts here when the claims say that it is checked.
fn is_least(roles: &[CompanyRole], claims: &Value) -> bool {
    let has_all = |rule: &CompanyRole| {
        let mut groups = rule.groups.iter().map(|group| group.trim());
        rule.groups.is_empty() || groups.any(|group| group == "*")
    };
    let is_checked = claims.get("email_verified") == Some(&Value::Bool(true));
    let fits = role_for(roles, claims).filter(|rule| rule.claim != "email" || is_checked);
    fits.is_some_and(|fits| {
        open_rules(roles, claims).iter().all(|open| {
            let in_open = |group: &String| open.groups.contains(group);
            let has_groups = has_all(open) || (!has_all(fits) && fits.groups.iter().all(in_open));
            fits.role <= open.role && has_groups
        })
    })
}

/// The person with the role that the rules give, or a message when no rule fits.
pub(super) fn allow(
    roles: &[CompanyRole],
    claims: &Value,
    name: &str,
    id: String,
) -> Result<CompanyUser, String> {
    let rule = role_for(roles, claims)
        .ok_or_else(|| format!("{name} has no role in Hallow yet. Ask an admin to add one."))?;
    Ok(CompanyUser {
        name: name.to_owned(),
        id,
        role: rule.role,
        groups: rule.groups.clone(),
    })
}

/// What has to be remembered between leaving for the login server and coming back. It is kept in
/// a cookie, so any leader can finish the sign-in.
#[derive(Debug, Serialize, Deserialize)]
pub struct Pending {
    state: String,
    nonce: String,
    verifier: String,
}

/// Someone the company login let in.
#[derive(Debug, PartialEq, Eq)]
pub struct CompanyUser {
    pub name: String,
    /// "issuer|subject", which never changes for a person.
    pub id: String,
    pub role: Role,
    pub groups: Vec<String>,
}

#[derive(Debug)]
struct HttpFailed(String);

impl fmt::Display for HttpFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HttpFailed {}

async fn send(client: HallowHttpClient, req: HttpRequest) -> Result<HttpResponse, HttpFailed> {
    let failed = |e: String| HttpFailed(e);
    let resp = tokio::time::timeout(
        TIMEOUT,
        client.request(req.map(|body| Full::new(Bytes::from(body)))),
    )
    .await
    .map_err(|_| failed("the login server did not answer".to_owned()))?
    .map_err(|e| failed(full_error(&e)))?;
    let (head, body) = resp.into_parts();
    let body = tokio::time::timeout(TIMEOUT, Limited::new(body, MAX_ANSWER_BYTES).collect())
        .await
        .map_err(|_| failed("the login server stopped answering".to_owned()))?
        .map_err(|e| failed(e.to_string()))?
        .to_bytes()
        .to_vec();
    Ok(HttpResponse::from_parts(head, body))
}

/// Read an address of the login server. The error does not say what was asked.
pub(super) async fn fetch(client: &HallowHttpClient, req: HttpRequest) -> Result<Vec<u8>, String> {
    let resp = send(client.clone(), req).await.map_err(|e| e.0)?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    Ok(resp.into_body())
}

/// The company login, ready to use.
#[derive(Debug)]
pub struct CompanyLogin {
    cfg: OidcConfig,
    secret: Option<String>,
    redirect: String,
    client: HallowHttpClient,
}

impl CompanyLogin {
    /// Prepare the company login, or `None` when it is not set up.
    ///
    /// # Errors
    /// Returns what is wrong with the settings.
    pub fn new(cfg: &OidcConfig, public_url: &str) -> Result<Option<Self>, String> {
        let public_url = public_url.trim().trim_end_matches('/');
        cfg.check(public_url)?;
        if !cfg.enabled() {
            return Ok(None);
        }
        Ok(Some(Self {
            cfg: cfg.clone(),
            secret: resolve_secret(&cfg.client_secret_env, &cfg.client_secret),
            redirect: format!("{public_url}{CALLBACK_PATH}"),
            client: build_http_client(&cfg.tls, false)
                .map_err(|e| format!("company login: {e}"))?,
        }))
    }

    /// Text on the sign-in button.
    pub fn name(&self) -> &str {
        provider_label(&self.cfg.issuer, &self.cfg.name)
    }

    /// Settings and public keys are read fresh for each sign-in, so a new signing key just works.
    async fn discover(&self) -> Result<CoreProviderMetadata, String> {
        let issuer = IssuerUrl::new(self.cfg.issuer.trim().to_owned())
            .map_err(|e| format!("bad issuer address: {e}"))?;
        CoreProviderMetadata::discover_async(issuer, &|req| send(self.client.clone(), req))
            .await
            .map_err(|e| format!("cannot reach the company login: {}", full_error(&e)))
    }

    /// Start a sign-in: where to send the browser, and what to keep for the way back.
    ///
    /// # Errors
    /// Returns a message if the login server cannot be reached.
    pub async fn start(&self) -> Result<(String, Pending), String> {
        let meta = self.discover().await?;
        let client = CoreClient::from_provider_metadata(
            meta,
            ClientId::new(self.cfg.client_id.clone()),
            self.secret.clone().map(ClientSecret::new),
        )
        .set_redirect_uri(self.redirect_url()?);
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let mut request = client.authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        );
        for scope in &self.cfg.scopes {
            request = request.add_scope(Scope::new(scope.clone()));
        }
        let (url, state, nonce) = request.set_pkce_challenge(challenge).url();
        Ok((
            url.to_string(),
            Pending {
                state: state.secret().clone(),
                nonce: nonce.secret().clone(),
                verifier: verifier.secret().clone(),
            },
        ))
    }

    fn redirect_url(&self) -> Result<RedirectUrl, String> {
        RedirectUrl::new(self.redirect.clone()).map_err(|e| format!("bad public_url: {e}"))
    }

    /// Finish a sign-in with what the login server sent back.
    ///
    /// # Errors
    /// Returns why the person does not get in.
    pub async fn finish(
        &self,
        query: &BTreeMap<String, String>,
        pending: Pending,
    ) -> Result<CompanyUser, String> {
        if let Some(error) = query.get("error") {
            let detail = query.get("error_description").unwrap_or(error);
            return Err(format!("the company login said: {detail}"));
        }
        if query.get("state") != Some(&pending.state) {
            return Err("this sign-in is out of date, please try again".to_owned());
        }
        let code = query.get("code").ok_or("the company login sent no code")?;
        let meta = self.discover().await?;
        let userinfo_url = meta.userinfo_endpoint().map(|u| u.url().to_string());
        let client = CoreClient::from_provider_metadata(
            meta,
            ClientId::new(self.cfg.client_id.clone()),
            self.secret.clone().map(ClientSecret::new),
        )
        .set_redirect_uri(self.redirect_url()?);
        let answer = client
            .exchange_code(AuthorizationCode::new(code.clone()))
            .map_err(|e| format!("the company login has no token address: {e}"))?
            .set_pkce_verifier(PkceCodeVerifier::new(pending.verifier))
            .request_async(&|req| send(self.client.clone(), req))
            .await
            .map_err(|e| format!("the company login refused the code: {}", full_error(&e)))?;
        let id_token = answer
            .id_token()
            .ok_or("the company login sent no ID token")?;
        let verifier = client.id_token_verifier();
        let checked = id_token
            .claims(&verifier, &Nonce::new(pending.nonce))
            .map_err(|e| format!("the ID token is not valid: {}", full_error(&e)))?;
        if let Some(expected) = checked.access_token_hash() {
            let actual = id_token
                .signing_alg()
                .and_then(|alg| {
                    let key = id_token.signing_key(&verifier)?;
                    Ok(AccessTokenHash::from_token(answer.access_token(), alg, key))
                })
                .map_err(|e| format!("the ID token is not valid: {e}"))?
                .map_err(|e| format!("the ID token is not valid: {e}"))?;
            if actual != *expected {
                return Err("the ID token belongs to another access token".to_owned());
            }
        }
        let subject = checked.subject().as_str().to_owned();
        // The signature is checked, so all claims can be read, also the company's own ones.
        let mut claims = claims_of(&id_token.to_string()).ok_or("the ID token cannot be read")?;
        if lacks_claims(&self.cfg.roles, &claims)
            && let Some(url) = userinfo_url
        {
            match self.userinfo(&url, answer.access_token().secret()).await {
                Ok(more) => merge_userinfo(&mut claims, more, &subject)?,
                // (an open rule would not give less, or there is none and only the check of the
                // e-mail address is not known, which many services never say)
                Err(error)
                    if is_least(&self.cfg.roles, &claims)
                        || (role_for(&self.cfg.roles, &claims).is_some()
                            && open_rules(&self.cfg.roles, &claims).is_empty()) =>
                {
                    log_event(LogLevel::Warn, "userinfo_not_read", &[("error", &error)]);
                }
                Err(error) => return Err(error),
            }
        }
        self.person(&claims, &subject)
    }

    fn person(&self, claims: &Value, subject: &str) -> Result<CompanyUser, String> {
        let name = ["preferred_username", "email", "upn"]
            .iter()
            .filter_map(|c| claims.get(*c)?.as_str())
            .find(|n| !n.is_empty() && !n.contains(['\\', ' ']))
            .unwrap_or(subject);
        let issuer = self.cfg.issuer.trim().trim_end_matches('/');
        allow(&self.cfg.roles, claims, name, format!("{issuer}|{subject}"))
    }

    async fn userinfo(&self, url: &str, access_token: &str) -> Result<Value, String> {
        let req = http::Request::get(url)
            .header(
                http::header::AUTHORIZATION,
                format!("Bearer {access_token}"),
            )
            .body(Vec::new())
            .map_err(|e| e.to_string())?;
        let failed = |e: String| format!("cannot read the person's details: {e}");
        let raw = fetch(&self.client, req).await.map_err(failed)?;
        serde_json::from_slice(&raw).map_err(|e| failed(e.to_string()))
    }
}

/// The claims inside a token whose signature was checked before.
fn claims_of(token: &str) -> Option<Value> {
    let payload = base64url_decode(token.split('.').nth(1)?)?;
    serde_json::from_slice(&payload).ok()
}

fn merge_userinfo(claims: &mut Value, more: Value, subject: &str) -> Result<(), String> {
    if more.get("sub").and_then(Value::as_str) != Some(subject) {
        return Err("the company login sent the details of someone else".to_owned());
    }
    add_claims(claims, more);
    Ok(())
}

/// Add what `claims` do not have. Some say only in the details that a list has something in it.
fn add_claims(claims: &mut Value, more: Value) {
    match (claims, more) {
        (Value::Object(all), Value::Object(more)) => {
            for (name, value) in more {
                add_claims(all.entry(name).or_insert(Value::Null), value);
            }
        }
        (known, more) => {
            if says_nothing(known) {
                *known = more;
            }
        }
    }
}

fn says_nothing(claim: &Value) -> bool {
    match claim {
        Value::Null => true,
        Value::String(text) => text.is_empty(),
        Value::Array(all) => all.iter().all(says_nothing),
        Value::Object(all) => all.is_empty(),
        Value::Bool(_) | Value::Number(_) => false,
    }
}

/// Button label for known providers, or the configured name for all others.
pub(super) fn provider_label<'a>(url: &str, fallback: &'a str) -> &'a str {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or("");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.split(':').next().unwrap_or("");
    if host.eq_ignore_ascii_case("accounts.google.com") {
        "Continue with Google"
    } else if host.eq_ignore_ascii_case("login.microsoftonline.com")
        || host.eq_ignore_ascii_case("sts.windows.net")
    {
        "Continue with Microsoft"
    } else {
        fallback
    }
}

/// The text values of a claim: one text, or a list of texts.
pub(super) fn values<'a>(claims: &'a Value, claim: &str) -> Vec<&'a str> {
    let found = claims.get(claim).or_else(|| {
        claim
            .split('.')
            .try_fold(claims, |inside, part| inside.get(part))
    });
    match found {
        Some(Value::String(s)) => vec![s],
        Some(Value::Array(list)) => list.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rule(claim: &str, value: &str, role: Role) -> CompanyRole {
        CompanyRole {
            claim: claim.to_owned(),
            value: value.to_owned(),
            role,
            ..CompanyRole::default()
        }
    }

    fn login(roles: Vec<CompanyRole>) -> CompanyLogin {
        let cfg = OidcConfig {
            issuer: "https://login.example.com/".to_owned(),
            client_id: "hallow".to_owned(),
            roles,
            ..OidcConfig::default()
        };
        CompanyLogin::new(&cfg, "https://hallow.example.com/")
            .unwrap()
            .unwrap()
    }

    #[test]
    fn first_rule_that_fits_gives_the_role_and_nobody_else_gets_in() {
        let login = login(vec![
            rule("groups", "platform-admins", Role::Admin),
            rule("realm_access.roles", "ops", Role::Operator),
            rule("email", "boss@example.com", Role::Editor),
            rule("https://example.com/team", "*", Role::Viewer),
        ]);
        assert_eq!(
            login.redirect,
            "https://hallow.example.com/api/v1/auth/oidc/callback"
        );
        let role = |claims: Value| login.person(&claims, "42").map(|p| p.role);
        assert_eq!(
            role(json!({"groups": ["x", "/platform-admins"], "realm_access": {"roles": ["ops"]}})),
            Ok(Role::Admin)
        );
        assert_eq!(
            role(json!({"realm_access": {"roles": ["ops"]}})),
            Ok(Role::Operator)
        );
        assert_eq!(role(json!({"email": "boss@example.com"})), Ok(Role::Editor));
        assert!(role(json!({"email": "boss@example.com", "email_verified": false})).is_err());
        assert_eq!(
            role(json!({"https://example.com/team": "web"})),
            Ok(Role::Viewer)
        );
        assert!(role(json!({"groups": ["platform-admins-old"]})).is_err());
        assert!(role(json!({})).unwrap_err().contains("no role"));

        let ana = login
            .person(
                &json!({"preferred_username": "CORP\\ana", "email": "ana@example.com",
                        "groups": "platform-admins"}),
                "42",
            )
            .unwrap();
        assert_eq!(ana.name, "ana@example.com");
        assert_eq!(ana.id, "https://login.example.com|42");
    }

    #[test]
    fn settings_are_checked_at_the_start() {
        let good = OidcConfig {
            issuer: "https://login.example.com".to_owned(),
            client_id: "hallow".to_owned(),
            roles: vec![rule("groups", "a", Role::Viewer)],
            ..OidcConfig::default()
        };
        let url = "https://hallow.example.com";
        assert_eq!(good.check(url), Ok(()));
        assert_eq!(OidcConfig::default().check(""), Ok(()));
        assert!(good.check("").unwrap_err().contains("public_url"));
        for bad in [
            OidcConfig {
                client_id: String::new(),
                ..good.clone()
            },
            OidcConfig {
                issuer: "http://login.example.com".to_owned(),
                ..good.clone()
            },
            OidcConfig {
                roles: Vec::new(),
                ..good.clone()
            },
            OidcConfig {
                roles: vec![rule("groups", "a", Role::Machine)],
                ..good.clone()
            },
        ] {
            assert!(bad.check(url).is_err());
        }
    }

    #[test]
    fn the_first_rule_that_fits_may_need_the_details() {
        let roles = [
            rule("groups", "admins", Role::Admin),
            rule("hd", "example.com", Role::Viewer),
        ];
        // The second rule fits, and nobody knows yet whether the first one does.
        for token in [
            json!({"sub": "42", "hd": "example.com"}),
            json!({"sub": "42", "hd": "example.com", "groups": []}),
            json!({"sub": "42", "hd": "example.com", "groups": ""}),
            json!({"sub": "42", "hd": "example.com", "groups": [""]}),
            json!({"sub": "42", "hd": "example.com", "groups": [null]}),
            json!({"sub": "42", "hd": "example.com", "groups": {}}),
        ] {
            assert!(lacks_claims(&roles, &token));
            let mut claims = token;
            let details = json!({"sub": "42", "groups": ["admins"]});
            merge_userinfo(&mut claims, details, "42").unwrap();
            assert_eq!(role_for(&roles, &claims).unwrap().role, Role::Admin);
        }
        let mut nested = json!({"sub": "42", "realm": {"id": 1, "roles": []}});
        let details = json!({"sub": "42", "realm": {"id": 2, "roles": ["ops"]}});
        merge_userinfo(&mut nested, details, "42").unwrap();
        assert_eq!(nested["realm"], json!({"id": 1, "roles": ["ops"]}));
        let known = json!({"sub": "42", "hd": "example.com", "groups": ["sales"]});
        assert!(!lacks_claims(&roles, &known));
        assert!(lacks_claims(
            &roles,
            &json!({"sub": "42", "groups": ["sales"]})
        ));

        // Without the details, only a rule counts that gives no more than those that are open.
        let claims = json!({"sub": "42", "hd": "example.com"});
        assert!(is_least(&roles, &claims));
        let of = |role, groups: &[&str]| CompanyRole {
            groups: groups.iter().map(|group| (*group).to_owned()).collect(),
            ..rule("groups", "x", role)
        };
        let last = |role, groups: &[&str]| CompanyRole {
            groups: groups.iter().map(|group| (*group).to_owned()).collect(),
            ..rule("hd", "example.com", role)
        };
        for (open, fits, wanted) in [
            (of(Role::Viewer, &[]), last(Role::Admin, &[]), false),
            (of(Role::Viewer, &["a"]), last(Role::Viewer, &[]), false),
            (of(Role::Viewer, &["a"]), last(Role::Viewer, &["b"]), false),
            (
                of(Role::Editor, &["a", "b"]),
                last(Role::Viewer, &["b"]),
                true,
            ),
            (of(Role::Viewer, &["*"]), last(Role::Viewer, &["b"]), true),
        ] {
            assert_eq!(is_least(&[open, fits], &claims), wanted);
        }
        assert!(!is_least(&roles, &json!({"sub": "42"})));
        let by_mail = [
            rule("groups", "x", Role::Admin),
            rule("email", "*", Role::Viewer),
        ];
        let mut claims = json!({"sub": "42", "email": "a@example.com"});
        assert!(!is_least(&by_mail, &claims));
        claims["email_verified"] = json!(true);
        assert!(is_least(&by_mail, &claims));
        // Somebody has to be asked whether the address is checked.
        let only_mail = [rule("email", "a@example.com", Role::Admin)];
        let mut claims = json!({"sub": "42", "email": "a@example.com"});
        assert!(lacks_claims(&only_mail, &claims));
        add_claims(&mut claims, json!({"email_verified": false}));
        assert!(role_for(&only_mail, &claims).is_none());
        claims["email_verified"] = json!(true);
        assert!(!lacks_claims(&only_mail, &claims));
        // An empty claim is no value.
        let any = [rule("team", "*", Role::Viewer)];
        assert!(role_for(&any, &json!({"team": ["", null]})).is_none());
        assert!(role_for(&any, &json!({"team": ["ops"]})).is_some());
    }

    #[test]
    fn details_of_someone_else_are_refused() {
        let mut claims = json!({"sub": "42", "groups": ["a"]});
        assert!(merge_userinfo(&mut claims, json!({"sub": "43"}), "42").is_err());
        merge_userinfo(
            &mut claims,
            json!({"sub": "42", "groups": ["b"], "email": "x@example.com"}),
            "42",
        )
        .unwrap();
        assert_eq!(
            claims,
            json!({"sub": "42", "groups": ["a"], "email": "x@example.com"})
        );
    }

    #[test]
    fn known_issuers_get_clear_button_labels() {
        assert_eq!(
            provider_label("https://accounts.google.com", "Company login"),
            "Continue with Google"
        );
        assert_eq!(
            provider_label(
                "https://login.microsoftonline.com/common/v2.0",
                "Company login"
            ),
            "Continue with Microsoft"
        );
        assert_eq!(
            provider_label("https://sts.windows.net/tenant-id/", "Company login"),
            "Continue with Microsoft"
        );
        assert_eq!(
            provider_label("https://accounts.google.com.evil.com", "Okta"),
            "Okta"
        );
        assert_eq!(provider_label("https://example.okta.com", "Okta"), "Okta");
    }
}
