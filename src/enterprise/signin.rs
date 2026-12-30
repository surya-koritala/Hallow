// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! The web addresses for signing in and for people and keys.

use crate::control::api::{extract_query_param, json_resp};
use crate::control::{
    ControlBody, base64url_decode, base64url_encode, json_error, parse_query_params,
};
use crate::enterprise::accounts::{NewKey, SignInError, UserChange, Who};
use crate::enterprise::auth::{Action, AuthError, Principal, Role, cookie, session_cookie};
use crate::enterprise::fleet::{FleetManager, auth_err_resp};
use crate::enterprise::oidc::{CALLBACK_PATH, CompanyUser, Pending};
use crate::enterprise::saml::ANSWER_PATH;
use crate::enterprise::{MAX_API_BODY_BYTES, read_body_bounded};
use bytes::Bytes;
use http::header::{CONTENT_TYPE, HeaderValue, LOCATION, SET_COOKIE};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

const OIDC_LOGIN: &str = "/api/v1/auth/oidc/login";
const SAML_LOGIN: &str = "/api/v1/auth/saml/login";
const PENDING_COOKIE: &str = "hallow_oidc";
const SAML_COOKIE: &str = "hallow_saml";
/// Goes to the login server and back, to tell our own sign-ins from others.
const SAML_RELAY: &str = "hallow";
const NO_LOGIN: &str = "There is no company login here.";
const OUT_OF_DATE: &str = "This sign-in is out of date, please try again.";
/// Why a company login did not work, for the sign-in page.
const ERROR_COOKIE: &str = "hallow_sign_in_error";
/// Sent by the console with every change. Other sites cannot send it, so they cannot use a
/// signed-in person's cookie.
pub const CONSOLE_HEADER: &str = "x-hallow-console";
/// Sessions from a token that Hallow cannot look up again, such as a JWT.
const FIXED_SESSION_HOURS: u64 = 1;

type Answer = Response<ControlBody>;

/// The connection a request came in on.
#[derive(Debug, Clone, Copy)]
pub struct Conn {
    pub ip: IpAddr,
    pub tls: bool,
}

impl Default for Conn {
    fn default() -> Self {
        Self {
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            tls: false,
        }
    }
}

/// Whether [`handle`] answers this path.
pub fn owns(path: &str) -> bool {
    matches!(
        path,
        "/api/v1/users" | "/api/v1/keys" | "/api/v1/machines/access"
    ) || path.starts_with("/api/v1/auth/")
}

/// Refuse a change that uses the session cookie but does not come from the console.
///
/// # Errors
/// Returns 403.
pub fn check_same_site(method: &Method, headers: &HeaderMap) -> Result<(), AuthError> {
    let reads = matches!(*method, Method::GET | Method::HEAD);
    if reads || session_cookie(headers).is_none() || headers.contains_key(CONSOLE_HEADER) {
        return Ok(());
    }
    Err(AuthError::Forbidden(
        "this change did not come from the console".to_owned(),
    ))
}

fn error(status: StatusCode, msg: &str) -> Answer {
    json_resp(status, json_error(msg))
}

fn bad(msg: &str) -> Answer {
    error(StatusCode::BAD_REQUEST, msg)
}

fn done(body: &Value) -> Answer {
    json_resp(StatusCode::OK, body.to_string())
}

async fn read_json<T: DeserializeOwned>(req: Request<Incoming>) -> Result<T, Box<Answer>> {
    let body = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES)
        .await
        .map_err(|()| Box::new(bad("the request is too large")))?;
    serde_json::from_slice(&body).map_err(|e| Box::new(bad(&format!("cannot read this: {e}"))))
}

fn set_cookie(resp: &mut Answer, name: &str, value: &str, secs: u64, path: &str, secure: bool) {
    let secure = if secure { "; Secure" } else { "" };
    let text =
        format!("{name}={value}; Path={path}; HttpOnly; SameSite=Lax; Max-Age={secs}{secure}");
    if let Ok(v) = HeaderValue::from_str(&text) {
        resp.headers_mut().append(SET_COOKIE, v);
    }
}

fn is_https(headers: &HeaderMap, conn: Conn) -> bool {
    conn.tls
        || headers
            .get("x-forwarded-proto")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"https"))
}

fn stranger(name: &str) -> Principal {
    Principal {
        subject: name.chars().take(128).collect(),
        role: Role::Viewer,
        groups: Vec::new(),
        auth_method: "none".to_owned(),
    }
}

fn see_other(url: &str) -> Answer {
    let mut resp = Response::new(ControlBody::static_bytes(b""));
    *resp.status_mut() = StatusCode::SEE_OTHER;
    if let Ok(v) = HeaderValue::from_str(url) {
        resp.headers_mut().insert(LOCATION, v);
    }
    resp
}

/// Back to the sign-in page with a message. It travels in a cookie, because anyone can write an
/// address with their own text in it.
fn sign_in_page(message: &str) -> Answer {
    let text: String = message
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    let mut resp = see_other("/");
    let cookie = format!("{ERROR_COOKIE}={text}; Path=/; SameSite=Lax; Max-Age=60");
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(SET_COOKIE, v);
    }
    resp
}

/// Answer a request for signing in, people or keys.
pub async fn handle(
    req: Request<Incoming>,
    fleet: &FleetManager,
    peer_cert: Option<&[u8]>,
    conn: Conn,
) -> Answer {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let result = if let Some(rest) = path.strip_prefix("/api/v1/auth/") {
        match (&method, rest) {
            (&Method::GET, "options") => Ok(options(&req, fleet)),
            (&Method::POST, "login") => login(req, fleet, conn).await,
            (&Method::POST, "logout") => logout(&req, fleet, conn).await,
            (&Method::POST, "password") => password(req, fleet, conn).await,
            (&Method::GET, "oidc/login") => Ok(company_start(&req, fleet, conn).await),
            (&Method::GET, "oidc/callback") => Ok(company_finish(&req, fleet, conn).await),
            (&Method::GET, "saml/login") => Ok(saml_start(fleet).await),
            (&Method::POST, "saml/acs") => saml_finish(req, fleet, conn).await,
            (&Method::GET, "saml/metadata") => Ok(saml_metadata(fleet)),
            _ => Ok(error(StatusCode::NOT_FOUND, "not found")),
        }
    } else {
        let allowed = check_same_site(&method, req.headers()).and_then(|()| {
            fleet
                .auth
                .authorize_with_peer_cert(req.headers(), peer_cert, Action::Admin, None)
        });
        match allowed {
            Ok(admin) => people_and_keys(req, fleet, &admin).await,
            Err(e) => Ok(auth_err_resp(&e)),
        }
    };
    result.unwrap_or_else(|answer| *answer)
}

/// What the sign-in page needs to know before anyone signed in.
fn options(req: &Request<Incoming>, fleet: &FleetManager) -> Answer {
    let session = fleet.auth.by_session(req.headers());
    let oidc = fleet.company.as_ref().map(|c| (c.name(), OIDC_LOGIN));
    let saml = fleet.saml.as_ref().map(|c| (c.name(), SAML_LOGIN));
    let company: Vec<Value> = [oidc, saml]
        .into_iter()
        .flatten()
        .map(|(name, path)| json!({ "name": name, "path": path }))
        .collect();
    done(&json!({
        "open": !fleet.auth.is_enforced(),
        "password": fleet.auth.accounts.has_people(),
        "company": company,
        "signed_in": session.as_ref().map(|(p, _)| &p.subject),
        "must_change": session.as_ref().is_some_and(|(_, must_change)| *must_change),
    }))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Login {
    name: String,
    password: String,
    /// An access token or key instead of a name and password.
    token: String,
}

async fn login(
    req: Request<Incoming>,
    fleet: &FleetManager,
    conn: Conn,
) -> Result<Answer, Box<Answer>> {
    if !req.headers().contains_key(CONSOLE_HEADER) {
        return Ok(error(
            StatusCode::FORBIDDEN,
            "this sign-in did not come from the console",
        ));
    }
    let https = is_https(req.headers(), conn);
    let sent: Login = read_json(req).await?;
    if !sent.token.is_empty() {
        return Ok(match fleet.auth.token_owner(&sent.token) {
            Ok((principal, who)) => {
                let hours = if matches!(who, Who::Fixed { .. }) {
                    FIXED_SESSION_HOURS
                } else {
                    fleet.session_hours
                };
                signed_in(fleet, &principal, who, hours, false, https).await
            }
            Err(e) => {
                fleet.audit.record(
                    &stranger("access token"),
                    "auth.sign_in",
                    "console",
                    "denied",
                    &e.to_string(),
                );
                auth_err_resp(&e)
            }
        });
    }
    let accounts = &fleet.auth.accounts;
    match accounts
        .check_password(&sent.name, &sent.password, conn.ip)
        .await
    {
        Ok((name, must_change)) => {
            let Some((principal, _)) = accounts.person(&name) else {
                return Ok(error(StatusCode::UNAUTHORIZED, "sign in again"));
            };
            let hours = fleet.session_hours;
            Ok(signed_in(
                fleet,
                &principal,
                Who::User(name),
                hours,
                must_change,
                https,
            )
            .await)
        }
        Err(SignInError::Wrong) => {
            fleet.audit.record(
                &stranger(&sent.name),
                "auth.sign_in",
                "console",
                "denied",
                &format!("wrong name or password, from {}", conn.ip),
            );
            Ok(error(
                StatusCode::UNAUTHORIZED,
                "The name or the password is wrong.",
            ))
        }
        Err(SignInError::Wait(secs)) => {
            let msg = format!("Too many wrong passwords. Try again in {secs} seconds.");
            let mut resp = error(StatusCode::TOO_MANY_REQUESTS, &msg);
            resp.headers_mut()
                .insert(http::header::RETRY_AFTER, HeaderValue::from(secs));
            Ok(resp)
        }
        Err(SignInError::Failed(e)) => Ok(error(StatusCode::INTERNAL_SERVER_ERROR, &e)),
    }
}

async fn signed_in(
    fleet: &FleetManager,
    principal: &Principal,
    who: Who,
    hours: u64,
    must_change: bool,
    https: bool,
) -> Answer {
    let secret = match fleet.auth.accounts.start_session(who, hours) {
        Ok(secret) => secret,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e),
    };
    if let Err(e) = fleet.share_accounts().await {
        return error(StatusCode::SERVICE_UNAVAILABLE, &e);
    }
    fleet.audit.record(
        principal,
        "auth.sign_in",
        "console",
        "ok",
        &principal.auth_method,
    );
    let mut resp = done(&json!({ "signed_in": principal.subject, "must_change": must_change }));
    set_cookie(
        &mut resp,
        super::auth::SESSION_COOKIE,
        &secret,
        hours * 3_600,
        "/",
        https,
    );
    resp
}

async fn logout(
    req: &Request<Incoming>,
    fleet: &FleetManager,
    conn: Conn,
) -> Result<Answer, Box<Answer>> {
    if let Err(e) = check_same_site(req.method(), req.headers()) {
        return Ok(auth_err_resp(&e));
    }
    if let Some(secret) = session_cookie(req.headers()) {
        if let Some((who, _)) = fleet.auth.by_session(req.headers()) {
            fleet
                .audit
                .record(&who, "auth.sign_out", "console", "ok", "");
        }
        if let Err(e) = fleet.auth.accounts.end_session(secret) {
            return Ok(error(StatusCode::INTERNAL_SERVER_ERROR, &e));
        }
        if let Err(e) = fleet.share_accounts().await {
            return Ok(error(StatusCode::SERVICE_UNAVAILABLE, &e));
        }
    }
    let mut resp = done(&json!({ "signed_in": null }));
    let https = is_https(req.headers(), conn);
    set_cookie(&mut resp, super::auth::SESSION_COOKIE, "", 0, "/", https);
    Ok(resp)
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct NewPassword {
    current: String,
    new: String,
}

async fn password(
    req: Request<Incoming>,
    fleet: &FleetManager,
    conn: Conn,
) -> Result<Answer, Box<Answer>> {
    if let Err(e) = check_same_site(req.method(), req.headers()) {
        return Ok(auth_err_resp(&e));
    }
    let person = fleet
        .auth
        .by_session(req.headers())
        .filter(|(p, _)| p.auth_method == "password");
    let Some((person, _)) = person else {
        return Ok(error(
            StatusCode::UNAUTHORIZED,
            "sign in with your name and password first",
        ));
    };
    let https = is_https(req.headers(), conn);
    let sent: NewPassword = read_json(req).await?;
    let accounts = &fleet.auth.accounts;
    if let Err(e) = accounts
        .change_password(&person.subject, &sent.current, &sent.new, conn.ip)
        .await
    {
        return Ok(bad(&e));
    }
    fleet
        .audit
        .record(&person, "auth.password", &person.subject, "ok", "");
    let who = Who::User(person.subject.clone());
    Ok(signed_in(fleet, &person, who, fleet.session_hours, false, https).await)
}

async fn company_start(req: &Request<Incoming>, fleet: &FleetManager, conn: Conn) -> Answer {
    let Some(ref company) = fleet.company else {
        return sign_in_page(NO_LOGIN);
    };
    match company.start().await {
        Ok((url, pending)) => {
            let mut resp = see_other(&url);
            let value = serde_json::to_vec(&pending).unwrap_or_default();
            set_cookie(
                &mut resp,
                PENDING_COOKIE,
                &base64url_encode(&value),
                600,
                CALLBACK_PATH,
                is_https(req.headers(), conn),
            );
            resp
        }
        Err(e) => sign_in_page(&e),
    }
}

async fn company_finish(req: &Request<Incoming>, fleet: &FleetManager, conn: Conn) -> Answer {
    let Some(ref company) = fleet.company else {
        return sign_in_page(NO_LOGIN);
    };
    let https = is_https(req.headers(), conn);
    let pending: Option<Pending> = cookie(req.headers(), PENDING_COOKIE)
        .and_then(base64url_decode)
        .and_then(|raw| serde_json::from_slice(&raw).ok());
    let Some(pending) = pending else {
        return sign_in_page(OUT_OF_DATE);
    };
    let query = parse_query_params(req.uri().query());
    let mut resp = let_in(fleet, company.finish(&query, pending).await, https).await;
    set_cookie(&mut resp, PENDING_COOKIE, "", 0, CALLBACK_PATH, https);
    resp
}

/// Sign in the person the company login let in, or go back to the sign-in page with the reason.
async fn let_in(fleet: &FleetManager, person: Result<CompanyUser, String>, https: bool) -> Answer {
    let denied = |who: &str, why: &str| {
        fleet
            .audit
            .record(&stranger(who), "auth.sign_in", "console", "denied", why);
        sign_in_page(why)
    };
    let person = match person {
        Ok(p) => p,
        Err(e) => return denied("company login", &e),
    };
    let accounts = &fleet.auth.accounts;
    let name = match accounts.company_user(&person.name, &person.id, person.role, person.groups) {
        Ok(name) => name,
        Err(e) => return denied(&person.name, &e),
    };
    let Some((principal, _)) = accounts.person(&name) else {
        return sign_in_page("This account is turned off.");
    };
    let hours = fleet.session_hours;
    let answer = signed_in(fleet, &principal, Who::User(name), hours, false, https).await;
    if !answer.status().is_success() {
        return sign_in_page("The sign-in could not be saved. Please try again.");
    }
    let mut resp = see_other("/");
    if let Some(v) = answer.headers().get(SET_COOKIE) {
        resp.headers_mut().append(SET_COOKIE, v.clone());
    }
    resp
}

/// The login server sends people back with a POST from its own site. Browsers add a cookie to
/// that only with `SameSite=None`, which needs HTTPS.
fn set_saml_cookie(resp: &mut Answer, request: &str, secs: u64, https: bool) {
    let site = if https { "; SameSite=None; Secure" } else { "" };
    let text =
        format!("{SAML_COOKIE}={request}; Path={ANSWER_PATH}; HttpOnly; Max-Age={secs}{site}");
    if let Ok(v) = HeaderValue::from_str(&text) {
        resp.headers_mut().append(SET_COOKIE, v);
    }
}

fn saml_metadata(fleet: &FleetManager) -> Answer {
    match fleet.saml.as_ref().map(super::saml::SamlLogin::metadata) {
        Some(Ok(xml)) => {
            let mut resp = Response::new(ControlBody::full(Bytes::from(xml)));
            resp.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/samlmetadata+xml; charset=utf-8"),
            );
            resp
        }
        Some(Err(e)) => error(StatusCode::INTERNAL_SERVER_ERROR, &e),
        None => error(StatusCode::NOT_FOUND, "[auth.saml] is not set up"),
    }
}

async fn saml_start(fleet: &FleetManager) -> Answer {
    let Some(ref saml) = fleet.saml else {
        return sign_in_page(NO_LOGIN);
    };
    match saml.start(SAML_RELAY).await {
        Ok((url, request)) => {
            let mut resp = see_other(&url);
            set_saml_cookie(&mut resp, &request, 600, saml.https);
            resp
        }
        Err(e) => sign_in_page(&e),
    }
}

async fn saml_finish(
    req: Request<Incoming>,
    fleet: &FleetManager,
    conn: Conn,
) -> Result<Answer, Box<Answer>> {
    let Some(ref saml) = fleet.saml else {
        return Ok(sign_in_page(NO_LOGIN));
    };
    let https = is_https(req.headers(), conn);
    let request = cookie(req.headers(), SAML_COOKIE).map(str::to_owned);
    let body = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES)
        .await
        .map_err(|()| Box::new(bad("the request is too large")))?;
    let sent = parse_query_params(std::str::from_utf8(&body).ok());
    let text = |name: &str| sent.get(name).map_or("", String::as_str);
    let Some(request) = request else {
        // Someone clicked Hallow in the company's list of apps. Ask the login server again, so
        // that nobody can sign another person in to an account that is not theirs.
        return Ok(if text("RelayState") == SAML_RELAY {
            sign_in_page(OUT_OF_DATE)
        } else {
            see_other(SAML_LOGIN)
        });
    };
    let person = saml
        .finish(text("SAMLResponse"), &request)
        .await
        .and_then(|found| {
            fleet
                .auth
                .accounts
                .use_once(&found.id, found.until_ns)
                .map(|()| found.user)
        });
    let mut resp = let_in(fleet, person, https).await;
    set_saml_cookie(&mut resp, "", 0, saml.https);
    Ok(resp)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MachineAccess {
    require_key: bool,
}

async fn people_and_keys(
    req: Request<Incoming>,
    fleet: &FleetManager,
    admin: &Principal,
) -> Result<Answer, Box<Answer>> {
    let accounts = &fleet.auth.accounts;
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = |name| extract_query_param(req.uri().query(), name).unwrap_or_default();
    // (action, what, details, status, answer)
    let changed: Result<(&str, String, String, StatusCode, Value), String> =
        match (&method, path.as_str()) {
            (&Method::GET, "/api/v1/users") => return Ok(done(&accounts.users_json())),
            (&Method::GET, "/api/v1/keys" | "/api/v1/machines/access") => {
                return Ok(done(&accounts.keys_json()));
            }
            (&Method::POST, "/api/v1/users") => {
                let new: UserChange = read_json(req).await?;
                let details = describe(new.role, new.groups.as_deref());
                accounts.add_user(new).await.map(|(name, password)| {
                    let body = json!({ "name": name, "password": password });
                    ("user.add", name, details, StatusCode::CREATED, body)
                })
            }
            (&Method::PATCH, "/api/v1/users") => {
                let change: UserChange = read_json(req).await?;
                let name = change.name.clone();
                let mut details = describe(change.role, change.groups.as_deref());
                if let Some(off) = change.disabled {
                    details.push_str(if off { " turned off" } else { " turned on" });
                }
                if change.reset_password {
                    details.push_str(" new password");
                }
                let details = details.trim().to_owned();
                accounts.change_user(change).await.map(|password| {
                    let body = json!({ "name": name, "password": password });
                    ("user.change", name, details, StatusCode::OK, body)
                })
            }
            (&Method::DELETE, "/api/v1/users") => {
                let name = query("name");
                accounts.remove_user(&name).map(|()| {
                    let body = json!({ "name": name });
                    ("user.remove", name, String::new(), StatusCode::OK, body)
                })
            }
            (&Method::POST, "/api/v1/keys") => {
                let new: NewKey = read_json(req).await?;
                let name = new.name.clone();
                let details = describe(Some(new.role), Some(&new.groups));
                accounts.add_key(new, &admin.subject).map(|(id, key)| {
                    let body = json!({ "id": id, "name": name, "key": key });
                    ("key.add", name, details, StatusCode::CREATED, body)
                })
            }
            (&Method::DELETE, "/api/v1/keys") => {
                let id = query("id");
                accounts.remove_key(&id).map(|name| {
                    let body = json!({ "id": id });
                    ("key.remove", name, id, StatusCode::OK, body)
                })
            }
            (&Method::POST, "/api/v1/machines/access") => {
                let want: MachineAccess = read_json(req).await?;
                accounts.set_open_machines(!want.require_key).map(|()| {
                    let details = if want.require_key {
                        "machines need a key"
                    } else {
                        "machines need no key"
                    };
                    let body = json!({ "machines_need_key": want.require_key });
                    let what = "machines".to_owned();
                    (
                        "machines.access",
                        what,
                        details.to_owned(),
                        StatusCode::OK,
                        body,
                    )
                })
            }
            _ => return Ok(error(StatusCode::METHOD_NOT_ALLOWED, "not possible here")),
        };
    Ok(match changed {
        Ok((action, what, details, status, body)) => {
            if let Err(e) = fleet.share_accounts().await {
                return Ok(error(StatusCode::SERVICE_UNAVAILABLE, &e));
            }
            fleet.audit.record(admin, action, &what, "ok", &details);
            json_resp(status, body.to_string())
        }
        Err(e) => bad(&e),
    })
}

fn describe(role: Option<Role>, groups: Option<&[String]>) -> String {
    let mut out = String::new();
    if let Some(role) = role {
        out.push_str("role ");
        out.push_str(role.as_str());
    }
    if let Some(groups) = groups {
        if !out.is_empty() {
            out.push_str(", ");
        }
        if groups.is_empty() || groups.iter().any(|g| g == "*") {
            out.push_str("all groups");
        } else {
            let _ = write!(out, "groups {}", groups.join(" "));
        }
    }
    out
}
