#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Sign in to a leader through a real login server (Keycloak), with OpenID Connect and SAML.

Needs Docker, openssl and a hallow binary:

    HALLOW_BIN=target/release/hallow scripts/company_login_e2e.py

DOCKER="sudo docker" is for hosts where Docker needs it.
"""

import base64
import html
import http.cookiejar
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

IMAGE = os.environ.get("KEYCLOAK_IMAGE", "quay.io/keycloak/keycloak:latest")
DOCKER = shlex.split(os.environ.get("DOCKER", "docker"))
HALLOW = os.environ.get("HALLOW_BIN", "target/debug/hallow")
KEYCLOAK = "http://127.0.0.1:18180"
REALM = f"{KEYCLOAK}/realms/company"
PLAIN = "http://127.0.0.1:18195"
SEALED = "http://127.0.0.1:18196"
NAME = "hallow-keycloak-e2e"
PASSWORD = secrets.token_hex(12)
CLIENT_SECRET = secrets.token_hex(16)


class Browser:
    """Keeps cookies and follows redirects, like a browser."""

    def __init__(self):
        # Browsers send Secure cookies to this computer without HTTPS too.
        policy = http.cookiejar.DefaultCookiePolicy(secure_protocols=("http", "https"))
        self.jar = http.cookiejar.CookieJar(policy)
        self.web = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def open(self, url, form=None):
        data = urllib.parse.urlencode(form).encode() if form else None
        try:
            with self.web.open(url, data, timeout=30) as resp:
                return resp.geturl(), resp.read().decode()
        except urllib.error.HTTPError as err:
            return err.geturl(), err.read().decode()

    def why_not(self):
        for cookie in self.jar:
            if cookie.name == "hallow_sign_in_error":
                return urllib.parse.unquote(cookie.value)
        return ""


def inputs(page):
    found = {}
    for tag in re.findall(r"<input[^>]*>", page, re.I):
        fields = dict(re.findall(r'(\w+)="([^"]*)"', tag))
        if "name" in fields:
            found[fields["name"]] = html.unescape(fields.get("value", ""))
    return found


def form_address(page):
    found = re.search(r'<form[^>]*action="([^"]*)"', page, re.I)
    assert found, f"no form on this page: {page[:600]}"
    return html.unescape(found.group(1))


def sign_in(start, user):
    """Click the button, fill in the login page, and see who the leader says this is."""
    browser = Browser()
    _, page = browser.open(start)
    _, page = browser.open(form_address(page), {"username": user, "password": PASSWORD})
    # SAML comes back as a page with a form that sends itself. The first one can be for a sign-in
    # that started at Keycloak: then Hallow asks again.
    for _ in range(2):
        if "SAMLResponse" in page:
            _, page = browser.open(form_address(page), inputs(page))
    leader = SEALED if SEALED in start else PLAIN
    _, who = browser.open(f"{leader}/api/v1/whoami")
    who = json.loads(who)
    return who.get("subject"), who.get("role"), browser.why_not()


def expect(what, got, want):
    if got != want:
        sys.exit(f"FAIL {what}: got {got}, want {want}")
    print(f"ok   {what}: {got[0] or got[2]} {got[1] or ''}")


def wait_for(url):
    for _ in range(120):
        try:
            with urllib.request.urlopen(url, timeout=2):
                return
        except OSError:
            time.sleep(1)
    sys.exit(f"FAIL {url} did not come up")


def realm(cert):
    groups = {"full.path": "false"}
    saml = {
        "protocol": "saml",
        "frontchannelLogout": True,
        "protocolMappers": [
            {
                "name": "groups",
                "protocol": "saml",
                "protocolMapper": "saml-group-membership-mapper",
                "config": {"attribute.name": "groups", "single": "false", **groups},
            },
            {
                "name": "mail",
                "protocol": "saml",
                "protocolMapper": "saml-user-property-mapper",
                "config": {
                    "user.attribute": "email",
                    "friendly.name": "email",
                    "attribute.name": "urn:oid:1.2.840.113549.1.9.1",
                },
            },
        ],
    }
    # What the admin page switches on by itself for a new client.
    signed = {
        "saml.server.signature": "true",
        "saml.force.post.binding": "true",
        "saml.authnstatement": "true",
    }

    def client(leader, **attributes):
        acs = f"{leader}/api/v1/auth/saml/acs"
        return {
            **saml,
            "clientId": f"{leader}/api/v1/auth/saml/metadata",
            "redirectUris": [acs],
            "attributes": {**signed, "saml_assertion_consumer_url_post": acs, **attributes},
        }

    return {
        "realm": "company",
        "enabled": True,
        "sslRequired": "none",
        "groups": [{"name": "platform"}, {"name": "everyone"}, {"name": "guests"}],
        "users": [
            {
                "username": name,
                "email": f"{name}@example.com",
                "emailVerified": True,
                "firstName": name,
                "lastName": "Example",
                "enabled": True,
                "groups": [f"/{group}"],
                "credentials": [{"type": "password", "value": PASSWORD}],
            }
            for name, group in [("alice", "platform"), ("sam", "everyone"), ("bob", "guests")]
        ],
        "clients": [
            {
                "clientId": "hallow",
                "secret": CLIENT_SECRET,
                "redirectUris": [f"{PLAIN}/api/v1/auth/oidc/callback"],
                "protocolMappers": [
                    {
                        "name": "groups",
                        "protocol": "openid-connect",
                        "protocolMapper": "oidc-group-membership-mapper",
                        "config": {"claim.name": "groups", "id.token.claim": "true", **groups},
                    }
                ],
            },
            client(
                PLAIN,
                **{
                    "saml.assertion.signature": "true",
                    "saml.client.signature": "false",
                    "saml_name_id_format": "username",
                    "saml_idp_initiated_sso_url_name": "hallow",
                },
            ),
            client(
                SEALED,
                **{
                    "saml.assertion.signature": "true",
                    "saml.client.signature": "true",
                    "saml.signing.certificate": cert,
                    "saml.encrypt": "true",
                    "saml.encryption.certificate": cert,
                    "saml_name_id_format": "persistent",
                },
            ),
        ],
    }


def new_signing_key():
    """The company changes its signing key while the leader runs."""
    login = {"grant_type": "password", "client_id": "admin-cli", "username": "admin"}
    _, token = Browser().open(
        f"{KEYCLOAK}/realms/master/protocol/openid-connect/token",
        {**login, "password": PASSWORD},
    )
    key = {
        "name": "new-key",
        "providerId": "rsa-generated",
        "providerType": "org.keycloak.keys.KeyProvider",
        "config": {"priority": ["500"], "enabled": ["true"], "active": ["true"]},
    }
    request = urllib.request.Request(
        f"{KEYCLOAK}/admin/realms/company/components",
        json.dumps(key).encode(),
        {
            "Authorization": f"Bearer {json.loads(token)['access_token']}",
            "Content-Type": "application/json",
        },
    )
    urllib.request.urlopen(request, timeout=30).close()


def leader_settings(work, port, sealed):
    roles = """roles = [
  { claim = "groups", value = "platform", role = "admin" },
  { claim = "groups", value = "everyone", role = "viewer", groups = ["web"] },
]
"""
    text = f"""bind_addr = "127.0.0.1:{port}"
[auth]
public_url = "http://127.0.0.1:{port}"
[auth.saml]
metadata = "{REALM}/protocol/saml/descriptor"
allow_http = true
{roles}"""
    if sealed:
        return text + f'cert_path = "{work}/own.crt"\nkey_path = "{work}/own.key"\n'
    return f"""{text}[auth.oidc]
issuer = "{REALM}"
client_id = "hallow"
client_secret = "{CLIENT_SECRET}"
allow_http = true
{roles}"""


def main(work):
    own = ["-keyout", f"{work}/own.key", "-out", f"{work}/own.crt"]
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2"]
        + ["-subj", "/CN=hallow", *own],
        check=True,
        capture_output=True,
    )
    der = subprocess.run(
        ["openssl", "x509", "-in", f"{work}/own.crt", "-outform", "DER"],
        check=True,
        capture_output=True,
    ).stdout
    os.mkdir(f"{work}/import")
    with open(f"{work}/import/realm.json", "w") as out:
        json.dump(realm(base64.b64encode(der).decode()), out)
    os.chmod(work, 0o755)

    subprocess.run(
        [*DOCKER, "run", "-d", "--name", NAME, "-p", "127.0.0.1:18180:8080"]
        + ["-v", f"{work}/import:/opt/keycloak/data/import:ro"]
        + ["-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin"]
        + ["-e", f"KC_BOOTSTRAP_ADMIN_PASSWORD={PASSWORD}"]
        + [IMAGE, "start-dev", "--import-realm"],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    wait_for(f"{REALM}/protocol/saml/descriptor")

    leaders = []
    try:
        for port, sealed in [(18195, False), (18196, True)]:
            path = f"{work}/leader-{port}.toml"
            with open(path, "w") as out:
                out.write(leader_settings(work, port, sealed))
            log = open(f"{work}/leader-{port}.log", "w")
            leaders.append(subprocess.Popen([HALLOW, "leader", "-c", path], stdout=log, stderr=log))
            wait_for(f"http://127.0.0.1:{port}/readyz")

        oidc = f"{PLAIN}/api/v1/auth/oidc/login"
        saml = f"{PLAIN}/api/v1/auth/saml/login"
        sealed = f"{SEALED}/api/v1/auth/saml/login"
        app_list = f"{REALM}/protocol/saml/clients/hallow"
        nobody = "has no role in Hallow yet. Ask an admin to add one."
        for way, start in [("OpenID Connect", oidc), ("SAML", saml)]:
            expect(f"{way}, no role", sign_in(start, "bob"), (None, None, f"bob {nobody}"))
        expect("OpenID Connect, admin", sign_in(oidc, "alice"), ("alice", "admin", ""))
        expect("SAML, viewer", sign_in(saml, "sam"), ("sam", "viewer", ""))
        expect("SAML, from the list of apps", sign_in(app_list, "sam"), ("sam", "viewer", ""))
        expect(
            "SAML, signed request and encrypted answer",
            sign_in(sealed, "alice"),
            ("alice@example.com", "admin", ""),
        )
        new_signing_key()
        expect("SAML after a new key", sign_in(saml, "sam"), ("sam", "viewer", ""))
        expect("OpenID Connect after a new key", sign_in(oidc, "alice"), ("alice", "admin", ""))

        subprocess.run([*DOCKER, "stop", NAME], check=True, stdout=subprocess.DEVNULL)
        for way, start in [("OpenID Connect", oidc), ("SAML", saml)]:
            browser = Browser()
            browser.open(start)
            why = browser.why_not()
            assert why.startswith("cannot reach the company login"), f"{way}: {why}"
            print(f"ok   {way}, login server down: {why}")
    finally:
        for leader in leaders:
            leader.terminate()
            leader.wait()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="hallow-login-") as folder:
        try:
            main(folder)
        finally:
            subprocess.run([*DOCKER, "rm", "-f", NAME], stdout=subprocess.DEVNULL, check=False)
    print("company login: all good")
