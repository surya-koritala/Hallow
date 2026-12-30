#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check that Hallow reads its secrets from a real Vault server (OpenBao, in Docker).

    HALLOW_BIN=target/release/hallow DOCKER="sudo docker" python3 scripts/vault_e2e.py

It signs in with an app role and with a signed token, as in Kubernetes. While logs are sent the
password changes, the sign-in ends, and the server is away. No log may be missing.
"""
import base64
import http.server
import json
import os
import pathlib
import shlex
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

HALLOW = os.environ.get("HALLOW_BIN", "target/release/hallow")
DOCKER = shlex.split(os.environ.get("DOCKER", "docker"))
IMAGE = os.environ.get("OPENBAO_IMAGE", "openbao/openbao:latest")
BAO, INTAKE, ADMIN, SINK = 18200, 18088, 18099, 18090
ROOT = "test-root"
work = pathlib.Path(tempfile.mkdtemp(prefix="hallow-vault-"))


def ask(url, body=None, headers=None, method=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data, headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as answer:
            return answer.status, answer.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def bao(path, body=None, method=None):
    status, text = ask(f"http://127.0.0.1:{BAO}/v1/{path}", body, {"X-Vault-Token": ROOT}, method)
    assert status < 300, (path, status, text)
    return json.loads(text) if text else {}


def wait(what, done, seconds=60):
    end = time.time() + seconds
    while time.time() < end:
        try:
            if done():
                return
        except OSError:
            pass
        time.sleep(0.1)
    raise SystemExit(f"FAILED: {what}")


def good(text):
    print(f"ok    {text}", flush=True)


class Sink(http.server.BaseHTTPRequestHandler):
    password = "first password"
    got = []
    refused = 0

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0))).decode()
        ok = self.headers.get("authorization") == f"Bearer {Sink.password}"
        if ok:
            Sink.got.append(body)
        else:
            Sink.refused += 1
        self.send_response(200 if ok else 401)
        self.send_header("content-length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


def arrived(text):
    return sum(body.count(text) for body in Sink.got)


def signed_token():
    """What Kubernetes gives a pod: who it is, signed."""
    key = work / "key.pem"
    subprocess.run(["openssl", "genrsa", "-out", key, "2048"], check=True, capture_output=True)
    public = subprocess.run(
        ["openssl", "rsa", "-in", key, "-pubout"], check=True, capture_output=True, text=True
    ).stdout
    code = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=")
    now = int(time.time())
    claims = {"sub": "hallow", "aud": "vault", "iat": now, "nbf": now - 10, "exp": now + 3600}
    text = b".".join(code(json.dumps(part).encode()) for part in ({"alg": "RS256"}, claims))
    signature = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", key], input=text, check=True, capture_output=True
    ).stdout
    return public, (text + b"." + code(signature)).decode()


def set_up():
    save(Sink.password, "first key")
    bao("sys/policies/acl/hallow", {"policy": 'path "secret/data/hallow" { capabilities = ["read"] }'})
    role = {"token_policies": "hallow", "token_ttl": "20s", "token_max_ttl": "20s"}
    bao("sys/auth/approle", {"type": "approle"})
    bao("auth/approle/role/router", role)
    role_id = bao("auth/approle/role/router/role-id")["data"]["role_id"]
    secret_id = bao("auth/approle/role/router/secret-id", {})["data"]["secret_id"]
    public, token = signed_token()
    (work / "pod-token").write_text(token + "\n")
    bao("sys/auth/pods", {"type": "jwt"})
    bao("auth/pods/config", {"jwt_validation_pubkeys": [public]})
    pod = {"role_type": "jwt", "bound_audiences": ["vault"], "user_claim": "sub"}
    bao("auth/pods/role/router", {**role, **pod, "bound_subject": "hallow"})
    return role_id, secret_id


def save(password, key):
    bao("secret/data/hallow", {"data": {"password": password, "key": key}})


def settings(name, login):
    path = work / f"{name}.toml"
    path.write_text(f"""
[secrets]
vault_addr = "http://127.0.0.1:{BAO}"
{login}

[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:{ADMIN}"

[sources.http]
enabled = true
addr = "127.0.0.1:{INTAKE}"
bearer_token = "vault://secret/data/hallow#key"

[hot_export]
enabled = false

[logs]
enabled = false

[destinations]
enabled = true

[[destinations.destinations]]
name = "sink"
kind = "webhook"
endpoint = "http://127.0.0.1:{SINK}/"
signals = ["logs"]
auth_mode = "bearer"
token = "vault://secret/data/hallow#password"
""")
    return path


def send(text, key):
    head = {"authorization": f"Bearer {key}", "content-type": "application/json"}
    return ask(f"http://127.0.0.1:{INTAKE}/webhook", {"message": text}, head)[0]


def run(name, login, env=None):
    """Hallow with these settings, until it takes logs."""
    log = open(work / f"{name}.log", "w")
    path = settings(name, login)
    hallow = subprocess.Popen(
        [HALLOW, "run", "--config", path], stdout=log, stderr=log, env={**os.environ, **(env or {})}
    )
    wait(f"{name}: starts", lambda: ask(f"http://127.0.0.1:{ADMIN}/healthz")[0] == 200)
    return hallow, path


def main():
    subprocess.run([*DOCKER, "rm", "-f", "hallow-bao"], capture_output=True)
    subprocess.run(
        [*DOCKER, "run", "-d", "--name", "hallow-bao", "-p", f"127.0.0.1:{BAO}:8200", IMAGE]
        + ["server", "-dev", f"-dev-root-token-id={ROOT}", "-dev-listen-address=0.0.0.0:8200"],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    wait("OpenBao starts", lambda: ask(f"http://127.0.0.1:{BAO}/v1/sys/health")[0] == 200)
    role_id, secret_id = set_up()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", SINK), Sink)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    login = f'vault_role_id = "{role_id}"\nvault_secret_id_env = "ROLE_SECRET"'
    env = {"ROLE_SECRET": secret_id}
    hallow, path = run("app-role", login, env)
    try:
        assert send("x", "wrong key") == 401
        assert send("hello.", "first key") == 200
        wait("the first log arrives", lambda: arrived("hello.") == 1)
        good("app role: the key for senders and the password come from the server")

        done = subprocess.run([HALLOW, "doctor", "--config", path], env={**os.environ, **env},
                              capture_output=True, text=True).stdout
        line = next(line for line in done.splitlines() if "secret" in line.lower())
        assert "resolve cleanly" in done, line
        good("hallow doctor reads them too")

        stop, sent = threading.Event(), []

        def senders():
            while not stop.is_set():
                text = f"log-{len(sent)}."
                if send(text, "first key") == 200:
                    sent.append(text)
                time.sleep(0.02)

        thread = threading.Thread(target=senders)
        thread.start()
        time.sleep(25)  # longer than one sign-in lasts
        save("second password", "first key")
        Sink.password = "second password"
        before = Sink.refused
        wait("logs arrive with the new password", lambda: arrived(sent[-1]) and Sink.refused > before)
        good(f"changed password: logs go on by themselves, {Sink.refused} requests were refused before")

        subprocess.run([*DOCKER, "pause", "hallow-bao"], check=True, stdout=subprocess.DEVNULL)
        now = len(sent)
        wait("logs go on without the server", lambda: arrived(f"log-{now + 200}."))
        hallow.send_signal(1)  # SIGHUP
        wait(
            "the reload is refused",
            lambda: "SIGHUP reload failed: cannot read vault://" in (work / "app-role.log").read_text(),
        )
        subprocess.run([*DOCKER, "unpause", "hallow-bao"], check=True, stdout=subprocess.DEVNULL)
        good("server away: logs go on, and a reload changes nothing and says why")

        stop.set()
        thread.join()
        wait("all logs arrive", lambda: all(arrived(text) for text in sent))
        twice = sum(arrived(text) > 1 for text in sent)
        good(f"{len(sent)} logs sent, none missing, {twice} twice")

        save("second password", "second key")
        hallow.send_signal(1)
        wait("the new key counts", lambda: send("last.", "second key") == 200)
        assert send("x", "first key") == 401
        good("a new key for senders counts after a reload")
    finally:
        hallow.terminate()
        hallow.wait()

    pod = f'vault_role = "router"\nvault_auth_mount = "pods"\nk8s_token_path = "{work}/pod-token"'
    hallow, _ = run("pod", pod)
    try:
        assert send("from the pod.", "second key") == 200
        wait("the log arrives", lambda: arrived("from the pod.") == 1)
        good("role with a signed token, as in Kubernetes")
    finally:
        hallow.terminate()
        hallow.wait()

    path = settings("wrong", 'vault_role_id = "nobody"\nvault_secret_id = "nothing"')
    done = subprocess.run([HALLOW, "run", "--config", path], capture_output=True, text=True)
    assert done.returncode == 2 and "Vault refused the sign-in" in done.stderr, done
    good(f"wrong role: does not start and says {done.stderr.strip()!r}")


try:
    main()
finally:
    subprocess.run([*DOCKER, "rm", "-f", "hallow-bao"], capture_output=True)
