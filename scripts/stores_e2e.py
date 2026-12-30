#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Send logs to real servers (in Docker) and count what is there afterwards.

    pip install boto3
    HALLOW_BIN=target/release/hallow DOCKER="sudo docker" python3 scripts/stores_e2e.py

Postgres, Redis and RustFS (a storage that speaks S3) are the real ones. SQS and Firehose are those of Moto, which checks the
signature of every request. In the middle, all of them are away for a while. No log may be missing.
"""
import collections
import gzip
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

import boto3

HALLOW = os.environ.get("HALLOW_BIN", "target/release/hallow")
DOCKER = shlex.split(os.environ.get("DOCKER", "docker"))
LOGS = int(os.environ.get("LOGS", "3000"))
PG, REDIS, S3, MOTO, INTAKE, ADMIN = 25432, 26379, 29000, 25000, 24318, 24319
SERVICES = ["shop", "pay/eu", "Shop"]
work = pathlib.Path(tempfile.mkdtemp(prefix="hallow-stores-"))
RUN = {
    "hallow-pg": ["-p", f"127.0.0.1:{PG}:5432", "-e", "POSTGRES_PASSWORD=pg-test", "postgres:18"],
    "hallow-redis": ["-p", f"127.0.0.1:{REDIS}:6379", "redis:8"]
    + ["redis-server", "--appendonly", "yes", "--requirepass", "redis-test"],
    "hallow-s3": ["-p", f"127.0.0.1:{S3}:9000", "-e", "RUSTFS_ACCESS_KEY=s3-test"]
    + ["-e", "RUSTFS_SECRET_KEY=s3-test-secret", "rustfs/rustfs:latest"],
    "hallow-moto": ["-p", f"127.0.0.1:{MOTO}:5000", "-e", "INITIAL_NO_AUTH_ACTION_COUNT=1000000"]
    + ["motoserver/moto:latest"],
}


def docker(*args, **more):
    done = subprocess.run([*DOCKER, *args], capture_output=True, text=True, **more)
    return done.returncode, done.stdout


def ask(url, body=None, headers=None):
    req = urllib.request.Request(url, body, headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as answer:
            return answer.status
    except urllib.error.HTTPError as e:
        return e.code


def wait(what, done, seconds=90):
    end, last = time.time() + seconds, None
    while time.time() < end:
        try:
            if done():
                return
        except Exception as e:  # not there yet
            last = e
        time.sleep(0.3)
    raise SystemExit(f"FAILED: {what} ({last})")


def client(name, port, key, secret):
    return boto3.client(
        name,
        endpoint_url=f"http://127.0.0.1:{port}",
        region_name="eu-west-1",
        aws_access_key_id=key,
        aws_secret_access_key=secret,
    )


def psql(text):
    code, out = docker("exec", "hallow-pg", "psql", "-U", "postgres", "-AtX", "-c", text)
    assert code == 0, text
    return out


def set_up_aws():
    """The queues, the stream and a user, whose key signs everything from here on."""
    aws = lambda name: client(name, MOTO, "any", "any")
    aws("s3").create_bucket(
        Bucket="from-firehose", CreateBucketConfiguration={"LocationConstraint": "eu-west-1"}
    )
    sqs = aws("sqs")
    plain = sqs.create_queue(QueueName="logs")["QueueUrl"]
    fifo = sqs.create_queue(QueueName="logs.fifo", Attributes={"FifoQueue": "true"})["QueueUrl"]
    aws("firehose").create_delivery_stream(
        DeliveryStreamName="to-s3",
        ExtendedS3DestinationConfiguration={
            "RoleARN": "arn:aws:iam::123456789012:role/firehose",
            "BucketARN": "arn:aws:s3:::from-firehose",
        },
    )
    iam = aws("iam")
    iam.create_user(UserName="hallow")
    all_of_it = {"Effect": "Allow", "Action": "*", "Resource": "*"}
    iam.put_user_policy(
        UserName="hallow",
        PolicyName="all",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [all_of_it]}),
    )
    key = iam.create_access_key(UserName="hallow")["AccessKey"]
    plain_text = {"content-type": "text/plain"}
    assert ask(f"http://127.0.0.1:{MOTO}/moto-api/reset-auth", b"0", plain_text) == 200
    return plain, fifo, key["AccessKeyId"], key["SecretAccessKey"]


def settings(plain, fifo, key):
    outputs = {
        "files": f"""kind = "object_storage"
endpoint = "s3://logs/raw/${{service}}"
storage_endpoint = "http://127.0.0.1:{S3}"
region = "eu-west-1"
username = "s3-test"
password_env = "S3_SECRET"
compression = "gzip"
batch_max_wait_ms = 1000""",
        "postgres": f"""kind = "postgres"
endpoint = "postgres://postgres@127.0.0.1:{PG}/postgres"
password_env = "PG_SECRET"
table = "app.logs" """,
        "list": f"""kind = "redis"
endpoint = "redis://127.0.0.1:{REDIS}/1"
password_env = "REDIS_SECRET"
topic = "logs:${{service}}" """,
        "stream": f"""kind = "redis"
endpoint = "127.0.0.1:{REDIS}"
password_env = "REDIS_SECRET"
topic = "all"
redis_type = "stream" """,
        "queue": f"""kind = "sqs"
endpoint = "{plain}"
region = "eu-west-1"
username = "{key}"
password_env = "AWS_SECRET" """,
        "fifo": f"""kind = "sqs"
endpoint = "{fifo}"
region = "eu-west-1"
username = "{key}"
password_env = "AWS_SECRET" """,
        "firehose": f"""kind = "firehose"
endpoint = "http://127.0.0.1:{MOTO}/"
region = "eu-west-1"
topic = "to-s3"
username = "{key}"
password_env = "AWS_SECRET" """,
    }
    text = f"""
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:{INTAKE}"
admin_addr = "127.0.0.1:{ADMIN}"

[hot_export]
enabled = false

[destinations]
enabled = true
"""
    for name, output in outputs.items():
        text += f"""
[[destinations.destinations]]
name = "{name}"
signals = ["logs"]
timeout_ms = 3000
wal_mode = "always"
wal_dir = "{work}/wal-{name}"
{output}
"""
    path = work / "hallow.toml"
    path.write_text(text)
    return path


def request(first):
    """Ten logs. One of them has what is hard to write: quotes, a new line, a zero byte."""
    odd = 'say "hi" \\ \n é 🦅 ' + chr(0)
    by_service = collections.defaultdict(list)
    for n in range(first, first + 10):
        fields = [{"key": "n", "value": {"intValue": str(n)}}]
        body = {"stringValue": f"log {n} {odd if n % 10 == 7 else ''}"}
        record = {"timeUnixNano": str(time.time_ns()), "severityText": "INFO", "severityNumber": 9}
        by_service[SERVICES[n % 3]].append({**record, "body": body, "attributes": fields})
    name = lambda service: {"key": "service.name", "value": {"stringValue": service}}
    return json.dumps(
        {
            "resourceLogs": [
                {"resource": {"attributes": [name(service)]}, "scopeLogs": [{"logRecords": logs}]}
                for service, logs in by_service.items()
            ]
        }
    ).encode()


def of_lines(text):
    return [json.loads(line) for line in text.splitlines() if line]


def files_in(s3, bucket):
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    for page in pages:
        for file in page.get("Contents", []):
            yield file["Key"], s3.get_object(Bucket=bucket, Key=file["Key"])["Body"].read()


def empty(sqs, url):
    got = []
    while True:
        messages = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10).get("Messages", [])
        if not messages:
            return got
        got += [json.loads(message["Body"]) for message in messages]
        done = [{"Id": str(i), "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(messages)]
        sqs.delete_message_batch(QueueUrl=url, Entries=done)


def left():
    """What Hallow still has to send."""
    with urllib.request.urlopen(f"http://127.0.0.1:{ADMIN}/api/v1/stats", timeout=10) as answer:
        stats = json.load(answer)
    return {d["name"]: d for d in stats.get("destinations", [])}


def main():
    docker("rm", "-f", *RUN)
    for name, args in RUN.items():
        assert docker("run", "-d", "--name", name, *args)[0] == 0, name
    s3 = client("s3", S3, "s3-test", "s3-test-secret")
    wait("RustFS starts", lambda: s3.create_bucket(Bucket="logs"))
    wait("Postgres starts", lambda: psql("select 1") and time.sleep(2) is None and psql("select 1"))
    wait("Moto starts", lambda: ask(f"http://127.0.0.1:{MOTO}/moto-api/data.json") == 200)
    plain, fifo, key, secret = set_up_aws()
    psql("CREATE SCHEMA app")
    psql(
        "CREATE TABLE app.logs (id bigserial PRIMARY KEY, timestamp timestamptz NOT NULL,"
        " service text, severity varchar(10), body text, attributes jsonb, seen timestamptz DEFAULT now())"
    )
    log = open(work / "hallow.log", "w")
    secrets = {"S3_SECRET": "s3-test-secret", "PG_SECRET": "pg-test"}
    secrets |= {"REDIS_SECRET": "redis-test", "AWS_SECRET": secret}
    path = settings(plain, fifo, key)
    hallow = subprocess.Popen(
        [HALLOW, "run", "--config", path], stdout=log, stderr=log, env={**os.environ, **secrets}
    )
    try:
        wait("Hallow starts", lambda: ask(f"http://127.0.0.1:{ADMIN}/healthz") == 200)

        def away():
            time.sleep(4)
            docker("stop", "-t", "1", "hallow-pg", "hallow-redis", "hallow-s3")
            docker("pause", "hallow-moto")
            print("ok    all servers are away", flush=True)
            time.sleep(8)
            docker("unpause", "hallow-moto")
            docker("start", "hallow-pg", "hallow-redis", "hallow-s3")

        outage = threading.Thread(target=away)
        outage.start()
        head = {"content-type": "application/json"}
        for first in range(0, LOGS, 10):
            assert ask(f"http://127.0.0.1:{INTAKE}/v1/logs", request(first), head) == 200, first
            time.sleep(16 / (LOGS / 10))
        outage.join()

        sqs, aws_s3 = client("sqs", MOTO, key, secret), client("s3", MOTO, key, secret)
        redis = lambda *args: docker(
            "exec", "hallow-redis", "redis-cli", "--no-auth-warning", "-a", "redis-test", *args
        )[1]
        got = collections.defaultdict(list)

        def read():
            # (Moto gets slow with many messages in a queue)
            got["queue"] += empty(sqs, plain)
            # (Moto forgets the ids of deleted messages and would take a repeat for a new one)
            count = "ApproximateNumberOfMessages"
            there = sqs.get_queue_attributes(QueueUrl=fifo, AttributeNames=[count])["Attributes"]
            if not got["fifo"] and int(there[count]) < LOGS:
                return False
            got["fifo"] += empty(sqs, fifo)
            got["files"] = [
                log for _, text in files_in(s3, "logs") for log in of_lines(gzip.decompress(text).decode())
            ]
            got["firehose"] = [
                log for _, text in files_in(aws_s3, "from-firehose") for log in of_lines(text.decode())
            ]
            row = "json_build_object('service', service, 'body', body, 'attributes', attributes)"
            got["postgres"] = of_lines(psql(f"SELECT {row} FROM app.logs ORDER BY id"))
            keys = [f"logs:{service.replace('/', '_')}" for service in SERVICES]
            lists = [redis("-n", "1", "--raw", "LRANGE", key, "0", "-1") for key in keys]
            got["list"] = of_lines("".join(lists))
            stream = redis("--raw", "XRANGE", "all", "-", "+").splitlines()
            got["stream"] = [json.loads(line) for line in stream if line.startswith("{")]
            return all(len({log["attributes"]["n"] for log in logs}) == LOGS for logs in got.values())

        try:
            wait("all logs arrive", read)
        except SystemExit:
            print("not all of them arrived")
        (work / "got.json").write_text(json.dumps(got))
        failed = False
        for name in ("files", "postgres", "list", "stream", "queue", "fifo", "firehose"):
            seen = collections.Counter(int(log["attributes"]["n"]) for log in got[name])
            missing, twice = LOGS - len(seen), sum(seen.values()) - len(seen)
            wrong = [
                log
                for log in got[name]
                if log["service"] != SERVICES[int(log["attributes"]["n"]) % 3]
                or not log["body"].startswith(f"log {log['attributes']['n']} ")
                or (int(log["attributes"]["n"]) % 10 == 7) != ("🦅" in log["body"])
            ]
            failed |= missing > 0 or bool(wrong)
            print(
                f"{'FAILED' if missing or wrong else 'ok    '}{name}: {len(seen)} of {LOGS} logs,"
                f" {missing} missing, {twice} twice, {len(wrong)} wrong {wrong[:1] or ''}",
                flush=True,
            )
        for service in SERVICES:
            order = [int(log["attributes"]["n"]) for log in got["fifo"] if log["service"] == service]
            failed |= order != sorted(set(order))
            print(f"{'ok    ' if order == sorted(set(order)) else 'FAILED'}fifo: {service} in order, none twice")
        names = [name for name, _ in files_in(s3, "logs")]
        print(f"ok    {len(names)} files, such as {names[0]}")
        if failed:
            raise SystemExit(f"FAILED, see {work}")
    finally:
        hallow.terminate()
        hallow.wait()
        if not os.environ.get("KEEP"):
            docker("rm", "-f", *RUN)
    print("PASSED")


if __name__ == "__main__":
    main()
