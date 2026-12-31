#!/usr/bin/env python3
"""How much of a real company's logs still goes to a paid log tool behind Hallow?

    ./savings.py get 2016-08-17 2016-08-24      # download public logs, put them in order of time
    ./savings.py run ./hallow 2016-08-17 [...]  # send those days through Hallow, 600 times as fast

Two sets of logs:
- "Boss of the SOC" version 1 (CC0), 2016-07-31 to 2016-08-28: all logs of a network that was built
  for a security contest, with firewalls, Windows servers, network monitors and two attacks.
- The system logs of supercomputers in use at Sandia National Laboratories: thunderbird-01 is the
  first day of Thunderbird, and spirit and liberty are the others. Their operators marked the logs that
  told of a problem. Thanks to Jon Stearley and Adam Oliner, who collected them and made them public
  (usenix.org/cfdr-data).

Needs Linux, Python 3.9, pigz and zstd, and the packages orjson and pyarrow.
"""
import collections, glob, gzip, http.client, json, os, re, signal, subprocess, sys, threading, time, urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from multiprocessing import Pool

import orjson

FROM = "https://s3.amazonaws.com/botsdataset/botsv1/json-by-sourcetype/botsv1."
KINDS = """WinEventLog-Security WinEventLog-System WinEventLog-Application winregistry fgt_traffic fgt_utm fgt_event
XmlWinEventLog-Microsoft-Windows-Sysmon-Operational suricata iis nessus-scan stream-dhcp stream-dns stream-http
stream-icmp stream-ip stream-ldap stream-mapi stream-sip stream-smb stream-snmp stream-tcp""".split()
MACHINES = "http://0b4af6cdc2f0c5998459-c0245c5c937c5dedcca3f1764ecc9b2f.r43.cf2.rackcdn.com/hpc4/"
MACHINE_FILES = {"thunderbird": "tbird2.gz", "spirit": "spirit2.gz", "liberty": "liberty2.gz"}
DATA = os.path.abspath(os.environ.get("DATA", "logs"))
SPEED = 600  # one day in 144 seconds
QUIET = 600  # [logs] quiet_after in seconds, as Hallow has it if nothing is set
HALLOW, TOOL, ADMIN = "127.0.0.1:8088", 19090, "127.0.0.1:9090"
EVENTS = "/services/collector/event"
TOKEN = "test-token"

# What a security team has to find, for the two days with an attack.
ATTACKS = {
    "2016-08-10": {
        "who scanned the website": r"40\.80\.148\.42",
        "with which scanner": r"(?i)acunetix",
        "what the website runs on": r"(?i)joomla",
        "the file that defaced it": r"poisonivy-is-coming-for-you-batman\.jpeg",
        "where that file came from": r"prankglassinebracket\.jumpingcrab\.com",
        "who guessed passwords": r"23\.22\.63\.114",
        "the first password tried": r"passwd=12345678\b",
        "the password that worked": r"passwd=batman\b",
        "the program that was uploaded": r"3791\.exe",
        "its MD5": r"(?i)AAE3F5A29935E6ABCC2C2754D12A9AF0",
        "that it was started": r"(?s)(EventID>1<|EventCode=4688).{0,3000}3791\.exe",
    },
    "2016-08-24": {
        "the infected computer": r"we8105desk",
        "its address": r"192\.168\.250\.100",
        "the alert for the ransomware": r"(?i)cerber",
        "the rarest alert": r"2816763",
        "the address it asked for at the end": r"cerberhhyed5frqa\.xmfir0\.win",
        "the first bad address": r"solidaritedeproximite\.org",
        "the file it loaded": r"mhtr\.jpg",
        "the USB stick": r"MIRANDA_PRI",
        "the document it started from": r"(?i)Miranda_Tate_unveiled\.dotm",
        "its program": r"121214\.tmp",
        "the file server it reached": r"192\.168\.250\.20\b",
    },
}


def split(kind_days):
    """Writes the logs of some days from one file, as [time, kind, host, source, text] lines."""
    kind, days = kind_days
    path = f"{DATA}/{kind}.json.gz"
    if not os.path.exists(path):
        subprocess.run(["curl", "-sfL", "-o", path, f"{FROM}{kind}.json.gz"], check=True)
    out = {day: open(f"{DATA}/{day}.{kind}.part", "wb") for day in days}
    first = lambda v: (v[0] if isinstance(v, list) else v) or ""
    for line in subprocess.Popen(["pigz", "-dc", path], stdout=subprocess.PIPE, bufsize=1 << 22).stdout:
        if not any(day.encode() in line for day in days):
            continue
        log = orjson.loads(line)
        log = log.get("result") or log
        to = out.get(str(log.get("_time"))[:10])
        if to and log.get("_raw") is not None:
            names = [first(log.get(k)) for k in ("sourcetype", "host", "source")]
            to.write(orjson.dumps([log["_time"], *names, log["_raw"]]) + b"\n")
    for file in out.values():
        file.close()


def get_machine(name, days):
    """The first days of a supercomputer, up to the last one in `days`."""
    path = f"{DATA}/{MACHINE_FILES[name]}"
    if not os.path.exists(path):
        subprocess.run(["curl", "-sfL", "-o", path, MACHINES + MACHINE_FILES[name]], check=True)
    last, day, out = max(days), None, None
    for line in subprocess.Popen(["pigz", "-dc", path], stdout=subprocess.PIPE, bufsize=1 << 22).stdout:
        # mark, time, date, machine, then the log itself. The mark is "-" when nothing is wrong.
        mark, at, _, host, text = line.decode(errors="replace").rstrip("\n").split(" ", 4)
        day = day or int(at) // 86400 - 1
        number = int(at) // 86400 - day
        if number > last:
            break
        if out is None or number > out[0]:
            if out:
                out[1].communicate()
            to = open(f"{DATA}/{name}-{number:02}.zst", "wb")
            out = number, subprocess.Popen(["zstd", "-q", "-3"], stdin=subprocess.PIPE, stdout=to)
        out[1].stdin.write(orjson.dumps([int(at), "syslog", host, "", text, mark]) + b"\n")
    out[1].communicate()


def get(days):
    os.makedirs(DATA, exist_ok=True)
    for name in MACHINE_FILES:
        if of_machine := [int(day.rsplit("-", 1)[1]) for day in days if day.startswith(name)]:
            get_machine(name, of_machine)
    days = [day for day in days if day[0] == "2"]
    with Pool(12) as pool:
        for at in range(0, len(days), 5):
            some = days[at : at + 5]
            pool.map(split, [(kind, some) for kind in KINDS], chunksize=1)
            for day in some:
                parts = sorted(glob.glob(f"{DATA}/{day}.*.part"))
                sort = ["sort", "-s", "-S", "2G", "-T", DATA, "-t,", "-k1,1", *parts]
                with open(f"{DATA}/{day}.zst", "wb") as out:
                    sorting = subprocess.Popen(sort, stdout=subprocess.PIPE, env={**os.environ, "LC_ALL": "C"})
                    subprocess.run(["zstd", "-q", "-3", "-T4"], stdin=sorting.stdout, stdout=out, check=True)
                for part in parts:
                    os.remove(part)
                print(day, "ready", flush=True)


def logs_of(day):
    file = subprocess.Popen(["zstd", "-dc", f"{DATA}/{day}.zst"], stdout=subprocess.PIPE, bufsize=1 << 22).stdout
    return map(orjson.loads, file)


def post(logs, to=http.client.HTTPConnection(HALLOW, timeout=60)):
    try:
        to.request("POST", EVENTS, b"\n".join(logs), {"Authorization": f"Splunk {TOKEN}"})
        answer = to.getresponse()
        answer.read()
    except (OSError, http.client.HTTPException):
        to.close()
        raise
    if answer.status != 200:
        raise OSError(f"Hallow answered {answer.status}")


def seconds(when):
    return datetime.fromisoformat(when.replace(" MDT", "-06:00").replace(" ", "T", 1)).timestamp()


def send(days):
    """Sends each log when it is its turn. Counts the logs and bytes of each kind, and the marked ones."""
    logs, size, marks = collections.Counter(), collections.Counter(), {}
    begin = first = None
    batch, in_batch, late, last, at = [], 0, 0.0, "", 0.0
    for day in days:
        for when, kind, host, source, text, *mark in logs_of(day):
            if mark and mark[0] != "-":
                marks[text] = mark[0]
            if when != last:
                last, at = when, when if isinstance(when, int) else seconds(when)
            if first is None:
                begin, first = time.time(), at
            wait = begin + (at - first) / SPEED - time.time()
            if batch and (wait > 0.004 or in_batch > 400_000):
                post(batch)
                batch, in_batch = [], 0
            if wait > 0.004:
                time.sleep(wait)
            late = max(late, -wait)
            batch.append(orjson.dumps({"time": at, "host": host, "source": source, "sourcetype": kind, "event": text}))
            in_batch += len(text)
            logs[kind] += 1
            size[kind] += len(text.encode())
    post(batch)
    print(f"sent {sum(logs.values()):,} logs in {time.time() - begin:,.0f} s, at most {late:.2f} s late", flush=True)
    return logs, size, marks


class LogTool(BaseHTTPRequestHandler):
    """Stands in for the paid log tool and keeps all it gets."""

    protocol_version = "HTTP/1.1"
    lock, file = threading.Lock(), None

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
        with self.lock:
            self.file.write(body + b"\n")
        answer = b'{"text":"Success","code":0}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *_):
        pass


def got(path):
    """The kind, text and other fields of each log that the log tool has."""
    decode = json.JSONDecoder().raw_decode
    for line in open(path, encoding="utf-8", errors="replace"):
        line, at = line.strip(), 0
        while at < len(line):
            event, at = decode(line, at)
            fields = event.get("fields") or {}
            text = event["event"]
            kind = fields.get("splunk.sourcetype") or event.get("sourcetype")
            yield kind, text if isinstance(text, str) else json.dumps(text, separators=(",", ":")), fields


def look_in_copy(path_wanted):
    """How many logs a file of the full copy has, and how many of them say what is wanted."""
    import pyarrow.parquet as parquet

    (path, wanted), logs, found = path_wanted, 0, collections.Counter()
    for batch in parquet.ParquetFile(path).iter_batches(columns=["body"]):
        for text in batch.column(0).to_pylist():
            text = text if isinstance(text, str) else (text or b"").decode(errors="replace")
            logs += not text.startswith("warm up ")
            found.update(name for _, name, regex in wanted if regex.search(text))
    return logs, found, os.path.getsize(path)


def held_back():
    page = urllib.request.urlopen(f"http://{ADMIN}/metrics").read().decode()
    return int(re.search(r"hallow_logs_held_back_total (\d+)", page)[1])


def run(hallow, days):
    work = os.path.abspath(os.environ.get("WORK", "work"))
    subprocess.run(["rm", "-rf", work], check=True)
    os.makedirs(f"{work}/copy")
    config = f"""
[sources.http]
enabled = true
addr = "{HALLOW}"
splunk_hec_token = "{TOKEN}"

[hot_export]
enabled = false

[cold_tap]                              # the full copy
enabled = true
destination = "file://{work}/copy"
spool_dir = "{work}/spool"

[logs]
quiet_after = "{QUIET // SPEED}s"                      # 10 minutes, at {SPEED} times the speed

[destinations]
enabled = true

[[destinations.destinations]]
name = "log_tool"
kind = "splunk_hec"
endpoint = "http://127.0.0.1:{TOOL}{EVENTS}"
token = "{TOKEN}"
signals = ["logs"]

[[destinations.routes]]
name = "what_is_new"
match_signal = "logs"
targets = ["log_tool"]
only_new = true                         # the one switch
"""
    open(f"{work}/hallow.toml", "w").write(config)
    LogTool.file = open(f"{work}/got.json", "wb")
    server = ThreadingHTTPServer(("127.0.0.1", TOOL), LogTool)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    program = subprocess.Popen([hallow, "run", "-c", f"{work}/hallow.toml"], stdout=open(f"{work}/log", "wb"), stderr=subprocess.STDOUT)
    try:
        # Hallow holds nothing back until its copy is known to work. That takes some seconds, which
        # would be hours of these logs.
        begin = time.time()
        while time.time() - begin < 90:
            try:
                post([orjson.dumps({"sourcetype": "warm up", "event": f"warm up {i}"}) for i in range(20)])
                if held_back() > 200:
                    break
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.2)
        logs, size, marks = send(days)
        time.sleep(5)
    finally:
        program.send_signal(signal.SIGTERM)
        program.wait(120)
    server.shutdown()
    LogTool.file.close()
    result(work, days, logs, size, marks)


def result(work, days, logs, size, marks):
    sent, sent_size, fields_size = collections.Counter(), collections.Counter(), 0
    wanted = [(day, name, re.compile(regex)) for day in days for name, regex in ATTACKS.get(day, {}).items()]
    in_tool, in_copy, marks_in_tool = collections.Counter(), collections.Counter(), collections.Counter()
    for kind, text, fields in got(f"{work}/got.json"):
        if kind == "warm up":
            continue
        sent[kind] += 1
        sent_size[kind] += len(text.encode())
        fields_size += len(orjson.dumps(fields))
        in_tool.update(name for _, name, regex in wanted if regex.search(text))
        marks_in_tool.update([marks[text]] if text in marks else [])
    kept = stored = 0
    files = glob.glob(f"{work}/copy/**/*.parquet", recursive=True)
    with Pool() as pool:
        for more, found, bytes_stored in pool.imap_unordered(look_in_copy, [(path, wanted) for path in files]):
            kept, stored = kept + more, stored + bytes_stored
            in_copy.update(found)
    line = "{:<52}{:>12}{:>10}{:>11}{:>10}{:>8}"
    print(line.format("", "logs", "sent on", "MB", "MB sent", "less"))
    for kind, bytes_in in size.most_common():
        less = 100 - 100 * sent_size[kind] / bytes_in
        print(line.format(kind, f"{logs[kind]:,}", f"{sent[kind]:,}", f"{bytes_in / 1e6:,.1f}", f"{sent_size[kind] / 1e6:,.1f}", f"{less:.1f}%"))
    all_in, all_out = sum(size.values()), sum(sent_size.values())
    print(line.format("all", f"{sum(logs.values()):,}", f"{sum(sent.values()):,}", f"{all_in / 1e6:,.1f}", f"{all_out / 1e6:,.1f}", f"{100 - 100 * all_out / all_in:.1f}%"))
    print(f"with the fields that Hallow adds: {100 - 100 * (all_out + fields_size) / all_in:.1f}% less")
    print(f"full copy: {kept:,} logs in {stored / 1e6:,.1f} MB, {100 * stored / all_in:.1f}% of their size")
    if wanted:
        print(f"\n{'of the attacks':<40}{'in the log tool':>16}{'in the copy':>13}")
        for _, name, _ in wanted:
            print(f"{name:<40}{in_tool[name]:>16,}{in_copy[name]:>13,}")
    if marks:
        print(f"\n{'problems that the operators marked':<40}{'different logs':>16}{'in the log tool':>17}")
        for mark, count in collections.Counter(marks.values()).most_common():
            print(f"{mark:<40}{count:>16,}{marks_in_tool[mark]:>17,}")


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "get":
        get(sys.argv[2:])
    elif len(sys.argv) > 3 and sys.argv[1] == "run":
        run(sys.argv[2], sys.argv[3:])
    else:
        sys.exit(__doc__)
