# Syslog race

The same job for Hallow, Vector, Fluent Bit and the OpenTelemetry Collector: take syslog messages over TCP, mask email addresses, send the result over HTTP. Each program gets the same two cores, one after the other.

`race.py` starts each program with the config next to it, sends as fast as the program accepts, and counts the logs where they arrive. Every log has its own number, so lost, doubled and unmasked logs are found. The machine needs 16 cores, for example an AWS `c7a.4xlarge`.

```bash
rustc --edition 2021 -O endure.rs
python3 race.py hallow=/usr/local/bin/hallow vector=/usr/bin/vector fluent-bit=/opt/fluent-bit/bin/fluent-bit otel-collector=/usr/bin/otelcol-contrib
```

- Hallow also parses each message into fields. The other three pass it on as text.
- Fluent Bit masks with a small Lua script. It runs two inputs on one port, which was its fastest setup here.
- At 1 KB and 3 KB Fluent Bit pauses its input when its buffer is full, and messages are lost. At 3 KB we also tried its input without threads, and buffers from 64 MB to 1 GB.
- The numbers in the main README are the middle of three rounds of 60 seconds. Those of larger messages are from `python3 race.py hallow=PATH vector=PATH --sizes 1024,8192,16384,65536`. A day has 86,400 seconds and a terabyte 10^12 bytes.

## Terabytes a day

`volume.py` answers another question: how many terabytes a day can a program take, and what does it need for that? The logs are real ones from firewalls, network sensors and a web server ([Boss of the SOC v1](https://github.com/splunk/botsv1) by Splunk, CC0).

```bash
python3 real.py       # downloads the logs and makes real.rec
python3 volume.py hallow=/usr/local/bin/hallow vector=/usr/bin/vector
python3 volume.py --cores 8 vector=/usr/bin/vector
```

- The logs arrive at the speed of 10 TB a day for a minute, then 25, 50, 75, 100 and 125, until the program falls behind.
- A program keeps up when it delivers at least 98% of the speed, the senders wait for less than 0.2 seconds at the end of the minute, and 99% of the logs arrive within a second.
- Each log gets an email address, which has to be masked, and a number of its own.

If you know a faster setup for any of them, open an issue or a pull request.
