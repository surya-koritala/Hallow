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
- The numbers in the main README are the middle of three rounds of 60 seconds.

If you know a faster setup for any of them, open an issue or a pull request.
