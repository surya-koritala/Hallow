# 2-Core Sustained Delivered Benchmark: Hallow vs Vector 0.64.0

## Environment & Methodology
- **Git Commit:** `74f554a` | **Host:** `aarch64 7.0.14-linuxkit nproc=10`
- **CPU Pinning & Memory:** Agent pinned to 2 cores (`cpuset=0,1`, `memory=2g`, swap disabled); HTTP sink and TCP loadgen pinned to separate cores.
- **Workload:** TCP RFC 5424 syslog in (~160 B target, measured avg shown below) -> mask emails (`0` leaks verified on sink) -> HTTP JSON array out (`compression = none`, identical HTTP endpoint).
- **Duration & Repeats:** `60 s` sustained load × `3` repeats (fresh process per run, rotated order). Clock stops ONLY when sink confirms 100% of sent events arrived (50 ms polling).
- **Direct Sink Capacity Check:** `4,266,462 ev/s` (`21,363,200` events in `5.01 s`).

## Median-of-3 Sustained Delivered Results

| Tool | Delivered (ev/s, med [min..max]) | Delivered (MB/s, med) | Ingest (ev/s, med) | Avg Input (B) | Worst Loss | Email Leaks | CPU-s / 1M ev (med) | Peak Cgroup RAM (MiB, med) | Peak VmHWM (MiB, med) | Pass / Runs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `hallow 0.27.0 (crypto=ring, transport=tokio)` | **550,925** [528,180..588,323] | 88.2 | 553,358 | 160.0 | 0 | 0 | 3.62 | 184.1 | 141.6 | 3/3 |
| `vector 0.64.0 (aarch64-unknown-linux-gnu 04f8806 2026-12-14 17:49:47.708672185)` | **424,087** [303,324..431,597] | 67.8 | 426,403 | 160.0 | 0 | 0 | 4.64 | 222.0 | 211.7 | 3/3 |

## Raw Per-Run Results

| Repeat | Agent | Status | Sent | Delivered | Missing | Email Leaks | Delivered (ev/s) | Ingest (ev/s) | CPU (s) | CPU-s/M | Cgroup RAM (MiB) | VmHWM (MiB) | Sink CPU% | Gen CPU% |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | `hallow` | `PASS` | 33,263,616 | 33,263,616 | 0 | 0 | 550,925 | 553,358 | 120.46 | 3.62 | 184.1 | 134.6 | 17.9% | 0.8% |
| 1 | `vector` | `PASS` | 26,156,288 | 26,156,288 | 0 | 0 | 431,597 | 433,829 | 119.13 | 4.55 | 222.0 | 213.9 | 14.6% | 0.8% |
| 2 | `vector` | `PASS` | 25,609,216 | 25,609,216 | 0 | 0 | 424,087 | 426,403 | 118.82 | 4.64 | 224.5 | 211.7 | 14.2% | 0.8% |
| 2 | `hallow` | `PASS` | 31,860,224 | 31,860,224 | 0 | 0 | 528,180 | 530,121 | 120.41 | 3.78 | 186.3 | 141.6 | 17.6% | 0.9% |
| 3 | `hallow` | `PASS` | 35,473,152 | 35,473,152 | 0 | 0 | 588,323 | 590,387 | 120.37 | 3.39 | 177.1 | 161.5 | 17.6% | 0.8% |
| 3 | `vector` | `PASS` | 18,316,032 | 18,316,032 | 0 | 0 | 303,324 | 304,887 | 118.16 | 6.45 | 212.2 | 197.4 | 13.6% | 1.0% |
