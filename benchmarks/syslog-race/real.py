#!/usr/bin/env python3
"""Makes real.rec, about 1 GB of real firewall, network and web server logs, for volume.py.

The logs are from Boss of the SOC v1 by Splunk, which is public (CC0): https://github.com/splunk/botsv1
The types are mixed as often as they appear there. Needs about 1 GB of downloads and 8 GB of memory.
"""
import gzip, json, os, random, struct, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
URL = 'https://s3.amazonaws.com/botsdataset/botsv1/json-by-sourcetype/botsv1.{}.json.gz'
TYPES = ['fgt_traffic', 'fgt_utm', 'fgt_event', 'suricata', 'iis']
KEEP, SIZE = 200_000, 1 << 30


def records(name):
    """Up to KEEP logs of this type as syslog messages, and how many there are in all."""
    path = f'{HERE}/{name}.json.gz'
    if not os.path.exists(path):
        urllib.request.urlretrieve(URL.format(name), path + '.part')
        os.rename(path + '.part', path)
    kept, count = [], 0
    with gzip.open(path) as f:
        for line in f:
            count += 1
            log = json.loads(line).get('result', {}) if len(kept) < KEEP else {}
            text = log.get('_raw', '')
            host = log.get('host', 'unknown')
            head = f'<134>1 2026-12-29T08:12:34Z {host if isinstance(host, str) else host[0]} {name} - - - '.encode()
            # endure marks its own numbers with ~, so the logs may not have one
            body = ' '.join(text.split('\n')).strip().replace('~', '-').encode('utf-8', 'replace')
            if 0 < len(body) <= 60_000:
                kept.append(struct.pack('<III', len(head), len(body), 1) + head + body + b'\n')
    return kept, count


def main():
    random.seed(7)
    types = {name: records(name) for name in TYPES}
    size, used = 0, dict.fromkeys(TYPES, 0)
    with open(f'{HERE}/real.rec', 'wb') as f:
        while size < SIZE:
            for name in random.choices(TYPES, weights=[count for _, count in types.values()], k=1000):
                kept = types[name][0]
                log = kept[used[name] % len(kept)]
                used[name] += 1
                size += f.write(log)
    logs = sum(used.values())
    print(f'{logs:,} logs of {size / logs:.0f} bytes on average:', ', '.join(f'{name} {100 * n / logs:.1f}%' for name, n in used.items()))


if __name__ == '__main__':
    main()
