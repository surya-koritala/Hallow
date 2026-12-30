#!/usr/bin/env python3
"""The same syslog job for four programs, in turns, on one machine with 16 cores.

The program under test runs on cores 0-1, the receiver on 2-7 and the senders on 8-15.
Every log has a number, so a missing, doubled or unmasked log is found.

  rustc --edition 2021 -O endure.rs
  python3 race.py hallow=PATH vector=PATH fluent-bit=PATH otel-collector=PATH [--sizes 160,1024,3072] [--rounds 3] [--seconds 60]
"""
import argparse, json, os, signal, statistics, subprocess, time

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG = {'hallow': 'hallow.toml', 'vector': 'vector.toml', 'fluent-bit': 'fluent-bit.yaml', 'otel-collector': 'otel-collector.yaml'}
START = {'hallow': ['run', '-c'], 'vector': ['--config'], 'fluent-bit': ['-c'], 'otel-collector': ['--config']}


def listening():
    return bool(subprocess.run(['ss', '-ltnH', 'sport = :5514'], capture_output=True, text=True, check=True).stdout.strip())


def run(tool, path, size, seconds):
    if listening():
        raise SystemExit('port 5514 is in use')
    log = open(f'/tmp/race-{tool}.log', 'ab')
    program = subprocess.Popen(['taskset', '-c', '0,1', *path.split(), *START[tool], CONFIG[tool]], cwd=HERE, stdout=log, stderr=log)
    try:
        until = time.time() + 15
        while not listening():
            if program.poll() is not None or time.time() > until:
                raise SystemExit(f'{tool} did not start, see {log.name}')
            time.sleep(0.05)
        pidfile = f'/tmp/race-{tool}.pid'
        with open(pidfile, 'w') as f:
            f.write(str(program.pid))
        out = subprocess.run(
            ['taskset', '-c', '8-15', f'{HERE}/endure', 'load', '--to', '127.0.0.1:5514', '--ctl', '127.0.0.1:19081', '--pidfile', pidfile,
             '--conns', '16', '--threads', '8', '--drain', '45', '--size', str(size), '--steps', f'0:5,0:{seconds}'],
            capture_output=True, text=True, check=True).stdout
    finally:
        program.send_signal(signal.SIGTERM)
        try:
            program.wait(60)
        except subprocess.TimeoutExpired:
            program.kill()
            program.wait()
    r = json.loads(out)
    return r['steps'][-1]['delivered_eps'], r['peak_rss_mb'], r['check']['missing'], r['doubled'], r['leaks']


def main():
    p = argparse.ArgumentParser()
    p.add_argument('programs', nargs='+', help='NAME=PATH')
    p.add_argument('--sizes', default='160,1024,3072')
    p.add_argument('--rounds', type=int, default=3)
    p.add_argument('--seconds', type=int, default=60)
    a = p.parse_args()
    programs = dict(x.split('=', 1) for x in a.programs)
    receiver = subprocess.Popen(['taskset', '-c', '2-7', f'{HERE}/endure', 'sink', '127.0.0.1:19080', '127.0.0.1:19081'], stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    try:
        for size in map(int, a.sizes.split(',')):
            speeds = {t: [] for t in programs}
            for _ in range(a.rounds):
                for tool, path in programs.items():
                    speed, memory, missing, doubled, unmasked = run(tool, path, size, a.seconds)
                    speeds[tool].append(speed)
                    print(f'{size:>6} B  {tool:15} {speed:>10,}/s  {memory} MB  missing {missing:,}  doubled {doubled:,}  unmasked {unmasked:,}', flush=True)
            for tool, v in speeds.items():
                middle = statistics.median(v)
                print(f'{size:>6} B  {tool:15} {middle:>10,.0f}/s  {middle * size * 86400 / 1e12:>4,.0f} TB a day  middle of {len(v)}', flush=True)
    finally:
        receiver.kill()


if __name__ == '__main__':
    main()
