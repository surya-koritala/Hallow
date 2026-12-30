#!/usr/bin/env python3
"""How many terabytes a day can a program take, and what does it need for that? One machine with 16 cores, real logs.

Real logs arrive at the speed of 10 TB a day, then 25, 50 and so on, until the program falls behind.
Every log has a number, so a missing, doubled or unmasked log is found.

  rustc --edition 2021 -O endure.rs
  python3 real.py
  python3 volume.py hallow=PATH vector=PATH fluent-bit=PATH otel-collector=PATH [--cores 2] [--rounds 3] [--seconds 60]
"""
import argparse, json, os, signal, statistics, struct, subprocess, time

from race import CONFIG, HERE, START, listening

# cores of the program, the receiver and the senders
PLACES = {2: ('0-1', '2-7', '8-15'), 8: ('0-7', '8-11', '12-15')}
ADDED = 68  # endure puts an email address and its own number into every log


def average_size(path):
    data, at, logs = open(path, 'rb').read(), 0, 0
    while at < len(data):
        at += 12 + sum(struct.unpack_from('<III', data, at))
        logs += 1
    return len(data) / logs - 12 + ADDED


def run(tool, path, cores, rates, seconds):
    if listening():
        raise SystemExit('port 5514 is in use')
    program_cores, receiver_cores, sender_cores = PLACES[cores]
    log = open(f'/tmp/volume-{tool}.log', 'ab')
    receiver = subprocess.Popen(['taskset', '-c', receiver_cores, f'{HERE}/endure', 'sink', '127.0.0.1:19080', '127.0.0.1:19081'], stderr=subprocess.DEVNULL)
    program = subprocess.Popen(['taskset', '-c', program_cores, *path.split(), *START[tool], CONFIG[tool]], cwd=HERE, stdout=log, stderr=log)
    try:
        until = time.time() + 15
        while not listening():
            if program.poll() is not None or time.time() > until:
                raise SystemExit(f'{tool} did not start, see {log.name}')
            time.sleep(0.05)
        pidfile = f'/tmp/volume-{tool}.pid'
        with open(pidfile, 'w') as f:
            f.write(str(program.pid))
        out = subprocess.run(
            ['taskset', '-c', sender_cores, f'{HERE}/endure', 'load', '--to', '127.0.0.1:5514', '--ctl', '127.0.0.1:19081', '--pidfile', pidfile,
             '--conns', '64', '--threads', '8', '--drain', '45', '--real', f'{HERE}/real.rec', '--stop-broken', '1',
             '--steps', ','.join(f'{rate}:{seconds}' for rate in rates)],
            capture_output=True, text=True, check=True).stdout
    finally:
        program.send_signal(signal.SIGTERM)
        try:
            program.wait(60)
        except subprocess.TimeoutExpired:
            program.kill()
            program.wait()
        receiver.kill()
        receiver.wait()
    return json.loads(out)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('programs', nargs='+', help='NAME=PATH')
    p.add_argument('--tb', default='10,25,50,75,100,125', help='terabytes a day')
    p.add_argument('--cores', type=int, default=2, choices=PLACES)
    p.add_argument('--rounds', type=int, default=3)
    p.add_argument('--seconds', type=int, default=60)
    a = p.parse_args()
    size = average_size(f'{HERE}/real.rec')
    volumes = [int(tb) for tb in a.tb.split(',')]
    rates = [int(tb * 1e12 / 86400 / size) for tb in volumes]
    print(f'{size:.0f} bytes on average, {a.cores} cores', flush=True)
    steps, memory = {}, {}
    for _ in range(a.rounds):
        for tool, path in (x.split('=', 1) for x in a.programs):
            r = run(tool, path, a.cores, rates, a.seconds)
            memory.setdefault(tool, []).append(r['peak_rss_mb'])
            print(f"{tool:15} missing {r['check']['missing']:,}  doubled {r['doubled']:,}  damaged {r['broken']:,}  unmasked {r['leaks']:,}  memory {r['peak_rss_mb']} MB", flush=True)
            for tb, s in zip(volumes, r['steps']):
                steps.setdefault((tool, tb), []).append(s)
                print(f"{tool:15} {tb:>4} TB a day  {'kept up    ' if s['held'] else 'fell behind'} {s['delivered_eps']:>9,}/s  {s['cpu_cores']:.2f} cores  p99 {s['p99_ms']:.0f} ms", flush=True)
    print('\nMiddle of the rounds')
    for (tool, tb), all in steps.items():
        print(f"{tool:15} {tb:>4} TB a day  kept up in {sum(s['held'] for s in all)} of {len(memory[tool])}  {statistics.median(s['cpu_cores'] for s in all):.2f} cores")
    for tool, all in memory.items():
        print(f'{tool:15} most memory {statistics.median(all):.0f} MB')


if __name__ == '__main__':
    main()
