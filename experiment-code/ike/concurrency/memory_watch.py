#!/usr/bin/env python3
"""Owned responder memory safety watcher; no daemon control or SSH sampling."""
import argparse
import json
import os
from pathlib import Path
import select
import signal
import sys
import time
from cpu_sampler import sample

def read_memory(pid):
    started=time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)
    available=next(int(x.split()[1]) for x in Path('/proc/meminfo').read_text().splitlines() if x.startswith('MemAvailable:'))
    rss=next(int(x.split()[1]) for x in Path(f'/proc/{pid}/status').read_text().splitlines() if x.startswith('VmRSS:'))
    return dict(mem_available_kib=available,daemon_rss_kib=rss,raw_ns=started,
                sample_cost_ns=time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)-started)

def main():
    p=argparse.ArgumentParser(); p.add_argument('--pid',type=int,required=True); p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(); stopped=False
    def halt(*_):
        nonlocal stopped; stopped=True
    signal.signal(signal.SIGTERM,halt); signal.signal(signal.SIGINT,halt)
    baseline=read_memory(a.pid); original=sample(a.pid)
    print(json.dumps(dict(event='ready',pid=os.getpid(),starttime_ticks=sample(os.getpid())['starttime_ticks'],
        initial_gate_ok=baseline['mem_available_kib']>=512*1024,initial_memory=baseline)),flush=True)
    failed=False
    with a.out.open('x') as out:
        while not stopped:
            row=read_memory(a.pid)
            current=sample(a.pid)
            bad=(current['starttime_ticks']!=original['starttime_ticks'] or row['mem_available_kib']<512*1024
                 or row['daemon_rss_kib']-baseline['daemon_rss_kib']>384*1024)
            out.write(json.dumps(dict(**row,gate_failed=bad,pid=a.pid,starttime_ticks=current['starttime_ticks']))+'\n'); out.flush()
            if bad and not failed:
                print(json.dumps(dict(event='memory_gate_failed',sample=row,pid=a.pid)),flush=True); failed=True
            if select.select([sys.stdin],[],[],.2)[0]:
                line=sys.stdin.readline()
                if not line or json.loads(line).get('op')=='stop': stopped=True
    if failed: raise SystemExit(1)

if __name__=='__main__': main()
