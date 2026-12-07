#!/usr/bin/env python3
"""Persistent stdin/stdout sampler. No periodic sampling and no file mutation."""
import json
import os
from pathlib import Path
import sys
import time


def sample(pid):
    first = time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)
    fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    last = time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)
    return dict(pid=pid, raw_before_ns=first, raw_after_ns=last,
                monotonic_ns=time.monotonic_ns(), epoch_ns=time.time_ns(),
                user_ticks=int(fields[11]), system_ticks=int(fields[12]),
                ticks=int(fields[11]) + int(fields[12]),
                starttime_ticks=int(fields[19]), hz=os.sysconf('SC_CLK_TCK'),
                sample_pid=os.getpid())


def main():
    print(json.dumps(dict(event='ready', pid=os.getpid(),
                          starttime_ticks=sample(os.getpid())['starttime_ticks'])), flush=True)
    for line in sys.stdin:
        request = json.loads(line)
        if request.get('op') == 'stop':
            print(json.dumps(dict(event='stopped')), flush=True)
            return
        print(json.dumps(dict(event='sample', mark=request['mark'],
                              sample=sample(int(request['pid'])))), flush=True)


if __name__ == '__main__':
    main()
