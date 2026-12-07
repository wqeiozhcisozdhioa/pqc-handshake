#!/usr/bin/env python3
"""Parallel persistent VICI requests; establishment bracket excludes cleanup."""
import argparse
import atexit
import errno
import json
import os
from pathlib import Path
import re
import signal
import socket
import struct
import sys
import threading
import time
sys.path.insert(0, str(Path(__file__).resolve().parent / 'vendor'))
import vici
from vici.exception import CommandException
from cpu_sampler import sample

END = re.compile(r'spi_i=([0-9a-fA-F]+).*?spi_r=([0-9a-fA-F]+).*?mono_ns=(\d+).*?real_ns=(\d+).*?init=(\d+)')
START = re.compile(r'spi_i=([0-9a-fA-F]+).*?mono_ns=(\d+).*?uid=(\d+)')
SOCKET_PATH = '/run/charon.vici'

def send(event, **kw):
    print(json.dumps(dict(event=event, **kw)), flush=True)

def stamp():
    return dict(monotonic_ns=time.monotonic_ns(),
                raw_ns=time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW), epoch_ns=time.time_ns())

def plain(x):
    if isinstance(x, bytes): return x.decode('utf-8', errors='strict')
    if isinstance(x, dict): return {str(k): plain(v) for k,v in x.items()}
    if isinstance(x, list): return [plain(v) for v in x]
    return x

class IssuanceClosed(Exception):
    """Deadline cancellation before send; not a protocol attempt."""

class BoundedTransport:
    """Keep a deadline for the entire frame, including partial reads."""
    def __init__(self, sock):
        self.socket = sock
        self.deadline_ns = None
        self.send_before = self.send_after = None
    def send(self, payload):
        self.socket.settimeout(15)
        self.send_before = stamp()
        self.send_after = None
        if self.deadline_ns is not None and self.send_before['monotonic_ns'] >= self.deadline_ns:
            raise IssuanceClosed('No new send call after issuance cutoff')
        self.socket.sendall(struct.pack('!I', len(payload)) + payload)
        self.send_after = stamp()
    def receive(self, timeout=None):
        deadline = time.monotonic() + 15
        def read(n):
            result = bytearray()
            while len(result) < n:
                left = deadline-time.monotonic()
                if left <= 0: raise TimeoutError('VICI frame deadline')
                self.socket.settimeout(left)
                part = self.socket.recv(n-len(result))
                if not part: raise ConnectionError('VICI EOF')
                result.extend(part)
            return bytes(result)
        n = struct.unpack('!I', read(4))[0]
        if not 0 < n <= 512*1024: raise RuntimeError('VICI frame length')
        return read(n)

class SetupTransport:
    """Version-only transport, bounded by the whole preparation deadline.

    This object is replaced by the unchanged BoundedTransport before ready;
    setup probes and retry handling never run in an initiate loop.
    """
    def __init__(self, sock, deadline):
        self.socket, self.deadline = sock, deadline
    def left(self):
        left = self.deadline - time.monotonic()
        if left <= 0: raise TimeoutError('VICI preparation deadline')
        return left
    def send(self, payload):
        self.socket.settimeout(self.left())
        self.socket.sendall(struct.pack('!I', len(payload)) + payload)
    def receive(self, timeout=None):
        def read(n):
            result = bytearray()
            while len(result) < n:
                self.socket.settimeout(self.left())
                part = self.socket.recv(n-len(result))
                if not part: raise ConnectionError('VICI preparation EOF')
                result.extend(part)
            return bytes(result)
        n = struct.unpack('!I', read(4))[0]
        if not 0 < n <= 512*1024: raise RuntimeError('VICI preparation frame length')
        return read(n)

def connect(index, deadline, records):
    """Retry only connect(EAGAIN), then confirm this socket was accepted."""
    for attempt in range(1, 6):
        before = time.monotonic_ns()
        left = deadline-time.monotonic()
        if left <= 0: raise TimeoutError('VICI preparation deadline before connect')
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        stage = 'connect'
        response = None
        try:
            sock.settimeout(left)
            sock.connect(SOCKET_PATH)
            stage = 'version'
            session = vici.Session(sock)
            session.transport = SetupTransport(sock, deadline)
            response = plain(session.request('version'))
            if time.monotonic() >= deadline:
                raise TimeoutError('VICI version completed after preparation deadline')
            if response.get('daemon') != 'charon' or response.get('version') != '6.0.4':
                raise RuntimeError('Unexpected VICI version identity: ' + repr(response))
            session.transport = BoundedTransport(sock)
        except BaseException as exc:
            sock.close()
            retry = (stage == 'connect' and isinstance(exc, OSError)
                     and exc.errno == errno.EAGAIN and attempt < 5
                     and time.monotonic() < deadline)
            after = time.monotonic_ns()
            records.append(dict(socket_index=index, attempt=attempt, stage=stage,
                before_monotonic_ns=before, after_monotonic_ns=after,
                elapsed_s=(after-before)/1e9, errno=getattr(exc, 'errno', None),
                status='retry_eagain' if retry else 'failed', error=repr(exc),
                version_response=response))
            if not retry: raise
            time.sleep(min(0.05*attempt, max(0, deadline-time.monotonic())))
        else:
            after = time.monotonic_ns()
            records.append(dict(socket_index=index, attempt=attempt, stage='version',
                before_monotonic_ns=before, after_monotonic_ns=after,
                elapsed_s=(after-before)/1e9, errno=None, status='accepted',
                version_response=response))
            return sock, session
    raise RuntimeError('Unreachable VICI preparation state')

def prepare_connections(concurrency, out):
    started = time.monotonic_ns()
    deadline = time.monotonic() + 20.0
    records, sockets, sessions = [], [], []
    status, error = 'failed', None
    try:
        # Each version response must arrive before the next socket is opened.
        for index in range(concurrency+1):
            sock, session = connect(index, deadline, records)
            sockets.append(sock); sessions.append(session)
        status = 'PASS'
        return sockets[:-1], sessions[:-1], sockets[-1], sessions[-1]
    except BaseException as exc:
        error = repr(exc)
        for sock in sockets: sock.close()
        raise
    finally:
        finished = time.monotonic_ns()
        try:
            (out/'connection-setup.json').write_text(json.dumps(dict(status=status, error=error,
                expected_sockets=concurrency+1, started_monotonic_ns=started,
                finished_monotonic_ns=finished, elapsed_s=(finished-started)/1e9,
                total_budget_s=20.0, max_attempts_per_socket=5, records=records), indent=2)+'\n')
        except BaseException:
            for sock in sockets: sock.close()
            raise

def memory(pid):
    info = dict((line.split(':',1)[0], int(line.split()[1]))
                for line in Path('/proc/meminfo').read_text().splitlines()
                if line.startswith('MemAvailable:'))
    rss = next(int(line.split()[1]) for line in Path(f'/proc/{pid}/status').read_text().splitlines()
               if line.startswith('VmRSS:'))
    return dict(mem_available_kib=info['MemAvailable'], daemon_rss_kib=rss,
                raw_ns=time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW))

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--pid', required=True, type=int)
    parser.add_argument('--concurrency', required=True, type=int)
    parser.add_argument('--duration', required=True, type=float)
    parser.add_argument('--attempts', required=True, type=int)
    parser.add_argument('--prefix', required=True)
    parser.add_argument('--out', required=True, type=Path)
    a = parser.parse_args()
    if a.concurrency not in (1,2,4,8): raise ValueError('concurrency')
    a.out.mkdir(exist_ok=False)
    stop = threading.Event()
    release = threading.Event()
    lock = threading.Lock()
    state = dict(total=0, safety_error=None)
    initial_memory = memory(a.pid)
    records = [[] for _ in range(a.concurrency)]
    workers = [{} for _ in range(a.concurrency)]
    memory_records = [dict(issued=0, **initial_memory)]
    sockets, sessions, control_sock, control = prepare_connections(a.concurrency, a.out)

    def interrupt(*_):
        # No Event locks in a signal handler; atexit owns synchronous shutdown.
        raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGINT, interrupt)

    def worker(slot):
        count = success = failure = 0
        error = None
        try:
            release.wait()
            while not stop.is_set():
                with lock:
                    if state['total'] >= a.attempts: break
                    if time.monotonic_ns() >= state['deadline_ns']: break
                    if state['total'] >= 16384:
                        state['safety_error'] = 'SA/attempt safety cap reached'
                        stop.set(); break
                    if state['total'] % 128 == 0:
                        mark = memory(a.pid)
                        memory_records.append(dict(issued=state['total'], **mark))
                        if mark['mem_available_kib'] < 512*1024 or mark['daemon_rss_kib']-initial_memory['daemon_rss_kib'] > 384*1024:
                            state['safety_error'] = 'Memory safety gate'
                            stop.set(); break
                    # The last check precedes issuance; no fill after deadline.
                    if time.monotonic_ns() >= state['deadline_ns']: break
                    state['total'] += 1
                    count += 1
                before = stamp()
                response = None
                returncode = 0
                errmsg = ''
                sent = True
                fatal = False
                try:
                    response = plain(sessions[slot].request('initiate',
                        {'ike':f'{a.prefix}-{slot+1}', 'timeout':'10000', 'loglevel':'-1'}))
                    success += 1
                except CommandException as exc:
                    returncode = 1; failure += 1; errmsg = str(exc)
                except IssuanceClosed:
                    sent = False
                    with lock: state['total'] -= 1
                    count -= 1
                except BaseException as exc:
                    returncode = 2; failure += 1; errmsg = repr(exc)
                    fatal = True; error = repr(exc); stop.set()
                finally:
                    after = stamp()
                    if sent:
                        records[slot].append(dict(worker=slot, attempt=count, phase='initiate',
                            before=before, after=after, returncode=returncode,
                            send_before=sessions[slot].transport.send_before,
                            send_after=sessions[slot].transport.send_after,
                            transport_fatal=fatal,response=response,error=errmsg,stdout='',stderr='',
                            control='persistent VICI; no subprocess',config=f'{a.prefix}-{slot+1}'))
                if not sent or fatal: break
        except BaseException as exc:
            error = repr(exc); stop.set()
        workers[slot] = dict(worker=slot, attempts=count, cli_successes=success,
                             cli_failures=failure, terminate_failures=0, error=error)

    threads = [threading.Thread(target=worker,args=(i,),daemon=True) for i in range(a.concurrency)]
    def final_cleanup():
        stop.set(); release.set()
        for sock in sockets+[control_sock]:
            try: sock.shutdown(socket.SHUT_RDWR)
            except OSError: pass
        for thread in threads:
            if thread.ident: thread.join(timeout=2)
        for slot,rows in enumerate(records):
            path = a.out/f'worker-{slot}.commands.jsonl'
            if not path.exists():
                path.write_text(''.join(json.dumps(row)+'\n' for row in rows))
        state['workers'] = workers
        state['threads_alive'] = [thread.name for thread in threads if thread.is_alive()]
        (a.out/'helper-final-state.json').write_text(json.dumps(state,indent=2)+'\n')
        for sock in sockets+[control_sock]: sock.close()
    atexit.register(final_cleanup)
    for thread in threads: thread.start()
    helper_starttime=int(Path(f'/proc/{os.getpid()}/stat').read_text().rsplit(')',1)[1].split()[19])
    send('ready', helper_pid=os.getpid(), helper_starttime=helper_starttime)
    if json.loads(sys.stdin.readline()).get('op') != 'release': raise RuntimeError('release protocol')
    start = stamp()
    state['deadline_ns'] = start['monotonic_ns'] + int(a.duration*1e9)
    for session in sessions: session.transport.deadline_ns = state['deadline_ns']
    release.set()
    send('released', start=start)
    for thread in threads: thread.join()
    finish = stamp()
    send('drained', finish=finish)
    # Coordinator samples responder before authorizing any cleanup or file writes.
    if json.loads(sys.stdin.readline()).get('op') != 'finalize': raise RuntimeError('finalize protocol')
    for slot, rows in enumerate(records):
        with (a.out/f'worker-{slot}.commands.jsonl').open('x') as stream:
            for row in rows: stream.write(json.dumps(row)+'\n')
    starts = []
    for line in Path('/dev/shm/charon_start.log').read_text().splitlines():
        m = START.search(line)
        if m: starts.append(dict(spi_i=m[1].lower().zfill(16), raw_ns=int(m[2]), uid=int(m[3])))
    established = []
    for line in Path('/dev/shm/charon_established.log').read_text().splitlines():
        m = END.search(line)
        if m: established.append(dict(spi_i=m[1].lower().zfill(16), spi_r=m[2].lower().zfill(16),
                                      raw_ns=int(m[3]),epoch_ns=int(m[4]),initiator=int(m[5])))
    alive = plain(list(control.list_sas()))
    (a.out/'sas-before-cleanup.json').write_text(json.dumps(alive,indent=2)+'\n')
    ids = []
    for event in alive:
        for name, info in event.items():
            if name not in {f'{a.prefix}-{i+1}' for i in range(a.concurrency)}:
                raise RuntimeError('Unexpected SA; refuse ambiguous cleanup')
            ids.append(str(info['uniqueid']))
    cleanup = []
    for uid in ids:
        before = stamp()
        try:
            response = plain(control.request('terminate', {'ike-id':uid,'timeout':'10000','loglevel':'-1'}))
            if response.get('matches') != '1' or response.get('terminated') != '1':
                raise RuntimeError('unique-ID cleanup count')
            cleanup.append(dict(uid=uid, before=before, after=stamp(), response=response, ok=True))
        except BaseException as exc:
            cleanup.append(dict(uid=uid,before=before,after=stamp(),ok=False,error=repr(exc)))
    remaining = plain(list(control.list_sas()))
    elapsed = (finish['monotonic_ns']-start['monotonic_ns'])/1e9
    within = [x for x in established if x['initiator']==1 and start['raw_ns'] <= x['raw_ns'] <= finish['raw_ns']]
    late = [x for x in established if x['initiator']==1 and x['raw_ns']>finish['raw_ns']]
    completed = len(within)
    result = dict(concurrency=a.concurrency,requested_issuance_s=a.duration,
        start=start,finish=finish,measured_elapsed_s=elapsed,attempts=sum(w['attempts'] for w in workers),
        completed=completed,cli_successes=sum(w['cli_successes'] for w in workers),
        cli_failures=sum(w['cli_failures'] for w in workers),
        terminate_failures=sum(not x['ok'] for x in cleanup),workers=workers,
        established=within,all_established=established,late_established=late,
        diagnostic_interval_rate=completed/elapsed, completion_fraction=completed/state['total'] if state['total'] else None,
        requested_attempts=a.attempts,endpoint='internal RAW handshake latency; no CPU metric',
        safety_error=state['safety_error'], memory=memory_records,
        cleanup=cleanup, remaining_sas=remaining, persistent_sockets=a.concurrency,
        legacy_field_note='cli_* keys refer to VICI command outcomes, not CLI executions',
        cleanup_outside_bracket=all(x['before']['raw_ns']>=finish['raw_ns'] for x in cleanup))
    (a.out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    for sock in sockets+[control_sock]: sock.close()
    send('result',result=result)

if __name__ == '__main__': main()
