#!/usr/bin/env python3
"""Chapter 5 serial helper candidate; not frozen or runtime-approved.

No clock subtraction across hosts. Raw START/END logs remain the reported
endpoint; the command bracket below identifies attempts and budgets only.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

ACTIVE = None
POLICY_REFERENCE = None
IDENTITY_REFERENCE = None


class CleanupFailure(RuntimeError):
    def __init__(self,message,evidence):
        super().__init__(message)
        self.evidence=evidence


def socket_policy_rows(text):
    lines=[line.strip() for line in text.splitlines() if line.strip()]
    if len(lines)%2 or any(
            lines[i] not in ('src ::/0 dst ::/0','src 0.0.0.0/0 dst 0.0.0.0/0')
            or not re.fullmatch(r'socket (?:in|out) priority 0',lines[i+1])
            for i in range(0,len(lines),2)):
        raise RuntimeError('Unexpected non-socket/decorated XFRM policy')
    return sorted((lines[i],lines[i+1]) for i in range(0,len(lines),2))


def stop_helper(signum, _frame):
    # Controller owns this helper PID/starttime; the helper owns its child
    # process group. Avoid orphaning an in-flight swanctl on SSH teardown.
    if ACTIVE is not None and ACTIVE.poll() is None:
        try:
            os.killpg(ACTIVE.pid, signal.SIGTERM)
            ACTIVE.wait(timeout=2)
        except subprocess.TimeoutExpired:
            os.killpg(ACTIVE.pid, signal.SIGKILL)
            ACTIVE.wait(timeout=2)
        except ProcessLookupError:
            pass
    raise SystemExit(128 + signum)


def mark():
    return dict(epoch_ns=time.time_ns(), monotonic_ns=time.monotonic_ns(),
                raw_ns=time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW))


def process_start(pid):
    return int(Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19])


def command(argv, timeout):
    global ACTIVE
    before = mark()
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, start_new_session=True)
    ACTIVE = p
    identity = dict(pid=p.pid, starttime_ticks=process_start(p.pid))
    timed_out = False
    try:
        try:
            stdout, stderr = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            # Only signal the group started by this exact Popen instance.
            os.killpg(p.pid, signal.SIGTERM)
            try:
                stdout, stderr = p.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
                stdout, stderr = p.communicate(timeout=2)
    finally:
        ACTIVE = None
    return dict(argv=argv, identity=identity, before=before, after=mark(),
                returncode=p.returncode, outer_timeout=timed_out,
                stdout=stdout, stderr=stderr)


def query_diagnostic(identity):
    """Passive bounded snapshot of this exact still-owned query, never a retry."""
    code = """import json,pathlib
identity=IDENTITY
p=pathlib.Path('/proc')/str(identity['pid'])
r={}
try:
 s=(p/'stat').read_text()
 if int(s.rsplit(')',1)[1].split()[19])!=identity['starttime_ticks']:raise RuntimeError('query identity changed')
 for name in ('stat','status','wchan','syscall'):
  try:r[name]=(p/name).read_text()
  except OSError as exc:r[name]=dict(error=type(exc).__name__)
 for name in ('net/netlink','net/xfrm_stat','loadavg','pressure/cpu','pressure/memory'):
  try:r['proc/'+name]=(pathlib.Path('/proc')/name).read_text()
  except OSError as exc:r['proc/'+name]=dict(error=type(exc).__name__)
except (OSError,RuntimeError) as exc:r['error']=str(exc)
print(json.dumps(r))
""".replace('IDENTITY',repr(identity),1)
    try:
        p=subprocess.run([sys.executable,'-B','-c',code],capture_output=True,text=True,timeout=1)
        return dict(returncode=p.returncode,stdout=p.stdout,stderr=p.stderr)
    except subprocess.TimeoutExpired:
        return dict(diagnostic_timeout=True)


def readonly_query(argv, timeout):
    """One XFRM query; capture its wait state at 7s, hard-stop at its budget."""
    global ACTIVE
    if argv not in (['ip','xfrm','state'],['ip','xfrm','policy']):
        raise ValueError('Only read-only XFRM queries allowed')
    before=mark();deadline=time.monotonic()+timeout
    p=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                       text=True,start_new_session=True)
    ACTIVE=p;identity=dict(pid=p.pid,starttime_ticks=process_start(p.pid))
    timed_out=False;diagnostic=None
    try:
        try:
            stdout,stderr=p.communicate(timeout=min(7,timeout))
        except subprocess.TimeoutExpired:
            diagnostic=query_diagnostic(identity)
            try:
                stdout,stderr=p.communicate(timeout=max(.001,deadline-time.monotonic()))
            except subprocess.TimeoutExpired:
                timed_out=True
                os.killpg(p.pid,signal.SIGTERM)
                try:stdout,stderr=p.communicate(timeout=2)
                except subprocess.TimeoutExpired:
                    os.killpg(p.pid,signal.SIGKILL)
                    stdout,stderr=p.communicate(timeout=2)
    finally:ACTIVE=None
    return dict(argv=argv,identity=identity,before=before,after=mark(),returncode=p.returncode,
                outer_timeout=timed_out,stdout=stdout,stderr=stderr,
                read_only_query_budget_s=timeout,slow_query_diagnostic=diagnostic)


def identity_snapshot():
    pid = IDENTITY_REFERENCE['charon_pid']
    current = dict(charon_pid=pid, charon_starttime=process_start(pid),
                   charon_exe=os.readlink(f'/proc/{pid}/exe'),
                   swanctl_sha256=hashlib.sha256(Path('/usr/local/sbin/swanctl').read_bytes()).hexdigest())
    if current != IDENTITY_REFERENCE:
        raise CleanupFailure('Cleanup command/daemon identity changed', dict(identity=current))
    return current


def cleanup_command(argv, deadline, evidence, key):
    # command() reserves up to four seconds for bounded TERM/KILL draining.
    remaining = deadline - time.monotonic() - 4
    if remaining <= 0:
        raise CleanupFailure('Cleanup diagnostic deadline exhausted', evidence)
    is_query=argv in (['ip','xfrm','state'],['ip','xfrm','policy'])
    row = (readonly_query if is_query else command)(argv, min(20 if is_query else 7, remaining))
    evidence[key] = row
    return row


def collect_post_state(deadline, evidence):
    # Bounded read-only queries; never retry deletion or globally flush state.
    wait_until = min(deadline - 4, time.monotonic() + 5)
    while True:
        sas = cleanup_command(['/usr/local/sbin/swanctl', '--list-sas'], deadline, evidence, 'sas')
        if sas['outer_timeout'] or sas['returncode'] or not sas['stdout'].strip() or time.monotonic() >= wait_until:
            break
        time.sleep(.05)
    cleanup_command(['ip', 'xfrm', 'state'], deadline, evidence, 'xfrm')
    cleanup_command(['ip', 'xfrm', 'policy'], deadline, evidence, 'xfrm_policy')


def validate_cleanup(deletion, sas, xfrm, policy, reference):
    evidence = dict(deletion=deletion, sas=sas, xfrm=xfrm, xfrm_policy=policy)
    known_semantic = (deletion['returncode'] == 1 and not deletion['stdout'].strip() and
                      deletion['stderr'].strip() in {
                          'terminate failed: terminating SA failed',
                          'terminate failed: no matching SAs to terminate found',
                          'no matching SAs to terminate found'})
    if deletion['outer_timeout'] or (deletion['returncode'] != 0 and not known_semantic):
        raise CleanupFailure('Owned deletion command failed', evidence)
    for key, row in (('sas', sas), ('xfrm', xfrm), ('xfrm_policy', policy)):
        if row['outer_timeout'] or row['returncode']:
            raise CleanupFailure('Cleanup state query failed: ' + key, evidence)
    if sas['stdout'].strip() or xfrm['stdout'].strip():
        raise CleanupFailure('SA/XFRM state remains after owned cleanup', evidence)
    try:
        actual = socket_policy_rows(policy['stdout'])
    except RuntimeError as exc:
        raise CleanupFailure(str(exc), evidence) from exc
    if actual != [tuple(x) for x in reference['socket_policy_rows']]:
        raise CleanupFailure('Frozen socket-bypass policy changed; refusing any flush', evidence)
    return 'cleanup_verified_absent_after_semantic_error' if known_semantic else 'cleanup_verified_empty'


def raw_records(text, start=False):
    records={}
    for line in text.splitlines():
        if not line.strip():continue
        pattern=r'spi_i=([0-9a-fA-F]{1,16})\b'
        if not start:pattern+=r'.*?spi_r=([0-9a-fA-F]{1,16})\b'
        pattern+=r'.*?mono_ns=(\d+)\b'
        if not start:pattern+=r'.*?real_ns=\d+\b'
        pattern+=r'.*?init=1\b'
        m=re.search(pattern,line)
        if not m:raise RuntimeError('Unexpected initiator RAW log line')
        spi=m[1].lower().zfill(16);raw=int(m[2] if start else m[3])
        if spi in records or int(spi,16)==0 or raw<=0:raise RuntimeError('Duplicate/invalid RAW identity')
        records[spi]=raw
    return records


def observation_state(before_raw, now_raw, old_starts, start_text, end_text):
    starts=raw_records(start_text,True);ends=raw_records(end_text)
    if any(starts.get(k)!=v for k,v in old_starts.items()):
        raise RuntimeError('Prior RAW START changed during slot')
    fresh={k:v for k,v in starts.items() if k not in old_starts}
    if len(fresh)>1:raise RuntimeError('Multiple RAW STARTs in one fixed slot')
    if not fresh:
        return dict(reason='start_deadline' if now_raw-before_raw>=5_000_000_000 else 'waiting',
                    spi_i=None,start_raw_ns=None,deadline_raw_ns=None)
    spi,start=next(iter(fresh.items()))
    if not before_raw<=start<=now_raw or start-before_raw>5_000_000_000:
        raise RuntimeError('RAW START outside owned setup budget')
    deadline=start+32_000_000_000
    end=ends.get(spi)
    if end is not None and end<=start:raise RuntimeError('Nonpositive RAW interval')
    reason=('completed' if end is not None and end<=deadline else
            'completion_deadline' if now_raw>=deadline else 'waiting')
    return dict(reason=reason,spi_i=spi,start_raw_ns=start,deadline_raw_ns=deadline,end_raw_ns=end)


def observe_attempt(config, attempt_id):
    """One initiate; inotify wakes RAW observation, never another handshake."""
    import ctypes
    import select
    global ACTIVE
    start_path=Path('/dev/shm/charon_start.log');end_path=Path('/dev/shm/charon_established.log')
    old_starts=raw_records(start_path.read_text(),True)
    libc=ctypes.CDLL(None,use_errno=True)
    fd=libc.inotify_init1(os.O_NONBLOCK|os.O_CLOEXEC)
    if fd<0:raise RuntimeError('inotify initialization failed')
    p=None;stdout=[];stderr=[];error=None;decision=None
    before=mark();argv=['/usr/local/sbin/swanctl','--initiate','--child',
        config+'-child','--timeout','40','--loglevel','-1']
    try:
        for path in (start_path,end_path):
            if libc.inotify_add_watch(fd,os.fsencode(path),0x00000002|0x00000004|0x00000400|0x00000800)<0:
                raise RuntimeError('RAW inotify watch failed')
        before=mark()
        p=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
        outer_deadline=time.monotonic()+41
        ACTIVE=p;identity=dict(pid=p.pid,starttime_ticks=process_start(p.pid))
        pipes={p.stdout.fileno():stdout,p.stderr.fileno():stderr}
        while True:
            if time.monotonic()>=outer_deadline:raise RuntimeError('Infrastructure observer deadline')
            start_text=start_path.read_text();end_text=end_path.read_text()
            now=mark()
            state=observation_state(before['raw_ns'],now['raw_ns'],old_starts,start_text,end_text)
            if state['reason']!='waiting':
                decision=dict(state,observed=now)
                if state['reason']=='start_deadline':error='Missing RAW START within setup budget'
                break
            deadline=state['deadline_raw_ns'] or before['raw_ns']+5_000_000_000
            ready,_,_=select.select([fd]+list(pipes),[],[],max(0,min((deadline-time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW))/1e9,outer_deadline-time.monotonic())))
            for stream_fd in ready:
                data=os.read(stream_fd,65536)
                if stream_fd==fd:
                    # Lost notifications/modified inode make this an infrastructure error.
                    import struct
                    pos=0
                    while pos<len(data):
                        _,mask,_,length=struct.unpack_from('iIII',data,pos);pos+=16+length
                        if mask & (0x00004000|0x00000400|0x00000800|0x00000004):
                            raise RuntimeError('RAW watch overflow or file identity changed')
                elif data:pipes[stream_fd].append(data)
                else:pipes.pop(stream_fd)
            p.poll()
    except Exception as exc:
        error=type(exc).__name__+': '+str(exc)
    finally:
        stopped=False
        if p is not None:
            if p.poll() is None:
                stopped=True
                try:os.killpg(p.pid,signal.SIGTERM)
                except ProcessLookupError:pass
            try:out,err=p.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid,signal.SIGKILL)
                out,err=p.communicate(timeout=2)
                error=error or 'Owned CLI did not drain after TERM'
            stdout.append(out);stderr.append(err)
        ACTIVE=None;os.close(fd)
    if p is None:raise RuntimeError(error or 'No owned initiate process')
    start_text=start_path.read_text();end_text=end_path.read_text();after=mark()
    # Even if notification delivery was delayed, the decision uses the RAW END timestamp.
    final=observation_state(before['raw_ns'],after['raw_ns'],old_starts,start_text,end_text)
    if final['start_raw_ns'] is None:error=error or 'Missing RAW START within setup budget'
    return dict(event='attempt',attempt_id=attempt_id,
        command=dict(argv=argv,identity=identity,before=before,after=after,
            returncode=p.returncode,outer_timeout=bool(error),
            stdout=b''.join(stdout).decode('utf-8','replace'),stderr=b''.join(stderr).decode('utf-8','replace'),
            observation_stop_requested=stopped),
        observation_finish=after,observation_decision=decision,
        observation_reason=final['reason'],completion_budget_ns=32_000_000_000,
        start_raw_ns=final['start_raw_ns'],deadline_raw_ns=final['deadline_raw_ns'],
        infrastructure_error=error,start_snapshot=start_text,end_snapshot=end_text)


def execute(request, config):
    op = request.get('op')
    if op == 'attempt':
        return observe_attempt(config,request['attempt_id'])
    if op in ('reset', 'verify_empty'):
        # Force local removal on BOTH peers between attempts. The controller
        # invokes this only after the attempt record; cleanup is outside timing.
        deadline = time.monotonic() + 60
        evidence = {}
        try:
            evidence['end_snapshot_before_cleanup'] = Path('/dev/shm/charon_established.log').read_text()
            evidence['identity_before'] = identity_snapshot()
            if op == 'reset':
                # --force without swanctl timeout remains unchanged. Nonzero result
                # is kept verbatim, never rewritten as a successful terminate.
                cleanup_command(['/usr/local/sbin/swanctl', '--terminate', '--ike',
                                 config, '--force', '--loglevel', '-1'], deadline, evidence, 'deletion')
            collect_post_state(deadline, evidence)
            evidence['identity_after'] = identity_snapshot()
            neutral = dict(returncode=0, outer_timeout=False, stdout='', stderr='')
            status = validate_cleanup(evidence.get('deletion', neutral), evidence['sas'],
                                      evidence['xfrm'], evidence['xfrm_policy'], POLICY_REFERENCE)
        except Exception as exc:
            if isinstance(exc, CleanupFailure):
                evidence.update(exc.evidence)
            raise CleanupFailure(str(exc), evidence) from exc
        return dict(event=op, cleanup_status=status, socket_policy_preserved=True, **evidence)
    raise ValueError('Unknown request operation')


def main():
    global POLICY_REFERENCE, IDENTITY_REFERENCE
    p = argparse.ArgumentParser()
    p.add_argument('--config', required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--policy-reference',type=Path,required=True)
    p.add_argument('--charon-pid', type=int, required=True)
    p.add_argument('--charon-starttime', type=int, required=True)
    p.add_argument('--swanctl-sha256', required=True)
    args = p.parse_args()
    POLICY_REFERENCE=json.loads(args.policy_reference.read_text())
    if not re.fullmatch(r'[0-9a-f]{64}', args.swanctl_sha256):
        raise RuntimeError('Expected swanctl digest missing')
    IDENTITY_REFERENCE = dict(charon_pid=args.charon_pid, charon_starttime=args.charon_starttime,
                              charon_exe='/usr/local/libexec/ipsec/charon', swanctl_sha256=args.swanctl_sha256)
    identity_snapshot()
    signal.signal(signal.SIGTERM, stop_helper)
    signal.signal(signal.SIGINT, stop_helper)
    # A helper owns only its new JSONL, never an existing file or daemon.
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open('x') as stream:
        print(json.dumps(dict(event='ready', helper_pid=os.getpid(),
                              helper_starttime=process_start(os.getpid()))), flush=True)
        for line in sys.stdin:
            request = json.loads(line)
            if request.get('op') == 'stop':
                break
            try:
                row = execute(request, args.config)
            except Exception as exc:
                row = dict(event='error', error=repr(exc), request=request,
                           cleanup_evidence=getattr(exc,'evidence',None))
            stream.write(json.dumps(row) + '\n')
            stream.flush()
            print(json.dumps(row), flush=True)
            if row['event'] == 'error':
                break


if __name__ == '__main__':
    main()
