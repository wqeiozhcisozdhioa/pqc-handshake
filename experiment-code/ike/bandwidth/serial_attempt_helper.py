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
    row = command(argv, min(7, remaining))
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


def execute(request, config):
    op = request.get('op')
    if op == 'attempt':
        # Chapter 5 retains the original ten-second CLI budget. No extra
        # stress START+32s observation window or pressure drain delay is added.
        attempt = command(['/usr/local/sbin/swanctl', '--initiate',
                           '--child', config + '-child', '--timeout',
                           '10', '--loglevel', '-1'], 15)
        return dict(event='attempt', attempt_id=request['attempt_id'],
                    command=attempt, observation_finish=mark(),
                    start_snapshot=Path('/dev/shm/charon_start.log').read_text(),
                    end_snapshot=Path('/dev/shm/charon_established.log').read_text())
    if op in ('reset', 'verify_empty'):
        # Force local removal on BOTH peers between attempts. The controller
        # invokes this only after the attempt record; cleanup is outside timing.
        deadline = time.monotonic() + 20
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
