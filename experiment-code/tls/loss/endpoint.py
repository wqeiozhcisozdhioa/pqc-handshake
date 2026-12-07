"""Single-VM endpoint candidate. Called only by an approved source-bound owner.

Uses existing TLS namespaces without changing their network configuration.
All evidence is acknowledged by the local controller before the next operation.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import time

import cell_engine as engine
import restoration_check
from handshake_evidence import negotiated_group
from contract import configurations, technical_configurations, loss_tag, schedule, validate_schedule, complete_cell, successful_cell
import native
import runtime
from offloads import Offloads
import fcntl

WORK = Path('/var/tmp/clean-loss-tls-two-build-20261018-v5')


def receive_ack(sequence, stream=None):
    stream = sys.stdin if stream is None else stream
    deadline=time.monotonic()+30
    line=bytearray()
    while b'\n' not in line:
        left=deadline-time.monotonic()
        if left<=0 or not select.select([stream], [], [], left)[0]:
            raise RuntimeError('Local archive ACK timeout')
        chunk=os.read(stream.fileno(),128)
        if not chunk: raise RuntimeError('Local archive ACK EOF')
        line.extend(chunk)
        if len(line)>128: raise RuntimeError('Oversized local archive ACK')
    if json.loads(line) != {'ack':sequence}:
        raise RuntimeError('Durable local archive acknowledgement absent')


def interrupted(signum, frame):
    # Never throw across Popen creation/ownership registration. Check at safe
    # boundaries after the bounded current subprocess has been reaped.
    runtime.INTERRUPTED = True


def send_event(value, timeout=30):
    fd=sys.stdout.fileno(); old=os.get_blocking(fd)
    data=memoryview((json.dumps(value)+'\n').encode())
    deadline=time.monotonic()+timeout
    os.set_blocking(fd,False)
    try:
        while data:
            left=deadline-time.monotonic()
            if left<=0 or not select.select([], [fd], [], left)[1]:
                raise RuntimeError('Evidence output timeout')
            try: count=os.write(fd,data)
            except BlockingIOError: continue
            if not count: raise RuntimeError('Evidence output closed')
            data=data[count:]
    finally: os.set_blocking(fd,old)


def query(args, env=None, timeout=20):
    p = subprocess.run(args, env=env, capture_output=True, text=True, timeout=timeout)
    if p.returncode:
        raise RuntimeError('Required query failed: '+args[0])
    return p.stdout


def state():
    result = {}
    for ns, iface in [('tlsc','veth-c'), ('tlss','veth-s')]:
        commands = {'addresses':['ip','-j','addr','show'],
                    'links':['ip','-j','-d','link','show'],
                    'routes':['ip','-j','route','show','table','all'],
                    'qdisc':['tc','-j','qdisc','show'],
                    'offloads':['ethtool','-k',iface]}
        result[ns] = {k:query(['ip','netns','exec',ns]+v) for k,v in commands.items()}
    return result


def gate_state(observed, expected):
    if observed != expected:
        raise RuntimeError('Namespace state differs from approved inventory')
    for ns, iface in [('tlsc','veth-c'), ('tlss','veth-s')]:
        links = json.loads(observed[ns]['links'])
        link = next(l for l in links if l['ifname'] == iface)
        if link['mtu'] != 1500 or link['operstate'] != 'UP':
            raise RuntimeError('Unexpected link state')
        if any(q['kind'] != 'noqueue' for q in json.loads(observed[ns]['qdisc'])):
            raise RuntimeError('Nonzero/unknown impairment')
        listeners = query(['ip','netns','exec',ns,'ss','-ltnp'])
        if len(listeners.strip().splitlines()) != 1:
            raise RuntimeError('TLS namespace has a listener; no cleanup attempted')


class ProbeFailure(RuntimeError):
    def __init__(self, evidence):
        super().__init__('Independent TLS credential/group probe failed')
        self.evidence = evidence


def probe(config, credentials, env, port):
    p = subprocess.run(['ip','netns','exec','tlsc','taskset','-c','1',str(engine.OPENSSL),
                        's_client','-connect',f'198.18.0.2:{port}','-tls1_3',
                        '-groups',config['group'],'-CAfile',credentials['ca.crt'],
                        '-verify_return_error','-verify_hostname','server','-brief','-msg'],
                       env=env,input='',capture_output=True,text=True,timeout=30)
    raw = p.stdout+'\n'+p.stderr
    proof = None
    proof_error = None
    try: proof = negotiated_group(p.stdout)
    except ValueError as exc: proof_error = str(exc)
    if p.returncode or 'Verification: OK' not in raw or 'TLSv1.3' not in raw or proof is None:
        raise ProbeFailure(dict(group=config['group'],signature=config['signature'],
                                returncode=p.returncode,raw_stdout=p.stdout,raw_stderr=p.stderr,
                                group_evidence_error=proof_error))
    certtext = query([str(engine.OPENSSL),'x509','-in',credentials['srv.crt'],'-noout','-text'],env)
    signature = config['signature']
    normalized_cert = re.sub('[^a-z0-9]', '', certtext.lower())
    expected = 'idecpublickey' if signature == 'ecdsa' else signature
    if expected not in normalized_cert:
        raise RuntimeError('Certificate key algorithm mismatch')
    return dict(group=config['group'], signature=signature, group_evidence=proof, returncode=p.returncode, raw=raw, certificate_text=certtext,
                certificate_sha256=engine.core.sha256(Path(credentials['srv.crt'])),
                scope='Separate technical ServerHello/certificate check; native formal attempts enforce their own verification')


def verify_credentials(signature, credentials, wrong_ca, env, emit):
    base = [str(engine.OPENSSL),'verify','-x509_strict','-no-CApath','-no-CAstore',
            '-purpose','sslserver']
    results = {}
    for kind, ca, hostname in [('valid',credentials['ca.crt'],'server'),
                               ('wrong_ca',wrong_ca,'server'),
                               ('wrong_hostname',credentials['ca.crt'],'wrong.invalid')]:
        command = base+['-CAfile',ca,'-verify_hostname',hostname,credentials['srv.crt']]
        result = subprocess.run(command,env=env,capture_output=True,text=True,timeout=30)
        results[kind] = dict(argv=command,returncode=result.returncode,
                             stdout=result.stdout,stderr=result.stderr)
    accepted = (results['valid']['returncode']==0 and
                results['wrong_ca']['returncode']==2 and
                results['wrong_hostname']['returncode']==2 and
                'hostname mismatch' in results['wrong_hostname']['stderr'])
    public = {name:dict(sha256=engine.core.sha256(Path(credentials[name])),
                       size=Path(credentials[name]).stat().st_size,
                       text=query([str(engine.OPENSSL),'x509','-in',credentials[name],'-noout','-text'],env))
              for name in ('ca.crt','srv.crt')}
    emit('credential_validation',dict(signature=signature,accepted=accepted,
                                      results=results,public_certificates=public))
    if not accepted: raise RuntimeError('Offline certificate validation/control failed')


def main(payload):
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, interrupted)
    from event_batch import DurableEvents
    events = DurableEvents(send_event, receive_ack)
    emit = events.emit
    if os.geteuid() != 0 or WORK.exists():
        raise RuntimeError('Need root and a new isolated working directory')
    expected = payload['namespace_state']
    lock = open('/dev/shm/tlsipsec-rtt-owner.lock','a+')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    restoration_check.OLD_WORKS = ('/dev/shm/clean-table4-tls-window-20261014-v1','/dev/shm/clean-table4-tls-window-20261014-v2','/dev/shm/clean-table4-tls-window-20261014-v3','/dev/shm/clean-bandwidth-tls-two-build-20261017-v1','/var/tmp/clean-loss-tls-two-build-20261018-v2','/var/tmp/clean-loss-tls-two-build-20261018-v3','/var/tmp/clean-loss-tls-two-build-20261018-v4')
    release = restoration_check.observe(expected, engine.ARTIFACTS)
    release['source_sha256'] = hashlib.sha256(payload['sources']['restoration_check.py'].encode()).hexdigest()
    emit('launch_state_recheck', release)
    if not release['restoration_released']:
        raise RuntimeError('Fresh predecessor restoration rejected')
    gate_state(state(), expected)
    engine.check_artifacts()
    validate_schedule(payload['schedule'])
    if os.statvfs(str(WORK.parent)).f_bavail * os.statvfs(str(WORK.parent)).f_frsize < 32*1024*1024:
        raise RuntimeError('Insufficient working-filesystem free space')
    WORK.mkdir(mode=0o700)
    events.open_journal(WORK/"event-journal.jsonl")
    emit('initial',dict(namespace_state=expected,artifacts=engine.ARTIFACTS,
                        work=str(WORK),working_filesystem=dict(free_bytes=os.statvfs(str(WORK.parent)).f_bavail*os.statvfs(str(WORK.parent)).f_frsize,per_cell_archive=True),identity=engine.process_identity(os.getpid()),
                        affinity=sorted(os.sched_getaffinity(0)),
                        timing='Native CLOCK_MONOTONIC_RAW TCP connect through TLS verification; 32s cooperative deadline',
                        timed_authentication='Per-attempt CA+hostname fail-closed, fresh socket/SSL and no reuse'))
    credentials = {}
    completed = 0
    active = None
    packetization=Offloads(emit)
    try:
        helper,helper_sha=native.compile_helper(payload['sources']['handshake_client.c'],WORK,emit)
        packetization.start()
        for signature in sorted({c['signature'] for c in configurations()}):
            engine.check_interruption()
            emit('credential_start',dict(signature=signature))
            sub = WORK/signature
            sub.mkdir(mode=0o700)
            env = engine.core.mode_environment(engine.ROOT,'refc','x25519',sub)
            credentials[signature] = engine.core.generate_credentials(engine.OPENSSL,signature,sub,env)
            engine.check_interruption()
            emit('credentials',dict(signature=signature,
                                   public_sha256={k:engine.core.sha256(Path(v))
                                                  for k,v in credentials[signature].items()
                                                  if k.endswith(('.crt','.csr'))}))
        for signature, credential in credentials.items():
            env = engine.core.mode_environment(engine.ROOT,'refc','x25519',WORK/signature)
            other = next(v['ca.crt'] for k,v in credentials.items() if k != signature)
            verify_credentials(signature, credential, other, env, emit)
        for technical,cells in [(True,technical_configurations()),(False,payload['schedule'])]:
            for index,config in enumerate(cells):
                engine.check_interruption();active=dict(config)
                if technical:active['cell_id']='technical-'+config['row']+'-'+config['build']
                emit('cell_start',dict(config=active,technical=technical))
                if os.statvfs(str(WORK.parent)).f_bavail*os.statvfs(str(WORK.parent)).f_frsize<24*1024*1024:raise RuntimeError('Working-filesystem safety floor')
                other=next(v['ca.crt'] for k,v in credentials.items() if k!=active['signature'])
                rows,warm=engine.run_cell(active,credentials[active['signature']],WORK,emit,helper,helper_sha,
                      technical=technical,probe=probe,wrong_ca=other,controls=technical and index==0)
                if not technical and not complete_cell(rows):raise RuntimeError('Cell completeness rejected')
                emit('cell_complete',dict(config=active,technical=technical,attempts=len(rows),warmup_attempts=len(warm),
                    complete=True,successful=all(r['status']=='ok' for r in rows),rows=rows,warmup=warm))
                events.rotate(active['cell_id'])
                if not technical:completed+=1
                if not technical and active['position']==42 and active['block']<8:time.sleep(10)
            if technical:emit('technical_complete',dict(cells=6,fixed_attempts=12,authentication_negatives=2,controlled_timeouts=1))
        emit('collection_complete',dict(cells=completed,formal_attempts=completed*100,warmup_attempts=completed*10))
    except Exception as exc:
        emit('failure',dict(error_type=type(exc).__name__,message=str(exc),active=active,
                            completed_formal_cells=completed))
        raise
    finally:
        # Read-only check, never broad cleanup or restoration inference from exit.
        packetization.restore()
        after = state()
        matches = after == expected
        port_free = not re.search(r':14741\s',query(['ip','netns','exec','tlss','ss','-ltnp']))
        emit('final_state',dict(namespace_state=after,network_unchanged=matches,
                               port_free=port_free,independent_release=False))
        if not matches or not port_free:
            raise RuntimeError('Final environment state unconfirmed')


if __name__ == '__main__':
    raise SystemExit('This module is not a standalone launcher')
