"""Isolated Table4 cell adapter candidate. Import is inert; no launch CLI.

Caller must own/freeze the live environment, credentials, source closure and
schedule. This module never changes qdisc/offloads or deletes old evidence.
"""
import base64
import hashlib
from pathlib import Path
import re
import subprocess
import time

import historical_window_core as core

ROOT = Path('/home/benchmark/oqs-tls')
OPENSSL = ROOT / 'install/bin/openssl'
PROVIDER = ROOT / 'install/lib/ossl-modules/oqsprovider.so'
ARTIFACTS = {
    str(OPENSSL): '251adbada1fa49534b5d905b8ac3055e9cac7dd46a5bb97afa05c824be6668f3',
    str(PROVIDER): '9272312a9e68eaf868096e8009467d8af8566c9e090ac3f51d80599bf4bd8d88',
    str(ROOT / 'install/lib/libssl.so.3'): 'f4875050cd4f151874f444d5d10994d3c48508aa3044925b38b9a84a3f481a5a',
    str(ROOT / 'install/lib/libcrypto.so.3'): '93856deab7f74cb4fafab1ef239715f77b699edaf00e510ef766ce1a788e97c5',
    str(ROOT / 'test-env/openssl.cnf'): 'f044f5ac89cff1dad73c9a485d0d2162999c91f61f3734f0a25186270ebeee49',
    str(ROOT / 'liboqs-ref/lib/liboqs.so.9'): '37cb4910e5b80768c5028df90d49f4927f04044a1baa7b3c6e969bcaeb644d40',
    str(ROOT / 'liboqs-neon/lib/liboqs.so.9'): '3127ef3fd59d16ea4f5fd9c452afd5f044de1f43b666a68dfc8c078b03cc0e24',
}


def mode_for(config):
    if config.get('build') not in ('refc','neon'):
        raise ValueError('RTT only permits Ref-C and Full-NEON')
    return config['build']


def check_artifacts():
    for path, digest in ARTIFACTS.items():
        if core.sha256(Path(path)) != digest:
            raise RuntimeError('TLS build artifact drift')


def process_identity(pid):
    p = Path('/proc') / str(pid)
    return dict(pid=pid, starttime=(p/'stat').read_text().rsplit(')', 1)[1].split()[19],
                executable=str((p/'exe').resolve()),
                cmdline=(p/'cmdline').read_bytes().decode().rstrip('\0').split('\0'))


def verify_server(pid, mode):
    library, digest = core.validate_mapping(pid, ROOT, mode)
    provider = core.mapped_library(pid, 'oqsprovider.so')
    identity = process_identity(pid)
    if (provider != PROVIDER.resolve() or core.sha256(provider) != ARTIFACTS[str(PROVIDER)]
            or identity['executable'] != str(OPENSSL.resolve())):
        raise RuntimeError('Server executable/provider mismatch')
    return dict(identity=identity, library=library, library_sha256=digest,
                provider=str(provider), provider_sha256=core.sha256(provider))


def stop_owned(server, identity):
    if server.poll() is not None:
        server.wait(); return
    current = process_identity(server.pid)
    if current != identity:
        raise RuntimeError('Owned server identity changed; no signal sent')
    server.terminate()
    try:
        server.wait(timeout=3)
    except subprocess.TimeoutExpired:
        if process_identity(server.pid) != identity:
            raise RuntimeError('Owned server identity changed before kill')
        server.kill(); server.wait(timeout=3)


def require_listening(server, port):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if server.poll() is not None:
            raise RuntimeError('Owned server exited before readiness')
        p = subprocess.run(['ip','netns','exec','tlss','ss','-ltnp'],
                           capture_output=True,text=True,timeout=3)
        if p.returncode:
            raise RuntimeError('Cannot inspect server readiness')
        for line in p.stdout.splitlines():
            if re.search(r':'+str(port)+r'\s',line) and f'pid={server.pid},' in line:
                return
        time.sleep(.05)
    raise RuntimeError('Owned server readiness timeout')


INTERRUPTED = False


def check_interruption():
    if INTERRUPTED:
        raise RuntimeError('Deferred endpoint interruption; current child has been reaped')


def recorded_window(config, index, emit, *args):
    """Record process-start/collection exceptions outside the success timer."""
    try:
        check_interruption()
        result = core.run_window(*args)
        check_interruption()
        return result
    except Exception as exc:
        emit('window_aborted', dict(cell_id=config['cell_id'], window=index,
                                   stage='warmup' if index == -1 else 'measurement',
                                   error_type=type(exc).__name__, complete=False,
                                   client_exit_confirmed=False))
        raise


def run_cell(config, credentials, work, emit, *, technical=False, probe=None):
    """Execute one already-authorized cell; persist via synchronous emit.

    No top-up; ordinary formal failures are retained through all planned windows.
    Runtime identity failures stop with partial evidence rather than continuing.
    Technical use is separate and limited to2windows, never a formal cell.
    Work/credentials must be unique to the campaign, generated outside timing.
    """
    check_artifacts()
    mode = mode_for(config)
    env = core.mode_environment(ROOT, mode, config['group'], Path(work))
    port = 14741
    p = subprocess.run(['ip','netns','exec','tlss','ss','-ltnp'],
                       capture_output=True,text=True,timeout=3)
    if p.returncode or re.search(r':14741\s', p.stdout):
        raise RuntimeError('Port unavailable or state unknown; no cleanup attempted')
    command = ['ip','netns','exec','tlss','taskset','-c','0',str(OPENSSL),
               's_server','-cert',credentials['srv.crt'],'-key',credentials['srv.key'],
               '-CAfile',credentials['ca.crt'],'-port',str(port),'-tls1_3','-www']
    logpath = Path(work) / (config['cell_id'] + '.server.log')
    rows = []
    with logpath.open('xb') as log:
        server = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL, stderr=log)
        identity = None
        try:
            # Keep exact Popen object ownership even if runtime verification fails.
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline:
                if server.poll() is not None:
                    raise RuntimeError('Server failed during startup')
                identity = process_identity(server.pid)
                if identity['executable'] == str(OPENSSL.resolve()): break
                time.sleep(.02)
            if not identity or identity['executable'] != str(OPENSSL.resolve()):
                raise RuntimeError('Server exec readiness unconfirmed')
            evidence = verify_server(server.pid, mode)
            identity = evidence['identity']
            require_listening(server, port)
            emit('server', evidence)
            if probe is None:
                raise RuntimeError('Credential/negotiation probe required before measurement')
            try:
                probe_result = probe(config, credentials, env, port)
            except Exception as exc:
                if hasattr(exc, 'evidence'): emit('probe_failed', exc.evidence)
                raise
            emit('probe', probe_result)
            warm = recorded_window(config, -1, emit, OPENSSL, env, credentials, '198.18.0.2', port, 1, ROOT, mode, 1)
            warm.update(window=-1, warmup=1, cell_id=config['cell_id'])
            emit('warmup', warm)
            if warm['reason'].startswith('RuntimeError:'):
                raise RuntimeError('Warmup runtime identity unconfirmed')
            if technical and warm['status'] != 'ok': raise RuntimeError('Technical warmup failed')
            for index in range(2 if technical else 10):
                row = recorded_window(config, index, emit, OPENSSL, env, credentials, '198.18.0.2', port, 2, ROOT, mode, 1)
                row.update(window=index, warmup=0, cell_id=config['cell_id'],
                           cost_ms=row['latency_ms'],technical=technical)
                emit('window', row)
                rows.append(row)
                if row['reason'].startswith('RuntimeError:'):
                    raise RuntimeError('Timed runtime identity unconfirmed')
                if technical and row['status'] != 'ok': raise RuntimeError('Technical window failed; no replacement')
        finally:
            try:
                if identity is not None:
                    stop_owned(server, identity)
                    emit('server_cleanup', dict(pid=server.pid, exit_confirmed=True))
                elif server.poll() is None:
                    # Fail closed: caller must preserve evidence, not invent recovery.
                    emit('unconfirmed_server_ownership', dict(pid=server.pid))
                    raise RuntimeError('Server identity not captured; independent recovery required')
            except Exception as exc:
                emit('server_cleanup_unconfirmed', dict(pid=server.pid, error_type=type(exc).__name__))
                raise
            finally:
                log.flush()
                raw = logpath.read_bytes()
                emit('server_log', dict(cell_id=config['cell_id'], size=len(raw),
                                       sha256=hashlib.sha256(raw).hexdigest(),
                                       base64=base64.b64encode(raw).decode()))
    return rows
