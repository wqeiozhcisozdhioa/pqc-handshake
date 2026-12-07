"""Candidate Linux worker barrier; no execution occurs on import.

The VM campaign runner must approve inputs, apply evidence gates and restore
owned processes around this function. This module alone is NOT a launcher.
"""
import json
import os
import selectors
import subprocess
import time
from concurrency_contract import validate_worker, worker_counts


class WorkerFailure(RuntimeError):
    """Fail-closed error with partial evidence for the campaign's archive."""
    def __init__(self, message, evidence):
        super().__init__(message)
        self.evidence = evidence


def cleanup_workers(workers, selector):
    errors = []
    for process in workers:
        try:
            if process.poll() is None:
                process.terminate()
        except Exception as exc:
            errors.append(dict(pid=process.pid, operation='terminate', error_type=type(exc).__name__))
    for process in workers:
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                process.kill()
            except Exception as exc:
                errors.append(dict(pid=process.pid, operation='kill', error_type=type(exc).__name__))
            try:
                process.wait(timeout=2)
            except Exception as exc:
                errors.append(dict(pid=process.pid, operation='wait_after_kill', error_type=type(exc).__name__))
        except Exception as exc:
            errors.append(dict(pid=process.pid, operation='wait', error_type=type(exc).__name__))
        for pipe in (process.stdin, process.stdout, process.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except Exception as exc:
                    errors.append(dict(pid=process.pid, operation='pipe_close', error_type=type(exc).__name__))
    try:
        selector.close()
    except Exception as exc:
        errors.append(dict(operation='selector_close', error_type=type(exc).__name__))
    return errors


def ready_check(event, pid):
    if (event.get('event') != 'ready' or event.get('pid') != pid
            or event.get('clock') != 'CLOCK_MONOTONIC_RAW'
            or event.get('mode') != 'fixed_tls_latency'
            or event.get('verify_mode') != 1 or event.get('session_cache_mode') != 0
            or event.get('budget_seconds') != 32):
        raise ValueError('worker READY identity/verification gate')


def run_workers(commands, total, concurrency, prefixes, verify_maps,
                *, environments=None, budget_seconds=32, preparation_seconds=20, drain_grace_seconds=15,
                cancelled=None):
    """Launch exactly c reviewed workers, verify all maps, then release them.

    commands contains argument arrays (no shell or secret); verify_maps is the
    mandatory campaign identity gate called before GO. It returns a dict with
    valid=True and the reviewed evidence. All I/O is outside client TLS brackets.
    Partial/fatal workers reject the cell; no worker or attempt is replaced.
    Caller must set safe owned environment and approved artifact inputs.
    """
    counts = worker_counts(total, concurrency)
    if len(commands) != concurrency or len(prefixes) != concurrency or len(set(prefixes)) != concurrency:
        raise ValueError('worker command/prefix count mismatch')
    if not callable(verify_maps) or budget_seconds != 32:
        raise ValueError('mandatory maps gate and fixed 32s budget')
    if any(not isinstance(cmd, (list, tuple)) or not cmd or not os.path.isabs(cmd[0]) for cmd in commands):
        raise ValueError('absolute reviewed worker argv required')
    if not isinstance(environments, (list, tuple)) or len(environments) != concurrency:
        raise ValueError('explicit reviewed worker environments required')
    allowed = {'PATH', 'LANG', 'LC_ALL', 'OPENSSL_CONF', 'OPENSSL_MODULES', 'LD_LIBRARY_PATH'}
    for env in environments:
        if (not isinstance(env, dict) or set(env) - allowed
                or not all(isinstance(value, str) and '\x00' not in value for value in env.values())
                or not all(env.get(key) for key in ('OPENSSL_CONF', 'OPENSSL_MODULES', 'LD_LIBRARY_PATH'))):
            raise ValueError('worker environment must exclude tracing/preloads/secrets and specify approved TLS paths')
    selector = selectors.DefaultSelector()
    workers, ready, records, terminals, buffers, map_evidence = [], {}, {}, {}, {}, {}
    diagnostics = {}
    received_frames = {}
    prepare_deadline = time.monotonic() + preparation_seconds

    def snapshot():
        return dict(ready=ready, worker_records=records, worker_terminals=terminals,
                    maps=map_evidence, worker_frames=received_frames,
                    worker_pids=[process.pid for process in workers],
                    buffered_stdout_hex={index: value.hex() for index, value in buffers.items()},
                    worker_stderr={index: value.decode('utf-8', errors='replace') for index, value in diagnostics.items()},
                    expected_worker_counts=counts, expected_attempts=total)

    def receive(deadline):
        if cancelled is not None and cancelled():
            raise RuntimeError('Endpoint control connection closed')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('bounded worker phase expired')
        events = selector.select(min(remaining, 1.0))
        parsed = []
        for key, _ in events:
            index, stream = key.data
            data = os.read(key.fd, 65536)
            if not data:
                selector.unregister(key.fileobj)
                if stream == 'stdout' and buffers[index]:
                    raise ValueError('truncated worker JSON frame')
                continue
            if stream == 'stderr':
                diagnostics[index] += data
                if len(diagnostics[index]) > 262144:
                    raise ValueError('worker stderr bound exceeded')
                continue
            buffers[index] += data
            if len(buffers[index]) > 1048576:
                raise ValueError('worker frame bound exceeded')
            while b'\n' in buffers[index]:
                line, buffers[index] = buffers[index].split(b'\n', 1)
                received_frames[index].append(line.decode('utf-8', errors='replace'))
                if len(received_frames[index]) > counts[index] + 3:
                    raise ValueError('worker frame count exceeded')
                if not line:
                    raise ValueError('empty worker frame')
                event = json.loads(line)
                if not isinstance(event, dict):
                    raise ValueError('worker frame is not object')
                parsed.append((index, event))
        return parsed

    try:
        for index, cmd in enumerate(commands):
            process = subprocess.Popen(cmd, env=environments[index], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, start_new_session=True)
            workers.append(process)
            records[index], buffers[index], diagnostics[index] = [], b'', b''
            received_frames[index] = []
            selector.register(process.stdout, selectors.EVENT_READ, (index, 'stdout'))
            selector.register(process.stderr, selectors.EVENT_READ, (index, 'stderr'))
        while len(ready) < concurrency:
            for index, event in receive(prepare_deadline):
                if index in ready:
                    raise ValueError('worker emitted data before GO')
                ready_check(event, workers[index].pid)
                if event.get('record_capacity') != counts[index]:
                    raise ValueError('worker allocated wrong fixed count')
                ready[index] = event
            if any(p.poll() is not None for p in workers):
                raise RuntimeError('worker exited before barrier')
        for index, process in enumerate(workers):
            if cancelled is not None and cancelled():
                raise RuntimeError('Endpoint control connection closed before GO')
            evidence = verify_maps(index, process.pid, ready[index])
            if not isinstance(evidence, dict) or evidence.get('valid') is not True:
                raise ValueError('worker mapped artifact identity rejected')
            map_evidence[index] = evidence
            if time.monotonic() >= prepare_deadline:
                raise TimeoutError('maps preparation deadline exceeded')
        release_ns = time.monotonic_ns()
        deadline = time.monotonic() + max(counts) * budget_seconds + drain_grace_seconds
        for process in workers:
            process.stdin.write(b'GO\n')
            process.stdin.flush()
        while len(terminals) < concurrency or selector.get_map():
            for index, event in receive(deadline):
                if index in terminals:
                    raise ValueError('worker data after complete')
                if event.get('event') == 'attempt':
                    if len(records[index]) >= counts[index]:
                        raise ValueError('worker exceeded fixed slots')
                    records[index].append(event)
                elif event.get('event') == 'complete':
                    terminals[index] = event
                else:
                    raise ValueError('unexpected measured worker frame')
            if not selector.get_map() and len(terminals) != concurrency:
                raise RuntimeError('worker EOF without complete')
        successes = 0
        for index, process in enumerate(workers):
            remaining = max(0.01, deadline - time.monotonic())
            if process.wait(timeout=remaining) != 0:
                raise RuntimeError('worker security/collection failure')
            successes += validate_worker(records[index], terminals[index], counts[index], prefixes[index])
        return dict(worker_records=records, worker_terminals=terminals, maps=map_evidence,
                    worker_stderr={index: value.decode('utf-8', errors='replace') for index, value in diagnostics.items()},
                    attempts=total, successes=successes, release_monotonic_ns=release_ns,
                    coordinator_drain_monotonic_ns=time.monotonic_ns())
    except Exception as exc:
        raise WorkerFailure('worker collection rejected: ' + type(exc).__name__, snapshot()) from exc
    finally:
        # Only processes created here, never a peer daemon or pre-existing task.
        errors = cleanup_workers(workers, selector)
        if errors:
            evidence = snapshot()
            evidence['cleanup_errors'] = errors
            raise WorkerFailure('owned worker cleanup incomplete', evidence)
