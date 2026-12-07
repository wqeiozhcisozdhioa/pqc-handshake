"""Local fixed-slot scheduling and evidence validation; no process or VM I/O."""
from itertools import permutations

BUILDS = ('refc', 'kemneon', 'fullneon')


def worker_counts(total, concurrency):
    if type(total) is not int or type(concurrency) is not int:
        raise ValueError('integer counts required')
    if concurrency not in (1, 2, 4, 8) or total < concurrency:
        raise ValueError('invalid fixed-slot workload')
    base, extra = divmod(total, concurrency)
    return tuple(base + (index < extra) for index in range(concurrency))


def schedule(preflight=False):
    cells = []
    orders = tuple(permutations(BUILDS))
    blocks = (1,) if preflight else range(1, 7)
    concurrencies = (1, 8) if preflight else (1, 2, 4, 8)
    for block in blocks:
        for concurrency in concurrencies:
            for position, build in enumerate(orders[block - 1], 1):
                count = 24 if preflight else 200
                cells.append(dict(cell_id=f'b{block}-c{concurrency}-p{position}-{build}',
                                  block=block, concurrency=concurrency, position=position,
                                  build=build, warmup=16, attempts=count,
                                  warmup_worker_counts=worker_counts(16, concurrency),
                                  measured_worker_counts=worker_counts(count, concurrency)))
    return cells


def validate_worker(records, terminal, count, prefix, expected_group='mlkem768'):
    """Reject partial/security/identity evidence; ordinary failures retain slots.

    This validates records only. It does not establish maps, capture integrity,
    CA-negative controls, pinned OpenSSL boundary, or environment restoration.
    """
    if len(records) != count or terminal.get('event') != 'complete' or terminal.get('attempts') != count:
        raise ValueError('partial worker, never top up')
    successes = 0
    for index, row in enumerate(records):
        if row.get('event') != 'attempt' or row.get('attempt_index') != index or row.get('attempt_id') != f'{prefix}-{index:06d}':
            raise ValueError('attempt identity/slot mismatch')
        if row.get('status') not in ('ok', 'failed', 'timeout'):
            raise ValueError('unknown outcome')
        if row.get('session_reused') != 0 or row.get('verify_result') != 0:
            raise ValueError('security gate failure')
        start, finish = row.get('start_raw_ns'), row.get('finish_raw_ns')
        if type(start) is not int or type(finish) is not int or finish < start:
            raise ValueError('invalid RAW attempt interval')
        if row.get('observed_elapsed_ns') != finish - start:
            raise ValueError('attempt elapsed mismatch')
        if row['status'] == 'ok':
            if row.get('tls_version') != 'TLSv1.3' or row.get('peer_key_algorithm', '').lower() != 'mldsa65':
                raise ValueError('TLS version or authenticated key algorithm mismatch')
            tcp = row.get('tcp_finish_raw_ns')
            tls_start, tls_finish = row.get('tls_start_raw_ns'), row.get('tls_finish_raw_ns')
            if any(type(value) is not int for value in (tcp, tls_start, tls_finish)):
                raise ValueError('missing successful TLS bracket')
            if not start <= tcp <= tls_start <= tls_finish <= finish:
                raise ValueError('TLS-only bracket crosses TCP/finish')
            if row.get('latency_ns') != tls_finish - tls_start or row.get('negotiated_group') != expected_group:
                raise ValueError('latency or group mismatch')
            successes += 1
        elif row.get('latency_ns') is not None:
            raise ValueError('failure is not successful latency')
    if terminal.get('successes') != successes:
        raise ValueError('completion count mismatch')
    return successes
