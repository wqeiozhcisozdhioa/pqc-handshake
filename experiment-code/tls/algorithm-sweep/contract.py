"""Approved sampling and explicit Table4 algorithm factors; import is inert.

This module does not access VMs, launch clients, mutate networks or request
credentials. A schedule is not a source/runtime approval.
"""
import random

SEED = 20261014
BLOCKS = 8
WINDOWS = 10
DURATION_S = 2
WARMUP_DURATION_S = 1
KEMS = (
    'x25519', 'mlkem512', 'mlkem768', 'mlkem1024',
    'ntruhps2048509', 'ntruhps2048677', 'ntruhps40961229',
    'ntruhrss1373', 'sntrup761', 'hqc128', 'hqc192', 'hqc256',
    'frodo640aes', 'frodo976aes', 'frodo1344aes',
)
SIGNATURES = (
    'ecdsa', 'mldsa44', 'mldsa65', 'mldsa87', 'falcon512',
    'falcon1024', 'slhdsasha2128f', 'slhdsasha2192f', 'slhdsasha2256f',
)


def configurations():
    return [dict(row='kem-'+g, group=g, signature='ecdsa', build='refc',
                 build_policy='reference-HQC-O3' if g.startswith('hqc') else 'reference')
            for g in KEMS] + [
        dict(row='sig-'+s, group='x25519', signature=s, build='refc',
             build_policy='reference') for s in SIGNATURES]


def schedule():
    rng = random.Random(SEED)
    cells = []
    for block in range(1, BLOCKS + 1):
        order = configurations()
        rng.shuffle(order)
        for position, config in enumerate(order, 1):
            cells.append(dict(config, block=block, position=position,
                              cell_id=f'b{block:02d}-p{position:02d}-{config["row"]}',
                              formal_windows=WINDOWS, duration_s=DURATION_S,
                              warmup_windows=1, warmup_duration_s=WARMUP_DURATION_S))
    return cells


def validate_schedule(cells):
    if cells != schedule():
        raise ValueError('Schedule differs from the fixed approved seed/design')
    if len(cells) != 192 or len({c['cell_id'] for c in cells}) != 192:
        raise ValueError('Table4 must contain exactly192 unique cells')
    if sum(c['formal_windows'] for c in cells) != 1920:
        raise ValueError('Expected1920 formal windows')
    return True


def window_cost_ms(elapsed_ns, connections):
    if isinstance(elapsed_ns, bool) or not isinstance(elapsed_ns, int) or elapsed_ns <= 0:
        raise ValueError('Elapsed must be a positive integer monotonic interval')
    if isinstance(connections, bool) or not isinstance(connections, int) or connections < 0:
        raise ValueError('Connections must be a nonnegative integer')
    return None if connections == 0 else elapsed_ns / 1_000_000.0 / connections


def complete_cell(rows):
    """Only ten unique successful formal windows count as a complete cell.

    Failed/partial evidence is retained separately, never replaced or topped up.
    This predicate does not certify authentication, builds or scientific validity.
    """
    if len(rows) != WINDOWS or {r.get('window') for r in rows} != set(range(WINDOWS)):
        return False
    for row in rows:
        if row.get('status') != 'ok' or row.get('warmup') != 0:
            return False
        try:
            cost = window_cost_ms(row.get('elapsed_ns'), row.get('connections'))
        except ValueError:
            return False
        if cost is None or row.get('cost_ms') != cost:
            return False
    return True
