"""Authorized two-build RTT contract. Inert, deterministic, no VM access."""
import random

SEED = 2026101701
BLOCKS = 8
WINDOWS = 10
RATES = (None, 1000, 100, 10, 5, 1, 0.5)
BUILDS = ('refc', 'neon')
CONFIGS = (
    dict(row='pure-mldsa', group='mlkem768', signature='mldsa65'),
    dict(row='hybrid-mldsa', group='X25519MLKEM768', signature='mldsa65'),
    dict(row='pure-falcon', group='mlkem768', signature='falcon512'),
)

def rate_tag(rate):
    return 'unlimited' if rate is None else str(rate).replace('.', 'p')

def technical_configurations():
    return [dict(c, build=b, bandwidth_mbps=0.5) for c in CONFIGS for b in BUILDS]

def configurations():
    return [dict(c, build=b, bandwidth_mbps=r) for c in CONFIGS for r in RATES for b in BUILDS]

def schedule():
    rng = random.Random(SEED)
    keys = [(c, r) for c in CONFIGS for r in RATES]
    forward = {}
    for c, r in keys:
        choices = list(range(1, 9)); rng.shuffle(choices)
        forward[c['row'], r] = set(choices[:4])
    cells = []
    for block in range(1, 9):
        pairs = list(keys); rng.shuffle(pairs)
        for pair, (c, r) in enumerate(pairs, 1):
            builds = BUILDS if block in forward[c['row'], r] else BUILDS[::-1]
            for within, build in enumerate(builds, 1):
                position = (pair-1)*2+within
                cells.append(dict(c, build=build, bandwidth_mbps=r, block=block,
                    pair=pair, position=position, within_pair=within,
                    cell_id=f'b{block:02d}-p{position:02d}-{c["row"]}-bw{rate_tag(r)}-{build}',
                    formal_windows=10, duration_s=2, warmup_windows=1,
                    warmup_duration_s=1, fixed_attempts=100, warmup_attempts=10))
    return cells

def validate_schedule(cells):
    if cells != schedule() or len(cells) != 336 or len({c['cell_id'] for c in cells}) != 336:
        raise ValueError('Frozen 336-cell paired schedule mismatch')
    return True

def window_cost_ms(elapsed_ns, connections):
    if type(elapsed_ns) is not int or elapsed_ns <= 0 or type(connections) is not int or connections < 0:
        raise ValueError('Invalid window denominator or elapsed')
    return elapsed_ns/1_000_000.0/connections if connections else None

def complete_cell(rows):
    return (len(rows)==10 and {r.get('window') for r in rows}==set(range(10))
            and all(r.get('warmup')==0 for r in rows))

def successful_cell(rows):
    return complete_cell(rows) and all(r.get('status')=='ok' and r.get('connections',0)>0 for r in rows)
