"""Authorized two-build RTT contract. Inert, deterministic, no VM access."""
import random

SEED = 2026101801
BLOCKS = 8
ATTEMPTS = 100
WARMUP = 10
BUDGET = 32
LOSSES = (0, 0.1, 0.5, 1, 2, 5, 10)
BUILDS = ('refc', 'neon')
CONFIGS = (
    dict(row='pure-mldsa', group='mlkem768', signature='mldsa65'),
    dict(row='hybrid-mldsa', group='X25519MLKEM768', signature='mldsa65'),
    dict(row='pure-falcon', group='mlkem768', signature='falcon512'),
)

def loss_tag(rate):
    return str(rate).replace('.', 'p')

def technical_configurations():
    return [dict(c, build=b, loss_pct=0) for c in CONFIGS for b in BUILDS]

def configurations():
    return [dict(c, build=b, loss_pct=r) for c in CONFIGS for r in LOSSES for b in BUILDS]

def schedule():
    rng = random.Random(SEED)
    keys = [(c, r) for c in CONFIGS for r in LOSSES]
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
                cells.append(dict(c, build=build, loss_pct=r, block=block,
                    pair=pair, position=position, within_pair=within,
                    cell_id=f'b{block:02d}-p{position:02d}-{c["row"]}-loss{loss_tag(r)}-{build}',
                    fixed_attempts=100, warmup_attempts=10, budget_s=32))
    return cells

def validate_schedule(cells):
    if cells != schedule() or len(cells) != 336 or len({c['cell_id'] for c in cells}) != 336:
        raise ValueError('Frozen 336-cell paired schedule mismatch')
    return True

def complete_cell(rows):
    return (len(rows)==100 and [r.get('index') for r in rows]==list(range(100))
            and all(r.get('phase')=='formal' and r.get('status') in ('ok','failed','timeout') for r in rows))

def successful_cell(rows):
    return complete_cell(rows) and all(r['status']=='ok' for r in rows)
