"""Compares this wallet's locks with the reference implementation of github.com/EspressoSystems/PQSB.

    cargo run --release --example xcheck > /tmp/xcheck.json
    python3 -I tools/xcheck_reference.py /path/to/PQSB/pqai-btc-everything/implementation-app /tmp/xcheck.json

The reference rebuilds each derived lock from its scalars and key (running its own check_setup) and must give the same
script byte for byte, the same picks and arrangements for 300 random choices of entries, the same signer's tries,
forgery bound and spend size."""
import json, sys, math
sys.path.insert(0, sys.argv[1])
from qsb2 import p2wsh_pins as pp
data = json.load(open(sys.argv[2]))
for d in data:
    limits, n, k = pp.LEVELS[d['bits']]
    lock = pp.PinLock([int(x, 16) for x in d['scalars']], int(d['key'], 16), limits, k)
    assert lock.script.hex() == d['script'], f"script differs at level {d['bits']}"
    bad = 0
    for c in d['cases']:
        p = pp.picks(n, k, c['entries'])
        mine = None if p is None else [list(p[0]), list(p[1])]
        if mine != c['picks']: bad += 1; continue
        if p is not None and pp.arrangements(n, len(limits), k, c['entries'], p[1]) != c['arr']: bad += 1
    ot, fb = lock.owner_tries(), lock.forgery_bound()
    vs = lock.spend_vsize(b'\x00\x14' + bytes(20))
    print(f"level {d['bits']}: script {len(lock.script)} bytes identical; picks/arrangements mismatches {bad}/{len(d['cases'])}; "
          f"owner_tries log2 py {math.log2(ot):.4f} rs {math.log2(d['owner_tries']):.4f}; bound log2 py {math.log2(fb):.4f} rs {math.log2(d['bound']):.4f}; vsize py {vs} rs {d['vsize']}")
