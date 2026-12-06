"""Checks whole spends of this wallet with the reference implementation of github.com/EspressoSystems/PQSB.

    cargo run --release --example refspend > /tmp/refspend.json
    python3 -I tools/refspend_check.py /path/to/PQSB/pqai-btc-everything/implementation-app /tmp/refspend.json

For each spend: the reference rebuilds the lock from its secrets (and runs its check_setup); the witness script and
the P2WSH output match; the reference's own signer (try_tx, then witness) on the same transaction gives the same
witness byte for byte; the reference's script interpreter accepts the transaction and refuses it paying one satoshi
less; the reference's relay rules hold; the transaction is final with no RBF signal."""
import hashlib, json, sys
sys.path.insert(0, sys.argv[1])
from qsb2 import model, p2wsh_pins as pp
from qsb2.tx import parse_tx

fails = 0
for c in json.load(open(sys.argv[2])):
    limits, n, k = pp.LEVELS[c['bits']]
    lock = pp.PinLock([int(x, 16) for x in c['scalars']], int(c['key'], 16), limits, k)
    tx = parse_tx(bytes.fromhex(c['tx']))
    wit, amount = tx.inputs[0].witness, c['amount']
    checks = {}
    checks['script'] = wit[-1] == lock.script
    checks['p2wsh output'] = bytes.fromhex(c['spk']) == b'\x00\x20' + hashlib.sha256(lock.script).digest()
    sol = lock.try_tx(tx, amount)
    checks['reference finds the solution'] = sol is not None
    checks['same witness, byte for byte'] = sol is not None and lock.witness(tx, amount, sol) == wit
    checks['interpreter accepts'] = model.run(lock.script, wit[:-1], tx, 0, amount, legacy=False)[0]
    less = parse_tx(bytes.fromhex(c['tx']))
    less.outputs[0] = (less.outputs[0][0] - 1, less.outputs[0][1])
    checks['one sat less refused'] = not model.run(lock.script, wit[:-1], less, 0, amount, legacy=False)[0]
    checks['relay rules'] = not model.p2wsh_relay_rules(wit)
    checks['final, no RBF'] = all(i.sequence == 0xffffffff for i in tx.inputs)
    checks['arrangements = (h-k)!'] = lock.left == lock.cutoff if sol else False
    bad = [k for k, v in checks.items() if not v]
    fails += bool(bad)
    print(f"level {c['bits']}/{c['index']}: {len(tx.outputs)} outputs, {len(wit)} witness items, "
          f"locktime {tx.locktime}: " + ('all checks pass' if not bad else 'FAILED: ' + ', '.join(bad)))
print('ALL PASS' if not fails else f'{fails} FAILED')
sys.exit(1 if fails else 0)
