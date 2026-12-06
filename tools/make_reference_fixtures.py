"""Writes tests/fixtures/reference_spends.json: spends signed by the reference implementation
(github.com/EspressoSystems/PQSB, implementation-app) for tests/reference.rs, which needs no Python.

    cargo run --release --example refspend > /tmp/refspend.json
    python3 -I tools/make_reference_fixtures.py /path/to/PQSB/pqai-btc-everything/implementation-app /tmp/refspend.json \\
        tests/fixtures/reference_spends.json

For each transaction of refspend.json, the reference rebuilds the lock from its secrets, finds the solution with its
own signer (PinLock.try_tx) and writes its own witness (PinLock.witness) into the transaction. The JSON keeps only
what the derivation does not give: the level, the index and the funded amount, and the reference's signed
transaction."""
import json, subprocess, sys
sys.path.insert(0, sys.argv[1])
from qsb2 import model, p2wsh_pins as pp
from qsb2.tx import parse_tx

out = []
for c in json.load(open(sys.argv[2])):
    limits, n, k = pp.LEVELS[c['bits']]
    lock = pp.PinLock([int(x, 16) for x in c['scalars']], int(c['key'], 16), limits, k)
    tx = parse_tx(bytes.fromhex(c['tx']))
    for i in tx.inputs: i.witness = []
    sol = lock.try_tx(tx, c['amount'])
    assert sol, 'the reference finds no solution'
    tx.inputs[0].witness = lock.witness(tx, c['amount'], sol)
    assert model.run(lock.script, tx.inputs[0].witness[:-1], tx, 0, c['amount'], legacy=False)[0]
    out.append(dict(bits=c['bits'], index=c['index'], amount=c['amount'], arrangements=lock.left,
                    signed_by_reference=tx.serialize().hex()))
commit = subprocess.run(['git', '-C', sys.argv[1], 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
doc = dict(source='github.com/EspressoSystems/PQSB implementation-app at ' + commit,
           mnemonic='legal winner thank year wave sausage worth useful legal winner thank yellow', passphrase='',
           coin=1, spends=out)
json.dump(doc, open(sys.argv[3], 'w'), indent=1)
print(f'{len(out)} spends signed by the reference, {commit[:12]}')
