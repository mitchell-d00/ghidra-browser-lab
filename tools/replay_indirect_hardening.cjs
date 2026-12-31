'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const root = path.resolve(__dirname, '..');
const frozen = path.join(root, 'docs/indirect-recovery-evidence/before-hardening');
const hash = file => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');

// Give the retained helper/recovery pair its own globals so a loaded current
// helper cannot accidentally replace the before specimen during replay.
function beforeEngine() {
  const context = vm.createContext({Uint8Array, DataView, BigInt, console,
    GhidraIR: require('../bounded-ir.js'), module: {exports: {}}});
  for (const name of ['indirect-targets.js', 'capstone-analysis.js']) {
    vm.runInContext(fs.readFileSync(path.join(frozen, name), 'utf8'), context, {filename: name});
  }
  return context.GhidraDisassembly;
}

function fixtures() {
  const alias = Buffer.alloc(128, 0xcc);
  Buffer.from('48b80000200000000000ffe0', 'hex').copy(alias);
  Buffer.from('b807000000c3', 'hex').copy(alias, 32);
  const overlap = Buffer.alloc(128, 0xcc);
  Buffer.from('eb03', 'hex').copy(overlap);
  overlap[4] = 0xb8;
  Buffer.from('b801000000c3', 'hex').copy(overlap, 5);
  Buffer.from('e9dfffffff', 'hex').copy(overlap, 32);
  Buffer.from('48b80400100000000000ffe0', 'hex').copy(overlap, 64);
  return [
    {name: 'same file bytes at two program addresses', bytes: alias, options: {}, metadata: {
      format: 'ELF', architecture: 'x86-64', entryOffset: 0, entryAddress: '0x100000', sections: [
        {offset: 0, size: 64, address: '0x100000', flags: 6},
        {offset: 32, size: 32, address: '0x200000', flags: 6},
      ],
    }},
    {name: 'rejected overlap reused through decode cache', bytes: overlap,
      options: {architecture: 'x86-64', base: '0x100000'}, metadata: {format: 'Raw', symbols: [
        {address: '0x100020', name: 'owned_direct_overlap'},
        {address: '0x100040', name: 'owned_indirect_overlap'},
      ]}},
  ];
}

(async () => {
  const before = beforeEngine();
  const after = require('../capstone-analysis.js');
  const cs = await require('../dist/capstone.cjs')({wasmBinary: fs.readFileSync('dist/capstone.wasm')});
  const records = fixtures().map(specimen => {
    const summarize = engine => {
      const r = engine.analyze(cs, specimen.bytes, specimen.metadata, specimen.options);
      return {entries: r.functions.map(f => f.entry), offsets: r.functions.flatMap(f => f.instructions.map(i => i.offset)), candidates: r.controlTargets.candidates};
    };
    return {name: specimen.name, fixtureHex: specimen.bytes.toString('hex'), before: summarize(before), after: summarize(after)};
  });
  assert.equal(records[0].before.candidates[0].decoded, true);
  assert.equal(records[0].after.candidates[0].status, 'refused');
  assert.equal(records[1].before.offsets.includes(4), true);
  assert.equal(records[1].after.offsets.includes(4), false);
  console.log(JSON.stringify({schema: 'browser-lab-indirect-hardening-replay-v1', status: 'PASS',
    sources: Object.fromEntries(['capstone-analysis.js', 'indirect-targets.js'].map(name => [name, {
      before: hash(path.join(frozen, name)), after: hash(path.join(root, name)),
    }])), records, scope: 'Owned static fixtures. Before/after helper globals isolated; no target program execution.'}, null, 2));
})().catch(error => { console.error(error); process.exitCode = 1; });
