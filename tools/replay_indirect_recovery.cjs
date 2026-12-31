'use strict';
const fs = require('node:fs');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const prior = require('../docs/indirect-recovery-evidence/capstone-analysis-0.11.js');
const current = require('../capstone-analysis.js');
const {rawJump, pointerFixture} = require('../tests/fixtures/indirect-fixtures.cjs');
const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex');

(async () => {
  const cs = await require('../dist/capstone.cjs')({wasmBinary: fs.readFileSync('dist/capstone.wasm')});
  const fixture = pointerFixture();
  const specimens = [
    {name: 'register-held indirect jump', bytes: rawJump(), metadata: {format: 'Raw'}, options: {architecture: 'x86-64', base: '0x100000'}, target: 32},
    {name: 'read-only mapped file-pointer call', ...fixture, options: {}, target: 288},
    {name: 'raw pointer slot remains unqualified', bytes: fixture.bytes, metadata: {format: 'Raw'}, options: {architecture: 'x86-64', start: 256, base: fixture.metadata.entryAddress}, target: 288},
  ];
  const records = specimens.map(specimen => {
    const before = prior.analyze(cs, specimen.bytes, specimen.metadata, specimen.options);
    const after = current.analyze(cs, specimen.bytes, specimen.metadata, specimen.options);
    const decoded = report => report.functions.some(f => f.instructions.some(i => i.offset === specimen.target));
    return {name: specimen.name, fixtureSha256: hash(specimen.bytes), targetOffset: specimen.target,
      before: {decoded: decoded(before), functions: before.functions.length},
      after: {decoded: decoded(after), functions: after.functions.length, candidates: after.controlTargets.candidates}};
  });
  assert.deepEqual(records.map(r => r.before.decoded), [false, false, false]);
  assert.deepEqual(records.map(r => r.after.decoded), [true, true, false]);
  console.log(JSON.stringify({schema: 'browser-lab-indirect-recovery-replay-v1', status: 'PASS',
    parent: '48ed6b405435980a446b6226c9921f2143ad2a3c',
    baseline: {revision: '237b59304d10e5836f27ab079770d717fbaa8fa8', sourceSha256: hash(fs.readFileSync('docs/indirect-recovery-evidence/capstone-analysis-0.11.js'))},
    candidateSources: Object.fromEntries(['capstone-analysis.js', 'bounded-ir.js', 'indirect-targets.js'].map(name => [name, hash(fs.readFileSync(name))])),
    records, scope: 'Same owned bytes and metadata; static analysis only. Candidate continuation is not a proven CFG edge, runtime destination or function boundary.'}, null, 2));
})().catch(error => { console.error(error); process.exitCode = 1; });
