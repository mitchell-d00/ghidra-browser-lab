'use strict';

// Owned, inert instruction fixtures. This audits the static analyzer only.
// No supplied program is executed and no existing analysis limits are raised.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const baseline = path.resolve(__dirname, '../docs/indirect-recovery-evidence');
const flow = require(path.join(baseline, 'capstone-analysis-0.11.js'));

const root = path.resolve(__dirname, '..');
const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex');

function specimen(prefix) {
  const bytes = Buffer.alloc(64, 0xcc);
  Buffer.from(prefix, 'hex').copy(bytes);
  Buffer.from('b807000000c3', 'hex').copy(bytes, 32);
  return bytes;
}

function summarize(name, bytes, report, knownTargetOffset) {
  const instructions = new Set(report.functions.flatMap(f => f.instructions.map(i => i.offset)));
  return {
    name,
    fixtureHex: bytes.length <= 64 ? bytes.toString('hex') : undefined,
    fixtureSha256: hash(bytes),
    bytes: bytes.length,
    knownTargetOffset,
    knownTargetDecoded: instructions.has(knownTargetOffset),
    functions: report.functions.map(f => ({entry: f.entry, evidence: f.evidence})),
    indirectCandidates: report.functions.flatMap(f => f.lifted.indirectCandidates),
    unresolvedReferences: report.unresolvedReferences,
    dataflow: report.functions.map(f => ({status: f.lifted.dataflow.status, reason: f.lifted.dataflow.reason})),
    truncated: report.truncated,
    warnings: report.warnings,
    regions: report.regions,
  };
}

(async () => {
  const cs = await require('../dist/capstone.cjs')({
    wasmBinary: fs.readFileSync(path.join(root, 'dist/capstone.wasm')),
  });
  const analyze = bytes => flow.analyze(cs, bytes, {format: 'Raw bytes'}, {
    architecture: 'x86-64', base: '0x100000',
  });
  const results = [];

  const direct = specimen('e81b000000c3');
  results.push(summarize('direct call control', direct, analyze(direct), 32));
  assert.equal(results.at(-1).knownTargetDecoded, true);

  const registerCall = specimen('48b82000100000000000ffd0c3');
  results.push(summarize('register-held constant call control', registerCall, analyze(registerCall), 32));
  assert.equal(results.at(-1).knownTargetDecoded, true);

  const registerJump = specimen('48b82000100000000000ffe0');
  results.push(summarize('register-held constant jump', registerJump, analyze(registerJump), 32));
  assert.equal(results.at(-1).knownTargetDecoded, false);
  assert.equal(results.at(-1).indirectCandidates[0].targetOffset, 32);

  const pointerCall = specimen('ff151a000000c3');
  pointerCall.writeBigUInt64LE(0x100030n, 32);
  Buffer.from('b807000000c3', 'hex').copy(pointerCall, 48);
  results.push(summarize('RIP-relative call through an in-file pointer', pointerCall, analyze(pointerCall), 48));
  assert.equal(results.at(-1).knownTargetDecoded, false);

  const distant = Buffer.alloc(300016, 0xcc);
  distant[0] = 0xe9;
  distant.writeInt32LE(300000 - 5, 1);
  Buffer.from('b807000000c3', 'hex').copy(distant, 300000);
  const distantResult = summarize('direct branch beyond the retained range', distant, analyze(distant), 300000);
  const manual = flow.analyze(cs, distant, {format: 'Raw bytes'}, {
    architecture: 'x86-64', start: 300000, base: '0x1493e0',
  });
  distantResult.explicitManualRangeDecodesTarget = manual.functions[0].instructions[0].offset === 300000;
  results.push(distantResult);
  assert.equal(distantResult.knownTargetDecoded, false);
  assert.equal(distantResult.explicitManualRangeDecodesTarget, true);

  let arm32Refusal;
  try {
    flow.analyze(cs, new Uint8Array([0x1e, 0xff, 0x2f, 0xe1]), {format: 'Raw bytes'}, {architecture: 'arm'});
  } catch (error) { arm32Refusal = error.message; }
  assert.match(arm32Refusal, /Supported architectures/);

  const compiledSupport = {};
  for (const name of ['X86', 'ARM64', 'ARM', 'MIPS', 'PPC', 'RISCV']) {
    const id = cs['ARCH_' + name];
    compiledSupport[name] = typeof id === 'number' && typeof cs._cs_support === 'function'
      ? Boolean(cs._cs_support(id)) : 'not queried by this wrapper';
  }
  console.log(JSON.stringify({
    schema: 'browser-lab-analysis-depth-audit-v1',
    status: 'OBSERVATIONS_RETAINED',
    sourceScope: 'Frozen 0.11 historical baseline; current comparisons use tools/replay_indirect_recovery.cjs',
    implementationMerge: '237b59304d10e5836f27ab079770d717fbaa8fa8',
    sources: Object.fromEntries(['capstone-analysis.js', 'bounded-ir.js'].map(name => [
      name, hash(fs.readFileSync(path.join(baseline, name === 'capstone-analysis.js' ? 'capstone-analysis-0.11.js' : name))),
    ])),
    scope: 'Five owned static x86-64 specimens plus an ARM32 refusal; two positive controls and three retained coverage gaps. No performance, professional-use or physical-tablet benchmark.',
    results,
    arm32Refusal,
    compiledSupport,
    compiledSupportMeaning: 'Native library support flags alone do not qualify workbench mapping, CFG, IR, emulation, UI or workspace support.',
    physicalIPad: 'User reported working, exact tested build unspecified; this audit does not run on a physical iPad.',
  }, null, 2));
})().catch(error => { console.error(error); process.exitCode = 1; });
