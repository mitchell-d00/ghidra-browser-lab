'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const flow = require('../capstone-analysis.js');
const targets = require('../indirect-targets.js');
require('../workspace.js');

const {rawJump, pointerFixture} = require('./fixtures/indirect-fixtures.cjs');

(async () => {
  const cs = await require('../dist/capstone.cjs')({wasmBinary: fs.readFileSync('dist/capstone.wasm')});
  let controls = 0;
  const analyze = (bytes, metadata = {format: 'Raw bytes'}, options = {architecture: 'x86-64', base: '0x100000'}) => {
    const report = flow.analyze(cs, bytes, metadata, options);
    GhidraWorkspace.validateDisassembly(report, bytes.length, bytes);
    controls++; return report;
  };
  let bytes = rawJump(), report = analyze(bytes);
  assert.equal(report.functions.length, 2);
  assert.match(report.functions[1].evidence, /jump continuation/);
  assert.equal(report.controlTargets.candidates[0].decoded, true);
  assert.equal(report.functions[0].blocks[0].edges[0].resolved, false);
  assert.equal(report.functions[0].instructions.at(-1).targetAddress, null);
  assert.equal(report.functions[0].lifted.dataflow.status, 'block-local-fallback');
  assert.equal(report.crossReferences.find(r => r.kind === 'branch-candidate').targetOffset, 32);

  // A continuation starts with no incoming register facts from its source.
  bytes = rawJump(); bytes[32] = 0xc3; report = analyze(bytes);
  assert.equal(report.functions[1].lifted.rows[0].constant, null);
  assert.deepEqual(report.functions[1].lifted.dataflow.blocks[0].inputs, []);

  // No guessing through stale facts, conflicts or instruction-interior targets.
  report = analyze(rawJump(0x100002n));
  assert.match(report.controlTargets.candidates[0].reason, /inside an already decoded/);
  assert.equal(report.functions.length, 1);
  report = analyze(rawJump(0x200000n));
  assert.match(report.controlTargets.candidates[0].reason, /outside retained/);
  report = analyze(rawJump(0x100020n, '0fa2ffe0'));
  assert.equal(report.controlTargets.candidates.length, 0);
  bytes = Buffer.alloc(96, 0xcc);
  Buffer.from('85ff740c48b83000100000000000eb0a48b84000100000000000ffe0', 'hex').copy(bytes);
  bytes[48] = bytes[64] = 0xc3; report = analyze(bytes);
  assert.equal(report.controlTargets.candidates.length, 0);

  // Self-cycles and multi-candidate cycles terminate within existing budgets.
  report = analyze(rawJump(0x100000n));
  assert.equal(report.functions.length, 1);
  assert.equal(report.controlTargets.candidates[0].status, 'existing-seed');
  bytes = rawJump(); Buffer.from('48b80000100000000000ffe0', 'hex').copy(bytes, 32);
  report = analyze(bytes); assert.equal(report.functions.length, 2);

  // x86 and ARM64 remain explicitly architecture-specific.
  bytes = Buffer.alloc(64, 0xcc); Buffer.from('b820001000ffe0', 'hex').copy(bytes); bytes[32] = 0xc3;
  report = analyze(bytes, {format: 'Raw'}, {architecture: 'x86', base: '0x100000'});
  assert.equal(report.functions.length, 2);
  bytes = Buffer.alloc(64); Buffer.from('000480d200001fd6', 'hex').copy(bytes); Buffer.from('c0035fd6', 'hex').copy(bytes, 32);
  report = analyze(bytes, {format: 'Raw'}, {architecture: 'arm64', base: '0x0'});
  assert.equal(report.functions.length, 2);
  bytes[0] = 0x20; report = analyze(bytes, {format: 'Raw'}, {architecture: 'arm64', base: '0x0'});
  assert.match(report.controlTargets.candidates[0].reason, /four-byte aligned/);

  for (const format of ['ELF', 'PE', 'Mach-O']) for (const architecture of ['x86', 'x86-64']) {
    const fixture = pointerFixture(architecture, format);
    report = analyze(fixture.bytes, fixture.metadata, {});
    const candidate = report.controlTargets.candidates[0];
    assert.equal(candidate.kind, 'pointer-call'); assert.equal(candidate.status, 'admitted');
    assert.equal(candidate.targetOffset, 288); assert.equal(candidate.pointerOffset, 512);
    assert.equal(candidate.to, '0x' + (fixture.base + 32n).toString(16));
    assert.equal(candidate.pointerWidth, architecture === 'x86' ? 4 : 8);
    assert.equal(report.functions.length, 2);
    const writable = pointerFixture(architecture, format, true);
    report = analyze(writable.bytes, writable.metadata, {});
    assert.match(report.controlTargets.candidates[0].reason, /read-only/);
    assert.equal(report.controlTargets.pointerReads, 0);
  }

  let fixture = pointerFixture();
  fixture.metadata.segments.push({...fixture.metadata.segments[1], offset: 520});
  report = analyze(fixture.bytes, fixture.metadata, {});
  assert.match(report.controlTargets.candidates[0].reason, /ambiguous/);
  fixture = pointerFixture(); fixture.metadata.segments[1].size = 4;
  report = analyze(fixture.bytes, fixture.metadata, {});
  assert.match(report.controlTargets.candidates[0].reason, /fully file-backed/);
  fixture = pointerFixture(); fixture.metadata.endian = 'big';
  report = analyze(fixture.bytes, fixture.metadata, {});
  assert.match(report.controlTargets.candidates[0].reason, /little-endian/);
  fixture = pointerFixture(); fixture.metadata.bits = 32;
  report = analyze(fixture.bytes, fixture.metadata, {});
  assert.match(report.controlTargets.candidates[0].reason, /width disagrees/);
  fixture = pointerFixture(); fixture.bytes.writeBigUInt64LE(fixture.base + 2n, 512);
  report = analyze(fixture.bytes, fixture.metadata, {});
  assert.match(report.controlTargets.candidates[0].reason, /inside an already decoded/);
  fixture = pointerFixture(); fixture.bytes.writeBigUInt64LE(0xffff800000000000n, 512);
  report = analyze(fixture.bytes, fixture.metadata, {});
  assert.match(report.controlTargets.candidates[0].reason, /outside retained/);
  report = analyze(fixture.bytes, {format: 'Raw'}, {architecture: 'x86-64', start: 256, base: fixture.metadata.entryAddress});
  assert.match(report.controlTargets.candidates[0].reason, /file-backed/);

  // Current executable mappings can also be ambiguous independently of slots.
  bytes = rawJump();
  const aliases = {format: 'ELF', architecture: 'x86-64', entryOffset: 0, entryAddress: '0x100000', sections: [
    {offset: 0, size: 64, address: '0x100000', flags: 6},
    {offset: 64, size: 32, address: '0x100020', flags: 6},
  ]};
  report = analyze(bytes, aliases, {});
  assert.match(report.controlTargets.candidates[0].reason, /ambiguous executable/);

  // The existing 64-seed bound still wins over a discovered continuation.
  bytes = Buffer.alloc(512, 0xc3); rawJump(0x100080n).copy(bytes, 0, 0, 12);
  const symbols = Array.from({length: 63}, (_, n) => ({address: '0x' + (0x100100 + n * 2).toString(16), name: 'owned_' + n}));
  report = analyze(bytes, {format: 'Raw', symbols});
  assert.equal(report.functions.length, 64); assert.equal(report.truncated, true);
  assert.match(report.controlTargets.candidates[0].reason, /seed budget/);

  // Bounded record retention: many calls cannot grow an unbounded result.
  bytes = Buffer.alloc(8192, 0xcc);
  for (let at = 0; at < 300; at++) {
    Buffer.from('48b80010100000000000ffd0', 'hex').copy(bytes, at * 12);
  }
  bytes[3600] = bytes[4096] = 0xc3; report = analyze(bytes);
  assert.equal(report.controlTargets.candidates.length, targets.LIMITS.candidates);
  assert.equal(report.controlTargets.dropped, 44);

  // Many pointer calls share one slot but still consume one bounded read each.
  bytes = Buffer.alloc(8192, 0xcc);
  for (let index = 0; index < 129; index++) {
    const at = 256 + index * 6;
    bytes.set([0xff, 0x15], at);
    bytes.writeInt32LE(0x403000 - (0x401000 + index * 6 + 6), at + 2);
  }
  bytes[256 + 129 * 6] = bytes[2048] = 0xc3;
  bytes.writeBigUInt64LE(0x401700n, 4096);
  report = analyze(bytes, {format: 'ELF', architecture: 'x86-64', entryOffset: 256, entryAddress: '0x401000', segments: [
    {name: 'PT_1', offset: 256, size: 2048, address: '0x401000', flags: 5},
    {name: 'PT_1', offset: 4096, size: 8, address: '0x403000', flags: 4},
  ]}, {});
  assert.equal(report.controlTargets.pointerReads, 128);
  assert.equal(report.controlTargets.pointerBytes, 1024);
  assert.match(report.controlTargets.candidates.at(-1).reason, /read budget/);

  for (const operands of ['qword ptr [rax]', 'qword ptr fs:[rip + 8]', 'qword ptr [rax*8 + 0x402000]', 'dword ptr [rip]']) {
    assert.equal(targets.pointerOperand({call: true, targetAddress: null, mnemonic: 'call', operands, address: '0x401000', size: 6}, 'x86-64'), null);
  }

  // Malformed imported evidence is refused, not silently promoted to code facts.
  fixture = pointerFixture(); report = analyze(fixture.bytes, fixture.metadata, {});
  for (const mutate of [
    r => r.controlTargets.pointerReads++,
    r => r.controlTargets.candidates[0].to = '0x1',
    r => r.controlTargets.candidates[0].pointerBytes = '00',
    r => r.controlTargets.candidates[0].fromOffset++,
    r => r.controlTargets.candidates[0].status = 'verified',
    r => r.controlTargets.candidates.push(null),
  ]) {
    const changed = structuredClone(report); mutate(changed);
    assert.throws(() => GhidraWorkspace.validateDisassembly(changed, fixture.bytes.length, fixture.bytes));
  }
  const changedBytes = fixture.bytes.slice(); changedBytes[512] ^= 1;
  assert.throws(() => GhidraWorkspace.validateDisassembly(report, changedBytes.length, changedBytes), /differ from workspace/);
  console.log(JSON.stringify({status: 'PASS', engine: 'actual pinned Capstone WASM', analyses: controls,
    controls: ['unknown entry facts', 'unresolved source CFG retained', 'stale/conflicting facts', 'cycles', 'x86/x64/ARM64',
      'read-only PE/ELF/Mach-O slots', 'writable/ambiguous/partial/out-of-window refusals', 'interior/alignment checks',
      'function and record budgets', 'import evidence and input-byte checks'], physicalIPad: 'NOT_RUN'}, null, 2));
})().catch(error => { console.error(error); process.exitCode = 1; });
