'use strict';
function rawJump(destination = 0x100020n, suffix = 'ffe0') {
  const bytes = Buffer.alloc(96, 0xcc);
  bytes.set([0x48, 0xb8]); bytes.writeBigUInt64LE(destination, 2);
  Buffer.from(suffix, 'hex').copy(bytes, 10);
  Buffer.from('b807000000c3', 'hex').copy(bytes, 32);
  return bytes;
}

function pointerFixture(architecture = 'x86-64', format = 'ELF', writable = false) {
  const bytes = Buffer.alloc(1024, 0xcc), base = architecture === 'x86' ? 0x401000n : 0x140001000n;
  if (architecture === 'x86') Buffer.from('ff1500204000c3', 'hex').copy(bytes, 256);
  else Buffer.from('ff15fa0f0000c3', 'hex').copy(bytes, 256);
  Buffer.from('b807000000c3', 'hex').copy(bytes, 288);
  if (architecture === 'x86') bytes.writeUInt32LE(Number(base + 32n), 512);
  else bytes.writeBigUInt64LE(base + 32n, 512);
  const code = {offset: 256, size: 128, address: '0x' + base.toString(16)};
  const data = {offset: 512, size: 64, address: '0x' + (base + 0x1000n).toString(16)};
  const metadata = {format, architecture, entryOffset: 256, entryAddress: code.address, symbols: []};
  if (format === 'ELF') metadata.segments = [{...code, name: 'PT_1', flags: 5}, {...data, name: 'PT_1', flags: writable ? 6 : 4}];
  if (format === 'PE') metadata.sections = [{...code, flags: '0x60000020'}, {...data, flags: writable ? '0xc0000040' : '0x40000040'}];
  if (format === 'Mach-O') {
    metadata.sections = [{...code, flags: '0x80000400'}];
    metadata.segments = [{...code, protection: 5}, {...data, protection: writable ? 3 : 1}];
  }
  return {bytes, metadata, base};
}

function elfBinary(writable = false) {
  const bytes = Buffer.alloc(1024);
  bytes.set([127, 69, 76, 70, 2, 1, 1]);
  bytes.writeUInt16LE(2, 16); bytes.writeUInt16LE(62, 18); bytes.writeUInt32LE(1, 20);
  bytes.writeBigUInt64LE(0x401000n, 24); bytes.writeBigUInt64LE(64n, 32);
  bytes.writeUInt16LE(64, 52); bytes.writeUInt16LE(56, 54); bytes.writeUInt16LE(2, 56); bytes.writeUInt16LE(64, 58);
  for (const [index, offset, address, size, flags] of [[0, 256, 0x401000, 128, 5], [1, 512, 0x402000, 64, writable ? 6 : 4]]) {
    const at = 64 + index * 56;
    bytes.writeUInt32LE(1, at); bytes.writeUInt32LE(flags, at + 4);
    bytes.writeBigUInt64LE(BigInt(offset), at + 8); bytes.writeBigUInt64LE(BigInt(address), at + 16);
    bytes.writeBigUInt64LE(BigInt(size), at + 32); bytes.writeBigUInt64LE(BigInt(size), at + 40); bytes.writeBigUInt64LE(4096n, at + 48);
  }
  Buffer.from('ff15fa0f0000c3', 'hex').copy(bytes, 256);
  Buffer.from('b807000000c3', 'hex').copy(bytes, 288);
  bytes.writeBigUInt64LE(0x401020n, 512);
  return bytes;
}
module.exports = {rawJump, pointerFixture, elfBinary};
