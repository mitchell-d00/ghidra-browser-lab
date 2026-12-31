'use strict';
require('../ghidra-exchange.js');
const assert=require('node:assert/strict'),archive=require('../investigation.js');
(async()=>{
 const snapshot={schema:1,name:'owned.bin',projectName:'ARM64 investigation',bytes:new Uint8Array([1,2,3]).buffer,original:new Uint8Array([1,9,3]).buffer,annotations:[{location:'file:0x1',text:'branch'}],ink:[{view:'hex',points:[[0,0,1],[1,1,1]]}]};
 const blob=await archive.pack(snapshot),bytes=await blob.arrayBuffer(),restored=await archive.unpack(bytes);
 assert.deepEqual(new Uint8Array(restored.bytes),new Uint8Array(snapshot.bytes));assert.deepEqual(new Uint8Array(restored.original),new Uint8Array(snapshot.original));assert.deepEqual(restored.annotations,snapshot.annotations);assert.deepEqual(restored.ink,snapshot.ink);assert.equal(restored.projectName,snapshot.projectName);
 const damaged=bytes.slice(0);new Uint8Array(damaged)[41]^=1;await assert.rejects(archive.unpack(damaged),/checksum|path|ZIP/);
 const compressed=bytes.slice(0);new DataView(compressed).setUint16(8,8,true);await assert.rejects(archive.unpack(compressed),/stored/);
 const traversed=bytes.slice(0);new Uint8Array(traversed).set(new TextEncoder().encode('../evil.bin'),30);await assert.rejects(archive.unpack(traversed),/path/);
 await assert.rejects(archive.unpack(bytes.slice(0,-1)),/ZIP/);
 assert.equal(restored.investigationManifest.architecture,null);assert.deepEqual(restored.investigationManifest.analysisPasses,[]);
 await assert.rejects(archive.pack({...snapshot,disassemblyResult:{sha256:'wrong',engine:'Capstone WASM'}}),/Stale analysis/);
 const legacyBytes=require('node:fs').readFileSync(require('node:path').join(__dirname,'fixtures/investigation-v1.zip'));const legacy=await archive.unpack(legacyBytes.buffer.slice(legacyBytes.byteOffset,legacyBytes.byteOffset+legacyBytes.byteLength));assert.equal(legacy.investigationManifest.schema,'browser-lab-investigation-v1');assert.equal(legacy.name,'reference-map.bin');assert.equal(restored.investigationManifest.schema,'browser-lab-investigation-v2');assert.equal(restored.investigationManifest.files['REVIEW.md'].sha256.length,64);
 assert.equal(archive.crc(new TextEncoder().encode('123456789')),0xcbf43926);
 console.log('PASS: investigation binary/notes/ink round trip, checksums, ZIP structure and path controls');
})().catch(e=>{console.error(e);process.exitCode=1;});
