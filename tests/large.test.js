'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),core=require('../analyzer.js'),API=require('../lab-api.js'),Q=require('../lab-queries.js');
require('../ghidra-exchange.js');require('../workspace.js');
(async()=>{
 const cache=core.createInspectionCache(),bytes=Uint8Array.of(65,66,67,68,0),original=bytes.slice();let r=cache.get(bytes,original,1);assert.equal(r.modified,0);assert.equal(r.strings[0].text,'ABCD');assert.equal(cache.stats().scans,1);for(let i=0;i<100;i++)assert.equal(cache.get(bytes,original,1),r);assert.equal(cache.stats().scans,1);
 bytes[0]=69;r=cache.get(bytes,original,2);assert.equal(r.modified,1);assert.equal(r.strings[0].text,'EBCD');assert.equal(cache.stats().scans,2);cache.get(bytes,bytes.slice(),2);assert.equal(cache.stats().scans,3);
 const max=32*1024*1024,upper=new Uint8Array(max),snap={schema:1,name:'limit.bin',bytes:upper.buffer,original:upper.buffer,annotations:[]};GhidraWorkspace.validate(snap);assert.equal(API.validate('readBytes',{offset:max-1,length:1}).offset,max-1);assert.equal(Q.validate('searchBytes',{pattern:'00',offset:max-1,end:max}).end,max);
 assert.throws(()=>API.bytes(new Uint8Array(max+1)),/oversized/);assert.throws(()=>GhidraWorkspace.validate({...snap,bytes:new ArrayBuffer(max+1),original:new ArrayBuffer(max+1)}),/oversized/);assert.throws(()=>API.validate('patch',{offset:max,value:0}),/integer/);assert.throws(()=>Q.validate('searchBytes',{pattern:'00',end:max+1}),/integer/);
 assert.match(fs.readFileSync('python-worker.js','utf8'),/bytes.byteLength > 32\*1024\*1024/);assert.match(fs.readFileSync('launch.py','utf8'),/MAX_BYTES = 8 \* 1024 \* 1024/);
 const length=9*1024*1024+64,large=new Uint8Array(length);large[length-1]=7;const before=large.slice();before[length-1]=0;const archive=require('../investigation.js'),blob=await archive.pack({...snap,bytes:large.buffer,original:before.buffer}),unpacked=await archive.unpack(await blob.arrayBuffer());assert.equal(unpacked.bytes.byteLength,length);assert.equal(new Uint8Array(unpacked.bytes).at(-1),7);assert.equal(new Uint8Array(unpacked.original).at(-1),0);assert.ok(blob.size>18*1024*1024);
 console.log('PASS 32 MiB local/API/workspace bounds, unchanged native bridge bound, revision-keyed scan reuse/invalidation and >8 MiB investigation round trip');
})().catch(e=>{console.error(e);process.exitCode=1;});
