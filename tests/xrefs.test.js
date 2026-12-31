'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs');const flow=require('../capstone-analysis.js');
(async()=>{
 const cs=await require('../dist/capstone.cjs')({wasmBinary:fs.readFileSync('dist/capstone.wasm')});
 const bytes=Buffer.alloc(96);Buffer.from('488d0519000000e804000000c390909090c3','hex').copy(bytes);Buffer.from('VISIBLE\0').copy(bytes,32);
 const meta={format:'ELF',architecture:'x86-64',entryOffset:0,entryAddress:'0x401000',sections:[{offset:0,size:32,address:'0x401000',flags:6},{offset:32,size:64,address:'0x402000',flags:3}],symbols:[{address:'0x401010',type:2,name:'callee'}],strings:[{offset:32,text:'VISIBLE',encoding:'ascii'}]};
 // RIP displacement 0x19 targets virtual 0x401020, not the independently mapped data VA.
 let r=flow.analyze(cs,bytes,meta,{});let d=r.crossReferences.find(x=>x.kind==='data-address');assert.equal(d.to,'0x401020');assert.equal(d.mapped,false);
 Buffer.from('488d05f90f0000','hex').copy(bytes);r=flow.analyze(cs,bytes,meta,{});d=r.crossReferences.find(x=>x.kind==='data-address');assert.equal(d.to,'0x402000');assert.equal(d.targetOffset,32);assert.equal(d.stringCandidate,'VISIBLE');assert.equal(r.crossReferences.find(x=>x.kind==='call').targetFunction,'0x401010');assert.equal(r.functionIndex.find(f=>f.entry==='0x401010').incomingCalls,1);
 // Known function entries stop linear merging, without fabricating return/flow edges.
 const adjacent=flow.analyze(cs,Buffer.from('9090c3','hex'),{format:'ELF',architecture:'x86-64',entryOffset:0,sections:[{offset:0,size:3,address:'0x4000',flags:6}],symbols:[{address:'0x4001',type:2,name:'second'}]},{});
 assert.equal(adjacent.functions.length,2);assert.equal(adjacent.functions[0].instructions.length,1);assert.match(adjacent.functions[0].warnings.join(),/another seeded/);
 const indirect=flow.analyze(cs,Buffer.from('ff20488b04c8c3','hex'),{format:'Raw'},{architecture:'x86-64'});assert.ok(indirect.unresolvedReferences.some(x=>x.kind==='branch'));assert.equal(indirect.crossReferences.length,0);
 const arm=Buffer.alloc(40);Buffer.from('0000009000800091c0035fd6','hex').copy(arm);Buffer.from('ARMNOTE\0').copy(arm,32);
 const a=flow.analyze(cs,arm,{format:'Raw',strings:[{offset:32,text:'ARMNOTE'}]},{architecture:'arm64',base:'0x100000'});assert.ok(a.crossReferences.some(x=>x.to==='0x100020'&&x.stringCandidate==='ARMNOTE'&&/ADRP/.test(x.evidence)));
 const high=flow.analyze(cs,Buffer.from('488d0501000000c300','hex'),{format:'Raw'},{architecture:'x86-64',base:'0xffff800000001000'});assert.equal(high.crossReferences[0].to,'0xffff800000001008');assert.equal(high.crossReferences[0].targetOffset,8);
 // Multiple mappings to distinct file offsets remain explicitly ambiguous.
 meta.segments=[{name:'PT_1',offset:40,size:10,address:'0x402000'}];r=flow.analyze(cs,bytes,meta,{});d=r.crossReferences.find(x=>x.kind==='data-address');assert.equal(d.ambiguousMapping,true);assert.equal(d.targetOffset,null);
 console.log('PASS bounded incoming calls, known-entry boundaries, RIP/ARM64 data candidates, string links, high addresses, ambiguous maps and unresolved indirect refs');
})().catch(e=>{console.error(e);process.exitCode=1;});
