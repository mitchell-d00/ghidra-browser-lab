'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),Q=require('../lab-queries.js'),API=require('../lab-api.js');
require('../ghidra-exchange.js');require('../bounded-ir.js');require('../ink.js');require('../workspace.js');
const fixture=JSON.parse(fs.readFileSync(require('node:path').join(__dirname,'fixtures/ir-v1-jump-report.json'))),s={bytes:new Uint8Array(140000),original:new Uint8Array(140000),revision:1,name:'query.bin',annotations:[],patchHistory:[],patchHistoryDropped:0,disassemblyResult:fixture};
const q=Q.create(()=>s),call=(c,p={})=>q.execute(c,Q.validate(c,p));
function rejected(c,p,code){assert.throws(()=>call(c,p),e=>e.code===code);}
(async()=>{
 const summary=call('getSummary');assert.equal(summary.capstone.candidateFunctions,1);assert.equal(summary.python,null);assert.ok(Buffer.byteLength(JSON.stringify(summary))<65536);
 const f=call('listFunctions');assert.equal(typeof f.items[0].evidence,'string');assert.equal(f.items[0].index,0);assert.equal(f.items[0].heuristic,true);assert.equal('lifted' in f.items[0],false);
 const instructions=call('disassembleRange',{limit:1});assert.equal(instructions.items.length,1);assert.ok(instructions.nextCursor);const next=call('disassembleRange',{cursor:instructions.nextCursor,limit:2});assert.notEqual(next.items[0].offset,instructions.items[0].offset);assert.equal(next.epoch,instructions.epoch);
 rejected('disassembleRange',{cursor:instructions.nextCursor,offset:1},'INVALID_CURSOR');rejected('disassembleRange',{cursor:'bogus'},'INVALID_CURSOR');
 const g=call('getCandidateGraph',{limit:1});assert.equal('instructions' in g.items[0],false);assert.equal(g.items[0].instructionCount,2);assert.ok(g.nextCursor);assert.equal(call('getReferences').items.length,1);
 assert.equal(call('getReferences',{address:'0x0000000000100007',direction:'to'}).items.length,1);
 assert.equal(call('getReferences',{address:'0x100007',direction:'from'}).items.length,0);
 s.pythonResult={sha256:'a'.repeat(64),strings:Array.from({length:120},(_,i)=>({offset:i*10,encoding:'ASCII',text:'é🚀'.repeat(512)+i,byteLength:2000})),stringsTruncated:true};
 let a=call('searchStrings',{query:'é🚀',limit:100});assert.ok(a.items.length>0&&a.items.length<100);assert.ok(a.nextCursor);assert.equal(a.sourceTruncated,true);assert.equal(a.items[0].projectionTruncated,true);assert.ok(Buffer.byteLength(JSON.stringify(a))<65536);
 let all=[...a.items],cursor=a.nextCursor;while(cursor){a=call('searchStrings',{query:'é🚀',limit:100,cursor});all.push(...a.items);cursor=a.nextCursor;}assert.equal(all.length,120);assert.equal(new Set(all.map(x=>x.offset)).size,120);
 // A genuinely bounded scan pauses even without hits; the pattern can straddle that pause.
 s.bytes.fill(0);s.bytes.set([0x11,0x22,0x33],65535);let b=call('searchBytes',{pattern:'11 ?? 33'});assert.equal(b.scanned.candidates,65536);assert.deepEqual(b.items,[{offset:65535,length:3}]);assert.ok(b.nextCursor);const b2=call('searchBytes',{pattern:'11 ?? 33',cursor:b.nextCursor});assert.equal(b2.items.length,0);assert.equal(b2.scanned.from,65536);
 s.bytes.fill(0);s.bytes[65536]=0x77;s.revision++;b=call('searchBytes',{pattern:'77'});assert.equal(b.items.length,0);assert.ok(b.nextCursor);assert.equal(call('searchBytes',{pattern:'77',cursor:b.nextCursor}).items[0].offset,65536);
 assert.equal(call('searchBytes',{pattern:'00',offset:139999}).nextCursor,null);assert.equal(call('searchBytes',{pattern:'00 00',offset:139999}).items.length,0);
 // Evidence changes and foreign sessions must reject continuation, not skip into new data.
 const old=call('disassembleRange',{limit:1}).nextCursor;s.disassemblyResult=structuredClone(fixture);rejected('disassembleRange',{cursor:old},'STALE_CURSOR');
 const a1=call('searchStrings',{limit:1});s.annotations.push({location:'file:0x0',text:'candidate',origin:{route:'javascript-api',apiVersion:'1.1.0'}});rejected('searchStrings',{cursor:a1.nextCursor},'STALE_CURSOR');
 const fresh=call('disassembleRange',{limit:1});assert.throws(()=>Q.create(()=>s).execute('disassembleRange',Q.validate('disassembleRange',{cursor:fresh.nextCursor})),e=>e.code==='STALE_CURSOR');
 for(const [c,p]of [['searchStrings',{limit:101}],['disassembleRange',{limit:51}],['getCandidateGraph',{limit:17}],['getReferences',{limit:51}],['listAnnotations',{limit:21}],['patchHistory',{limit:101}],['searchBytes',{pattern:'GG'}],['searchBytes',{pattern:'00 '.repeat(65)}],['searchBytes',{pattern:'00',offset:140000}],['searchStrings',{caseSensitive:'yes'}],['getReferences',{address:2**60}],['getSummary',{extra:true}]])rejected(c,p,'INVALID_ARGUMENT');
 const staleStrings=call('searchStrings',{limit:1}).nextCursor;s.pythonResult=null;rejected('searchStrings',{cursor:staleStrings},'STALE_CURSOR');rejected('searchStrings',{},'NO_REPORT');
 // API wrapper clones bounded query replies, while legacy full-report APIs remain available.
 const api=API.create({ready:async()=>{},revision:()=>s.revision,execute:(c,p)=>q.execute(c,p)});assert.ok(api.commands().commands.includes('getSummary'));const r=await api.listFunctions();r.result.items[0].name='tampered';assert.notEqual(fixture.functions[0].name,'tampered');assert.equal((await api.searchBytes({pattern:'bad'})).error.code,'INVALID_ARGUMENT');
 const origin={route:'javascript-api',apiVersion:'1.1.0'},snap={schema:1,name:'one.bin',bytes:Uint8Array.of(1).buffer,original:Uint8Array.of(2).buffer,annotations:[{location:'file:0x0',text:'review',origin}],patchHistory:[{offset:0,before:2,after:1,revision:1,at:'2026-12-31T12:00:00.000Z',origin}],patchHistoryDropped:0};
 GhidraWorkspace.validate(snap);for(const bad of [{route:'llm-agent'}, {route:'javascript-api',apiVersion:'1.1.0',verified:true},{route:'workbench-ui',apiVersion:'1.1.0'}])assert.throws(()=>GhidraWorkspace.validate({...snap,annotations:[{location:'file:0x0',text:'x',origin:bad}]}),/origin/);
 assert.throws(()=>GhidraWorkspace.validate({...snap,patchHistory:[{...snap.patchHistory[0],offset:1}]}),/patch history/);assert.throws(()=>GhidraWorkspace.validate({...snap,patchHistory:Array(501).fill(snap.patchHistory[0])}),/history bounds/);
 const archive=require('../investigation.js'),packed=await archive.pack(snap),restored=await archive.unpack(await packed.arrayBuffer());assert.deepEqual(restored.patchHistory,snap.patchHistory);assert.deepEqual(restored.annotations,snap.annotations);
 assert.equal(restored.investigationManifest.savedObjects.patchRecords,1);
 console.log('PASS bounded API query pages, UTF-8 byte budget, scan continuation, exact addresses, stale/session/query cursors, cloned replies and origin/history validation + ZIP persistence');
})().catch(e=>{console.error(e);process.exitCode=1;});
