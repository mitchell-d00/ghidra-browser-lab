'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),flow=require('../capstone-analysis.js'),ir=require('../bounded-ir.js'),emu=require('../unicorn-analysis.js');require('../workspace.js');
const encode32=n=>{const b=Buffer.alloc(4);b.writeUInt32LE(n>>>0);return b;};
function movEax(n){return Buffer.concat([Buffer.from([0xb8]),encode32(n)]);}
function diamond(left,right,prefix=Buffer.alloc(0)){return Buffer.concat([prefix,Buffer.from('83f9007407','hex'),movEax(left),Buffer.from('eb05','hex'),movEax(right),Buffer.from([0xc3])]);}
(async()=>{
 const cs=await require('../dist/capstone.cjs')({wasmBinary:fs.readFileSync('dist/capstone.wasm')}),uc=await require('../dist/unicorn_x86.cjs')(),armUC=await require('../dist/unicorn_aarch64.cjs')();
 const analyze=(input,arch='x86-64')=>{const b=typeof input==='string'?Buffer.from(input,'hex'):input,r=flow.analyze(cs,b,{format:'Raw'},{architecture:arch,base:'0x100000'});GhidraWorkspace.validateDisassembly(r,b.length);return r;};
 const returned=r=>r.functions[0].lifted.rows.filter(r=>r.operation==='return').map(r=>r.constant);
 const old=JSON.parse(fs.readFileSync('tests/fixtures/ir-v1-jump-report.json'));GhidraWorkspace.validateDisassembly(old,8);assert.equal(old.functions[0].lifted.schema,'browser-lab-block-ir-v1');assert.equal(old.functions[0].lifted.rows.at(-1).constant,null);
 let r=analyze('b807000000eb00c3');assert.deepEqual(returned(r),['0x7']);assert.equal(r.functions[0].lifted.schema,'browser-lab-cfg-ir-v2');assert.match(ir.pseudocode(r.functions[0]),/merge_agreed_u64/);assert.equal(r.irWorkBudget.used,r.functions[0].lifted.dataflow.instructionVisits);
 r=analyze(diamond(7,7));assert.deepEqual(returned(r),['0x7']);const join=r.functions[0].lifted.dataflow.blocks.at(-1);assert.equal(join.predecessors.length,2);assert.equal(join.inputs[0].constant,'0x7');assert.equal(r.functions[0].lifted.rows.find(r=>r.guard).guard.outcome,null);
 r=analyze(diamond(7,9));assert.deepEqual(returned(r),[null]);assert.equal(r.functions[0].lifted.dataflow.blocks.at(-1).conflicts[0].reason,'different-predecessor-values');
 r=analyze(diamond(7,9,Buffer.from('b900000000','hex')));assert.equal(r.functions[0].lifted.rows.find(r=>r.guard).guard.outcome,true);assert.deepEqual(returned(r),[null],'Known guard must not silently prune other CFG edges');
 r=analyze('b80000000083c00183f80375f8c3');assert.deepEqual(returned(r),[null]);assert.equal(r.functions[0].lifted.dataflow.status,'converged');assert.ok(r.functions[0].lifted.dataflow.transfers<20);
 // The old facts must be discarded on any solver budget stop, rather than keeping a transient optimistic iteration.
 const f=analyze(diamond(7,7)).functions[0],fallback=ir.liftFunction(f,'x86-64',{maxTransfers:1});assert.equal(fallback.dataflow.status,'budget-fallback');assert.equal(fallback.rows.at(-1).constant,null);assert.ok(fallback.dataflow.blocks.every(b=>b.inputs.length===0));ir.validate(fallback,f);
 const budget={remaining:1};const shared=ir.liftFunction(f,'x86-64',{budget});assert.equal(shared.dataflow.status,'budget-fallback');assert.ok(shared.dataflow.instructionVisits<=1);
 const truncated={...f,truncated:true};assert.equal(ir.liftFunction(truncated,'x86-64').dataflow.status,'block-local-fallback');
 r=analyze('b807000000eb00ffe0');assert.equal(r.functions[0].lifted.dataflow.status,'block-local-fallback');assert.match(r.functions[0].lifted.dataflow.reason,/Unresolved indirect branch/);
 r=analyze('b807000000747fc3');assert.equal(r.functions[0].lifted.dataflow.status,'block-local-fallback');assert.match(r.functions[0].lifted.dataflow.reason,/outside the retained/);assert.deepEqual(returned(r),[null]);
 r=analyze('b807000000eb008b00c3');assert.deepEqual(returned(r),[null]);assert.ok(r.functions[0].lifted.rows.some(r=>r.operation==='opaque'));
 r=analyze('b807000000eb00e801000000c3c3');assert.deepEqual(returned(r),[null]);
 const indirect=Buffer.alloc(96,0xcc);Buffer.from('48b84000100000000000eb00ffd0c3','hex').copy(indirect);Buffer.from('b80c000000c3','hex').copy(indirect,64);r=analyze(indirect);assert.equal(r.functions.length,2);assert.equal(r.functions[1].evidence,'CFG-agreed indirect call constant');assert.equal(r.functions[0].lifted.indirectCandidates[0].provenance,'cfg-agreement');assert.equal(r.functions[0].lifted.indirectCandidates[0].to,'0x100040');
 const guarded=analyze(diamond(7,7));const badGuard=structuredClone(guarded);badGuard.functions[0].lifted.rows.find(r=>r.guard).guard.source=badGuard.functions[0].blocks.at(-1).start;assert.throws(()=>GhidraWorkspace.validateDisassembly(badGuard,18),/guard/);const badFallback=structuredClone(fallback);badFallback.rows.at(-1).fromCFG=true;assert.throws(()=>ir.validate(badFallback,f),/provenance/);
 const bad=structuredClone(r);bad.functions[0].lifted.dataflow.blocks[0].inputs=Array(41).fill({});assert.throws(()=>GhidraWorkspace.validateDisassembly(bad,96),/CFG block/);const badBudget=structuredClone(r);badBudget.irWorkBudget.used++;assert.throws(()=>GhidraWorkspace.validateDisassembly(badBudget,96),/shared CFG/);
 // Flags remain tied to the earlier compared values even if MOV later overwrites that register.
 r=analyze('31c983f900b9010000007406b807000000c3b809000000c3');assert.equal(r.functions[0].lifted.rows.find(r=>r.guard).guard.outcome,true);
 r=analyze('31c983f90083c1017406b807000000c3b809000000c3');assert.equal(r.functions[0].lifted.rows.find(r=>r.operation==='branch').guard,null,'ADD changes x86 flags: no stale comparison guard');
 r=analyze('b801000000a9010000007506b807000000c3b809000000c3');assert.equal(r.functions[0].lifted.rows.find(r=>r.guard).guard.kind,'test');
 // ARM64 direct-edge carry and EQ/NE/CBZ guards; unmodeled flag-setting forms stay opaque.
 const armJump=Buffer.concat([encode32(0x528000e0),encode32(0x14000002),encode32(0xd503201f),encode32(0x11001400),encode32(0xd65f03c0)]);r=analyze(armJump,'arm64');assert.deepEqual(returned(r),['0xc']);
 const armDiamond=Buffer.concat([encode32(0x7100003f),encode32(0x54000060),encode32(0x528000e0),encode32(0x14000002),encode32(0x528000e0),encode32(0xd65f03c0)]);r=analyze(armDiamond,'arm64');assert.deepEqual(returned(r),['0x7']);assert.equal(r.functions[0].lifted.rows.find(r=>r.guard).guard.relation,'eq');
 const cbz=Buffer.from(armDiamond);encode32(0x34000081).copy(cbz,0);encode32(0xd503201f).copy(cbz,4);r=analyze(cbz,'arm64');assert.equal(r.functions[0].lifted.rows.find(r=>r.guard).guard.kind,'zero');
 let nativePaths=0;function execute(input,arch,reg,value){const vm=emu.create(arch==='arm64'?armUC:uc,cs,input,{format:'Raw'},{architecture:arch});try{if(reg)vm.setRegister(reg,value);const trace=vm.run({count:80});assert.equal(trace.status,'returned');nativePaths++;return trace;}finally{vm.close();}}
 let seed=0x1234abcd;const rand=()=>{seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed;};
 for(const arch of ['x86','x86-64'])for(let i=0;i<12;i++){
  const a=rand(),b=rand(),same=diamond(a,a),different=diamond(a,b),equalReport=analyze(same,arch),differentReport=analyze(different,arch);assert.deepEqual(returned(equalReport),['0x'+a.toString(16)]);assert.deepEqual(returned(differentReport),[null]);
  for(const value of ['0x0','0x1','0xffffffff']){const reg=arch==='x86'?'ECX':'RCX',ret=arch==='x86'?'EAX':'RAX';assert.equal(execute(same,arch,reg,value).registers[ret],returned(equalReport)[0]);assert.equal(execute(different,arch,reg,value).registers[ret],'0x'+(value==='0x0'?b:a).toString(16));}
 }
 for(const input of [armJump,armDiamond,cbz])for(const value of ['0x0','0x1'])assert.equal(execute(input,'arm64','X1',value).registers.X0,returned(analyze(input,'arm64'))[0]);
 assert.equal(execute(Buffer.from('b80000000083c00183f80375f8c3','hex'),'x86-64').registers.RAX,'0x3');
 assert.equal(execute(indirect,'x86-64').registers.RAX,'0xc');
 const result={status:'PASS',nativePaths,architectures:['x86','x86-64','arm64'],checks:['equal and conflicting joins','entry unknown and loop convergence','known guards do not prune edges','unsupported/call fact kills','bounded fallback drops transient facts','local CMP/TEST and ARM CBZ guards','x86 flag invalidation versus MOV preservation','CFG-origin call candidate seed','old IR v1 reader compatibility','import and global work-budget bounds'],physicalIPad:'NOT_RUN'};fs.mkdirSync('test-results',{recursive:true});fs.writeFileSync('test-results/cfg-native-qualification.json',JSON.stringify(result,null,2)+'\n');console.log(JSON.stringify(result,null,2));
})().catch(e=>{console.error(e.stack||e);process.exitCode=1;});
