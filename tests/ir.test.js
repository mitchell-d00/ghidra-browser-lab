'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),flow=require('../capstone-analysis.js'),ir=require('../bounded-ir.js'),emu=require('../unicorn-analysis.js');require('../workspace.js');
(async()=>{
 const cs=await require('../dist/capstone.cjs')({wasmBinary:fs.readFileSync('dist/capstone.wasm')}),uc=await require('../dist/unicorn_x86.cjs')();
 function analyze(hex,architecture='x86-64',base='0x100000'){const b=Buffer.isBuffer(hex)?hex:Buffer.from(hex,'hex'),r=flow.analyze(cs,b,{format:'Raw'},{architecture,base});GhidraWorkspace.validateDisassembly(r,b.length);return r;}
 const returns=r=>r.functions[0].lifted.rows.filter(r=>r.operation==='return').map(r=>r.constant);
 let r=analyze('b80700000083c005c3');assert.deepEqual(returns(r),['0xc']);assert.equal(r.functions[0].lifted.rows[1].ast.operator,'+');assert.deepEqual(r.functions[0].lifted.rows[1].uses,['b0_rax_1']);assert.match(ir.pseudocode(r.functions[0]),/HEURISTIC/);
 assert.deepEqual(returns(analyze('b8ffffffff83c001c3')),['0x0']);assert.deepEqual(returns(analyze('48b8ffffffffffffffff4883c001c3')),['0x0']);
 assert.deepEqual(returns(analyze('48b8ffffffffffffffffb807000000c3')),['0x7']); // EAX zero extends RAX.
 assert.deepEqual(returns(analyze('b807000000b009c3')),[null]); // Unsupported AL write kills the known bank.
 assert.deepEqual(returns(analyze('b8070000000fa2c3')),[null]); // CPUID is opaque, not silently preserved.
 assert.deepEqual(returns(analyze('31c0c3')),['0x0']);assert.deepEqual(returns(analyze('29c0c3')),['0x0']);
 const joined=analyze('b807000000eb00c3');assert.deepEqual(returns(joined),['0x7']);assert.equal(joined.functions[0].lifted.dataflow.status,'converged'); // V2 preserves agreement through the known edge.
 const called=analyze('b807000000e801000000c3c3');assert.deepEqual(returns(called),[null]);
 const bytes=Buffer.alloc(64,0xcc);Buffer.from('48b82000100000000000ffd0c3','hex').copy(bytes);Buffer.from('b807000000c3','hex').copy(bytes,32);r=analyze(bytes);assert.equal(r.functions.length,2);assert.equal(r.functions[1].evidence,'block-local indirect call constant');assert.equal(r.functions[0].lifted.indirectCandidates[0].to,'0x100020');assert.equal(r.functions[0].lifted.indirectCandidates[0].admittedAsSeed,true);assert.ok(r.unresolvedReferences.some(x=>x.kind==='call'));
 // Constants from unsupported memory loads, authenticated calls, or out-of-range targets cannot add a seed.
 r=analyze('488b00ffd0c3');assert.equal(r.functions.length,1);assert.equal(r.functions[0].lifted.indirectCandidates.length,0);
 r=analyze('48b80000100000000000b000ffd0c3');assert.equal(r.functions[0].lifted.indirectCandidates.length,0);
 const arm=analyze('e000805200140011c0035fd6','arm64');assert.deepEqual(returns(arm),['0xc']);
 const auth=ir.block('arm64','b0');auth.step({address:'0x0',offset:0,size:4,mnemonic:'mov',operands:'x1, #0x1000'});assert.equal(auth.step({address:'0x4',offset:4,size:4,mnemonic:'blraa',operands:'x0, x1',call:true,jump:false,targetAddress:null}).indirectTarget,null);
 r=analyze('48b8201000000080ffffffd0c3','x86-64','0xffff800000001000');assert.equal(r.functions[0].lifted.indirectCandidates[0].to,'0xffff800000001020');
 // Independent actual Unicorn execution for reproducible arithmetic specimens.
 let seed=0x6a09e667;const rand=()=>{seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed;};let parity=0;
 for(const arch of ['x86','x86-64'])for(let specimen=0;specimen<32;specimen++){
  const start=rand(),b=Buffer.alloc(5);b[0]=0xb8;b.writeUInt32LE(start,1);const chunks=[b];for(let k=0;k<4;k++){const op=[0xc0,0xe8,0xe0,0xc8,0xf0][rand()%5],n=rand()%64;chunks.push(Buffer.from([0x83,op,n]));}chunks.push(Buffer.from([0xc3]));const input=Buffer.concat(chunks),result=analyze(input,arch),vm=emu.create(uc,cs,input,{format:'Raw'},{architecture:arch});try{const actual=vm.run({count:20});assert.equal(returns(result)[0],actual.registers[arch==='x86'?'EAX':'RAX']);parity++;}finally{vm.close();}
 }
 const armEngine=await require('../dist/unicorn_aarch64.cjs')();for(const hex of ['e000805200140011c0035fd6','0000801200040011c0035fd6','0000809200040091c0035fd6']){const input=Buffer.from(hex,'hex'),lifted=analyze(input,'arm64'),guest=emu.create(armEngine,cs,input,{format:'Raw'},{architecture:'arm64'});try{assert.equal(returns(lifted)[0],guest.run({count:20}).registers.X0);parity++;}finally{guest.close();}}
 const bad=structuredClone(arm);bad.functions[0].lifted.rows[0].ast.operands=Array(20).fill({});assert.throws(()=>GhidraWorkspace.validateDisassembly(bad,12),/IR expression/);
 console.log('PASS bounded IR: '+parity+' actual Unicorn arithmetic parity specimens; widths, aliases, opaque/call kills, joins, ARM64, exact high addresses, indirect seed candidates and import bounds');
})().catch(e=>{console.error(e.stack||e);process.exitCode=1;});
