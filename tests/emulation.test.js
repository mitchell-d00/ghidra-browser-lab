'use strict';
const assert=require('node:assert/strict');
require('../capstone-analysis.js');const emu=require('../unicorn-analysis.js');require('../workspace.js');
(async()=>{
 const cs=await require('../dist/capstone.cjs')({locateFile:n=>require('node:path').resolve(__dirname,'../dist',n)});
 const engines={};for(const arch of ['x86','arm64'])engines[arch]=await require('../dist/unicorn_'+(arch==='x86'?'x86':'aarch64')+'.cjs')();
 const create=(hex,arch='x86-64',opts={})=>emu.create(engines[arch==='arm64'?'arm64':'x86'],cs,Buffer.from(hex,'hex'),{format:'Raw binary'},{architecture:arch,...opts});
 let e=create('b80700000083c005c3');
 GhidraWorkspace.validateEmulation(e.snapshot(),9);assert.throws(()=>GhidraWorkspace.validateEmulation({...e.snapshot(),trace:Array(513).fill({})},9));assert.equal(e.snapshot().total,0);assert.equal(e.run().registers.RAX,'0x7');
 let r=e.run({count:5,breaks:['0x100005']});assert.equal(r.status,'breakpoint');assert.equal(r.total,1);
 r=e.run({count:5,breaks:['0x100005']});assert.equal(r.status,'returned');assert.equal(r.registers.RAX,'0xc');assert.equal(r.total,3);e.close();
 e=create('e000805200140011c0035fd6','arm64');assert.equal(e.run({count:10}).registers.X0,'0xc');e.close();
 e=create('b80700000083c005c3','x86');assert.equal(e.run({count:10}).registers.EAX,'0xc');e.close();
 e=create('b80700000083c005c3','x86-64',{base:'0x10000000000'});assert.equal(e.run({count:10}).registers.RAX,'0xc');e.close();
 // Native semantics for call/return, stack stores and conditional branches.
 e=create('e80600000083c003c39090b807000000c3');r=e.run({count:10});assert.equal(r.registers.RAX,'0xa');assert.equal(r.status,'returned');e.close();
 e=create('31c083f8007405b809000000c3');r=e.run({count:10});assert.equal(r.registers.RAX,'0x0');assert.equal(r.status,'returned');e.close();
 e=create('0f05');r=e.run({count:10});assert.equal(r.status,'blocked');assert.equal(r.total,0);e.close();
 e=create('488b00');r=e.run();assert.ok(['fault','engine-fault'].includes(r.status));assert.equal(r.total,0);if(r.status==='fault')assert.match(r.reason,/READ_UNMAPPED/);else{assert.equal(r.engineDiscardRequired,true);assert.equal(emu.engineFaulted(engines.x86),true);}e.close();if(emu.engineFaulted(engines.x86))engines.x86=await require('../dist/unicorn_x86.cjs')();
 e=create('c60001');e.setRegister('RAX','0x100000');r=e.run();assert.ok(['fault','engine-fault'].includes(r.status));if(r.status==='fault')assert.match(r.reason,/WRITE_PROT/);else assert.equal(r.engineDiscardRequired,true);e.close();if(emu.engineFaulted(engines.x86))engines.x86=await require('../dist/unicorn_x86.cjs')();
 e=create('ebfe');r=e.run({count:500});assert.equal(r.total,500);for(let i=0;i<20;i++)r=e.run({count:500});assert.equal(r.status,'limit');assert.equal(r.total,10000);assert.equal(r.trace.length,512);assert.throws(()=>e.run({count:501}));e.close();
 e=create('90c3');assert.match(e.writeMemory('0x71000000',Uint8Array.of(7,8)).hex,/07 08/);assert.throws(()=>e.writeMemory('0x100000',Uint8Array.of(9)));assert.throws(()=>e.setRegister('NOPE','1'));assert.throws(()=>e.setRegister('RAX','-1'));assert.throws(()=>e.memory('0x71000000',257));e.close();
 assert.throws(()=>create('90','arm64'));assert.throws(()=>create('90','x86-64',{length:65537}));
 assert.throws(()=>emu.create(engines.arm64,cs,Buffer.from('1f2003d5','hex'),{format:'Mach-O',architecture:'AArch64',encryption:{active:true}},{architecture:'arm64'}),/Encrypted/);
 assert.throws(()=>emu.create(engines.arm64,cs,Buffer.from('1f2003d5','hex'),{format:'Mach-O universal'},{architecture:'arm64'}),/slice explicitly/);
 console.log('PASS real Unicorn x86/x64/ARM64, high addresses, calls, flags, breakpoints, memory protection, faults, policy and work limits');
})().catch(e=>{console.error(String(e.stack||e).slice(-5000));process.exitCode=1;});
