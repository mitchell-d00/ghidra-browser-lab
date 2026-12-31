'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs');
const factory=require('../dist/capstone.cjs'),flow=require('../capstone-analysis.js');
const raw=hex=>new Uint8Array(Buffer.from(hex.replace(/ /g,''),'hex'));
(async()=>{
 const cs=await factory({wasmBinary:fs.readFileSync('dist/capstone.wasm')});
 const stable=flow.decoder(cs,'x86-64','little');try{const i=stable.nextInstruction(raw('c3'),0,0n);assert.deepEqual(stable.getGroups(i),['return']);assert.throws(()=>stable.nextInstruction(raw('90'),-1),/Invalid/);assert.equal(stable.disassembleRange(raw('90c3'),{address:'0x1000'})[1].address,'0x1001');assert.throws(()=>stable.disassembleRange(raw('90'),{length:2}),/Invalid/);}finally{stable.close();}
 const arm=raw('1f0000716000005400040011c0035fd6e0008052c0035fd6');
 const report=flow.analyze(cs,arm,{format:'Raw bytes'},{architecture:'arm64',base:'0x100000000'});
 assert.equal(report.functions.length,1);const f=report.functions[0];
 assert.equal(f.instructions[1].mnemonic,'b.eq');assert.equal(f.instructions[1].targetAddress,'0x100000010');
 assert.equal(f.blocks.length,3);assert.equal(f.blocks[0].edges.find(e=>e.kind==='taken').to,'0x100000010');
 assert.ok(f.blocks[0].edges.find(e=>e.kind==='fallthrough'));
 assert.equal(f.instructions.find(i=>i.offset===12).ret,true);
 // A direct call seeds another candidate; high virtual addresses never pass through Number.
 const x86=raw('e802000000c390b807000000c3');
 const x=flow.analyze(cs,x86,{format:'Raw bytes'},{architecture:'x86-64',base:'0xffff800000001000'});
 assert.equal(x.functions.length,2);assert.equal(x.functions[1].entry,'0xffff800000001007');
 assert.equal(x.functions[0].references[0].kind,'call');
 // An indirect jump is explicitly unresolved, not a guessed edge.
 const indirect=flow.analyze(cs,raw('ffe0'),{format:'Raw bytes'},{architecture:'x86-64'});
 assert.equal(indirect.functions[0].blocks[0].edges[0].resolved,false);
 assert.equal(indirect.functions[0].blocks[0].edges[0].targetAddress,null);
 const cycle=flow.analyze(cs,raw('ebfe'),{format:'Raw bytes'},{architecture:'x86-64'});assert.equal(cycle.decodedInstructions,1);assert.equal(cycle.functions[0].blocks[0].edges[0].to,'0x0');
 // x86 mode selection affects the actual instruction decode.
 const x32=flow.analyze(cs,raw('55c3'),{format:'Raw bytes'},{architecture:'x86'});
 assert.equal(x32.functions[0].instructions[0].operands,'ebp');
 assert.throws(()=>flow.analyze(cs,arm,{format:'Raw bytes'},{}),/Architecture is unknown/);
 assert.throws(()=>flow.analyze(cs,arm,{format:'Raw bytes'},{architecture:'arm64',base:'0x1'}),/aligned/);
 assert.throws(()=>flow.analyze(cs,arm,{format:'Raw bytes'},{architecture:'arm64',start:'0xFFFF'}),/outside/);
 assert.throws(()=>flow.analyze(cs,arm,{format:'Raw bytes'},{architecture:'arm64',base:'0xfffffffffffffff0'}),/exceeds/);
 // Automatic recovery stays in file-backed executable ranges, not a writable data section.
 const image=new Uint8Array(64);image.set(raw('90c3'),16);image.set(raw('e800000000c3'),32);
 const metadata={format:'ELF',architecture:'x86-64',entryAddress:'0x401000',entryOffset:16,sections:[{offset:16,size:2,address:'0x401000',flags:6},{offset:32,size:16,address:'0x402000',flags:3}],symbols:[]};
 const mapped=flow.analyze(cs,image,metadata,{});assert.equal(mapped.functions[0].instructions.length,2);
 assert.equal(mapped.functions[0].entry,'0x401000');assert.equal(mapped.regions.length,1);
 const distant=new Uint8Array(400000);distant.set(raw('90c3'),350000);
 const windowed=flow.analyze(cs,distant,{format:'ELF',architecture:'x86-64',entryOffset:350000,entryAddress:'0x'+(0x400000+350000).toString(16),sections:[{offset:0,size:distant.length,address:'0x400000',flags:6}],symbols:[]},{});
 assert.equal(windowed.functions[0].offset,350000);assert.equal(windowed.functions[0].instructions[1].mnemonic,'ret');
 // Actual WASM decoding is bounded even on a long straight-line input.
 const bounded=flow.analyze(cs,new Uint8Array(8192).fill(0x90),{format:'Raw bytes'},{architecture:'x86-64'});
 assert.equal(bounded.functions[0].instructions.length,1024);assert.equal(bounded.functions[0].truncated,true);
 console.log('PASS: actual Capstone WASM x86/x64/ARM64, high addresses, direct calls, conditional CFG, unresolved branches, mapping and work bounds');
})().catch(e=>{console.error(e);process.exitCode=1;});
