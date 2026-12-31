'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
(async()=>{
 let script,workers=0;
 const sandbox={document:{baseURI:'http://localhost/',createElement:()=>({}),head:{append:s=>{script=s;}}},URL,Blob,setTimeout,clearTimeout,Worker:class{constructor(){workers++;}}};
 vm.createContext(sandbox);vm.runInContext(fs.readFileSync('python-client.js','utf8'),sandbox);
 const pending=sandbox.GhidraPython.ready();
 sandbox.GhidraPython.cancel();
 sandbox.GhidraPythonBundle={worker:''};script.onload();
 await assert.rejects(pending,/cancelled/);
 assert.equal(workers,0,'Cancel during bundle loading must prevent a later worker startup');
 let posts=0;
 const active={GhidraPythonBundle:{worker:''},URL,Blob,setTimeout,clearTimeout,Worker:class{postMessage(message){posts++;queueMicrotask(()=>this.onmessage({data:{id:message.id,result:{ready:true}}}));}terminate(){}}};
 vm.createContext(active);vm.runInContext(fs.readFileSync('python-client.js','utf8'),active);await active.GhidraPython.ready();const count=posts;const interrupted=active.GhidraPython.disassemble(Uint8Array.of(0xc3),'test.bin',{});active.GhidraPython.cancel();await assert.rejects(interrupted,/cancelled/);assert.equal(posts,count,'No post to stopped ready worker');await active.GhidraPython.ready();assert.equal(posts,count+1,'Worker can start after cancellation');
 console.log('Passed: cancellation during bundle loading and ready-worker handoff, no stale post/timer, restart');
})().catch(e=>{console.error(e);process.exitCode=1;});
