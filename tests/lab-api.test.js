'use strict';
const assert=require('node:assert/strict'),api=require('../lab-api.js');
(async()=>{
 let release,revision=0;const calls=[];const host={ready:()=>Promise.resolve(),revision:()=>revision,execute:async(c,p)=>{calls.push([c,p]);if(c==='recover')await new Promise(r=>release=r);if(c==='load')revision++;return {command:c,params:p};}};const client=api.create(host);
 assert.equal(client.version,'1.1.0');assert.ok(Object.isFrozen(client));assert.equal((await client.ready()).ok,true);
 const before=calls.length;assert.equal((await client.load({bytes:[]})).ok,false);assert.equal((await client.load({bytes:[256]})).ok,false);assert.equal((await client.load({bytes:'!!!!'})).ok,false);assert.equal((await client.recover({settings:{architecture:'mips'}})).ok,false);assert.equal((await client.readBytes({length:4097})).ok,false);assert.equal((await client.request('applyHostEdits')).error.code,'UNKNOWN_COMMAND');assert.equal((await client.recover({settings:{base:2**60}})).ok,false);assert.equal(calls.length,before);
 const bytes=Uint8Array.of(1,2,3),p=await client.load({bytes});bytes[0]=9;assert.equal(p.result.params.bytes[0],1);p.result.params.bytes[0]=8;assert.equal(calls.at(-1)[1].bytes[0],1);assert.equal(p.revision,1);
 const pending=client.recover();await new Promise(r=>setTimeout(r,0));assert.equal((await client.load({bytes:[1]})).error.code,'BUSY');assert.equal((await client.status()).ok,true);assert.equal((await client.cancel()).ok,true);release();assert.equal((await pending).ok,true);
 assert.deepEqual(api.bytes(api.base64(Uint8Array.of(0,255,11))),Uint8Array.of(0,255,11));
 console.log('PASS local automation API envelopes, no-host-apply command, input bounds, independent copies and concurrent-operation rejection');
})().catch(e=>{console.error(e);process.exitCode=1;});
