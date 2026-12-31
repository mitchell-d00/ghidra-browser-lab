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
 console.log('Passed: cancellation while the Python bundle is loading');
})().catch(e=>{console.error(e);process.exitCode=1;});
