// Controlled module replay, not a reconstruction of the full pre-publication UI build.
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),root=path.resolve(__dirname,'../..');
(async()=>{
 const receipt=JSON.parse(fs.readFileSync(path.join(__dirname,'external-edge-before.json'))),before=path.join(__dirname,'bounded-ir-before-external-barrier.js');assert.equal(crypto.createHash('sha256').update(fs.readFileSync(before)).digest('hex'),receipt.moduleSha256);
 const cs=await require(root+'/dist/capstone.cjs')({wasmBinary:fs.readFileSync(root+'/dist/capstone.wasm')}),input=Buffer.from(receipt.inputHex,'hex');
 function run(module){globalThis.GhidraIR=require(module);delete require.cache[require.resolve(root+'/capstone-analysis.js')];const report=require(root+'/capstone-analysis.js').analyze(cs,input,{format:'Raw'},{architecture:'x86-64',base:'0x100000'}),f=report.functions[0];return {status:f.lifted.dataflow.status,returnConstants:f.lifted.rows.filter(r=>r.operation==='return').map(r=>r.constant)};}
 const earlier=run(before),current=run(root+'/bounded-ir.js');assert.deepEqual(earlier,receipt.observed);assert.deepEqual(current,{status:'block-local-fallback',returnConstants:[null]});console.log(JSON.stringify({status:'PASS',scope:'controlled frozen-module replay under current pinned harness',before:earlier,after:current},null,2));
})().catch(e=>{console.error(e.stack||e);process.exitCode=1;});
