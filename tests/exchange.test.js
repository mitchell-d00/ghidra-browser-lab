'use strict';const assert=require('node:assert/strict'),api=require('../ghidra-exchange.js');
(async()=>{
 const target={address:'00101000',bytes:'90 c3',blockedFields:[],values:{name:'main',eol:null,plate:null,poi:null}},report={language:'x86:LE:64:default',imageBase:'00400000',inputSha256:'a'.repeat(64),annotationTargets:[target]};
 let p=await api.proposal(report);p=await api.stage(p,report,target.address,'name','reviewed_main');p=await api.stage(p,report,target.address,'eol','Reviewed locally');p=await api.stage(p,report,target.address,'poi','Inspect branch');assert.equal(p.edits.length,3);assert.equal(p.edits[0].expected,'main');assert.equal(p.edits[0].expectedBytes,'90 c3');await api.check(p,report);
 const bad=structuredClone(report);bad.annotationTargets[0].values.name='changed';await assert.rejects(()=>api.check(p,bad),/basis changed/);
 await assert.rejects(()=>api.stage(p,report,target.address,'name','invalid name'),/simple identifiers/);
 await assert.rejects(()=>api.stage(p,report,'00109999','eol','no'),/not editable/);
 const blocked=structuredClone(report);blocked.annotationTargets[0].blockedFields=['eol'];const q=await api.proposal(blocked);await assert.rejects(()=>api.stage(q,blocked,target.address,'eol','no'),/not editable/);
 const duplicate=structuredClone(p);duplicate.edits.push(duplicate.edits[0]);assert.throws(()=>api.validate(duplicate),/duplicate/);
 p=await api.stage(p,report,target.address,'eol','');assert.equal(p.edits.length,2);p=await api.stage(p,report,target.address,'eol','Reviewed locally');
 p=await api.stage(p,report,target.address,'name','main');assert.equal(p.edits.length,2);
 assert.throws(()=>api.validateTargets([{...target,bytes:'xx'}]),/target/);assert.throws(()=>api.validate({...p,inputSha256:'wrong'}));
 console.log('PASS offline annotation proposals: exact report/byte/value binding, field bounds, blocked fields, duplicate/stale controls and explicit no-op removal');
})().catch(e=>{console.error(e);process.exitCode=1;});
