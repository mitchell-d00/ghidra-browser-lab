/* Offline proposals for a real Ghidra host. This module never writes to a host. */
(function(root){
 'use strict';
 const FIELDS=['name','eol','plate','poi'],SHA=/^[0-9a-f]{64}$/i,ADDRESS=/^[0-9a-f]{1,16}$/i;
 function validateOrigin(origin){
  if(origin===undefined)return;
  if(!origin||typeof origin!=='object'||Array.isArray(origin)||Object.keys(origin).some(k=>!['route','apiVersion'].includes(k))||!['javascript-api','workbench-ui'].includes(origin.route)||(origin.route==='javascript-api'?!/^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(origin.apiVersion||''):origin.apiVersion!==undefined))throw Error('Invalid local origin label');
 }
 function originLabel(origin){return origin?.route==='javascript-api'?'JavaScript API '+origin.apiVersion+' · unverified route':origin?.route==='workbench-ui'?'Workbench UI · unverified route':'Legacy / origin not recorded';}
 function value(field,v){return v===null?field!=='name':typeof v==='string'&&v.length<=(field==='name'?1024:2000);}
 function validateTargets(targets){
  if(!Array.isArray(targets)||targets.length>512)throw Error('Invalid Ghidra annotation targets');
  const seen=new Set();
  for(const t of targets){if(!t||typeof t.address!=='string'||!ADDRESS.test(t.address)||seen.has(t.address.toLowerCase())||!t.values||typeof t.values!=='object'||Array.isArray(t.values)||!Array.isArray(t.blockedFields)||t.blockedFields.some(f=>!FIELDS.includes(f))||typeof t.bytes!=='string'||!/^(?:[0-9a-f]{2})(?: [0-9a-f]{2}){0,31}$/i.test(t.bytes))throw Error('Invalid Ghidra annotation target');seen.add(t.address.toLowerCase());for(const f of FIELDS)if(!Object.hasOwn(t.values,f)||(f==='name'&&t.values[f]===null?false:!value(f,t.values[f])))throw Error('Invalid Ghidra annotation base value');}
  return targets;
 }
 function validate(packet){
  if(!packet?.program||typeof packet.program.language!=='string'||!packet.program.language.length||packet.program.language.length>200||typeof packet.program.imageBase!=='string'||!ADDRESS.test(packet.program.imageBase))throw Error('Invalid Ghidra program identity');
  if(!packet||packet.schema!=='browser-lab-ghidra-edits-v1'||!SHA.test(packet.inputSha256||'')||!SHA.test(packet.basisReportSha256||'')||!Array.isArray(packet.edits)||packet.edits.length>500)throw Error('Invalid or oversized Ghidra proposal');
  const seen=new Set();
  for(const e of packet.edits){validateOrigin(e?.origin);const key=String(e?.address).toLowerCase()+':'+e?.field;if(!e||typeof e.address!=='string'||!ADDRESS.test(e.address)||!FIELDS.includes(e.field)||seen.has(key)||!value(e.field,e.expected)||!value(e.field,e.value)||typeof e.expectedBytes!=='string'||!/^(?:[0-9a-f]{2})(?: [0-9a-f]{2}){0,31}$/i.test(e.expectedBytes))throw Error('Invalid or duplicate Ghidra edit');if(e.field==='name'&&!/^[A-Za-z_][A-Za-z0-9_]{0,99}$/.test(e.value||''))throw Error('New names must be simple identifiers of at most 100 characters');seen.add(key);}
  if(new TextEncoder().encode(JSON.stringify(packet,null,2)).length>1024*1024)throw Error('Proposal exceeds the host limit of 1 MiB');
  return packet;
 }
 async function sha(report){const b=new TextEncoder().encode(JSON.stringify(report));return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',b)),n=>n.toString(16).padStart(2,'0')).join('');}
 async function proposal(report){validateTargets(report?.annotationTargets);if(!SHA.test(report.inputSha256||''))throw Error('A byte-bound Real Ghidra report is required');return validate({schema:'browser-lab-ghidra-edits-v1',source:'Browser Lab user proposals — NOT APPLIED',program:{language:report.language,imageBase:report.imageBase},inputSha256:report.inputSha256,basisReportSha256:await sha(report),preconditions:'Host must match the original executable SHA-256, instruction bytes, and every expected value before applying any edit',edits:[]});}
 async function check(packet,report){validate(packet);validateTargets(report?.annotationTargets);if(packet.program.language!==report.language||packet.program.imageBase!==report.imageBase||packet.inputSha256!==report.inputSha256||packet.basisReportSha256!==await sha(report))throw Error('Proposal basis changed; discard the proposal and stage against the current report');for(const e of packet.edits){const t=report.annotationTargets.find(t=>t.address===e.address);if(!t||t.blockedFields.includes(e.field)||t.values[e.field]!==e.expected||t.bytes!==e.expectedBytes)throw Error('Proposal precondition differs from its saved report');}return packet;}
 async function stage(packet,report,address,field,newValue,origin={route:'workbench-ui'}){validateOrigin(origin);if(field!=='name'&&newValue==='')newValue=null;await check(packet,report);const t=report.annotationTargets.find(t=>t.address===address);if(!t||!FIELDS.includes(field)||t.blockedFields.includes(field)||(field==='name'&&t.values.name===null))throw Error('This field is not editable on that exported target');const next={...packet,edits:packet.edits.filter(e=>e.address!==address||e.field!==field)};if(t.values[field]!==newValue)next.edits.push({address,field,expected:t.values[field],value:newValue,expectedBytes:t.bytes,origin:{...origin}});return validate(next);}
 function referenceDraft(report,analysis,ref,bytes,packet){
  if(!report||!analysis||analysis.sha256!==report.inputSha256||!analysis.crossReferences?.includes(ref))throw Error('Load a matching Ghidra annotation snapshot and current reference index');
  const address=v=>BigInt(v.startsWith('0x')?v:'0x'+v);
  const matches=report.annotationTargets?.filter(t=>address(t.address)===address(ref.from))||[];
  if(matches.length!==1)throw Error('Reference source needs one exact exported Ghidra annotation target');
  const t=matches[0],instruction=analysis.functions.flatMap(f=>f.instructions).find(i=>i.offset===ref.fromOffset&&address(i.address)===address(ref.from));
  const expected=t.bytes.toLowerCase(),actual=Array.from(bytes.slice(ref.fromOffset,ref.fromOffset+expected.split(' ').length),b=>b.toString(16).padStart(2,'0')).join(' ');
  if(!instruction||instruction.bytes.toLowerCase()!==expected||actual!==expected||t.blockedFields.includes('eol'))throw Error('Reference instruction bytes or editable EOL target differ from the host snapshot');
  const line='Browser Lab reference CANDIDATE: '+ref.kind+' '+ref.from+' -> '+ref.to+'; '+ref.evidence+(ref.stringCandidate?' ; string candidate '+ref.stringCandidate:'');
  const staged=packet?.edits.find(e=>e.address===t.address&&e.field==='eol'),prior=staged?staged.value:t.values.eol;
  const next=prior?.split('\n').includes(line)?prior:prior?prior+'\n'+line:line;
  if(next.length>2000)throw Error('Reference comment would exceed 2000 characters; use the reviewed editor');
  return {address:t.address,value:next};
 }
 const api={validateOrigin,originLabel,FIELDS,validate,validateTargets,proposal,check,stage,referenceDraft};root.GhidraExchange=api;if(typeof module==='object'&&module.exports)module.exports=api;
})(globalThis);
