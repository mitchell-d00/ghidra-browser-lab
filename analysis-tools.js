/* Explicit local interpretations and bounded saved-evidence searches. */
(function(root){
 'use strict';
 const WIDTH={u8:1,i8:1,u16:2,i16:2,u32:4,i32:4,u64:8,i64:8,f32:4,f64:8,ascii:1,bytes:1};
 const integer=(v,min,max)=>Number.isSafeInteger(v)&&v>=min&&v<=max;
 const identifier=v=>typeof v==='string'&&/^[A-Za-z_][A-Za-z0-9_]{0,39}$/.test(v);
 const sha=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
 function definition(d){
  if(!d||!identifier(d.name)||!['little','big'].includes(d.endian)||!integer(d.size,1,4096)||!Array.isArray(d.fields)||!d.fields.length||d.fields.length>32)throw Error('Structure requires a name, endian, size 1–4096 and 1–32 fields');
  if(Object.keys(d).some(k=>!['name','endian','size','fields','origin'].includes(k)))throw Error('Unknown structure property');
  const names=new Set(),occupied=new Set();for(const f of d.fields){if(!f||Object.keys(f).some(k=>!['name','type','offset','count'].includes(k))||!Object.hasOwn(WIDTH,f.type))throw Error('Unknown structure primitive');const count=f.count??1,width=WIDTH[f.type];if(!f||!identifier(f.name)||names.has(f.name)||!width||!integer(count,1,256)||!integer(f.offset,0,d.size-1)||f.offset+width*count>d.size)throw Error('Invalid/duplicate/out-of-range structure field');names.add(f.name);for(let i=f.offset;i<f.offset+width*count;i++){if(occupied.has(i))throw Error('Overlapping structure fields require a different explicit definition');occupied.add(i);}}
  if(root.GhidraExchange)root.GhidraExchange.validateOrigin(d.origin);return d;
 }
 function validateState(defs=[],bindings=[],length){
  if(!Array.isArray(defs)||defs.length>32||new Set(defs.map(d=>d?.name)).size!==defs.length)throw Error('Invalid structure definition count/names');for(const d of defs)definition(d);
  if(!Array.isArray(bindings)||bindings.length>64)throw Error('Too many structure bindings');for(const b of bindings){const d=defs.find(d=>d.name===b?.structure);if(!d||!integer(b.offset,0,length-1)||b.offset+d.size>length||typeof b.label!=='string'||b.label.length>120)throw Error('Invalid structure binding');if(root.GhidraExchange)root.GhidraExchange.validateOrigin(b.origin);}
 }
 function inspect(bytes,d,offset){
  definition(d);if(!(bytes instanceof Uint8Array)||!integer(offset,0,bytes.length-1)||offset+d.size>bytes.length)throw Error('Structure does not fit current bytes');const view=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),little=d.endian==='little';
  const rows=d.fields.map(f=>{const at=offset+f.offset,count=f.count??1,width=WIDTH[f.type];let value;
   if(f.type==='ascii')value=Array.from(bytes.subarray(at,at+count),b=>b>=32&&b<=126?String.fromCharCode(b):'.').join('');
   else if(f.type==='bytes')value=Array.from(bytes.subarray(at,at+count),b=>b.toString(16).padStart(2,'0')).join(' ');
   else{const method={u8:'getUint8',i8:'getInt8',u16:'getUint16',i16:'getInt16',u32:'getUint32',i32:'getInt32',u64:'getBigUint64',i64:'getBigInt64',f32:'getFloat32',f64:'getFloat64'}[f.type],values=Array.from({length:count},(_,i)=>{const v=view[method](at+i*width,little);return typeof v==='bigint'?v.toString():Number.isFinite(v)?v:String(v);});value=count===1?values[0]:values;}
   return {name:f.name,type:f.type,count,fileOffset:at,length:width*count,value};});
  return {source:'User-defined structure',interpretation:'manual declaration; not inferred or verified program types',name:d.name,endian:d.endian,offset,size:d.size,fields:rows};
 }
 function hints(offset,defs,bindings,references=[]){
  const targets=[offset,...references.filter(r=>r.fromOffset===offset&&Number.isInteger(r.targetOffset)).map(r=>r.targetOffset)],out=[];for(const target of targets)for(const b of bindings||[]){const d=defs.find(d=>d.name===b.structure);if(!d||target<b.offset||target>=b.offset+d.size)continue;const f=d.fields.find(f=>target>=b.offset+f.offset&&target<b.offset+f.offset+WIDTH[f.type]*(f.count??1));out.push((target===offset?'local':'reference')+' user type '+d.name+(f?'.'+f.name:' padding')+' @ file:0x'+target.toString(16));if(out.length===4)return out;}return out;
 }
 function constants(report,value){
  if(typeof value!=='string'||value.length>24||! /^(?:-?0x[0-9a-f]+|-?\d+)$/i.test(value))throw Error('Use a bounded integer string');const parse=s=>s.startsWith('-0x')?-BigInt(s.slice(1)):BigInt(s),wanted=parse(value);if(wanted<-(1n<<64n)||wanted>=(1n<<64n))throw Error('Constant outside 64-bit magnitude');const rows=[];
  for(const f of report?.functions||[])for(const i of f.instructions){const tokens=i.operands.match(/(?<![\w])#?-?(?:0x[0-9a-f]+|\d+)(?![\w])/gi)||[];for(const token of tokens){try{if(parse(token.replace('#','').toLowerCase())===wanted){rows.push({functionEntry:f.entry,offset:i.offset,address:i.address,mnemonic:i.mnemonic,operands:i.operands,value,source:'Capstone rendered numeric operand candidate',meaning:'Includes immediates, displacements and scale literals; not value-flow proof'});break;}}catch{}}}return rows;
 }
 function pass(p){if(!p||Object.keys(p).some(k=>!['schema','name','description','script','length'].includes(k))||p.schema!=='browser-lab-analysis-pass-v1'||!identifier(p.name)||typeof p.description!=='string'||p.description.length>240||typeof p.script!=='string'||!p.script.trim()||p.script.length>4096||!integer(p.length,1,65536))throw Error('Invalid restricted Python analysis pass');return p;}
 function validateSaved(v,length){
  validateState(v.structures||[],v.structureBindings||[],length);
  if(v.scriptPasses!==undefined){if(!Array.isArray(v.scriptPasses)||v.scriptPasses.length>16||new Set(v.scriptPasses.map(p=>p?.name)).size!==v.scriptPasses.length)throw Error('Invalid saved pass list');for(const p of v.scriptPasses)pass(p);}
  if(v.scriptFailures!==undefined){if(!Array.isArray(v.scriptFailures)||v.scriptFailures.length>20||v.scriptFailures.some(r=>!r||typeof r.source!=='string'||r.source.length>4096||typeof r.error!=='string'||r.error.length>500||!sha(r.sha256)||!integer(r.offset,0,length-1)||!integer(r.length,1,65536)||r.offset+r.length>length||r.status!=='failed-not-replayed'))throw Error('Invalid saved script failure records');}
  if(v.scriptResult){const r=v.scriptResult;if(r.schema!=='browser-lab-script-v1'||r.dialect!=='restricted-python-analysis-v1'||r.engine!=='Pyodide Python'||!sha(r.sha256)||!sha(r.sourceSha256)||!sha(r.sliceSha256)||!sha(r.scriptSha256)||typeof r.script!=='string'||r.script.length>4096||!integer(r.offset,0,length-1)||!integer(r.length,1,65536)||r.offset+r.length>length||!integer(r.steps,0,20000)||!Array.isArray(r.outputs)||r.outputs.length>64||new TextEncoder().encode(JSON.stringify(r.outputs)).length>32768||r.outputs.some(x=>!x||typeof x.label!=='string'||x.label.length>80))throw Error('Invalid saved script result');}
  if(v.diffResult){const r=v.diffResult;if(r.schema!=='browser-lab-patch-diff-v1'||r.engine!=='Capstone WASM'||!sha(r.sha256)||!sha(r.originalSha256)||!integer(r.offset,0,length-1)||!integer(r.length,1,256)||r.offset+r.length>length||!['x86','x86-64','arm64'].includes(r.architecture)||!Array.isArray(r.changedOffsets)||r.changedOffsets.length>256||r.changedOffsets.some(o=>!integer(o,r.offset,r.offset+r.length-1)))throw Error('Invalid saved patch diff');for(const key of ['original','current']){const a=r[key];if(!Array.isArray(a)||a.length>64||a.some(i=>!i||!integer(i.offset,r.offset,r.offset+r.length-1)||!integer(i.size,1,15)||i.offset+i.size>r.offset+r.length||typeof i.address!=='string'||!/^0x[0-9a-f]{1,16}$/i.test(i.address)||typeof i.bytes!=='string'||i.bytes.length>44||typeof i.mnemonic!=='string'||i.mnemonic.length>40||typeof i.operands!=='string'||i.operands.length>512))throw Error('Invalid patch diff instructions');}}
 }
 const api={WIDTH,definition,validateState,inspect,hints,constants,pass,validateSaved};root.GhidraAnalysisTools=api;if(typeof module==='object'&&module.exports)module.exports=api;
})(globalThis);
