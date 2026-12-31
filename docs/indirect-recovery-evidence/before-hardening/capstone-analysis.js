/* Bounded function candidates and control flow over the actual Capstone WASM C API. */
(function(root){
 'use strict';
 const IR=root.GhidraIR||(typeof module==='object'&&module.exports?require('./bounded-ir.js'):null);
 const Targets=root.GhidraIndirectTargets||(typeof module==='object'&&module.exports?require('./indirect-targets.js'):null);
 const LIMITS={functions:64,instructions:4096,instructionsPerFunction:1024,blocksPerFunction:128,rangeBytes:262144};
 const U64=(1n<<64n)-1n,hex=n=>'0x'+BigInt(n).toString(16);
 function integer(value,label){try{const n=BigInt(String(value));if(n<0n||n>U64)throw Error();return n;}catch{throw Error('Invalid '+label+'; use a nonnegative decimal or hex value');}}
 function decoder(cs,architecture,endian){
  if(cs.version()!==0x500)throw Error('Unsupported Capstone C API version');
  if(architecture==='arm64'&&endian==='big')throw Error('Big-endian ARM64 decoding is not qualified by this workbench');
  const modes={'x86':[cs.ARCH_X86,cs.MODE_32],'x86-64':[cs.ARCH_X86,cs.MODE_64],'arm64':[cs.ARCH_ARM64,cs.MODE_ARM|(endian==='big'?cs.MODE_BIG_ENDIAN:0)]};
  if(!modes[architecture])throw Error('Supported architectures: x86, x86-64 and ARM64');
  const d=new cs.Capstone(...modes[architecture]);d.option(cs.OPT_DETAIL,cs.OPT_ON);
  const handle=cs.getValue(d.handle_ptr,'i32'),code=cs._malloc(16),cp=cs._malloc(4),sp=cs._malloc(4),ap=cs._malloc(8),ins=cs._cs_malloc(handle);
  if(!ins){[code,cp,sp,ap].forEach(cs._free);d.close();throw Error('Capstone allocation failed');}
  const api={one(bytes,offset,address){
   const raw=bytes.subarray(offset,offset+(architecture==='arm64'?4:15));if(!raw.length)return null;
   cs.writeArrayToMemory(raw,code);cs.setValue(cp,code,'i32');cs.setValue(sp,raw.length,'i32');cs.setValue(ap,address,'i64');
   if(!cs._cs_disasm_iter(handle,cp,sp,ap,ins))return null;
   // cs_insn's stable v5 prefix; architecture details are queried through the native C API.
   const size=cs.getValue(ins+16,'i16');if(size<1||size>raw.length)throw Error('Invalid Capstone instruction size');
   const mnemonic=cs.UTF8ToString(ins+42),operands=cs.UTF8ToString(ins+74);
   const groups=[[cs.GRP_JUMP,'jump'],[cs.GRP_CALL,'call'],[cs.GRP_RET,'return'],[cs.GRP_IRET,'interrupt-return'],[cs.GRP_INT,'interrupt'],[cs.GRP_PRIVILEGE,'privileged']].filter(([id])=>id!==undefined&&cs._cs_insn_group(handle,ins,id)).map(([,name])=>name);
   const call=groups.includes('call'),jump=groups.includes('jump'),ret=groups.includes('return')||groups.includes('interrupt-return');
   const stop=ret||/^(?:hlt|ud2|int3|brk|udf)$/.test(mnemonic),unconditional=/^(?:jmp|ljmp|b|br|braa|brab)$/.test(mnemonic);
   let target=null;if((call||jump)&&!/^(?:lcall|ljmp)$/.test(mnemonic)){
    const operand=operands.split(',').at(-1).trim(),match=operand.match(/^#?(0x[0-9a-f]+|[0-9]+)$/i);
    if(match){const n=BigInt(match[1]);if(n<=U64)target=hex(n);}
   }
   return {offset,address:hex(address),size,bytes:Array.from(raw.subarray(0,size),v=>v.toString(16).padStart(2,'0')).join(' '),mnemonic,operands,groups,call,jump,ret,stop,conditional:jump&&!unconditional,targetAddress:target};
  },close(){cs._cs_free(ins,1);[code,cp,sp,ap].forEach(cs._free);d.close();}};
  api.nextInstruction=(bytes,offset,address=BigInt(offset))=>{if(!(bytes instanceof Uint8Array)||!Number.isInteger(offset)||offset<0||offset>=bytes.length)throw Error('Invalid instruction file offset');const addr=integer(address,'program address');if(architecture==='arm64'&&addr%4n)throw Error('ARM64 address must be aligned to four bytes');return api.one(bytes,offset,addr);};
  api.getGroups=instruction=>instruction.groups.slice();
  api.disassembleRange=(bytes,{offset=0,length=bytes.length-offset,address=BigInt(offset),count=512}={})=>{
   if(!Number.isInteger(offset)||offset<0||!Number.isInteger(length)||length<1||length>LIMITS.rangeBytes||offset+length>bytes.length||!Number.isInteger(count)||count<1||count>LIMITS.instructions)throw Error('Invalid disassembly range or instruction count');
   let addr=integer(address,'program address'),at=offset;const rows=[],end=offset+length;
   if(addr+BigInt(length)-1n>U64)throw Error('Program address range exceeds 64 bits');
   while(at<end&&rows.length<count){const i=api.one(bytes,at,addr);if(!i||at+i.size>end)break;rows.push(i);at+=i.size;addr+=BigInt(i.size);}return rows;
  };
  return api;
 }
 function configuration(bytes,metadata,options={}){
  if(metadata.format==='Mach-O universal')throw Error('Select a Mach-O slice explicitly before decoding');
  if(metadata.encryption?.active)throw Error('Encrypted Mach-O code is unavailable for decoding');
  const selected=options.architecture||'auto',architecture=selected==='auto'?({'AArch64':'arm64','x86':'x86','x86-64':'x86-64'}[metadata.architecture]):selected;
  if(!architecture)throw Error('Architecture is unknown. Choose x86, x86-64 or ARM64 explicitly for raw bytes.');
  const explicitStart=String(options.start??'').trim(),explicitBase=String(options.base??'').trim();
  let regions=[],start;
  if(selected!=='auto'||explicitBase){
   start=explicitStart?Number(integer(explicitStart,'file offset')):(metadata.entryOffset??0);
   if(!Number.isSafeInteger(start)||start<0||start>=bytes.length)throw Error('Start file offset is outside the file');
   let address=explicitBase?integer(explicitBase,'program address'):metadata.entryOffset===start&&metadata.entryAddress?integer(metadata.entryAddress,'entry address'):BigInt(start);
   regions=[{offset:start,size:Math.min(bytes.length-start,LIMITS.rangeBytes),address}];
  }else{
   for(const s of metadata.sections||[]){
    const flags=BigInt(s.flags||0),code=metadata.format==='ELF'?!!(flags&4n):metadata.format==='PE'?!!(flags&0x20000000n):metadata.format==='Mach-O'?!!(flags&0x80000400n):false;
    if(code&&s.size&&s.address)regions.push({offset:s.offset,size:s.size,address:BigInt(s.address)});
   }
   if(!regions.length&&metadata.format==='Mach-O')for(const s of metadata.segments||[])if(s.protection&4&&s.size)regions.push({offset:s.offset,size:s.size,address:BigInt(s.address)});
   if(!regions.length&&metadata.format==='ELF')for(const s of metadata.segments||[])if(s.flags&1&&s.size)regions.push({offset:s.offset,size:s.size,address:BigInt(s.address)});
   regions=regions.filter(r=>Number.isSafeInteger(r.offset)&&Number.isSafeInteger(r.size)&&r.offset>=0&&r.size>0&&r.offset+r.size<=bytes.length).slice(0,128);
   start=explicitStart?Number(integer(explicitStart,'file offset')):metadata.entryOffset;
   if(start===null||start===undefined)start=regions[0]?.offset;
   const primary=regions.find(r=>start>=r.offset&&start<r.offset+r.size);
   if(!primary)throw Error('Entry/start is not in a supported, file-backed executable range. Select a manual architecture and range to inspect raw code.');
   let budget=LIMITS.rangeBytes;
   regions=[primary,...regions.filter(r=>r!==primary)].map(r=>{const begin=r===primary?Math.max(r.offset,start-65536):r.offset,size=Math.min(r.offset+r.size-begin,budget);budget-=size;return {offset:begin,size,address:r.address+BigInt(begin-r.offset)};}).filter(r=>r.size>0);
  }
  if(!regions.length)throw Error('No supported executable ranges');
  for(const r of regions)if(r.address+BigInt(r.size)-1n>U64)throw Error('Program address range exceeds 64 bits');
  const atOffset=offset=>regions.find(r=>offset>=r.offset&&offset<r.offset+r.size);
  const atAddress=address=>{const n=BigInt(address);return regions.find(r=>n>=r.address&&n<r.address+BigInt(r.size));};
  const addressOf=offset=>{const r=atOffset(offset);return r?hex(r.address+BigInt(offset-r.offset)):null;};
  const offsetOf=address=>{const r=atAddress(address);return r?r.offset+Number(BigInt(address)-r.address):null;};
  if(architecture==='arm64'&&BigInt(addressOf(start))%4n)throw Error('ARM64 start address must be aligned to four bytes');
  return {architecture,endian:metadata.endian||'little',regions,start,addressOf,offsetOf,manual:selected!=='auto'||!!explicitBase};
 }
 function referenceIndex(bytes,metadata,c,functions,controlTargets){
  const limit=4096,refs=[],unresolved=[],seen=new Set(),maps=[];
  const addMap=r=>{try{const address=BigInt(r.address);if(Number.isSafeInteger(r.offset)&&Number.isSafeInteger(r.size)&&r.offset>=0&&r.size>0&&r.offset+r.size<=bytes.length&&address>=0n&&address+BigInt(r.size)-1n<=U64)maps.push({...r,address});}catch{}};
  if(c.manual)for(const r of c.regions)addMap(r);
  else{for(const r of (metadata.segments||[]))if(metadata.format!=='ELF'||r.name==='PT_1')addMap(r);for(const r of metadata.sections||[])addMap(r);}
  const locate=address=>{if(!address)return {offset:null,ambiguous:false};let n;try{n=BigInt(address);}catch{return {offset:null,ambiguous:false};}const offsets=[...new Set(maps.filter(r=>n>=r.address&&n<r.address+BigInt(r.size)).map(r=>r.offset+Number(n-r.address)))];return {offset:offsets.length===1?offsets[0]:null,ambiguous:offsets.length>1};};
  const names=new Map();for(const s of [...(metadata.symbols||[]),...(metadata.exports||[])])if(s.address&&s.name){try{const address=hex(BigInt(s.address));if(!names.has(address))names.set(address,String(s.name).slice(0,512));}catch{}}
  const entries=new Map(functions.map(f=>[f.entry,f])),strings=(metadata.strings||[]).slice(0,2048);
  function append(i,f,to,kind,evidence){
   const key=i.address+':'+to+':'+kind;if(seen.has(key)||refs.length>=limit)return;seen.add(key);
   const mapped=locate(to),string=mapped.offset===null?null:strings.find(s=>s.offset===mapped.offset);
   refs.push({from:i.address,fromOffset:i.offset,functionEntry:f.entry,to,targetOffset:mapped.offset,kind,evidence,mapped:mapped.offset!==null,ambiguousMapping:mapped.ambiguous,targetFunction:entries.get(to)?.entry||null,targetName:entries.get(to)?.name||names.get(to)||null,stringCandidate:string?String(string.text).slice(0,160):null});
  }
  function gap(i,f,kind,reason){if(unresolved.length<limit)unresolved.push({from:i.address,fromOffset:i.offset,functionEntry:f.entry,kind,reason});}
  for(const f of functions){
   const blockAt=new Map();for(const b of f.blocks)for(const i of b.instructions)blockAt.set(i.offset,b.id);
   let previous=null;
   for(const i of f.instructions){
    if(i.call||i.jump){if(i.targetAddress)append(i,f,i.targetAddress,i.call?'call':'branch','Capstone direct target');else {const candidate=controlTargets?.candidates.find(r=>r.functionEntry===f.entry&&r.fromOffset===i.offset);gap(i,f,i.call?'call':'branch',candidate?(candidate.status==='refused'?candidate.reason:'Static target candidate retained; runtime control flow unverified'):'Indirect target remains unresolved');}}
    const mn=i.mnemonic,op=i.operands;
    if(c.architecture==='arm64'){
     let m;
     if((m=op.match(/^(x\d+),\s*#?(0x[0-9a-f]+)$/i))&&/^(adr|adrp|ldr|ldrsw)$/.test(mn))append(i,f,hex(BigInt(m[2])),mn==='adrp'?'page-address':mn.startsWith('ldr')?'data-read':'data-address','ARM64 '+mn+' immediate rendered by Capstone');
     if(mn==='add'&&previous?.mnemonic==='adrp'&&previous.offset+previous.size===i.offset&&blockAt.get(previous.offset)===blockAt.get(i.offset)){
      const p=previous.operands.match(/^(x\d+),\s*#?(0x[0-9a-f]+)$/i),a=op.match(/^(x\d+),\s*(x\d+),\s*#(0x[0-9a-f]+|\d+)$/i);
      if(p&&a&&p[1]===a[2]){const target=BigInt(p[2])+BigInt(a[3]);if(target<=U64)append(i,f,hex(target),'data-address','Adjacent ADRP/ADD heuristic in one candidate block');}
     }
     if(op.includes('['))gap(i,f,'data','Register-based ARM64 memory address remains unresolved');
    }else if(op.includes('[')){
     // Deliberately narrow text forms; no index, segment or register-value inference.
     const memory=op.match(/\[([^\]]+)\]/),expr=memory?.[1].trim(),segment=/\b(?:fs|gs|cs|ds|es|ss):/.test(op);
     let target=null,reason='Register/index/segment-based memory address remains unresolved',m;
     if(!segment&&(m=expr?.match(/^rip(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?$/i))){const delta=m[2]?BigInt(m[2])*(m[1]==='-'?-1n:1n):0n;const n=BigInt(i.address)+BigInt(i.size)+delta;if(n>=0n&&n<=U64)target=hex(n);reason='RIP-relative operand rendered by Capstone';}
     else if(!segment&&/^0x[0-9a-f]+$/i.test(expr||'')){target=hex(BigInt(expr));reason='Absolute memory operand rendered by Capstone';}
     if(target)append(i,f,target,mn==='lea'?'data-address':'memory-access',reason);else gap(i,f,'data',reason);
    }
    previous=i;
   }
  }
  for(const candidate of controlTargets?.candidates||[]){
   if(candidate.status==='refused'||candidate.targetOffset===null)continue;
   const f=functions.find(f=>f.entry===candidate.functionEntry),i=f?.instructions.find(i=>i.offset===candidate.fromOffset);if(!i)continue;
   const before=refs.length;append(i,f,candidate.to,candidate.kind==='register-jump'?'branch-candidate':'call-candidate','Static indirect target candidate; '+candidate.provenance);
   if(refs.length>before)Object.assign(refs.at(-1),{candidateId:candidate.id,provenance:candidate.provenance,admission:candidate.status,decoded:candidate.decoded,pointerAddress:candidate.pointerAddress,pointerOffset:candidate.pointerOffset,pointerWidth:candidate.pointerWidth,pointerBytes:candidate.pointerBytes});
  }
  const calls=refs.filter(r=>r.kind==='call'),summary=functions.map(f=>({entry:f.entry,name:f.name,incomingCalls:calls.filter(r=>r.targetFunction===f.entry).length,outgoingCalls:calls.filter(r=>r.functionEntry===f.entry).length,dataReferences:refs.filter(r=>r.functionEntry===f.entry&&!['call','branch'].includes(r.kind)).length}));
  return {crossReferences:refs,unresolvedReferences:unresolved,functionIndex:summary,referenceLimits:{resolved:limit,unresolved:limit,stringCandidates:2048},referenceTruncated:refs.length>=limit||unresolved.length>=limit,referenceMethod:'Browser Lab bounded static index over Capstone text; data references and function boundaries are candidates, not value-flow analysis'};
 }
 function analyze(cs,bytes,metadata,options={}){
  const c=configuration(bytes,metadata,options),d=decoder(cs,c.architecture,c.endian),seeds=new Map(),functions=[],cache=new Map(),owners=new Map(),warnings=[];
  const indirect=Targets.create(bytes,metadata,c);
  let work=0,truncated=false;const irBudget={remaining:IR.FLOW_LIMITS.sharedInstructionVisits};
  function seed(offset,reason,name){if(offset===null||offset===undefined||!c.addressOf(offset))return;if(c.architecture==='arm64'&&BigInt(c.addressOf(offset))%4n)return;if(seeds.size>=LIMITS.functions&&!seeds.has(offset)){truncated=true;return;}const old=seeds.get(offset);if(!old)seeds.set(offset,{offset,reason,name:name||'sub_'+c.addressOf(offset).slice(2)});else if(name)old.name=name;}
  seed(c.start,c.manual||options.start?'manual range start':metadata.entryOffset===c.start?'entry point':'executable range start');
  for(const s of [...(metadata.symbols||[]),...(metadata.exports||[])])if(s.address&&(s.kind!=='import')&&(metadata.format!=='ELF'||s.type===2||s.ordinal!==undefined))seed(c.offsetOf(s.address),'symbol/export',s.name);
  try{
   for(const candidate of seeds.values()){
    if(functions.length>=LIMITS.functions||work>=LIMITS.instructions){truncated=true;break;}
    const visited=new Map(),pending=[candidate.offset],issues=[];
    while(pending.length&&visited.size<LIMITS.instructionsPerFunction&&work<LIMITS.instructions){
     let offset=pending.pop();
     while(!visited.has(offset)&&visited.size<LIMITS.instructionsPerFunction&&work<LIMITS.instructions){
      const address=c.addressOf(offset);if(!address)break;
      if(offset!==candidate.offset&&seeds.has(offset)){issues.push('Stopped at another seeded function candidate '+address);break;}
      if(owners.has(offset)&&owners.get(offset)!==offset){issues.push('Overlapping instruction target at '+hex(offset));break;}
      let ins=cache.get(offset);
      if(ins===undefined){ins=d.one(bytes,offset,BigInt(address));if(ins&&(!c.addressOf(offset+ins.size-1)||c.addressOf(offset+ins.size-1)!==hex(BigInt(address)+BigInt(ins.size-1))))ins=null;cache.set(offset,ins);if(ins&&Array.from({length:ins.size},(_,n)=>offset+n).some(n=>owners.has(n)&&owners.get(n)!==offset))ins=null;if(ins)for(let n=offset;n<offset+ins.size;n++)owners.set(n,offset);}
      if(!ins){issues.push('Decode stopped at file offset '+hex(offset));break;}
      visited.set(offset,ins);work++;
      const target=ins.targetAddress?c.offsetOf(ins.targetAddress):null;
      if(ins.call)seed(target,'direct call');
      if(ins.jump){if(target!==null&&(!seeds.has(target)||target===candidate.offset))pending.push(target);else if(target!==null)issues.push('Branch crosses another seeded function candidate '+c.addressOf(target));if(!ins.conditional)break;}
      if(ins.stop)break;
      offset+=ins.size;
     }
    }
    if(!visited.size)continue;
    const instructions=[...visited.values()].sort((a,b)=>a.offset-b.offset),leaders=new Set([candidate.offset]);
    for(const i of instructions){if(i.jump){const to=i.targetAddress?c.offsetOf(i.targetAddress):null;if(visited.has(to))leaders.add(to);if(visited.has(i.offset+i.size))leaders.add(i.offset+i.size);}if((i.stop||i.jump&&!i.conditional)&&visited.has(i.offset+i.size))leaders.add(i.offset+i.size);}
    const blocks=[];let block;
    for(const i of instructions){if(!block||leaders.has(i.offset)||block.lastOffset!==i.offset){block={id:i.address,start:i.address,fileOffset:i.offset,instructions:[],edges:[]};blocks.push(block);}block.instructions.push(i);block.end=hex(BigInt(i.address)+BigInt(i.size-1));block.lastOffset=i.offset+i.size;if(i.jump||i.stop)block=null;}
    const starts=new Map(blocks.map(b=>[b.fileOffset,b.id]));
    for(const b of blocks){const last=b.instructions.at(-1);delete b.lastOffset;
     if(last.jump){const offset=last.targetAddress?c.offsetOf(last.targetAddress):null;b.edges.push({kind:last.conditional?'taken':'jump',to:starts.get(offset)||null,targetAddress:last.targetAddress,resolved:starts.has(offset)});}
     if(!last.stop&&(!last.jump||last.conditional)){const to=starts.get(last.offset+last.size);if(to)b.edges.push({kind:last.jump?'fallthrough':'flow',to,targetAddress:to,resolved:true});}
    }
    const references=instructions.filter(i=>i.call||i.jump).map(i=>({from:i.address,to:i.targetAddress,kind:i.call?'call':'branch',targetOffset:i.targetAddress?c.offsetOf(i.targetAddress):null,resolved:!!i.targetAddress&&c.offsetOf(i.targetAddress)!==null}));
    const f={name:candidate.name,entry:c.addressOf(candidate.offset),offset:candidate.offset,evidence:candidate.reason,instructions,blocks:blocks.slice(0,LIMITS.blocksPerFunction),references,warnings:[...new Set(issues)].slice(0,32),truncated:!!pending.length||visited.size>=LIMITS.instructionsPerFunction||blocks.length>LIMITS.blocksPerFunction};
    if(!IR)throw Error('Bounded IR module is unavailable; no substitute analysis was run');
    f.lifted=IR.liftFunction(f,c.architecture,{budget:irBudget});
    indirect.inspect(f,owners,(offset,record)=>{
     if(seeds.has(offset))return {status:'existing-seed',reason:'Target is already a candidate seed'};
     if(record.kind==='register-jump'&&owners.has(offset))return {status:'retained-instruction',reason:'Target instruction is already retained; no function boundary inferred'};
     if(seeds.size>=LIMITS.functions){truncated=true;return {status:'refused',reason:'Candidate seed budget reached'};}
     const reason=record.kind==='register-call'?(record.provenance==='cfg-agreement'?'CFG-agreed indirect call constant':'block-local indirect call constant'):record.kind==='register-jump'?'block-local indirect jump continuation':'read-only static pointer-call candidate';
     seed(offset,reason);return {status:'admitted',reason:'Separate candidate range; incoming register facts unknown'};
    });
    functions.push(f);
   }
  }finally{d.close();}
  if(c.manual)warnings.push('Manual architecture/range: code and data are not distinguished automatically.');
  if(!functions.length)warnings.push('No seed produced a decoded function candidate. Check the architecture and mapped start.');
  warnings.push('Function candidates come from the entry/start, symbols, direct calls bounded register-held call/jump constants and read-only file-pointer calls. Candidate continuations do not prove function boundaries or runtime targets; jump tables and exception paths remain incomplete.');
  if(truncated||work>=LIMITS.instructions)warnings.push('Recovery reached a declared work or function limit.');
  if(functions.some(f=>f.lifted.dataflow.status==='budget-fallback'))warnings.push('CFG constant propagation reached a declared budget; affected functions retain only block-local facts.');
  const controlTargets=indirect.finish(functions);
  if(controlTargets.dropped)warnings.push('Static indirect target candidate record budget reached; additional records were not admitted.');
  for(const candidate of controlTargets.candidates){
   const f=functions.find(f=>f.entry===candidate.functionEntry),reference=f?.references.find(r=>r.from===candidate.from&&r.to===null);
   if(reference&&candidate.status!=='refused')Object.assign(reference,{to:candidate.to,targetOffset:candidate.targetOffset,resolved:false,candidate:true,provenance:candidate.provenance,admission:candidate.status});
  }
  const index=referenceIndex(bytes,metadata,c,functions,controlTargets);
  for(const f of functions){const incoming=index.crossReferences.filter(r=>r.kind==='call'&&r.targetFunction===f.entry).length,strings=index.crossReferences.filter(r=>r.functionEntry===f.entry&&r.stringCandidate).length;const signals=[{name:'seed',value:(f.evidence.endsWith('indirect call constant')||f.evidence.includes('jump continuation')||f.evidence.includes('pointer-call candidate'))?5:20},{name:'incoming-direct-calls',value:Math.min(incoming,10)*2},{name:'string-reference-candidates',value:Math.min(strings,10)}];f.ranking={score:signals.reduce((n,s)=>n+s.value,0),signals,meaning:'Navigation evidence score, not probability or proof of a function'};}
  return {...index,irWorkBudget:{limit:IR.FLOW_LIMITS.sharedInstructionVisits,used:IR.FLOW_LIMITS.sharedInstructionVisits-irBudget.remaining},controlTargets,analysisVersion:'0.12.0',schema:'browser-lab-disassembly-v1',engine:'Capstone WASM',recovery:'Browser Lab bounded recursive descent + bounded IR indirect candidates in separate ranges',architecture:c.architecture,architectureSource:c.manual?'manual selection':'file headers',regions:c.regions.map(r=>({...r,address:hex(r.address)})),functions,decodedInstructions:work,truncated:truncated||work>=LIMITS.instructions,limits:LIMITS,warnings};
 }
 const api={analyze,configuration,decoder,referenceIndex,LIMITS};root.GhidraDisassembly=api;if(typeof module==='object'&&module.exports)module.exports=api;
})(globalThis);
