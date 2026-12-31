/* Browser Lab bounded bit-vector IR with conservative CFG agreement and local guards. */
(function(root){
 'use strict';
 const MAX_ROWS=4096,MAX_FUNCTION_ROWS=1024,MAX_BLOCKS=128;
 const FLOW_LIMITS={transfers:2048,instructionVisits:32768,sharedInstructionVisits:131072};
 const hex=n=>'0x'+n.toString(16),mask=bits=>(1n<<BigInt(bits))-1n;
 const imm=s=>{const m=s.trim().match(/^#?(-?)(0x[0-9a-f]+|\d+)$/i);return m?BigInt(m[2])*(m[1]?-1n:1n):null;};
 function register(name,arch){
  name=name.trim().toLowerCase();
  if(arch==='arm64'){
   if(/^[xw](?:[12]?\d|30)$/.test(name))return {name,bank:'x'+name.slice(1),bits:name[0]==='x'?64:32,shift:0};
   if(['sp','wsp'].includes(name))return {name,bank:'sp',bits:name==='sp'?64:32,shift:0};
   if(['xzr','wzr'].includes(name))return {name,bank:'zero',bits:name==='xzr'?64:32,shift:0};return null;
  }
  const groups=[['rax','eax','ax','al','ah'],['rcx','ecx','cx','cl','ch'],['rdx','edx','dx','dl','dh'],['rbx','ebx','bx','bl','bh'],['rsp','esp','sp','spl'],['rbp','ebp','bp','bpl'],['rsi','esi','si','sil'],['rdi','edi','di','dil']];
  for(const g of groups){const i=g.indexOf(name);if(i<0)continue;if(arch==='x86'&&(i===0||i===3&&['spl','bpl','sil','dil'].includes(name)))return null;return {name,bank:g[arch==='x86'?1:0],bits:[64,32,16,8,8][i],shift:i===4?8:0};}
  const m=arch==='x86-64'&&name.match(/^(r(?:[89]|1[0-5]))(d|w|b)?$/);return m?{name,bank:m[1],bits:{d:32,w:16,b:8}[m[2]]||64,shift:0}:null;
 }
 function expression(ast){return ast.kind==='move'?ast.operands[0].text:'('+ast.operands[0].text+' '+ast.operator+' '+ast.operands[1].text+')';}
 function block(arch,id,incoming={}){
  const facts=new Map(),versions=new Map();let steps=0,predicate=null;
  const bankBits=arch==='x86'?32:64;
  for(const [bank,constant]of Object.entries(incoming))facts.set(bank,{id:id+'_in_'+bank,bits:bankBits,constant,fromCFG:true});
  function read(token,bits){
   const n=imm(token);if(n!==null)return {text:hex(n&mask(bits)),constant:hex(n&mask(bits)),bits,kind:'constant',definition:null};
   const r=register(token,arch);if(!r)return null;
   const f=facts.get(r.bank),value=r.bank==='zero'?0n:f?.constant!==null&&f?.constant!==undefined?(BigInt(f.constant)>>BigInt(r.shift))&mask(r.bits):null;
   let text=f?.id||id+'_unknown_'+r.bank;
   if(r.shift)text='('+text+' >> '+r.shift+')';
   if(r.bits!==(f?.bits|| (arch==='x86'?32:64))||r.shift)text='u'+r.bits+'('+text+')';
   if(r.bank==='zero')text='0x0';
   return {text,constant:value===null?null:hex(value),bits:r.bits,kind:'register',definition:f?.id||null,fromCFG:!!f?.fromCFG};
  }
  function assign(r,ast,constant,row){
   const rendered=expression(ast);
   const version=(versions.get(r.bank)||0)+1;versions.set(r.bank,version);
   const name=id+'_'+r.bank+'_'+version;
   const fromCFG=ast.operands.some(v=>v.fromCFG);
   if(r.bank!=='zero')facts.set(r.bank,{id:name,bits:r.bits,constant,fromCFG});
   row.operation='assign';row.destination=name;row.bits=r.bits;row.ast=ast;row.expression=rendered;row.constant=constant;
   row.fromCFG=fromCFG;
   row.text='u'+r.bits+' '+name+' = u'+r.bits+'('+rendered+');'+(constant!==null?' // '+constant:'');
   row.evidence='Width-bounded assignment for this supported operand form; incoming facts require CFG agreement';return row;
  }
  function guard(kind,relation,a,b,source){
   const zero=kind==='test',operator=relation==='eq'?'==':'!=',text=zero?'(('+a.text+' & '+b.text+') '+operator+' 0x0)':'('+a.text+' '+operator+' '+b.text+')';
   let outcome=null;if(a.constant!==null&&b.constant!==null){const x=BigInt(a.constant),y=BigInt(b.constant),equal=zero?(x&y)===0n:x===y;outcome=relation==='eq'?equal:!equal;}
   return {kind,relation,bits:a.bits,left:a,right:b,source,text,outcome};
  }
  return {constants(){return Object.fromEntries([...facts].filter(([,v])=>v.constant!==null).map(([k,v])=>[k,v.constant]));},step(i){
   if(++steps>MAX_FUNCTION_ROWS)throw Error('IR block row bound exceeded');
   const row={address:i.address,offset:i.offset,operation:'opaque',ast:null,guard:null,fromCFG:false,bits:null,destination:null,expression:null,constant:null,uses:[],text:'opaque('+JSON.stringify(i.mnemonic+' '+i.operands)+');',evidence:'Unsupported instruction or operand form: register and guard facts cleared',indirectTarget:null};
   const m=i.mnemonic.toLowerCase(),args=i.operands.split(',').map(s=>s.trim()),r=register(args[0]||'',arch),writable=r&&r.shift===0&&[32,64].includes(r.bits);
   const use=x=>{if(x?.definition&&!row.uses.includes(x.definition))row.uses.push(x.definition);if(x?.fromCFG)row.fromCFG=true;return x;};
   const get=(s,bits)=>use(read(s,bits));
   if(i.call||i.jump){
    let target=i.targetAddress;
    if(!target){const plain=args.length===1&&(arch==='arm64'?['blr','br'].includes(m):['call','jmp'].includes(m)),operand=plain?register(args[0]||'',arch):null,v=operand?get(args[0],operand.bits):null;if(v?.constant!==null&&v?.constant!==undefined)row.indirectTarget=v.constant;target=v?.text||'unresolved_target';}
    row.operation=i.call?'call':'branch';row.expression=target;row.evidence=i.targetAddress?'Capstone direct control target':row.indirectTarget?'Bounded register constant candidate; not a verified destination':'Indirect target unresolved';
    if(i.conditional){
     const relation=['je','jz','b.eq'].includes(m)?'eq':['jne','jnz','b.ne'].includes(m)?'ne':null;
     if(relation&&predicate){const a=use(predicate.left),b=use(predicate.right);row.guard=guard(predicate.kind,relation,a,b,predicate.source);}
     if(arch==='arm64'&&['cbz','cbnz'].includes(m)&&args.length===2){const reg=register(args[0],arch),a=reg&&get(args[0],reg.bits);if(a&&[32,64].includes(a.bits))row.guard=guard('zero',m==='cbz'?'eq':'ne',a,{kind:'constant',text:'0x0',constant:'0x0',bits:a.bits,definition:null,fromCFG:false},i.address);}
    }
    const destination=i.targetAddress?'L_'+i.targetAddress.slice(2):'indirect('+target+')';
    row.text=i.call?'call_candidate('+target+');':i.conditional?'if ('+(row.guard?.text||'condition('+JSON.stringify(m)+')')+') goto '+destination+';':'goto '+destination+';';
    if(row.guard)row.text+=' // guard only; CFG edges are not pruned';
    if(i.call){facts.clear();predicate=null;row.text+=' // call effects unknown; facts cleared';}
    else if(arch!=='arm64'&&!/^(?:jmp|j(?:e|z|ne|nz|a|ae|b|be|c|nc|g|ge|l|le|o|no|p|np|pe|po|s|ns|cxz|ecxz|rcxz))$/.test(m)){facts.clear();predicate=null;row.text+=' // unmodeled control side effects; facts cleared';}
    return row;
   }
   if(i.ret){const reg=arch==='arm64'?'x0':arch==='x86'?'eax':'rax',v=get(reg,arch==='x86'?32:64);row.operation='return';row.expression=v.text;row.constant=v.constant;row.evidence='Return register shown by conventional ABI only; no recovered signature';row.text='return_site('+v.text+'); // conventional return register, signature unknown';return row;}
   if(m==='nop'){row.operation='nop';row.text='/* nop */';row.evidence='No register effect';return row;}
   if(['cmp','test'].includes(m)&&args.length===2&&r&&[32,64].includes(r.bits)&&(m!=='test'||arch!=='arm64')){
    const a=get(args[0],r.bits),b=get(args[1],r.bits);
    if(a&&b&&a.bits===b.bits){predicate={kind:m==='test'?'test':'compare',left:a,right:b,source:i.address};row.operation='compare';row.bits=r.bits;row.expression=m+'('+a.text+', '+b.text+')';row.text='flags_zero = '+m+'_u'+r.bits+'('+a.text+', '+b.text+');';row.evidence='Only zero/equality guard semantics retained within this block; no branch pruning';return row;}
   }
   if(writable&&args.length===2&&['mov','movabs','adr','adrp'].includes(m)){
    if(['adr','adrp'].includes(m)&&arch!=='arm64'){facts.clear();predicate=null;return row;}
    const v=get(args[1],r.bits);if(v&&(v.kind==='constant'||v.bits===r.bits))return assign(r,{kind:'move',width:r.bits,operands:[v]},v.constant,row);
   }
   if(writable&&m==='lea'&&arch!=='arm64'&&args.length===2){
    const match=args[1].match(/^\[rip(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]$/i);
    if(match&&r.bits===64){const n=BigInt(i.address)+BigInt(i.size)+(match[2]?BigInt(match[2])*(match[1]==='-'?-1n:1n):0n),v=hex(n&mask(64));return assign(r,{kind:'move',width:64,operands:[{kind:'constant',text:v,constant:v,bits:64,definition:null}]},v,row);}
   }
   const operators={add:'+',sub:'-',and:'&',orr:'|',or:'|',eor:'^',xor:'^'};
   if(writable&&operators[m]&&(arch==='arm64'?args.length===3:args.length===2)){
    if(arch!=='arm64')predicate=null;
    const a=get(arch==='arm64'?args[1]:args[0],r.bits),b=get(args.at(-1),r.bits);
    if(a&&b&&a.bits===r.bits&&b.bits===r.bits){
     let value=null;if(a.constant!==null&&b.constant!==null){const x=BigInt(a.constant),y=BigInt(b.constant);value=hex(({'+':()=>x+y,'-':()=>x-y,'&':()=>x&y,'|':()=>x|y,'^':()=>x^y}[operators[m]]()&mask(r.bits)));}
     else if(['^','-'].includes(operators[m])&&a.kind==='register'&&b.kind==='register'&&a.text===b.text)value='0x0';
     return assign(r,{kind:'binary',operator:operators[m],width:r.bits,operands:[a,b]},value,row);
    }
   }
   // No guessed preservation across memory, partial-register, SIMD, flag, stack or unknown effects.
   facts.clear();predicate=null;return row;
  }};
 }
 function cfgAgreement(f,architecture,options={}){
  const blocks=f.blocks.slice(0,MAX_BLOCKS),byStart=new Map(blocks.map(b=>[b.start,b])),pred=new Map(blocks.map(b=>[b.start,new Set()])),next=new Map(blocks.map(b=>[b.start,[]]));
  for(const b of blocks)for(const e of b.edges)if(e.resolved&&byStart.has(e.to)){pred.get(e.to).add(b.start);if(!next.get(b.start).includes(e.to))next.get(b.start).push(e.to);}
  const reached=new Set(),pending=[f.entry];while(pending.length){const start=pending.pop();if(reached.has(start)||!byStart.has(start))continue;reached.add(start);pending.push(...next.get(start));}
  const maxTransfers=Math.min(options.maxTransfers??FLOW_LIMITS.transfers,FLOW_LIMITS.transfers),maxVisits=Math.min(options.maxInstructionVisits??FLOW_LIMITS.instructionVisits,FLOW_LIMITS.instructionVisits),budget=options.budget||{remaining:FLOW_LIMITS.sharedInstructionVisits};
  const states=new Map(blocks.map(b=>[b.start,null])),inputs=new Map(),conflicts=new Map();let transfers=0,instructionVisits=0,status='converged',reason='Agreement over all retained reachable predecessors; no branch pruning';
  function meet(start){
   if(start===f.entry)return {facts:{},conflicts:[]};
   const ready=[...pred.get(start)].filter(p=>reached.has(p)&&states.get(p)!==null).map(p=>states.get(p));
   const facts={},gaps=[];for(const bank of [...new Set(ready.flatMap(s=>Object.keys(s)))].sort()){
    if(ready.some(s=>!Object.hasOwn(s,bank)))gaps.push({register:bank,reason:'unknown-on-a-predecessor'});
    else if(ready.some(s=>s[bank]!==ready[0][bank]))gaps.push({register:bank,reason:'different-predecessor-values'});
    else facts[bank]=ready[0][bank];
   }return {facts,conflicts:gaps};
  }
  const incomplete=f.truncated||blocks.length!==f.blocks.length||!byStart.has(f.entry);
  const indirect=f.instructions.some(i=>i.jump&&!i.targetAddress);
  const unresolvedEdge=blocks.some(b=>b.edges.some(e=>!e.resolved||!byStart.has(e.to)));
  const fallthrough=blocks.some(b=>{const last=b.instructions.at(-1);return last&&!last.stop&&!last.jump&&!b.edges.length;});
  if(incomplete){status='block-local-fallback';reason='Recovery is truncated or entry/block coverage is incomplete';}
  else if(indirect||fallthrough||unresolvedEdge){status='block-local-fallback';reason=indirect?'Unresolved indirect branch may add unknown incoming paths':unresolvedEdge?'Branch destination is outside the retained CFG':'Unmodeled fallthrough at the recovered range boundary';}
  else{
   const queue=[f.entry],queued=new Set(queue);
   while(queue.length){const start=queue.shift();queued.delete(start);const b=byStart.get(start);
    if(transfers>=maxTransfers||instructionVisits+b.instructions.length>maxVisits||budget.remaining<b.instructions.length){status='budget-fallback';reason='CFG work budget reached; all inter-block facts discarded';break;}
    const merged=meet(start),tracker=block(architecture,'b'+blocks.indexOf(b),merged.facts);
    for(const i of b.instructions)tracker.step(i);
    transfers++;instructionVisits+=b.instructions.length;budget.remaining-=b.instructions.length;
    const output=tracker.constants(),previous=states.get(start),signature=s=>JSON.stringify(Object.entries(s).sort(([a],[b])=>a.localeCompare(b)));
    states.set(start,output);if(previous===null||signature(previous)!==signature(output))for(const to of next.get(start))if(!queued.has(to)){queue.push(to);queued.add(to);}
   }
  }
  for(const b of blocks){if(status==='converged'&&reached.has(b.start)){const merged=meet(b.start);inputs.set(b.start,merged.facts);conflicts.set(b.start,merged.conflicts);}else{inputs.set(b.start,{});conflicts.set(b.start,[]);}}
  return {status,reason,transfers,instructionVisits,limits:{transfers:maxTransfers,instructionVisits:maxVisits,sharedInstructionVisits:FLOW_LIMITS.sharedInstructionVisits},inputs,conflicts,pred,reached};
 }
 function liftFunction(f,architecture,options={}){
  const agreement=cfgAgreement(f,architecture,options),rows=[],indirectCandidates=[],summaries=[];let count=0,lifted=0;
  const bits=architecture==='x86'?32:64;
  for(const [bIndex,b]of f.blocks.slice(0,MAX_BLOCKS).entries()){
   const incoming=agreement.inputs.get(b.start)||{},id='b'+bIndex,tracker=block(architecture,id,incoming);
   for(const i of b.instructions){if(count++>=MAX_FUNCTION_ROWS)break;const row=tracker.step(i);row.block=b.start;rows.push(row);if(row.operation!=='opaque')lifted++;
    if(row.indirectTarget)indirectCandidates.push({from:i.address,fromOffset:i.offset,to:row.indirectTarget,kind:i.call?'call-candidate':'branch-candidate',block:b.start,evidence:row.evidence,provenance:row.fromCFG?'cfg-agreement':'block-local',targetOffset:null,admittedAsSeed:false});
   }
   summaries.push({start:b.start,knownEdgeReachable:agreement.reached.has(b.start),predecessors:[...agreement.pred.get(b.start)],inputs:Object.entries(incoming).map(([register,constant])=>({register,bits,constant,definition:id+'_in_'+register})),outputs:Object.entries(tracker.constants()).map(([register,constant])=>({register,bits,constant})),conflicts:agreement.conflicts.get(b.start)||[]});
  }
  const {status,reason,transfers,instructionVisits,limits}=agreement;
  return {schema:'browser-lab-cfg-ir-v2',engine:'Browser Lab bounded IR',scope:'CFG-agreed register constants over retained explicit edges; guards local to a block; no source types, memory model or whole-program reachability proof',rows,indirectCandidates,coverage:{rows:rows.length,lifted,opaque:rows.length-lifted},dataflow:{status,reason,transfers,instructionVisits,limits,blocks:summaries},truncated:f.blocks.length>MAX_BLOCKS||count>MAX_FUNCTION_ROWS};
 }
 function pseudocode(f){
  if(!f.lifted)return '// Saved report has no lifted IR. Run recovery to create one.';
  const d=f.lifted.dataflow,lines=['// Browser Lab bounded IR pseudocode · HEURISTIC, not recovered C source','// '+f.lifted.scope,'// '+f.lifted.coverage.lifted+'/'+f.lifted.coverage.rows+' rows lifted; '+f.lifted.coverage.opaque+' opaque. '+(d?'Equality guards are local; CFG edges are not pruned.':'Branch conditions are not reconstructed.'),'candidate_function_'+f.entry.slice(2)+'() {'];let prior;
  if(d)lines.push('  // Data flow: '+d.status+' · '+d.reason+' · '+d.transfers+' transfers');
  for(const row of f.lifted.rows){if(row.block!==prior){
   const b=d?.blocks.find(b=>b.start===row.block);lines.push('  L_'+row.block.slice(2)+':');
   if(b?.inputs.length)for(const v of b.inputs)lines.push('    u'+v.bits+' '+v.definition+' = merge_agreed_u'+v.bits+'('+v.constant+'); // all retained reachable predecessors agree');
   else lines.push('    // incoming registers unknown'+(d&&d.status!=='converged'?' (block-local fallback)':''));
   for(const c of b?.conflicts||[])lines.push('    // '+c.register+' unknown: '+c.reason);
   prior=row.block;
  }lines.push('    '+row.text+' /* '+row.address+' */');}lines.push('}');return lines.join('\n');
 }
 function validateFlow(lifted,f){
  const d=lifted.dataflow,starts=new Set(f.blocks.map(b=>b.start)),instructions=new Set(f.instructions.map(i=>i.address)),instructionBlock=new Map(f.blocks.flatMap(b=>b.instructions.map(i=>[i.address,b.start])));
  const text=(s,n)=>typeof s==='string'&&s.length<=n,addr=s=>typeof s==='string'&&/^0x[0-9a-f]{1,16}$/i.test(s),uint=(v,max)=>Number.isInteger(v)&&v>=0&&v<=max;
  const bank=name=>typeof name==='string'&&['x86','x86-64','arm64'].some(arch=>register(name,arch)?.bank===name)&&name!=='zero';
  const fact=(v,definition)=>v&&bank(v.register)&&[32,64].includes(v.bits)&&addr(v.constant)&&BigInt(v.constant)<=mask(v.bits)&&(!definition||text(v.definition,80)&&/^[a-zA-Z][a-zA-Z0-9_]*$/.test(v.definition));
  const leaf=v=>v&&['register','constant'].includes(v.kind)&&[32,64].includes(v.bits)&&text(v.text,160)&&(v.constant===null||addr(v.constant)&&BigInt(v.constant)<=mask(v.bits))&&(v.definition===null||text(v.definition,80));
  if(!d||!['converged','block-local-fallback','budget-fallback'].includes(d.status)||!text(d.reason,300)||!uint(d.transfers,FLOW_LIMITS.transfers)||!uint(d.instructionVisits,FLOW_LIMITS.instructionVisits)||!d.limits||!uint(d.limits.transfers,FLOW_LIMITS.transfers)||!uint(d.limits.instructionVisits,FLOW_LIMITS.instructionVisits)||d.transfers>d.limits.transfers||d.instructionVisits>d.limits.instructionVisits||d.limits.sharedInstructionVisits!==FLOW_LIMITS.sharedInstructionVisits||!Array.isArray(d.blocks)||d.blocks.length!==f.blocks.length||d.blocks.length>MAX_BLOCKS)throw Error('Invalid CFG data-flow metadata');
  const seen=new Set();
  for(const b of d.blocks){
   if(!b||!starts.has(b.start)||seen.has(b.start)||typeof b.knownEdgeReachable!=='boolean'||!Array.isArray(b.predecessors)||b.predecessors.length>MAX_BLOCKS||new Set(b.predecessors).size!==b.predecessors.length||b.predecessors.some(p=>!starts.has(p))||!Array.isArray(b.inputs)||b.inputs.length>40||!b.inputs.every(v=>fact(v,true))||!Array.isArray(b.outputs)||b.outputs.length>40||!b.outputs.every(v=>fact(v,false))||new Set(b.inputs.map(v=>v.register)).size!==b.inputs.length||new Set(b.outputs.map(v=>v.register)).size!==b.outputs.length||!Array.isArray(b.conflicts)||b.conflicts.length>40||b.conflicts.some(v=>!v||!bank(v.register)||!['unknown-on-a-predecessor','different-predecessor-values'].includes(v.reason))||d.status!=='converged'&&b.inputs.length)throw Error('Invalid CFG block facts');seen.add(b.start);
  }
  for(const r of lifted.rows){
   if(typeof r.fromCFG!=='boolean'||r.guard===undefined||d.status!=='converged'&&r.fromCFG)throw Error('Missing CFG row provenance');
   const g=r.guard;if(g&&(r.operation!=='branch'||!['compare','test','zero'].includes(g.kind)||!['eq','ne'].includes(g.relation)||![32,64].includes(g.bits)||!leaf(g.left)||!leaf(g.right)||g.left.bits!==g.bits||g.right.bits!==g.bits||!instructions.has(g.source)||instructionBlock.get(g.source)!==r.block||!text(g.text,600)||!(g.outcome===null||typeof g.outcome==='boolean')))throw Error('Invalid local branch guard');
  }
  for(const r of lifted.indirectCandidates)if(!['block-local','cfg-agreement'].includes(r.provenance))throw Error('Invalid indirect candidate provenance');
 }
 function validate(lifted,f){
  if(!lifted||!['browser-lab-block-ir-v1','browser-lab-cfg-ir-v2'].includes(lifted.schema)||lifted.engine!=='Browser Lab bounded IR'||typeof lifted.scope!=='string'||lifted.scope.length>300||!Array.isArray(lifted.rows)||lifted.rows.length>MAX_FUNCTION_ROWS||!Array.isArray(lifted.indirectCandidates)||lifted.indirectCandidates.length>MAX_FUNCTION_ROWS)throw Error('Invalid bounded IR');
  const instructions=new Map(f.instructions.map(i=>[i.address,i.offset])),addresses=new Set(f.blocks.map(b=>b.start)),hexString=x=>typeof x==='string'&&/^0x[0-9a-f]{1,16}$/i.test(x),str=(x,n)=>typeof x==='string'&&x.length<=n;const seen=new Set();
  for(const r of lifted.rows){if(!r||!instructions.has(r.address)||instructions.get(r.address)!==r.offset||seen.has(r.address)||!addresses.has(r.block)||(!['assign','opaque','call','branch','return','nop','compare'].includes(r.operation)||r.operation==='compare'&&lifted.schema!=='browser-lab-cfg-ir-v2')||!(r.bits===null||[32,64].includes(r.bits))||!(r.constant===null||hexString(r.constant))||!(r.indirectTarget===null||hexString(r.indirectTarget))||!(r.destination===null||str(r.destination,80))||!(r.expression===null||str(r.expression,600))||!str(r.text,1200)||!str(r.evidence,300)||!Array.isArray(r.uses)||r.uses.length>2||r.uses.some(u=>!str(u,80)))throw Error('Invalid IR row');if(r.ast){const a=r.ast;if(!['move','binary'].includes(a.kind)||a.width!==r.bits||!Array.isArray(a.operands)||a.operands.length!==(a.kind==='move'?1:2)||a.kind==='binary'&&!['+','-','&','|','^'].includes(a.operator)||a.operands.some(v=>!v||!['register','constant'].includes(v.kind)||!str(v.text,160)||![8,16,32,64].includes(v.bits)||!(v.constant===null||hexString(v.constant))||!(v.definition===null||str(v.definition,80))))throw Error('Invalid IR expression');}else if(r.operation==='assign')throw Error('Missing IR expression');seen.add(r.address);}
  for(const r of lifted.indirectCandidates)if(!r||!instructions.has(r.from)||instructions.get(r.from)!==r.fromOffset||!hexString(r.to)||!['call-candidate','branch-candidate'].includes(r.kind)||!addresses.has(r.block)||typeof r.admittedAsSeed!=='boolean'||!(r.targetOffset===null||Number.isInteger(r.targetOffset)&&r.targetOffset>=0)||!str(r.evidence,300))throw Error('Invalid IR target candidate');
  if(!lifted.coverage||lifted.coverage.rows!==lifted.rows.length||!Number.isInteger(lifted.coverage.lifted)||lifted.coverage.lifted<0||lifted.coverage.lifted>lifted.rows.length||lifted.coverage.opaque!==lifted.rows.length-lifted.coverage.lifted)throw Error('Invalid IR coverage');if(lifted.schema==='browser-lab-cfg-ir-v2')validateFlow(lifted,f);return lifted;
 }
 const api={block,liftFunction,pseudocode,register,validate,FLOW_LIMITS,LIMITS:{rows:MAX_ROWS,rowsPerFunction:MAX_FUNCTION_ROWS,blocks:MAX_BLOCKS}};root.GhidraIR=api;if(typeof module==='object'&&module.exports)module.exports=api;
})(globalThis);
