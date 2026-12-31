/* Browser Lab block-local bit-vector IR. Calculator-style expression trees, machine domains. */
(function(root){
 'use strict';
 const MAX_ROWS=4096,MAX_FUNCTION_ROWS=1024,MAX_BLOCKS=128;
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
 function block(arch,id){
  const facts=new Map(),versions=new Map();let steps=0;
  function read(token,bits){
   const n=imm(token);if(n!==null)return {text:hex(n&mask(bits)),constant:hex(n&mask(bits)),bits,kind:'constant',definition:null};
   const r=register(token,arch);if(!r)return null;
   const f=facts.get(r.bank),value=r.bank==='zero'?0n:f?.constant!==null&&f?.constant!==undefined?(BigInt(f.constant)>>BigInt(r.shift))&mask(r.bits):null;
   let text=f?.id||'input_'+r.bank;
   if(r.shift)text='('+text+' >> '+r.shift+')';
   if(r.bits!==(f?.bits|| (arch==='x86'?32:64))||r.shift)text='u'+r.bits+'('+text+')';
   if(r.bank==='zero')text='0x0';
   return {text,constant:value===null?null:hex(value),bits:r.bits,kind:'register',definition:f?.id||null};
  }
  function assign(r,ast,constant,row){
   const rendered=expression(ast);
   const version=(versions.get(r.bank)||0)+1;versions.set(r.bank,version);
   const name=id+'_'+r.bank+'_'+version;
   if(r.bank!=='zero')facts.set(r.bank,{id:name,bits:r.bits,constant});
   row.operation='assign';row.destination=name;row.bits=r.bits;row.ast=ast;row.expression=rendered;row.constant=constant;
   row.text='u'+r.bits+' '+name+' = u'+r.bits+'('+rendered+');'+(constant!==null?' // '+constant:'');
   row.evidence='Exact width-bounded assignment for this supported operand form; local to this block';return row;
  }
  return {step(i){
   if(++steps>MAX_FUNCTION_ROWS)throw Error('IR block row bound exceeded');
   const row={address:i.address,offset:i.offset,operation:'opaque',ast:null,bits:null,destination:null,expression:null,constant:null,uses:[],text:'opaque('+JSON.stringify(i.mnemonic+' '+i.operands)+');',evidence:'Unsupported instruction or operand form: register facts cleared',indirectTarget:null};
   const m=i.mnemonic.toLowerCase(),args=i.operands.split(',').map(s=>s.trim()),r=register(args[0]||'',arch),writable=r&&r.shift===0&&[32,64].includes(r.bits);
   const use=x=>{if(x?.definition&&!row.uses.includes(x.definition))row.uses.push(x.definition);return x;};
   const get=(s,bits)=>use(read(s,bits));
   if(i.call||i.jump){
    let target=i.targetAddress;
    if(!target){const plain=args.length===1&&(arch==='arm64'?['blr','br'].includes(m):['call','jmp'].includes(m)),operand=plain?register(args[0]||'',arch):null,v=operand?get(args[0],operand.bits):null;if(v?.constant!==null&&v?.constant!==undefined)row.indirectTarget=v.constant;target=v?.text||'unresolved_target';}
    row.operation=i.call?'call':'branch';row.expression=target;row.evidence=i.targetAddress?'Capstone direct control target':row.indirectTarget?'Block-local register constant candidate; not a verified destination':'Indirect target unresolved';
    row.text=i.call?'call_candidate('+target+');':i.conditional?'if (condition('+JSON.stringify(m)+')) goto '+(i.targetAddress?'L_'+i.targetAddress.slice(2):'indirect('+target+')')+';':'goto '+(i.targetAddress?'L_'+i.targetAddress.slice(2):'indirect('+target+')')+';';
    if(i.call){facts.clear();row.text+=' // call effects unknown; facts cleared';}return row;
   }
   if(i.ret){const reg=arch==='arm64'?'x0':arch==='x86'?'eax':'rax',v=get(reg,arch==='x86'?32:64);row.operation='return';row.expression=v.text;row.constant=v.constant;row.evidence='Return register shown by conventional ABI only; no recovered signature';row.text='return_site('+v.text+'); // conventional return register, signature unknown';return row;}
   if(m==='nop'){row.operation='nop';row.text='/* nop */';row.evidence='No register effect';return row;}
   if(writable&&args.length===2&&['mov','movabs','adr','adrp'].includes(m)){
    if(['adr','adrp'].includes(m)&&arch!=='arm64'){facts.clear();return row;}
    const v=get(args[1],r.bits);if(v&&(v.kind==='constant'||v.bits===r.bits))return assign(r,{kind:'move',width:r.bits,operands:[v]},v.constant,row);
   }
   if(writable&&m==='lea'&&arch!=='arm64'&&args.length===2){
    const match=args[1].match(/^\[rip(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]$/i);
    if(match&&r.bits===64){const n=BigInt(i.address)+BigInt(i.size)+(match[2]?BigInt(match[2])*(match[1]==='-'?-1n:1n):0n),v=hex(n&mask(64));return assign(r,{kind:'move',width:64,operands:[{kind:'constant',text:v,constant:v,bits:64,definition:null}]},v,row);}
   }
   const operators={add:'+',sub:'-',and:'&',orr:'|',or:'|',eor:'^',xor:'^'};
   if(writable&&operators[m]&&(arch==='arm64'?args.length===3:args.length===2)){
    const a=get(arch==='arm64'?args[1]:args[0],r.bits),b=get(args.at(-1),r.bits);
    if(a&&b&&a.bits===r.bits&&b.bits===r.bits){
     let value=null;if(a.constant!==null&&b.constant!==null){const x=BigInt(a.constant),y=BigInt(b.constant);value=hex(({'+':()=>x+y,'-':()=>x-y,'&':()=>x&y,'|':()=>x|y,'^':()=>x^y}[operators[m]]()&mask(r.bits)));}
     else if(['^','-'].includes(operators[m])&&a.kind==='register'&&b.kind==='register'&&a.text===b.text)value='0x0';
     return assign(r,{kind:'binary',operator:operators[m],width:r.bits,operands:[a,b]},value,row);
    }
   }
   // No guessed preservation across memory, partial-register, SIMD, flag, stack or unknown effects.
   facts.clear();return row;
  }};
 }
 function liftFunction(f,architecture){
  let count=0,lifted=0;const rows=[],indirectCandidates=[];
  for(const [bIndex,b]of f.blocks.slice(0,MAX_BLOCKS).entries()){
   const tracker=block(architecture,'b'+bIndex);
   for(const i of b.instructions){if(count++>=MAX_FUNCTION_ROWS)break;const row=tracker.step(i);row.block=b.start;rows.push(row);if(row.operation!=='opaque')lifted++;if(row.indirectTarget)indirectCandidates.push({from:i.address,fromOffset:i.offset,to:row.indirectTarget,kind:i.call?'call-candidate':'branch-candidate',block:b.start,evidence:row.evidence,targetOffset:null,admittedAsSeed:false});}
  }
  return {schema:'browser-lab-block-ir-v1',engine:'Browser Lab bounded IR',scope:'Block-local bit-vectors; no cross-block phi, memory model, source-type or signature recovery',rows,indirectCandidates,coverage:{rows:rows.length,lifted,opaque:rows.length-lifted},truncated:f.blocks.length>MAX_BLOCKS||count>MAX_FUNCTION_ROWS};
 }
 function pseudocode(f){
  if(!f.lifted)return '// Saved report has no lifted IR. Run recovery to create one.';
  const lines=['// Browser Lab bounded IR pseudocode · HEURISTIC, not recovered C source','// '+f.lifted.scope,'// '+f.lifted.coverage.lifted+'/'+f.lifted.coverage.rows+' rows lifted; '+f.lifted.coverage.opaque+' opaque. Branch conditions are not reconstructed.','candidate_function_'+f.entry.slice(2)+'() {'];let prior;
  for(const row of f.lifted.rows){if(row.block!==prior){lines.push('  L_'+row.block.slice(2)+': // new block: incoming register values are unknown');prior=row.block;}lines.push('    '+row.text+' /* '+row.address+' */');}lines.push('}');return lines.join('\n');
 }
 function validate(lifted,f){
  if(!lifted||lifted.schema!=='browser-lab-block-ir-v1'||lifted.engine!=='Browser Lab bounded IR'||typeof lifted.scope!=='string'||lifted.scope.length>300||!Array.isArray(lifted.rows)||lifted.rows.length>MAX_FUNCTION_ROWS||!Array.isArray(lifted.indirectCandidates)||lifted.indirectCandidates.length>MAX_FUNCTION_ROWS)throw Error('Invalid bounded IR');
  const instructions=new Map(f.instructions.map(i=>[i.address,i.offset])),addresses=new Set(f.blocks.map(b=>b.start)),hexString=x=>typeof x==='string'&&/^0x[0-9a-f]{1,16}$/i.test(x),str=(x,n)=>typeof x==='string'&&x.length<=n;const seen=new Set();
  for(const r of lifted.rows){if(!r||!instructions.has(r.address)||instructions.get(r.address)!==r.offset||seen.has(r.address)||!addresses.has(r.block)||!['assign','opaque','call','branch','return','nop'].includes(r.operation)||!(r.bits===null||[32,64].includes(r.bits))||!(r.constant===null||hexString(r.constant))||!(r.indirectTarget===null||hexString(r.indirectTarget))||!(r.destination===null||str(r.destination,80))||!(r.expression===null||str(r.expression,600))||!str(r.text,1200)||!str(r.evidence,300)||!Array.isArray(r.uses)||r.uses.length>2||r.uses.some(u=>!str(u,80)))throw Error('Invalid IR row');if(r.ast){const a=r.ast;if(!['move','binary'].includes(a.kind)||a.width!==r.bits||!Array.isArray(a.operands)||a.operands.length!==(a.kind==='move'?1:2)||a.kind==='binary'&&!['+','-','&','|','^'].includes(a.operator)||a.operands.some(v=>!v||!['register','constant'].includes(v.kind)||!str(v.text,160)||![8,16,32,64].includes(v.bits)||!(v.constant===null||hexString(v.constant))||!(v.definition===null||str(v.definition,80))))throw Error('Invalid IR expression');}else if(r.operation==='assign')throw Error('Missing IR expression');seen.add(r.address);}
  for(const r of lifted.indirectCandidates)if(!r||!instructions.has(r.from)||instructions.get(r.from)!==r.fromOffset||!hexString(r.to)||!['call-candidate','branch-candidate'].includes(r.kind)||!addresses.has(r.block)||typeof r.admittedAsSeed!=='boolean'||!(r.targetOffset===null||Number.isInteger(r.targetOffset)&&r.targetOffset>=0)||!str(r.evidence,300))throw Error('Invalid IR target candidate');
  if(!lifted.coverage||lifted.coverage.rows!==lifted.rows.length||!Number.isInteger(lifted.coverage.lifted)||lifted.coverage.lifted<0||lifted.coverage.lifted>lifted.rows.length||lifted.coverage.opaque!==lifted.rows.length-lifted.coverage.lifted)throw Error('Invalid IR coverage');return lifted;
 }
 const api={block,liftFunction,pseudocode,register,validate,LIMITS:{rows:MAX_ROWS,rowsPerFunction:MAX_FUNCTION_ROWS,blocks:MAX_BLOCKS}};root.GhidraIR=api;if(typeof module==='object'&&module.exports)module.exports=api;
})(globalThis);
