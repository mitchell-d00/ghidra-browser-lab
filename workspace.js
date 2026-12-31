// Local, explicit IndexedDB persistence. No network or code execution.
(function(root) {
  'use strict';
  const DB='ghidra-browser-lab-v1';let connection;
  function open() {
    if(connection)return connection;
    connection=new Promise((resolve,reject)=>{
      if(!root.indexedDB){reject(Error('IndexedDB is unavailable'));return;}
      const request=indexedDB.open(DB,1);
      request.onupgradeneeded=()=>request.result.createObjectStore('workspaces',{keyPath:'id'});
      request.onsuccess=()=>{const db=request.result;db.onversionchange=()=>{db.close();connection=null;};resolve(db);};
      request.onerror=()=>{connection=null;reject(request.error);};
      request.onblocked=()=>{connection=null;reject(Error('Close other lab tabs to open local storage'));};
    });
    return connection;
  }
  async function transact(mode,operation) {
    const db=await open();
    return new Promise((resolve,reject)=>{
      const tx=db.transaction('workspaces',mode);let result;
      const request=operation(tx.objectStore('workspaces'));
      request.onsuccess=()=>{result=request.result;};
      tx.oncomplete=()=>resolve(result);
      tx.onerror=()=>reject(tx.error||Error('Workspace save failed'));
      tx.onabort=()=>reject(tx.error||Error('Workspace transaction aborted'));
    });
  }
  function validateReport(g) {
    if(!g || g.schema!=='browser-lab-ghidra-v1'||!Array.isArray(g.functions)||g.functions.length>50)throw Error('Invalid Ghidra report');
    const rows=(value,limit)=>value===undefined||(Array.isArray(value)&&value.length<=limit&&value.every(r=>r&&typeof r==='object'));
    if(!rows(g.symbols,512)||!rows(g.memory,512)||g.functions.some(f=>!f||typeof f.name!=='string'||typeof f.entry!=='string'||typeof f.decompiled!=='string'||f.decompiled.length>28000||!Array.isArray(f.instructions)||!rows(f.instructions,120)||['variables','callers','callees','references','blocks'].some(k=>!rows(f[k],256))))throw Error('Invalid Ghidra report limits or rows');
    if(g.annotationTargets!==undefined)GhidraExchange.validateTargets(g.annotationTargets);
    return g;
  }
  function validateDisassembly(c,length,inputBytes){
    const address=v=>typeof v==='string'&&/^0x[0-9a-f]{1,16}$/i.test(v);
    const instruction=i=>i&&Number.isInteger(i.offset)&&i.offset>=0&&Number.isInteger(i.size)&&i.size>=1&&i.size<=15&&i.offset+i.size<=length&&address(i.address)&&typeof i.mnemonic==='string'&&i.mnemonic.length<=40&&typeof i.operands==='string'&&i.operands.length<=512&&typeof i.bytes==='string'&&i.bytes.length<=44;
    const warningRows=v=>Array.isArray(v)&&v.length<=32&&v.every(x=>typeof x==='string'&&x.length<=2000);
    if(c.schema!=='browser-lab-disassembly-v1'||c.engine!=='Capstone WASM'||!Array.isArray(c.functions)||c.functions.length>64||!warningRows(c.warnings))throw Error('Invalid on-device disassembly report');
    let total=0;
    for(const f of c.functions){
      if(!f||!address(f.entry)||typeof f.name!=='string'||f.name.length>1024||!Array.isArray(f.instructions)||f.instructions.length>1024||!f.instructions.every(instruction)||!Array.isArray(f.blocks)||f.blocks.length>128||!Array.isArray(f.references)||f.references.length>1024||!warningRows(f.warnings))throw Error('Invalid candidate function');
      total+=f.instructions.length;let blockInstructions=0;
      for(const b of f.blocks){if(!b||!address(b.start)||!address(b.end)||!Array.isArray(b.instructions)||b.instructions.length>1024||!b.instructions.every(instruction)||!Array.isArray(b.edges)||b.edges.length>2||b.edges.some(e=>!e||typeof e.resolved!=='boolean'||(e.to!==null&&!address(e.to))||(e.targetAddress!==null&&!address(e.targetAddress))))throw Error('Invalid candidate block');blockInstructions+=b.instructions.length;}
      if(blockInstructions>f.instructions.length)throw Error('Oversized candidate blocks');
      if(f.references.some(r=>!r||!address(r.from)||(r.to!==null&&!address(r.to))))throw Error('Invalid candidate reference');
      if(f.lifted)GhidraIR.validate(f.lifted,f);
      if(f.ranking&&(!Number.isInteger(f.ranking.score)||f.ranking.score<0||f.ranking.score>100||typeof f.ranking.meaning!=='string'||f.ranking.meaning.length>200||!Array.isArray(f.ranking.signals)||f.ranking.signals.length>8||f.ranking.signals.some(s=>!s||typeof s.name!=='string'||s.name.length>60||!Number.isInteger(s.value)||s.value<0||s.value>100)))throw Error('Invalid candidate evidence score');
    }
    const offset=v=>Number.isInteger(v)&&v>=0&&v<length;
    if(c.crossReferences!==undefined){
      if(!Array.isArray(c.crossReferences)||c.crossReferences.length>4096||c.crossReferences.some(r=>!r||!address(r.from)||!address(r.to)||!address(r.functionEntry)||!offset(r.fromOffset)||(r.targetOffset!==null&&!offset(r.targetOffset))||typeof r.kind!=='string'||r.kind.length>40||typeof r.evidence!=='string'||r.evidence.length>200||typeof r.mapped!=='boolean'||typeof r.ambiguousMapping!=='boolean'||(r.targetName!==null&&(typeof r.targetName!=='string'||r.targetName.length>1024))||(r.stringCandidate!==null&&(typeof r.stringCandidate!=='string'||r.stringCandidate.length>160))))throw Error('Invalid cross-reference index');
    }
    if(c.unresolvedReferences!==undefined&&(!Array.isArray(c.unresolvedReferences)||c.unresolvedReferences.length>4096||c.unresolvedReferences.some(r=>!r||!address(r.from)||!address(r.functionEntry)||!offset(r.fromOffset)||typeof r.kind!=='string'||r.kind.length>40||typeof r.reason!=='string'||r.reason.length>200)))throw Error('Invalid unresolved references');
    if(c.functionIndex!==undefined&&(!Array.isArray(c.functionIndex)||c.functionIndex.length>64||c.functionIndex.some(f=>!f||!address(f.entry)||typeof f.name!=='string'||f.name.length>1024||['incomingCalls','outgoingCalls','dataReferences'].some(k=>!Number.isInteger(f[k])||f[k]<0||f[k]>4096))))throw Error('Invalid function index');
    if(c.controlTargets){const validator=root.GhidraIndirectTargets||(typeof module==='object'&&module.exports?require('./indirect-targets.js'):null);if(!validator)throw Error('Indirect candidate validator unavailable');validator.validate(c.controlTargets,c,length,inputBytes);}
    if(c.indirectSourceSha256!==undefined&&!/^[0-9a-f]{64}$/.test(c.indirectSourceSha256))throw Error('Invalid indirect candidate source pin');
    if(c.irWorkBudget){const b=c.irWorkBudget,visits=c.functions.reduce((n,f)=>n+(f.lifted?.dataflow?.instructionVisits||0),0);if(b.limit!==131072||!Number.isInteger(b.used)||b.used<0||b.used>b.limit||b.used!==visits)throw Error('Invalid shared CFG work budget');}
    if(total>4096)throw Error('Oversized disassembly report');return c;
  }
  function validateEmulation(r,length){
    const addr=v=>typeof v==='string'&&/^0x[0-9a-f]{1,16}$/i.test(v),fragment=r.fragment;
    if(r.schema!=='browser-lab-emulation-v1'||r.engine!=='Unicorn WASM'||!['x86','x86-64','arm64'].includes(r.architecture)||!Number.isInteger(r.total)||r.total<0||r.total>10000||typeof r.status!=='string'||r.status.length>40||typeof r.reason!=='string'||r.reason.length>1000||!addr(r.pc)||!fragment||!Number.isInteger(fragment.offset)||fragment.offset<0||!Number.isInteger(fragment.length)||fragment.length<1||fragment.length>65536||fragment.offset+fragment.length>length||!addr(fragment.address)||!addr(fragment.sourceAddress))throw Error('Invalid Unicorn trace');
    if(!r.registers||Object.keys(r.registers).length>40||Object.entries(r.registers).some(([k,v])=>!/^[A-Z0-9]{1,8}$/.test(k)||!addr(v))||!Array.isArray(r.trace)||r.trace.length>512||r.trace.some(t=>!t||!Number.isInteger(t.step)||t.step<1||t.step>10000||!Number.isInteger(t.offset)||t.offset<fragment.offset||t.offset>=fragment.offset+fragment.length||!addr(t.address)||!addr(t.next)||typeof t.mnemonic!=='string'||t.mnemonic.length>40||typeof t.operands!=='string'||t.operands.length>512))throw Error('Invalid Unicorn registers or trace rows');
    if(!Array.isArray(r.mappings)||r.mappings.length<3||r.mappings.length>11||r.mappings.some((m,i)=>!m||!addr(m.address)||!Number.isInteger(m.size)||m.size<1||m.size>(i<3?73728:1048576)||!['r-x','rw-','r--'].includes(m.permissions)||typeof m.name!=='string'||m.name.length>20))throw Error('Invalid Unicorn memory map');
    if(!r.guestExtensions&&r.mappings.length!==3)throw Error('Loader maps require declared guest extensions');
    if(r.guestExtensions){const x=r.guestExtensions,hexBytes=(v,n)=>typeof v==='string'&&(n===0?v==='':new RegExp('^[0-9a-f]{2}(?: [0-9a-f]{2}){'+(n-1)+'}$','i').test(v));
      if(x.schema!=='browser-lab-guest-extensions-v1'||x.initialization!=='zero-filled-before-load'||!['fragment','mapped-data'].includes(x.loaderMode)||!Array.isArray(x.hooks)||x.hooks.length>8||x.hooks.some(h=>!h||!addr(h.address)||!['memcpy','memset','strlen'].includes(h.kind)||!({x86:['cdecl32'],'x86-64':['sysv64','win64'],arm64:['aapcs64']})[r.architecture].includes(h.abi))||!Array.isArray(x.watches)||x.watches.length>4||x.watches.some(w=>!w||!addr(w.address)||!Number.isInteger(w.length)||w.length<1||w.length>32)||!Number.isInteger(x.syntheticCalls)||x.syntheticCalls<0||x.syntheticCalls>r.total||!Number.isInteger(x.hookBytes)||x.hookBytes<0||x.hookBytes>65536||!Array.isArray(x.stackStrings)||x.stackStrings.length>16||x.stackStrings.some(t=>!t||!addr(t.address)||typeof t.text!=='string'||t.text.length>80))throw Error('Invalid guest extensions');
      let dataTotal=0;for(let i=0;i<r.mappings.length;i++){const m=r.mappings[i],a=BigInt(m.address);if(a%4096n||m.size%4096||a+BigInt(m.size)>(1n<<64n)||r.mappings.slice(0,i).some(n=>a<BigInt(n.address)+BigInt(n.size)&&a+BigInt(m.size)>BigInt(n.address)))throw Error('Invalid/overlapping guest mappings');if(i>=3){dataTotal+=m.size;if(x.loaderMode!=='mapped-data'||m.permissions==='r-x'||!Number.isInteger(m.fileOffset)||m.fileOffset<0||!Number.isInteger(m.fileBytes)||m.fileBytes<0||m.fileOffset+m.fileBytes>length||!addr(m.loadAddress)||!Number.isInteger(m.memoryBytes)||m.memoryBytes<m.fileBytes||BigInt(m.loadAddress)<a||BigInt(m.loadAddress)+BigInt(m.memoryBytes)>a+BigInt(m.size))throw Error('Invalid guest data mapping');}}
      if(dataTotal>1048576)throw Error('Guest data mapping budget exceeded');
      for(const w of x.watches)if(!r.mappings.some(m=>BigInt(w.address)>=BigInt(m.address)&&BigInt(w.address)+BigInt(w.length)<=BigInt(m.address)+BigInt(m.size)))throw Error('Unmapped guest watch');
      for(const t of r.trace){if(!['native-unicorn','synthetic-hook'].includes(t.execution)||!Array.isArray(t.registerChanges)||t.registerChanges.length>40||t.registerChanges.some(d=>!d||!Object.hasOwn(r.registers,d.name)||!addr(d.before)||!addr(d.after))||!Array.isArray(t.memoryChanges)||t.memoryChanges.length>4||t.memoryChanges.some(d=>!d||!addr(d.address)||!Number.isInteger(d.length)||d.length<1||d.length>32||!hexBytes(d.before,d.length)||!hexBytes(d.hex,d.length)))throw Error('Invalid guest state delta');if(t.execution==='synthetic-hook'&&(!t.hook||!['memcpy','memset','strlen'].includes(t.hook.kind)||!addr(t.hook.target)||!Number.isInteger(t.hook.bytes)||t.hook.bytes<0||t.hook.bytes>4096))throw Error('Invalid synthetic call trace');}
    }
    return r;
  }
  function validate(value) {
    if(!value || value.schema!==1 || !(value.bytes instanceof ArrayBuffer) || !(value.original instanceof ArrayBuffer) ||
      value.bytes.byteLength<1 || value.bytes.byteLength>32*1024*1024 || value.original.byteLength!==value.bytes.byteLength ||
      typeof value.name!=='string' || value.name.length>130 || !Array.isArray(value.annotations) || value.annotations.length>500)
      throw Error('Invalid or oversized workspace');
    for(const n of value.annotations){GhidraExchange.validateOrigin(n?.origin);if(!n || typeof n.location!=='string'||n.location.length>100||typeof n.text!=='string'||n.text.length>2000)throw Error('Invalid annotation');}
    if(value.patchHistory!==undefined){
      if(!Array.isArray(value.patchHistory)||value.patchHistory.length>500||!Number.isSafeInteger(value.patchHistoryDropped)||value.patchHistoryDropped<0)throw Error('Invalid patch history bounds');
      for(const p of value.patchHistory){GhidraExchange.validateOrigin(p?.origin);if(!p||!p.origin||!Number.isInteger(p.offset)||p.offset<0||p.offset>=value.bytes.byteLength||![p.before,p.after].every(v=>Number.isInteger(v)&&v>=0&&v<=255)||p.before===p.after||!Number.isSafeInteger(p.revision)||p.revision<0||typeof p.at!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(p.at))throw Error('Invalid patch history record');}
    }else if(value.patchHistoryDropped!==undefined&&value.patchHistoryDropped!==0)throw Error('Missing patch history');
    if(root.GhidraAnalysisTools)root.GhidraAnalysisTools.validateSaved(value,value.bytes.byteLength);
    if(value.projectName!==undefined&&(typeof value.projectName!=='string'||value.projectName.length>120))throw Error('Invalid project name');
    if(value.ink!==undefined)GhidraInk.validate(value.ink);
    if(value.ghidraProposal)GhidraExchange.validate(value.ghidraProposal);
    if(value.panelCollapsed!==undefined&&(!value.panelCollapsed||typeof value.panelCollapsed!=='object'||Array.isArray(value.panelCollapsed)||Object.entries(value.panelCollapsed).some(([k,v])=>!['candidateTools','unicornTools','pythonTools','inkTools','exchangeTools'].includes(k)||typeof v!=='boolean')))throw Error('Invalid panel arrangement');
    const c=value.disassemblyResult;if(c)validateDisassembly(c,value.bytes.byteLength,new Uint8Array(value.bytes));
    if(value.emulationResult)validateEmulation(value.emulationResult,value.bytes.byteLength);
    const g=value.realResult;
    if(g)validateReport(g);
    return value;
  }
  root.GhidraWorkspace={validate,validateReport,validateDisassembly,validateEmulation,async save(value,id='current') {
    validate(value);await transact('readwrite',s=>s.put({...value,id,savedAt:new Date().toISOString()}));
  },async load(id='current'){const v=await transact('readonly',s=>s.get(id));return v?validate(v):null;},
  async list(){const db=await open();return new Promise((resolve,reject)=>{
    const tx=db.transaction('workspaces','readonly'),request=tx.objectStore('workspaces').openCursor(),rows=[];
    request.onsuccess=()=>{const cursor=request.result;if(!cursor)return;const {id,name,projectName,savedAt}=cursor.value;if(id!=='current')rows.push({id,name,projectName,savedAt});cursor.continue();};
    tx.oncomplete=()=>resolve(rows.sort((a,b)=>b.savedAt.localeCompare(a.savedAt)));
    tx.onerror=()=>reject(tx.error||Error('Cannot list saved workspaces'));
  });},
  async remove(id){await transact('readwrite',s=>s.delete(id));}};
})(globalThis);
