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
  function validateDisassembly(c,length){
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
    if(c.irWorkBudget){const b=c.irWorkBudget,visits=c.functions.reduce((n,f)=>n+(f.lifted?.dataflow?.instructionVisits||0),0);if(b.limit!==131072||!Number.isInteger(b.used)||b.used<0||b.used>b.limit||b.used!==visits)throw Error('Invalid shared CFG work budget');}
    if(total>4096)throw Error('Oversized disassembly report');return c;
  }
  function validateEmulation(r,length){
    const addr=v=>typeof v==='string'&&/^0x[0-9a-f]{1,16}$/i.test(v),fragment=r.fragment;
    if(r.schema!=='browser-lab-emulation-v1'||r.engine!=='Unicorn WASM'||!['x86','x86-64','arm64'].includes(r.architecture)||!Number.isInteger(r.total)||r.total<0||r.total>10000||typeof r.status!=='string'||r.status.length>40||typeof r.reason!=='string'||r.reason.length>1000||!addr(r.pc)||!fragment||!Number.isInteger(fragment.offset)||fragment.offset<0||!Number.isInteger(fragment.length)||fragment.length<1||fragment.length>65536||fragment.offset+fragment.length>length||!addr(fragment.address)||!addr(fragment.sourceAddress))throw Error('Invalid Unicorn trace');
    if(!r.registers||Object.keys(r.registers).length>40||Object.entries(r.registers).some(([k,v])=>!/^[A-Z0-9]{1,8}$/.test(k)||!addr(v))||!Array.isArray(r.trace)||r.trace.length>512||r.trace.some(t=>!t||!Number.isInteger(t.step)||t.step<1||t.step>10000||!Number.isInteger(t.offset)||t.offset<fragment.offset||t.offset>=fragment.offset+fragment.length||!addr(t.address)||!addr(t.next)||typeof t.mnemonic!=='string'||t.mnemonic.length>40||typeof t.operands!=='string'||t.operands.length>512))throw Error('Invalid Unicorn registers or trace rows');
    if(!Array.isArray(r.mappings)||r.mappings.length!==3||r.mappings.some(m=>!m||!addr(m.address)||!Number.isInteger(m.size)||m.size<1||m.size>73728||!['r-x','rw-'].includes(m.permissions)||typeof m.name!=='string'||m.name.length>20))throw Error('Invalid Unicorn memory map');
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
    if(value.projectName!==undefined&&(typeof value.projectName!=='string'||value.projectName.length>120))throw Error('Invalid project name');
    if(value.ink!==undefined)GhidraInk.validate(value.ink);
    if(value.ghidraProposal)GhidraExchange.validate(value.ghidraProposal);
    if(value.panelCollapsed!==undefined&&(!value.panelCollapsed||typeof value.panelCollapsed!=='object'||Array.isArray(value.panelCollapsed)||Object.entries(value.panelCollapsed).some(([k,v])=>!['candidateTools','unicornTools','pythonTools','inkTools','exchangeTools'].includes(k)||typeof v!=='boolean')))throw Error('Invalid panel arrangement');
    const c=value.disassemblyResult;if(c)validateDisassembly(c,value.bytes.byteLength);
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
