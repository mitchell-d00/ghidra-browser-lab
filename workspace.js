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
    }
    if(total>4096)throw Error('Oversized disassembly report');return c;
  }
  function validate(value) {
    if(!value || value.schema!==1 || !(value.bytes instanceof ArrayBuffer) || !(value.original instanceof ArrayBuffer) ||
      value.bytes.byteLength<1 || value.bytes.byteLength>8*1024*1024 || value.original.byteLength!==value.bytes.byteLength ||
      typeof value.name!=='string' || value.name.length>130 || !Array.isArray(value.annotations) || value.annotations.length>500)
      throw Error('Invalid or oversized workspace');
    for(const n of value.annotations)if(!n || typeof n.location!=='string'||n.location.length>100||typeof n.text!=='string'||n.text.length>2000)throw Error('Invalid annotation');
    if(value.projectName!==undefined&&(typeof value.projectName!=='string'||value.projectName.length>120))throw Error('Invalid project name');
    if(value.ink!==undefined)GhidraInk.validate(value.ink);
    const c=value.disassemblyResult;if(c)validateDisassembly(c,value.bytes.byteLength);
    const g=value.realResult;
    if(g)validateReport(g);
    return value;
  }
  root.GhidraWorkspace={validate,validateReport,validateDisassembly,async save(value,id='current') {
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
