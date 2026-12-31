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
  function validate(value) {
    if(!value || value.schema!==1 || !(value.bytes instanceof ArrayBuffer) || !(value.original instanceof ArrayBuffer) ||
      value.bytes.byteLength<1 || value.bytes.byteLength>8*1024*1024 || value.original.byteLength!==value.bytes.byteLength ||
      typeof value.name!=='string' || value.name.length>130 || !Array.isArray(value.annotations) || value.annotations.length>500)
      throw Error('Invalid or oversized workspace');
    for(const n of value.annotations)if(!n || typeof n.location!=='string'||n.location.length>100||typeof n.text!=='string'||n.text.length>2000)throw Error('Invalid annotation');
    const g=value.realResult;
    if(g)validateReport(g);
    return value;
  }
  root.GhidraWorkspace={validate,validateReport,async save(value,id='current') {
    validate(value);await transact('readwrite',s=>s.put({...value,id,savedAt:new Date().toISOString()}));
  },async load(id='current'){const v=await transact('readonly',s=>s.get(id));return v?validate(v):null;},
  async list(){const db=await open();return new Promise((resolve,reject)=>{
    const tx=db.transaction('workspaces','readonly'),request=tx.objectStore('workspaces').openCursor(),rows=[];
    request.onsuccess=()=>{const cursor=request.result;if(!cursor)return;const {id,name,savedAt}=cursor.value;if(id!=='current')rows.push({id,name,savedAt});cursor.continue();};
    tx.oncomplete=()=>resolve(rows.sort((a,b)=>b.savedAt.localeCompare(a.savedAt)));
    tx.onerror=()=>reject(tx.error||Error('Cannot list saved workspaces'));
  });},
  async remove(id){await transact('readwrite',s=>s.delete(id));}};
})(globalThis);
