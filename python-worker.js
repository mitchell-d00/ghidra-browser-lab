// Bundled module worker. It accepts byte analysis, never arbitrary Python code.
let py, capstone, activeBundle, emulator, emulatorToken, emulatorIdentity;
const unicornModules=new Map();
let queue = Promise.resolve();
let activeId;
self.addEventListener('unhandledrejection', event => {
  if (activeId !== undefined) postMessage({id:activeId,error:String(event.reason?.message || event.reason)});
  event.preventDefault();
});
const decode = value => Uint8Array.from(atob(value), c => c.charCodeAt(0));
const text = value => new TextDecoder().decode(decode(value));
async function digest(bytes) {
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), b => b.toString(16).padStart(2, '0')).join('');
}
async function initialize(bundle, progress) {
  activeBundle=bundle;
  if (!crypto.subtle) throw Error('This browser needs HTTPS or a supported local-file context for Python integrity checks.');
  progress('Checking bundled runtime');
  for (const [name, expected] of Object.entries(bundle.runtimeHashes)) {
    if (await digest(decode(bundle.runtime[name])) !== expected) throw Error('Runtime integrity mismatch: ' + name);
  }
  const source = decode(bundle.python);
  if (await digest(source) !== bundle.pythonSha256) throw Error('Python source integrity mismatch');
  const base = 'https://browser-lab-runtime.invalid/';
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (input, options) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (!String(url).startsWith(base)) return Promise.reject(Error('Python worker network access is disabled'));
    const name = String(url).slice(base.length);
    if (!Object.hasOwn(bundle.runtime, name)) return Promise.reject(Error('Unbundled runtime asset: ' + name));
    return Promise.resolve(new Response(decode(bundle.runtime[name]), {headers: {
      'Content-Type': name.endsWith('.wasm') ? 'application/wasm' : 'application/octet-stream'
    }}));
  };
  const loader = URL.createObjectURL(new Blob([text(bundle.runtime['pyodide.js'])], {type:'text/javascript'}));
  const module = URL.createObjectURL(new Blob([text(bundle.runtime['pyodide.asm.mjs'])], {type:'text/javascript'}));
  try {
    progress('Starting Pyodide ' + bundle.version);
    await import(loader);
    py = await loadPyodide({indexURL:base, createPyodideModule:(await import(module)).default,
      lockFileContents:text(bundle.runtime['pyodide-lock.json']), packages:[], enableRunUntilComplete:false});
  } finally {
    URL.revokeObjectURL(loader); URL.revokeObjectURL(module);
    // No operation uses remote packages. Keep network disabled after initialization.
    globalThis.fetch = () => Promise.reject(Error('Python worker network access is disabled'));
  }
  py.FS.writeFile('/lab_analysis.py', source);
  const scripts=decode(bundle.scripts);if(await digest(scripts)!==bundle.scriptsSha256)throw Error('Script interpreter integrity mismatch');py.FS.writeFile('/analysis_scripts.py',scripts);
  await py.runPythonAsync("import sys, json\nsys.path.insert(0, '/')\nfrom lab_analysis import analyze\nfrom analysis_scripts import run_script");
  return {runtime:'Pyodide Python', version:bundle.version, pythonSourceSha256:bundle.pythonSha256};
}
async function capstoneEngine(progress){
  if(capstone)return capstone;
  const data=activeBundle.capstone;if(!data)throw Error('Capstone is not bundled in this edition');
  progress('Checking bundled Capstone WASM');
  for(const [name,expected] of Object.entries(data.hashes))if(await digest(decode(data.assets[name]))!==expected)throw Error('Capstone integrity mismatch: '+name);
  if(await digest(new TextEncoder().encode(activeBundle.disassembly))!==activeBundle.disassemblySha256)throw Error('Recovery source integrity mismatch');
  if(!activeBundle.ir||await digest(new TextEncoder().encode(activeBundle.ir))!==activeBundle.irSha256)throw Error('Bounded IR source integrity mismatch');
  const loader=URL.createObjectURL(new Blob([text(data.assets['capstone.js']),'\nexport default MCapstone;'],{type:'text/javascript'}));
  const analysis=URL.createObjectURL(new Blob([activeBundle.disassembly],{type:'text/javascript'}));
  if(!activeBundle.indirect||await digest(new TextEncoder().encode(activeBundle.indirect))!==activeBundle.indirectSha256)throw Error('Indirect candidate source integrity mismatch');
  const targets=URL.createObjectURL(new Blob([activeBundle.indirect],{type:'text/javascript'}));
  const ir=URL.createObjectURL(new Blob([activeBundle.ir],{type:'text/javascript'}));
  try{progress('Starting Capstone WASM');const engine=await (await import(loader)).default({wasmBinary:decode(data.assets['capstone.wasm'])});await import(ir);await import(targets);await import(analysis);capstone=engine;return capstone;}
  finally{URL.revokeObjectURL(loader);URL.revokeObjectURL(analysis);URL.revokeObjectURL(ir);URL.revokeObjectURL(targets);}
}
async function unicornEngine(architecture,progress){
  const name=architecture==='arm64'?'unicorn_aarch64.js':'unicorn_x86.js',data=activeBundle.unicorn;
  if(!data)throw Error('Unicorn is not bundled in this edition');
  if(unicornModules.has(name)){const cached=unicornModules.get(name);if(!GhidraEmulation.engineFaulted(cached))return cached;unicornModules.delete(name);}
  progress('Checking bundled Unicorn WASM');
  const asset=decode(data.assets[name]);
  if(await digest(asset)!==data.hashes[name]||await digest(new TextEncoder().encode(data.adapter))!==data.adapterSha256)throw Error('Unicorn integrity mismatch');
  const loader=URL.createObjectURL(new Blob([new TextDecoder().decode(asset),'\nexport default MUnicorn;'],{type:'text/javascript'}));
  const adapter=URL.createObjectURL(new Blob([data.adapter],{type:'text/javascript'}));
  try{const engine=await (await import(loader)).default();await import(adapter);unicornModules.set(name,engine);return engine;}
  finally{URL.revokeObjectURL(loader);URL.revokeObjectURL(adapter);}
}
function emulationReport(report){return {...report,...emulatorIdentity,session:emulatorToken,upstreamCommit:activeBundle.unicorn.upstreamCommit,wrapperCommit:activeBundle.unicorn.wrapperCommit,sourceSha256:activeBundle.unicorn.adapterSha256};}
self.onmessage = event => {
  queue = queue.then(async () => {
    const {id, operation, bundle, bytes, original, filename, pattern, settings, action, session} = event.data;
    activeId = id;
    try {
      if (operation === 'initialize') {
        const result = await initialize(bundle, progress => postMessage({id, progress}));
        postMessage({id, result}); return;
      }
      if (!['analyze','disassemble','emulate','script','diff'].includes(operation) || !py) throw Error('Python analysis worker is not ready');
      if(operation==='script'){
        if(!(bytes instanceof ArrayBuffer)||bytes.byteLength<1||bytes.byteLength>65536||typeof settings?.source!=='string'||settings.source.length>4096)throw Error('Restricted script input exceeds bounds');
        py.FS.writeFile('/script-input.bin',new Uint8Array(bytes));py.globals.set('script_text',settings.source);
        try{const result=JSON.parse(await py.runPythonAsync("json.dumps(run_script(open('/script-input.bin','rb').read(), script_text))"));result.engine='Pyodide Python';result.runtime='Pyodide Python';postMessage({id,result});}finally{py.FS.unlink('/script-input.bin');py.globals.delete('script_text');}return;
      }
      if(operation==='emulate'&&action!=='initialize'){
        if(!emulator||session!==emulatorToken)throw Error('Emulation session expired; initialize explicitly');
        if(action==='close'){emulator.close();emulator=null;postMessage({id,result:{closed:true}});return;}
        let result;
        if(action==='run'){result=emulationReport(emulator.run(settings));if(result.engineDiscardRequired){emulator.close();emulator=null;emulatorToken=null;}}
        else if(action==='register')result=emulationReport(emulator.setRegister(settings.name,settings.value));
        else if(action==='memory')result=emulator.memory(settings.address,settings.length);
        else if(action==='writeMemory'){
          if(typeof settings.hex!=='string'||! /^(?:[0-9a-f]{2}\s*){1,256}$/i.test(settings.hex.trim()))throw Error('Expected 1–256 hexadecimal byte pairs');
          result=emulator.writeMemory(settings.address,new Uint8Array(settings.hex.match(/[0-9a-f]{2}/gi).map(x=>parseInt(x,16))));
        }else throw Error('Unknown emulation operation');
        postMessage({id,result});return;
      }
      if (!(bytes instanceof ArrayBuffer) || bytes.byteLength < 1 || bytes.byteLength > 32*1024*1024 ||
          (['analyze','diff'].includes(operation)&&(!(original instanceof ArrayBuffer) || original.byteLength !== bytes.byteLength))) throw Error('Invalid byte input');
      py.FS.writeFile('/input.bin', new Uint8Array(bytes));
      if(['analyze','diff'].includes(operation))py.FS.writeFile('/original.bin', new Uint8Array(original));
      py.globals.set('lab_filename', String(filename).slice(0,130));
      py.globals.set('lab_pattern', String(pattern || ''));
      const slice=settings?.sliceIndex;
      if(slice!==null&&slice!==undefined&&(!Number.isInteger(slice)||slice<0||slice>31))throw Error('Invalid Mach-O slice index');
      py.globals.set('lab_slice_json',JSON.stringify(slice??null));
      py.runPython('lab_slice_index = json.loads(lab_slice_json)');
      try {
        if(operation==='diff'){
          const offset=settings?.offset,length=settings?.length;if(!Number.isInteger(offset)||offset<0||!Number.isInteger(length)||length<1||length>256||offset+length>bytes.byteLength)throw Error('Patch diff requires an in-file 1–256 byte window');
          const current=new Uint8Array(bytes),prior=new Uint8Array(original),metadata=JSON.parse(await py.runPythonAsync("json.dumps(analyze(open('/input.bin','rb').read(), lab_filename, slice_index=lab_slice_index))"));
          const cs=await capstoneEngine(progress=>postMessage({id,progress})),c=GhidraDisassembly.configuration(current,metadata,settings),address=c.addressOf(offset);if(!address)throw Error('Diff window has no unambiguous executable mapping');const region=c.regions.find(r=>offset>=r.offset&&offset<r.offset+r.size);if(offset+length>region.offset+region.size)throw Error('Diff crosses executable range');
          const decoder=GhidraDisassembly.decoder(cs,c.architecture,c.endian);try{const originalRows=decoder.disassembleRange(prior,{offset,length,address:BigInt(address),count:64}),currentRows=decoder.disassembleRange(current,{offset,length,address:BigInt(address),count:64}),changedOffsets=[];for(let at=offset;at<offset+length;at++)if(current[at]!==prior[at])changedOffsets.push(at);const mark=rows=>rows.map(i=>({...i,changed:changedOffsets.some(o=>o>=i.offset&&o<i.offset+i.size)}));postMessage({id,result:{schema:'browser-lab-patch-diff-v1',engine:'Capstone WASM',sha256:metadata.sha256,originalSha256:await digest(prior),architecture:c.architecture,offset,length,base:address,changedOffsets,original:mark(originalRows),current:mark(currentRows),sourceSha256:activeBundle.disassemblySha256,meaning:'Independent bounded linear decodes; changed instruction boundaries are not semantic correspondence; supplied current architecture/mapping used for both streams'}});}finally{decoder.close();}return;
        }
        if(operation==='disassemble'||operation==='emulate'){
          const metadata=JSON.parse(await py.runPythonAsync("json.dumps(analyze(open('/input.bin','rb').read(), lab_filename, slice_index=lab_slice_index))"));
          const cs=await capstoneEngine(progress=>postMessage({id,progress}));
          if(operation==='emulate'){
            emulator?.close();emulator=null;
            const config=GhidraDisassembly.configuration(new Uint8Array(bytes),metadata,settings||{});
            const uc=await unicornEngine(config.architecture,progress=>postMessage({id,progress}));
            emulator=GhidraEmulation.create(uc,cs,new Uint8Array(bytes),metadata,settings||{});
            emulatorToken=crypto.randomUUID();emulatorIdentity={sha256:metadata.sha256,filename:String(filename).slice(0,130),sliceIndex:slice??null};
            postMessage({id,result:emulationReport(emulator.snapshot())});return;
          }
          const result=GhidraDisassembly.analyze(cs,new Uint8Array(bytes),metadata,settings||{});
          result.sliceIndex=slice??null;result.sha256=metadata.sha256;result.filename=String(filename).slice(0,130);result.capstonePackage=activeBundle.capstone.packageVersion;result.upstreamCommit=activeBundle.capstone.upstreamCommit;result.recoverySourceSha256=activeBundle.disassemblySha256;
          result.irSourceSha256=activeBundle.irSha256;result.indirectSourceSha256=activeBundle.indirectSha256;
          postMessage({id,result});return;
        }
        const result = JSON.parse(await py.runPythonAsync(
          "json.dumps(analyze(open('/input.bin','rb').read(), lab_filename, lab_pattern, open('/original.bin','rb').read(), slice_index=lab_slice_index))"));
        result.runtime = 'Pyodide Python';
        postMessage({id, result});
      } finally {
        for(const path of ['/input.bin','/original.bin'])if(py.FS.analyzePath(path).exists)py.FS.unlink(path);
        for(const key of ['lab_filename','lab_pattern','lab_slice_index','lab_slice_json'])py.globals.delete(key);
      }
    } catch (error) { postMessage({id, error:String(error.message || error)}); }
  });
};
