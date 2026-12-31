// Bundled module worker. It accepts byte analysis, never arbitrary Python code.
let py, capstone, activeBundle;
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
    progress('Starting Python ' + bundle.version);
    await import(loader);
    py = await loadPyodide({indexURL:base, createPyodideModule:(await import(module)).default,
      lockFileContents:text(bundle.runtime['pyodide-lock.json']), packages:[], enableRunUntilComplete:false});
  } finally {
    URL.revokeObjectURL(loader); URL.revokeObjectURL(module);
    // No operation uses remote packages. Keep network disabled after initialization.
    globalThis.fetch = () => Promise.reject(Error('Python worker network access is disabled'));
  }
  py.FS.writeFile('/lab_analysis.py', source);
  await py.runPythonAsync("import sys, json\nsys.path.insert(0, '/')\nfrom lab_analysis import analyze");
  return {runtime:'Pyodide Python', version:bundle.version, pythonSourceSha256:bundle.pythonSha256};
}
async function capstoneEngine(progress){
  if(capstone)return capstone;
  const data=activeBundle.capstone;if(!data)throw Error('Capstone is not bundled in this edition');
  progress('Checking bundled Capstone WASM');
  for(const [name,expected] of Object.entries(data.hashes))if(await digest(decode(data.assets[name]))!==expected)throw Error('Capstone integrity mismatch: '+name);
  if(await digest(new TextEncoder().encode(activeBundle.disassembly))!==activeBundle.disassemblySha256)throw Error('Recovery source integrity mismatch');
  const loader=URL.createObjectURL(new Blob([text(data.assets['capstone.js']),'\nexport default MCapstone;'],{type:'text/javascript'}));
  const analysis=URL.createObjectURL(new Blob([activeBundle.disassembly],{type:'text/javascript'}));
  try{progress('Starting Capstone WASM');const engine=await (await import(loader)).default({wasmBinary:decode(data.assets['capstone.wasm'])});await import(analysis);capstone=engine;return capstone;}
  finally{URL.revokeObjectURL(loader);URL.revokeObjectURL(analysis);}
}
self.onmessage = event => {
  queue = queue.then(async () => {
    const {id, operation, bundle, bytes, original, filename, pattern, settings} = event.data;
    activeId = id;
    try {
      if (operation === 'initialize') {
        const result = await initialize(bundle, progress => postMessage({id, progress}));
        postMessage({id, result}); return;
      }
      if (!['analyze','disassemble'].includes(operation) || !py) throw Error('Python analysis worker is not ready');
      if (!(bytes instanceof ArrayBuffer) || bytes.byteLength < 1 || bytes.byteLength > 8*1024*1024 ||
          (operation==='analyze'&&(!(original instanceof ArrayBuffer) || original.byteLength !== bytes.byteLength))) throw Error('Invalid byte input');
      py.FS.writeFile('/input.bin', new Uint8Array(bytes));
      if(operation==='analyze')py.FS.writeFile('/original.bin', new Uint8Array(original));
      py.globals.set('lab_filename', String(filename).slice(0,130));
      py.globals.set('lab_pattern', String(pattern || ''));
      try {
        if(operation==='disassemble'){
          const metadata=JSON.parse(await py.runPythonAsync("json.dumps(analyze(open('/input.bin','rb').read(), lab_filename))"));
          const cs=await capstoneEngine(progress=>postMessage({id,progress}));
          const result=GhidraDisassembly.analyze(cs,new Uint8Array(bytes),metadata,settings||{});
          result.sha256=metadata.sha256;result.filename=String(filename).slice(0,130);result.capstonePackage=activeBundle.capstone.packageVersion;result.upstreamCommit=activeBundle.capstone.upstreamCommit;result.recoverySourceSha256=activeBundle.disassemblySha256;
          postMessage({id,result});return;
        }
        const result = JSON.parse(await py.runPythonAsync(
          "json.dumps(analyze(open('/input.bin','rb').read(), lab_filename, lab_pattern, open('/original.bin','rb').read()))"));
        result.runtime = 'Pyodide Python';
        postMessage({id, result});
      } finally {
        py.FS.unlink('/input.bin'); py.FS.unlink('/original.bin');
        py.globals.delete('lab_filename'); py.globals.delete('lab_pattern');
      }
    } catch (error) { postMessage({id, error:String(error.message || error)}); }
  });
};
