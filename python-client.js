(function(root) {
  'use strict';
  function createClient(){
  let worker, bundlePromise, readyPromise, serial=0, generation=0;
  const pending = new Map();
  function stop(message='Python analysis cancelled') {
    generation++;
    if (worker) worker.terminate();
    worker=null; readyPromise=null;
    for (const request of pending.values()) { clearTimeout(request.timer); request.reject(Error(message)); }
    pending.clear();
  }
  function bundle() {
    if (root.GhidraPythonBundle) return Promise.resolve(root.GhidraPythonBundle);
    if (!bundlePromise) bundlePromise = new Promise((resolve,reject) => {
      const script=document.createElement('script');
      script.src=new URL('python-runtime.bundle.js',document.baseURI).href;
      script.onload=()=>root.GhidraPythonBundle ? resolve(root.GhidraPythonBundle) : reject(Error('Python bundle is invalid'));
      script.onerror=()=>{script.remove();bundlePromise=null;reject(Error('Python runtime is not bundled here. Open the full offline download or build it with tools/build_python_runtime.py.'));};
      document.head.append(script);
    });
    return bundlePromise;
  }
  function call(operation, payload, progress, timeout=30000, transfer=[]) {
    return new Promise((resolve,reject) => {
      const id=++serial;
      const timer=setTimeout(()=>stop('Python timed out. Its worker was stopped; the browser decoder is still available.'),timeout);
      pending.set(id,{resolve,reject,progress,timer});
      try{worker.postMessage({id,operation,...payload},transfer);}catch(error){clearTimeout(timer);pending.delete(id);reject(error);}
    });
  }
  async function ready(progress=()=>{}) {
    if (!readyPromise) {const token=generation;readyPromise=(async()=>{
      progress('Loading bundled Python runtime');
      const data=await bundle();
      if(token!==generation)throw Error('Python analysis cancelled');
      const url=URL.createObjectURL(new Blob([data.worker],{type:'text/javascript'}));
      try { worker=new Worker(url,{type:'module'}); } catch(error) { URL.revokeObjectURL(url); throw error; }
      worker.onmessage=({data})=>{
        const request=pending.get(data.id);if(!request)return;
        if(data.progress){request.progress?.(data.progress);return;}
        clearTimeout(request.timer);pending.delete(data.id);
        if(data.error)request.reject(Error(data.error));else request.resolve(data.result);
      };
      worker.onerror=()=>stop('Python worker failed. No Python result was produced.');
      try { return await call('initialize',{bundle:data},progress,90000); }
      finally { URL.revokeObjectURL(url); }
    })().catch(error=>{if(token===generation)stop(error.message);throw error;});}
    return readyPromise;
  }
  return {ready, cancel:stop, async analyze(bytes, original, filename, pattern, progress, settings={}) {
    const token=generation;await ready(progress);if(token!==generation||!worker)throw Error('Analysis cancelled before worker handoff');
    const input=bytes.slice().buffer,prior=original.slice().buffer;
    return call('analyze',{bytes:input,original:prior,filename,pattern,settings},progress,30000,[input,prior]);
  },async script(bytes,filename,source,progress){const token=generation;await ready(progress);if(token!==generation||!worker)throw Error('Script cancelled before worker handoff');const input=bytes.slice().buffer;return call('script',{bytes:input,filename,settings:{source}},progress,5000,[input]);},async diff(bytes,original,filename,settings,progress){const token=generation;await ready(progress);if(token!==generation||!worker)throw Error('Diff cancelled before worker handoff');const input=bytes.slice().buffer,prior=original.slice().buffer;return call('diff',{bytes:input,original:prior,filename,settings},progress,30000,[input,prior]);},async emulate(action,session,settings={},bytes,filename,progress){const token=generation;await ready(progress);if(token!==generation||!worker)throw Error('Analysis cancelled before worker handoff');const input=bytes?.slice().buffer;return call('emulate',{action,session,settings,bytes:input,filename},progress,30000,input?[input]:[]);},async disassemble(bytes,filename,settings,progress){const token=generation;await ready(progress);if(token!==generation||!worker)throw Error('Analysis cancelled before worker handoff');const input=bytes.slice().buffer;return call('disassemble',{bytes:input,filename,settings},progress,30000,[input]);}};
  }
  root.GhidraPythonClient={create:createClient};root.GhidraPython=createClient();
})(globalThis);
