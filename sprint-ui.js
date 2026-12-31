/* Three-stage workbench controls. No automatic script/guest/host execution on import. */
(function(root){
 'use strict';
 const A=root.GhidraAnalysisTools;
 function create(h){
  const {state,$}=h,scriptClient=GhidraPythonClient.create();let scriptBusy=false,diffBusy=false,serial=0,diffEpoch=0;
  const origin=route=>({route,...(route==='javascript-api'?{apiVersion:GhidraLabAPI.VERSION}:{})});
  function outputStatus(message){$('sprintStatus').textContent=message;}
  async function runScript(p,route='workbench-ui'){p=GhidraLabAPI.validate('runScript',p);
   if(scriptBusy)throw Error('Restricted script already running');if(p.offset+p.length>state.bytes.length)throw Error('Script slice outside current file');scriptBusy=true;let inputHash=null;const version=state.revision,token=serial,bytes=state.bytes.slice(p.offset,p.offset+p.length),source=p.source;
   $('scriptRun').disabled=true;outputStatus('Starting isolated restricted-Python worker…');
   try{const hash=await h.bytesHash(state.bytes);inputHash=hash;if(version!==state.revision||token!==serial)throw Error('Script cancelled before worker handoff');const r=await scriptClient.script(bytes,state.name,source,outputStatus);if(version!==state.revision||token!==serial)throw Error('Discarded stale script result');state.scriptResult={...r,offset:p.offset,length:p.length,sha256:hash,script:source,origin:origin(route)};h.scheduleSave();render();return state.scriptResult;}
   catch(error){if(version===state.revision&&inputHash){state.scriptFailures.push({source,offset:p.offset,length:p.length,sha256:inputHash,error:String(error.message||error).slice(0,500),at:new Date().toISOString(),origin:origin(route),status:'failed-not-replayed',bytesStatus:'input hash pin; earlier intermediate bytes may not be included'});state.scriptFailures=state.scriptFailures.slice(-20);h.scheduleSave();render();}throw error;}
   finally{if(token===serial){scriptBusy=false;$('scriptRun').disabled=false;}}
  }
  async function diff(p){p=GhidraLabAPI.validate('patchDiff',p);
   if(diffBusy)throw Error('Patch diff already running');if(p.offset+p.length>state.bytes.length)throw Error('Diff window outside current file');diffBusy=true;const revision=state.revision,token=diffEpoch;
   try{outputStatus('Decoding original and current windows with Capstone…');const r=await GhidraPython.diff(state.bytes,state.original,state.name,{...h.settings(),...p},outputStatus);if(revision!==state.revision||token!==diffEpoch)throw Error('Discarded stale diff result');state.diffResult=r;h.scheduleSave();render();return r;}
   finally{diffBusy=false;}
  }
  function structures(p,route='workbench-ui'){
   const defs=state.structures,bindings=state.structureBindings;
   if(p.action==='define'){const d=structuredClone(p.definition);d.origin=origin(route);A.definition(d);const next=defs.filter(x=>x.name!==d.name).concat(d);A.validateState(next,bindings,state.bytes.length);state.structures=next;}
   else if(p.action==='bind'){const b={structure:p.name,offset:p.offset,label:p.label||p.name,origin:origin(route)},next=bindings.filter(x=>x.offset!==b.offset||x.structure!==b.structure).concat(b);A.validateState(defs,next,state.bytes.length);state.structureBindings=next;}
   else if(p.action==='remove'){state.structures=defs.filter(x=>x.name!==p.name);state.structureBindings=bindings.filter(x=>x.structure!==p.name);}
   else if(p.action==='unbind')state.structureBindings=bindings.filter(x=>x.offset!==p.offset||x.structure!==p.name);
   else if(p.action!=='list')throw Error('Unknown structure action');h.scheduleSave();h.render();return {source:'User-defined interpretations',definitions:state.structures,bindings:state.structureBindings};
  }
  function inspect(name,offset){const d=state.structures.find(d=>d.name===name);if(!d)throw Error('Structure not defined');return {...A.inspect(state.bytes,d,offset),revision:state.revision};}
  function passes(p){
   if(p.action==='save'){A.pass(p.pass);const next=state.scriptPasses.filter(x=>x.name!==p.pass.name).concat(structuredClone(p.pass));if(next.length>16)throw Error('Analysis pass limit is 16');state.scriptPasses=next;}
   else if(p.action==='remove')state.scriptPasses=state.scriptPasses.filter(x=>x.name!==p.name);
   else if(p.action!=='list')throw Error('Unknown pass action');h.scheduleSave();render();return {status:'saved templates only; not executed',passes:state.scriptPasses};
  }
  function render(){
   const result=$('scriptOutput');result.replaceChildren();if(state.scriptResult){h.reportHeading(result,'Restricted Python output','Pyodide Python · user script · saved output, unverified');h.table(result,[['Label','label'],['Value','value']],state.scriptResult.outputs);const info=document.createElement('p');info.className='tiny';info.textContent='Slice file:0x'+state.scriptResult.offset.toString(16)+' + '+state.scriptResult.length+' bytes · '+state.scriptResult.steps+' budgeted steps · script SHA-256 '+state.scriptResult.scriptSha256;result.append(info);}
   if(state.scriptFailures.length){h.reportHeading(result,'Retained failed script attempts','Unverified saved errors; never rerun on import');h.table(result,[['Input hash','sha256'],['File offset','offset'],['Slice bytes','length'],['Error','error']],state.scriptFailures.slice(-5));}
   const saved=$('scriptPassSelect'),prior=saved.value;saved.replaceChildren();const blank=document.createElement('option');blank.value='';blank.textContent='Saved analysis passes';saved.append(blank);for(const p of state.scriptPasses){const o=document.createElement('option');o.value=p.name;o.textContent=p.name;saved.append(o);}saved.value=prior;
   const dif=$('diffOutput');dif.replaceChildren();if(state.diffResult){const r=state.diffResult;h.reportHeading(dif,'Patch window · '+r.changedOffsets.length+' changed bytes','Capstone WASM · separate bounded linear decodes, not semantic correspondence');for(const [title,rows]of[['Original',r.original],['Current',r.current]]){h.reportHeading(dif,title,'Capstone WASM');h.table(dif,[['File offset','offset'],['Address','address'],['Bytes','bytes'],['Mnemonic','mnemonic'],['Operands','operands'],['Touches patched byte','changed']],rows);}}
   const host=$('structureOutput');host.replaceChildren();for(const b of state.structureBindings){let r;try{r=inspect(b.structure,b.offset);}catch{continue;}h.reportHeading(host,b.label+' · file:0x'+b.offset.toString(16),'User-defined structure · interpretation, not verified type recovery');for(const f of r.fields){const row=document.createElement('div'),button=document.createElement('button');row.className='structure-field';button.className='action';button.textContent='Follow '+f.name+' @ 0x'+f.fileOffset.toString(16);button.onclick=()=>h.selectByte(f.fileOffset);const text=document.createElement('span');text.textContent=f.type+' · '+JSON.stringify(f.value);row.append(button,text);host.append(row);}}
   for(const row of $('disasm').querySelectorAll('[data-file-offset]')){for(const old of row.querySelectorAll('.user-type-hint'))old.remove();const hints=A.hints(Number(row.dataset.fileOffset),state.structures,state.structureBindings,state.disassemblyResult?.crossReferences||[]);if(hints.length){const hint=document.createElement('small');hint.className='user-type-hint';hint.textContent=hints.join('; ');row.append(hint);}}
   // Type hints can reflow instruction rows without resizing their fixed-height host.
   // Refresh after those mutations, rather than waiting for ResizeObserver.
   h.refreshInk();
  }
  const attempt=fn=>Promise.resolve().then(fn).then(()=>outputStatus('Completed locally. Saved output remains unverified.')).catch(e=>outputStatus(e.message));
  $('scriptRun').onclick=()=>attempt(()=>runScript({offset:Number($('scriptOffset').value||state.selected||0),length:Number($('scriptLength').value||Math.min(256,state.bytes.length-Number($('scriptOffset').value||state.selected||0))),source:$('scriptSource').value}));
  function stopScripts(){serial++;scriptClient.cancel('Restricted script stopped explicitly');scriptBusy=false;$('scriptRun').disabled=false;outputStatus('Script worker stopped. Other analysis/guest worker is separate.');}
  $('scriptStop').onclick=stopScripts;
  $('scriptPassSelect').onchange=()=>{const p=state.scriptPasses.find(p=>p.name===$('scriptPassSelect').value);if(p){$('scriptSource').value=p.script;$('scriptLength').value=p.length;}};
  $('scriptPassSave').onclick=()=>attempt(()=>passes({action:'save',pass:{schema:'browser-lab-analysis-pass-v1',name:$('scriptPassName').value,description:'Locally saved restricted Python pass',script:$('scriptSource').value,length:Number($('scriptLength').value||256)}}));
  $('scriptPassExport').onclick=()=>attempt(()=>{const p=A.pass({schema:'browser-lab-analysis-pass-v1',name:$('scriptPassName').value,description:'Exported restricted Python pass',script:$('scriptSource').value,length:Number($('scriptLength').value||256)});h.exportJSON(p,p.name+'.json');});
  $('scriptPassImport').onclick=()=>$('scriptPassInput').click();$('scriptPassInput').onchange=e=>{const f=e.target.files[0];e.target.value='';if(f)attempt(async()=>{if(f.size>32768)throw Error('Analysis pass exceeds 32 KiB');passes({action:'save',pass:JSON.parse(await f.text())});});};
  $('structureDefine').onclick=()=>attempt(()=>structures({action:'define',definition:JSON.parse($('structureDefinition').value)}));
  $('structureBind').onclick=()=>attempt(()=>structures({action:'bind',name:$('structureName').value,offset:Number($('structureOffset').value||state.selected||0),label:$('structureName').value}));
  $('diffRun').onclick=()=>attempt(()=>diff({offset:Number($('diffOffset').value||state.selected||0),length:Number($('diffLength').value||Math.min(64,state.bytes.length-Number($('diffOffset').value||state.selected||0)))}));
  $('constantSearch').onclick=()=>attempt(()=>{const rows=A.constants(state.disassemblyResult,$('constantValue').value),box=$('constantOutput');box.replaceChildren();h.reportHeading(box,rows.length+' rendered-operand candidates','Capstone WASM · bounded retained report, not data-flow proof');for(const r of rows.slice(0,100)){const b=document.createElement('button');b.className='action';b.textContent=r.address+' · '+r.mnemonic+' '+r.operands;b.onclick=()=>h.selectByte(r.offset);box.append(b);}});
  return {render,runScript,diff,structures,inspect,passes,stopScripts,invalidate(clearDefinitions=false){serial++;diffEpoch++;scriptBusy=false;$('scriptRun').disabled=false;scriptClient.cancel('Bytes changed; script result invalidated');state.scriptResult=null;state.diffResult=null;if(clearDefinitions){state.scriptFailures=[];state.structures=[];state.structureBindings=[];}},restore(){serial++;diffEpoch++;scriptBusy=false;$('scriptRun').disabled=false;scriptClient.cancel('Workspace restored; no script executed');render();}};
 }
 root.GhidraSprintUI={create};
})(globalThis);
