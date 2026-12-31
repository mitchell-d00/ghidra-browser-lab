/* Explicit, non-resuming Unicorn sessions. Saved traces never authorize execution. */
(function(root){
 'use strict';
 function create(h){
  const {state,$}=h;let session=null,busy=false,version=state.revision,operationSerial=0;
  function render(){
   if(version!==state.revision){version=state.revision;session=null;}
   const r=state.emulationResult;
   for(const id of ['emuStep','emuRun','emuRegisterWrite','emuMemoryRead','emuMemoryWrite'])$(id).disabled=busy||!session;
   $('emuInit').disabled=busy;$('emuStop').disabled=!busy&&!session;$('emuExport').disabled=!r;
   const box=$('emuReport');box.replaceChildren();
   if(!r)return;
   h.reportHeading(box,'Guest fragment · '+r.architecture,'Unicorn WASM '+r.packageVersion+(session?' · current session':' · saved trace, not resumed'));
   const summary=document.createElement('p');summary.id='emuSummary';summary.textContent=r.status+' · '+r.total+' instructions · PC '+r.pc+' · '+r.reason;box.append(summary);
   const mapping=document.createElement('p');mapping.textContent='File offset 0x'+r.fragment.offset.toString(16)+' → guest '+r.fragment.address+' · '+r.fragment.length+' bytes'+(r.fragment.relocated?' · relocated from '+r.fragment.sourceAddress:'');box.append(mapping);
   h.table(box,[['Mapping','name'],['Guest address','address'],['Bytes','size'],['Permissions','permissions']],r.mappings);
   const registers=document.createElement('details');registers.open=true;const title=document.createElement('summary');title.textContent='Registers';registers.append(title);h.table(registers,[['Name','name'],['Value','value']],Object.entries(r.registers).map(([name,value])=>({name,value})));box.append(registers);
   const select=$('emuRegister'),prior=select.value;select.replaceChildren();for(const n of Object.keys(r.registers)){const op=document.createElement('option');op.value=n;op.textContent=n;select.append(op);}if(Object.hasOwn(r.registers,prior))select.value=prior;
   if(r.guestExtensions){h.reportHeading(box,'Guest extensions','Explicit modeled data/calls · no OS');const x=r.guestExtensions,p=document.createElement('p');p.textContent=x.loaderMode+' · '+x.syntheticCalls+' synthetic calls · '+x.hookBytes+' modeled bytes · '+x.initialization;box.append(p);h.table(box,[['Guest address','address'],['ASCII candidate','text']],x.stackStrings);}
   h.table(box,[['Step','step'],['File offset','offset'],['Guest PC','address'],['Instruction','mnemonic'],['Operands','operands'],['Next PC','next'],['Execution','execution'],['Register deltas','registerChanges'],['Watched memory deltas','memoryChanges']],r.trace.slice(-80));
  }
  async function request(action,settings={},initial=false){
   if(busy)return {ok:false,error:'Emulation operation already in progress'};busy=true;const revision=state.revision,serial=++operationSerial;render();$('emuStatus').textContent='Unicorn WASM · '+action+'…';
   try{
    const r=await GhidraPython.emulate(action,session,settings,initial?state.bytes:undefined,state.name,text=>{if(serial===operationSerial)$('emuStatus').textContent=text;});
    if(serial!==operationSerial||revision!==state.revision)throw Error('Discarded emulation reply: session or bytes changed');
    if(initial){if(r.sha256!==await h.bytesHash(state.bytes)||revision!==state.revision||serial!==operationSerial)throw Error('Emulation input identity changed');session=r.session;}
    if(r.schema==='browser-lab-emulation-v1'){
     const {session:unused,...saved}=r;if(r.engineDiscardRequired)session=null;state.emulationResult=saved;state.emulationRestored=false;
     $('emuStatus').textContent='Unicorn WASM · '+r.status+' · '+r.reason;
     h.scheduleSave();if(r.offset!==null)h.selectByte(r.offset);
    }else $('emuMemoryOutput').textContent=r.address+': '+r.hex;
    const {session:unused,...result}=r;return {ok:true,result};
   }catch(error){if(serial===operationSerial){$('emuStatus').textContent=error.message;session=null;}return {ok:false,error:error.message};}
   finally{if(serial===operationSerial){busy=false;render();}}
  }
  function initialize(){if(busy)return {ok:false,error:'Emulation operation already in progress'};session=null;state.emulationResult=null;$('emuMemoryOutput').textContent='';let hooks,watches;try{hooks=JSON.parse($('emuHooks').value);watches=JSON.parse($('emuWatches').value);}catch{return {ok:false,error:'Guest hook/watch JSON is invalid'};}const settings={...h.settings(),loaderMode:$('emuLoader').value,hooks,watches};if($('emuLength').value.trim())settings.length=Number($('emuLength').value);return request('initialize',settings,true);}
  function breaks(){const r=state.emulationResult;return state.annotations.filter(n=>n.kind==='breakpoint').map(n=>String(n.location).match(/^file:(0x[0-9a-f]+|[0-9]+)$/i)?.[1]).filter(Boolean).map(Number).filter(n=>n>=r.fragment.offset&&n<r.fragment.offset+r.fragment.length).map(n=>'0x'+(BigInt(r.fragment.address)+BigInt(n-r.fragment.offset)).toString(16));}
  for(const id of ['analysisArch','analysisStart','analysisBase','emuLength','emuLoader','emuHooks','emuWatches'])$(id).addEventListener('change',()=>{session=null;$('emuStatus').textContent='Configuration changed; initialize a new guest explicitly.';render();});
  $('emuInit').onclick=initialize;$('emuStep').onclick=()=>request('run',{count:1,breaks:breaks()});$('emuRun').onclick=()=>request('run',{count:Number($('emuCount').value),breaks:breaks()});
  function stop(){operationSerial++;GhidraPython.cancel('Worker stopped explicitly; initialize Unicorn to run again');session=null;busy=false;$('emuStatus').textContent='Worker stopped; displayed trace is the last saved reply, not a live VM.';render();}
  $('emuStop').onclick=stop;
  $('emuRegisterWrite').onclick=()=>request('register',{name:$('emuRegister').value,value:$('emuValue').value.trim()});
  $('emuMemoryRead').onclick=()=>request('memory',{address:$('emuMemoryAddress').value.trim(),length:64});
  $('emuMemoryWrite').onclick=()=>request('writeMemory',{address:$('emuMemoryAddress').value.trim(),hex:$('emuMemoryHex').value.trim()});
  $('emuBreakpoint').onclick=()=>{const off=state.selected;if(off===null){h.toast('Select an instruction or byte first');return;}const location='file:0x'+off.toString(16),index=state.annotations.findIndex(n=>n.kind==='breakpoint'&&n.location===location);if(index>=0)state.annotations.splice(index,1);else if(state.annotations.length<500)state.annotations.push({location,kind:'breakpoint',text:'Unicorn fragment breakpoint (inactive outside explicit emulation)',origin:{route:'workbench-ui'}});h.render();h.scheduleSave();};
  $('emuExport').onclick=()=>h.exportJSON(state.emulationResult,state.name+'-unicorn-trace.json');
  $('emuDemo').onclick=()=>h.loadFile(new File([new Uint8Array([0xb8,7,0,0,0,0x83,0xc0,5,0xc3])],'unicorn-add.bin'),'x86-64');
  document.addEventListener('keydown',e=>{if(!e.altKey||e.target.matches('input,textarea,select,[contenteditable="true"]'))return;const id={KeyI:'emuInit',KeyS:'emuStep',KeyR:'emuRun',KeyB:'emuBreakpoint'}[e.code];if(id){e.preventDefault();$(id).click();}});
  return {render,request,initialize,breaks,stop,invalidate(){operationSerial++;session=null;busy=false;version=state.revision;state.emulationResult=null;$('emuStatus').textContent='Bytes changed; initialize a new isolated guest explicitly.';render();},restore(){operationSerial++;session=null;busy=false;version=state.revision;$('emuStatus').textContent=state.emulationResult?'Saved Unicorn trace restored; no instructions have run and no VM is resumed.':'Initialize a guest explicitly to run selected instructions.';render();}};
 }
 root.GhidraEmulationUI={create};
})(globalThis);
