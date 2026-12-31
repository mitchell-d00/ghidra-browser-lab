/* Real Ghidra snapshots and user proposals stay separate; no host write endpoint. */
(function(root){
 'use strict';
 function create(h){
  const {state,$}=h;let observed,signature=null,busy=false,serial=0;
  const report=()=>state.realResult?.annotationTargets?state.realResult:null;
  function target(){return report()?.annotationTargets.find(t=>t.address===$('exchangeTarget').value);}
  function fields(){const t=target(),select=$('exchangeField'),prior=select.value;select.replaceChildren();for(const field of GhidraExchange.FIELDS){if(!t||t.blockedFields.includes(field)||(field==='name'&&t.values.name===null))continue;const op=document.createElement('option');op.value=field;op.textContent={name:'Function name',eol:'End-of-line comment',plate:'Plate comment',poi:'Browser Lab point of interest'}[field];select.append(op);}if([...select.options].some(o=>o.value===prior))select.value=prior;showExpected();}
  function showExpected(){const t=target(),field=$('exchangeField').value;$('exchangeExpected').textContent=t&&field?JSON.stringify(t.values[field]):'No editable target selected';}
  function render(){
   const r=report(),p=state.ghidraProposal;
   if(observed!==r){observed=r;signature=null;const request=++serial;if(r)GhidraExchange.proposal(r).then(base=>{if(serial===request&&observed===r){signature=base.basisReportSha256;render();}}).catch(e=>{if(serial===request)$('exchangeStatus').textContent=e.message;});
    const select=$('exchangeTarget');select.replaceChildren();for(const t of r?.annotationTargets||[]){const op=document.createElement('option');op.value=t.address;op.textContent=t.address+(t.values.name?' · '+t.values.name:'');select.append(op);}fields();
    const host=$('hostAnnotationReport');host.replaceChildren();if(r){h.reportHeading(host,'Host annotation snapshot','Real Ghidra · host-exported snapshot; this panel does not reanalyze');h.table(host,[['Address','address'],['Name','name'],['EOL','eol'],['Plate','plate'],['Point of interest','poi']],r.annotationTargets.filter(t=>Object.values(t.values).some(v=>v!==null)).map(t=>({address:t.address,...t.values})));}else h.addEmpty(host,'Open a current, byte-matching Real Ghidra report to inspect exported annotation targets. Older reports need a fresh WebExport.java run.');
   }
   const stale=!!p&&(!r||p.inputSha256!==r.inputSha256||signature&&p.basisReportSha256!==signature);
   $('exchangeStage').disabled=busy||!r||!signature||stale||!target()||!$('exchangeField').options.length;$('exchangeExport').disabled=busy||!p?.edits.length||!signature||stale;$('exchangeDiscard').disabled=!p;$('exchangeImport').disabled=busy||!r||!signature;
   $('exchangeBasis').textContent=!r?'No current Ghidra annotation snapshot.':!signature?'Checking report identity…':stale?'Proposal basis changed. Discard and restage against the current report.':p?p.edits.length+' proposed change(s) · NOT APPLIED':'Ready to stage proposals · no host writes occur in this browser.';
   const list=$('exchangeChanges');list.replaceChildren();for(const [i,e]of(p?.edits||[]).entries()){const row=document.createElement('div');row.className='annotation';const text=document.createElement('p');text.textContent=GhidraExchange.originLabel(e.origin)+' | '+e.address+' / '+e.field+': '+JSON.stringify(e.expected)+' → '+JSON.stringify(e.value);const button=document.createElement('button');button.className='action';button.textContent='Remove proposed change';button.onclick=()=>{state.ghidraProposal={...p,edits:p.edits.filter((_,n)=>n!==i)};render();h.scheduleSave();};row.append(text,button);list.append(row);}
  }
  async function operation(fn){if(busy)return;busy=true;render();const r=report(),revision=state.revision;try{await fn(r,()=>{if(r!==report()||revision!==state.revision)throw Error('Bytes or report changed during proposal preparation');});$('exchangeStatus').textContent='Proposal prepared locally. No host changes have been applied.';return true;}catch(e){$('exchangeStatus').textContent=e.message;return false;}finally{busy=false;render();}}
  $('exchangeTarget').onchange=fields;$('exchangeField').onchange=showExpected;
  $('exchangeStage').onclick=()=>operation(async(r,current)=>{let p=state.ghidraProposal||await GhidraExchange.proposal(r);p=await GhidraExchange.stage(p,r,$('exchangeTarget').value,$('exchangeField').value,$('exchangeDelete').checked?null:$('exchangeValue').value);current();state.ghidraProposal=p;h.scheduleSave();});
  $('exchangeExport').onclick=()=>operation(async(r,current)=>{await GhidraExchange.check(state.ghidraProposal,r);current();h.exportJSON(state.ghidraProposal,state.name+'-ghidra-proposals.json');});
  $('exchangeDiscard').onclick=()=>{state.ghidraProposal=null;render();h.scheduleSave();};
  $('exchangeImport').onclick=()=>$('exchangeInput').click();$('exchangeInput').onchange=e=>{const f=e.target.files[0];e.target.value='';if(!f)return;operation(async(r,current)=>{if(f.size>1024*1024)throw Error('Proposal exceeds 1 MiB');const p=JSON.parse(await f.text());await GhidraExchange.check(p,r);current();state.ghidraProposal=p;h.scheduleSave();});};
  function referenceStatus(ref){try{if(busy)throw Error('Proposal operation in progress');GhidraExchange.referenceDraft(report(),state.disassemblyResult,ref,state.bytes,state.ghidraProposal);return '';}catch(e){return e.message;}}
  async function stageReference(ref){return operation(async(r,current)=>{const p=state.ghidraProposal||await GhidraExchange.proposal(r),draft=GhidraExchange.referenceDraft(r,state.disassemblyResult,ref,state.bytes,p),next=await GhidraExchange.stage(p,r,draft.address,'eol',draft.value);current();state.ghidraProposal=next;$('exchangeTarget').value=draft.address;fields();$('exchangeField').value='eol';showExpected();h.scheduleSave();});}
  return {render,referenceStatus,stageReference,restore(){observed=undefined;signature=null;serial++;render();}};
 }
 root.GhidraExchangeUI={create};
})(globalThis);
