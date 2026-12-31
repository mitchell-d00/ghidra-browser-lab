/* Bounded cross-view search and persistent panel arrangements. */
(function(root){
 'use strict';
 function create(h){
  const {state,$}=h;
  const panels=[['candidateTools','.capstone-controls'],['unicornTools','.emulation-controls'],['pythonTools','.python-controls'],['inkTools','.ink-controls'],['exchangeTools','.exchange-controls']];
  for(const [id,selector]of panels){const panel=document.querySelector(selector),body=panel.querySelector('.tool-controls'),button=document.createElement('button');body.id=id;button.className='action small panel-toggle';button.textContent='Collapse';button.dataset.panel=id;button.setAttribute('aria-controls',id);button.onclick=()=>{state.panelCollapsed={...(state.panelCollapsed||{}),[id]:!state.panelCollapsed?.[id]};restore();h.scheduleSave();};panel.querySelector('.paneltitle').append(button);}
  function restore(){for(const[id]of panels){const hidden=!!state.panelCollapsed?.[id];$(id).hidden=hidden;const button=document.querySelector('[data-panel="'+id+'"]');button.textContent=hidden?'Expand':'Collapse';button.setAttribute('aria-expanded',String(!hidden));}}
  function follow(offset,fn){if(fn!==undefined){state.capstoneFunction=fn;state.disasmSource='capstone';h.setView('flow');}else h.setView('disasm');h.selectByte(offset);$('sourceName').scrollIntoView({block:'start',behavior:'auto'});}
  function render(){
   const query=$('analysisSearch').value.trim().toLowerCase(),kind=$('analysisSearchKind').value,host=$('analysisSearchResults'),c=state.disassemblyResult;host.replaceChildren();const rows=[];
   for(const [index,f]of(c?.functions||[]).entries())rows.push({kind:'function',label:f.name+' · '+f.entry+' · '+f.evidence,source:'Capstone + candidate recovery',offset:f.offset,fn:index});
   for(const x of c?.crossReferences||[])rows.push({kind:'reference',ref:x,label:x.kind+' '+x.from+' → '+x.to+(x.targetName?' · '+x.targetName:'')+(x.stringCandidate?' · string candidate '+x.stringCandidate:'')+' · '+x.evidence,source:'Browser Lab static reference candidate',offset:x.fromOffset,target:x.targetOffset});
   for(const n of state.annotations){const match=String(n.location).match(/^file:(0x[0-9a-f]+|\d+)$/i);rows.push({kind:'note',label:n.location+' · '+(n.kind||'note')+' · '+n.text,source:'User annotation',offset:match?Number(match[1]):null});}
   const filtered=rows.filter(r=>(kind==='all'||kind===r.kind)&&(!query||r.label.toLowerCase().includes(query))),shown=filtered.slice(0,query?100:20);
   $('analysisSearchCount').textContent=filtered.length+' match(es) · showing '+shown.length+' · candidates and notes remain separate';
   for(const r of shown){const row=document.createElement('div');row.className='search-result';const text=document.createElement('p');text.textContent=r.label;const source=document.createElement('small');source.className='source-tag';source.textContent=r.source;row.append(source,text);
    if(Number.isInteger(r.offset)&&r.offset>=0&&r.offset<state.bytes.length){const b=document.createElement('button');b.className='action';b.textContent=r.kind==='reference'?'Follow source':'Follow';b.onclick=()=>follow(r.offset,r.fn);row.append(b);}
    if(Number.isInteger(r.target)){const b=document.createElement('button');b.className='action';b.textContent='Follow mapped target';b.onclick=()=>follow(r.target);row.append(b);}
    if(r.ref){
     const note=document.createElement('button');note.className='action';note.textContent='Note reference source';note.onclick=()=>{const location='file:0x'+r.offset.toString(16),text=('Reference CANDIDATE · '+r.label).slice(0,2000);if(!state.annotations.some(n=>n.location===location&&n.text===text)){if(state.annotations.length>=500){h.toast('Workspace annotation limit is 500. Export or remove notes first.');return;}state.annotations.push({location,text,kind:'note',origin:{route:'workbench-ui'}});}h.renderAnnotations();h.scheduleSave();h.toast('Local candidate note saved. No host change.');render();};
     const stage=document.createElement('button');stage.className='action';stage.textContent='Stage reference comment · NOT APPLIED';const reason=h.exchange.referenceStatus(r.ref);stage.disabled=!!reason;stage.title=reason||'Stage an EOL comment against the exact exported host instruction; no host write.';stage.onclick=async()=>{stage.disabled=true;if(await h.exchange.stageReference(r.ref))h.toast('Reference comment staged · NOT APPLIED. Review in Ghidra annotation exchange.');render();};row.append(note,stage);
     if(reason){const hint=document.createElement('small');hint.textContent=reason;row.append(hint);}
    }host.append(row);
   }
  }
  $('analysisSearch').oninput=render;$('analysisSearchKind').onchange=render;
  document.addEventListener('keydown',e=>{if(e.altKey&&e.code==='KeyK'&&!e.target.matches('input,textarea,select,[contenteditable="true"]')){e.preventDefault();$('analysisSearch').focus();$('analysisSearch').scrollIntoView({block:'center'});}});
  restore();return {render,restore};
 }
 root.GhidraNavigationUI={create};
})(globalThis);
