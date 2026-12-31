/* Vector ink anchored to a particular file-offset/address row, not a screenshot. */
(function(root){
 'use strict';
 const NS='http://www.w3.org/2000/svg',TOOLS=['pen','arrow','ellipse'],VIEWS=['hex','disasm'];let nextId=0;
 function validate(strokes){
  if(!Array.isArray(strokes)||strokes.length>300)throw Error('Ink is limited to 300 vector marks');let total=0;
  for(const s of strokes){if(!s||!VIEWS.includes(s.view)||!TOOLS.includes(s.tool)||typeof s.anchor!=='string'||s.anchor.length>180||!['bytes','browser','capstone','ghidra'].includes(s.source)||!Array.isArray(s.points)||s.points.length<2||s.points.length>1024)throw Error('Invalid vector mark');
   total+=s.points.length;for(const p of s.points)if(!Array.isArray(p)||p.length!==3||!p.every(Number.isFinite)||p[0]<-2||p[0]>3||p[1]<-128||p[1]>128||p[2]<0||p[2]>1)throw Error('Invalid ink point');}
  if(total>20000)throw Error('Ink is limited to 20,000 vector points');return strokes;
 }
 function create({getStrokes,onChange,onError,getSource}){
  const surfaces=new Map();let tool='navigate',draft,visible=true;
  const element=(name,attrs={})=>{const e=document.createElementNS(NS,name);for(const[k,v]of Object.entries(attrs))e.setAttribute(k,String(v));return e;};
  function anchors(host,view){return [...host.querySelectorAll('[data-file-offset],[data-program-address]')].filter(e=>!e.closest('[data-ink-canvas]')).map(e=>({element:e,key:e.dataset.fileOffset!==undefined?'file:'+Number(e.dataset.fileOffset):'address:'+String(e.dataset.programAddress).replace(/^0x/i,'').toLowerCase(),source:view==='hex'?'bytes':getSource()}));}
  const measure=(anchor,view)=>{const r=anchor.element.getBoundingClientRect(),x=view==='hex'?anchor.element.querySelector('.bytes')?.getBoundingClientRect():null;return {left:x?.left??r.left,top:r.top,width:x?.width??r.width,height:r.height,bottom:r.bottom};};
  function refresh(){
   for(const [view,s]of surfaces){
    const host=s.host,w=host.clientWidth,h=host.clientHeight;if(!s.svg.isConnected)host.append(s.svg);
    s.svg.style.left=host.scrollLeft+'px';s.svg.style.top=host.scrollTop+'px';s.svg.setAttribute('width',w);s.svg.setAttribute('height',h);s.svg.setAttribute('viewBox',`0 0 ${Math.max(1,w)} ${Math.max(1,h)}`);s.svg.style.visibility=visible?'visible':'hidden';s.svg.style.pointerEvents=!visible||tool==='navigate'?'none':'auto';s.svg.replaceChildren();
    const rows=anchors(host,view),r=host.getBoundingClientRect(),values=[...getStrokes(),...(draft&&draft.view===view?[draft]:[])];
    for(const mark of values){if(mark.view!==view)continue;const anchor=rows.find(a=>a.key===mark.anchor&&a.source===mark.source);if(!anchor)continue;const a=measure(anchor,view);if(!a.width||!a.height||a.bottom<r.top-100||a.top>r.bottom+100)continue;
     const points=mark.points.map(p=>[a.left-r.left+p[0]*a.width,a.top-r.top+p[1]*a.height]),first=points[0],last=points.at(-1);if(!first||!last)continue;
     const style={fill:'none',stroke:'#ffce66','stroke-width':3,'stroke-linecap':'round','stroke-linejoin':'round','data-ink-mark':mark.tool};let shape;
     if(mark.tool==='ellipse')shape=element('ellipse',{...style,cx:(first[0]+last[0])/2,cy:(first[1]+last[1])/2,rx:Math.abs(last[0]-first[0])/2,ry:Math.abs(last[1]-first[1])/2});
     else if(mark.tool==='arrow'){const angle=Math.atan2(last[1]-first[1],last[0]-first[0]),a1=[last[0]-12*Math.cos(angle-.5),last[1]-12*Math.sin(angle-.5)],a2=[last[0]-12*Math.cos(angle+.5),last[1]-12*Math.sin(angle+.5)];shape=element('path',{...style,d:`M ${first} L ${last} M ${a1} L ${last} L ${a2}`});}
     else shape=element('path',{...style,d:points.map((p,i)=>(i?'L':'M')+p.join(' ')).join(' ')});
     s.svg.append(shape);
    }
   }
  }
  function attach(view,host){
   const svg=element('svg',{'data-ink-canvas':String(++nextId),'aria-label':'Vector annotation layer',class:'ink-overlay'});surfaces.set(view,{host,svg});host.classList.add('ink-surface');
   function relative(event,anchor){const r=measure(anchor,view);return [Math.max(-2,Math.min(3,Math.round((event.clientX-r.left)/r.width*10000)/10000)),Math.max(-128,Math.min(128,Math.round((event.clientY-r.top)/r.height*10000)/10000)),Math.max(0,Math.min(1,Number.isFinite(event.pressure)?event.pressure:.5))];}
   let drawingAnchor,pointer;
   host.addEventListener('pointerdown',e=>{if(!visible||tool==='navigate'||e.button>0||draft)return;const anchor=anchors(host,view).find(a=>{const r=a.element.getBoundingClientRect();return e.clientX>=r.left&&e.clientX<=r.right&&e.clientY>=r.top&&e.clientY<=r.bottom;});if(!anchor)return;
    e.preventDefault();drawingAnchor=anchor;pointer=e.pointerId;draft={view,source:anchor.source,anchor:anchor.key,tool,points:[relative(e,anchor)]};try{host.setPointerCapture(pointer);}catch{}refresh();});
   host.addEventListener('pointermove',e=>{if(!draft||draft.view!==view||e.pointerId!==pointer)return;e.preventDefault();const coalesced=e.getCoalescedEvents?.();for(const event of coalesced?.length?coalesced:[e]){if(draft.points.length>=1024)break;draft.points.push(relative(event,drawingAnchor));}refresh();});
   host.addEventListener('pointerup',e=>{if(!draft||draft.view!==view||e.pointerId!==pointer)return;e.preventDefault();draft.points.push(relative(e,drawingAnchor));draft.points=draft.points.slice(0,1024);const complete=draft;draft=null;try{const next=[...getStrokes(),complete];validate(next);onChange(next);}catch(error){onError(error.message);}refresh();});
   host.addEventListener('pointercancel',()=>{draft=null;refresh();});host.addEventListener('scroll',refresh,{passive:true});
   if(root.ResizeObserver)new ResizeObserver(refresh).observe(host);refresh();
  }
  return {attach,refresh,setVisible(value){visible=!!value;if(!visible)draft=null;refresh();},setTool(value){tool=TOOLS.includes(value)?value:'navigate';draft=null;refresh();},cancel(){draft=null;refresh();},undo(){onChange(getStrokes().slice(0,-1));refresh();}};
 }
 const api={create,validate};root.GhidraInk=api;if(typeof module==='object'&&module.exports)module.exports=api;
})(globalThis);
