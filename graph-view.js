/* SVG control-flow view with local pan, pinch and tap navigation; no remote graph service. */
(function(root){
 'use strict';
 const NS='http://www.w3.org/2000/svg',views=new Map();let serial=0;
 function node(name,attributes={}){const e=document.createElementNS(NS,name);for(const[k,v]of Object.entries(attributes))e.setAttribute(k,String(v));return e;}
 function render(host,blocks,options={}){
  host.replaceChildren();const rows=blocks.slice(0,128);if(!rows.length){host.textContent='No basic blocks in this report.';return;}
  const frameWidth=Math.max(320,host.clientWidth||900),frameHeight=460,key=(options.key||'graph')+':'+Math.round(frameWidth),index=new Map(rows.map(b=>[b.id||b.start,b])),ranks=new Map(),queue=[rows[0]];ranks.set(rows[0].id||rows[0].start,0);
  while(queue.length){const b=queue.shift(),rank=ranks.get(b.id||b.start);for(const edge of b.edges||[]){if(edge.to&&index.has(edge.to)&&!ranks.has(edge.to)){ranks.set(edge.to,rank+1);queue.push(index.get(edge.to));}}}
  let missing=Math.max(...ranks.values())+1;for(const b of rows)if(!ranks.has(b.id||b.start))ranks.set(b.id||b.start,missing++);
  const groups=new Map();for(const b of rows){const rank=ranks.get(b.id||b.start);if(!groups.has(rank))groups.set(rank,[]);groups.get(rank).push(b);}
  const positions=new Map();let y=30,maxWidth=480;
  for(const list of [...groups.entries()].sort((a,b)=>a[0]-b[0]).map(x=>x[1])){
   const columns=Math.min(4,list.length);maxWidth=Math.max(maxWidth,columns*290+30);
   list.forEach((b,i)=>positions.set(b.id||b.start,{x:30+(i%4)*290,y:y+Math.floor(i/4)*190}));y+=Math.ceil(list.length/4)*190;
  }
  const width=maxWidth,height=y+30,controls=document.createElement('div');controls.className='graph-controls';
  const svg=node('svg',{class:'cfg-svg',viewBox:`0 0 ${frameWidth} ${frameHeight}`,role:'group','aria-label':options.label||'Control-flow graph'}),viewport=node('g');
  const markerId='cfg-arrow-'+(++serial),defs=node('defs'),marker=node('marker',{id:markerId,viewBox:'0 0 10 10',refX:9,refY:5,markerWidth:7,markerHeight:7,orient:'auto-start-reverse'});marker.append(node('path',{d:'M 0 0 L 10 5 L 0 10 z',fill:'currentColor'}));defs.append(marker);svg.append(defs,viewport);
  const saved=views.get(key),view=saved?{...saved}:{x:15,y:15,scale:Math.min(1,(frameWidth-30)/width,(frameHeight-30)/height)};
  function transform(){view.scale=Math.max(.015,Math.min(4,view.scale));viewport.setAttribute('transform',`translate(${view.x} ${view.y}) scale(${view.scale})`);views.set(key,{...view});svg.dataset.scale=String(view.scale);}
  for(const b of rows){const from=positions.get(b.id||b.start);for(const edge of b.edges||[]){const to=positions.get(edge.to);if(!to)continue;const color=edge.kind==='taken'?'#58dbc7':edge.kind==='fallthrough'?'#edbc68':'#c99cff';const backwards=to.y<=from.y,side=backwards?from.x+275:from.x+120,d=backwards?`M ${from.x+240} ${from.y+80} C ${side+50} ${from.y+100},${side+50} ${to.y-20},${to.x+240} ${to.y+30}`:`M ${from.x+120} ${from.y+145} C ${from.x+120} ${from.y+170},${to.x+120} ${to.y-20},${to.x+120} ${to.y}`;viewport.append(node('path',{d,fill:'none',stroke:color,'stroke-width':2,'marker-end':`url(#${markerId})`,'data-edge-kind':edge.kind||'flow'}));}}
  for(const b of rows){const p=positions.get(b.id||b.start),g=node('g',{class:'cfg-block'+(options.isMarked?.(b)?' marked':'')+(b.instructions?.some(i=>i.offset===options.selectedOffset)?' selected':''),transform:`translate(${p.x} ${p.y})`,role:'button',tabindex:0,'aria-label':'Follow basic block '+b.start,'data-block-address':b.start});
   const title=node('title');title.textContent='Follow '+b.start+(b.fileOffset!==undefined?' · file '+b.fileOffset:'');g.append(title,node('rect',{width:240,height:145,rx:8}));
   const heading=node('text',{x:12,y:24,class:'cfg-address'});heading.textContent=(options.isMarked?.(b)?'◆ ':'')+b.start;g.append(heading);
   (b.instructions||[]).slice(0,5).forEach((i,n)=>{const t=node('text',{x:12,y:48+n*17});t.textContent=(i.mnemonic+' '+(i.operands||'')).slice(0,34);g.append(t);});
   if(!(b.instructions||[]).length){const t=node('text',{x:12,y:50});t.textContent=String(b.flowType||'Ghidra basic block');g.append(t);}
   const unresolved=(b.edges||[]).filter(e=>!e.resolved);if(unresolved.length){const t=node('text',{x:12,y:134,class:'cfg-unresolved'});t.textContent=unresolved.map(e=>e.targetAddress||'indirect/unresolved').join(', ').slice(0,34);g.append(t);}
   g.addEventListener('click',e=>{if(e.detail===0&&!dragged)options.follow?.(b);});g.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();options.follow?.(b);}});viewport.append(g);
  }
  const points=new Map();let gesture,dragged=false,downBlock;
  const position=e=>{const p=svg.createSVGPoint();p.x=e.clientX;p.y=e.clientY;return p.matrixTransform(svg.getScreenCTM().inverse());};
  function baseline(){const list=[...points.values()];gesture={view:{...view},points:list,center:list.length>1?{x:(list[0].x+list[1].x)/2,y:(list[0].y+list[1].y)/2}:list[0],distance:list.length>1?Math.hypot(list[0].x-list[1].x,list[0].y-list[1].y):0};}
  svg.addEventListener('pointerdown',e=>{if(e.button>0)return;points.set(e.pointerId,position(e));if(points.size===1){dragged=false;downBlock=e.target.closest?.('.cfg-block')?.dataset.blockAddress;}try{svg.setPointerCapture(e.pointerId);}catch{}baseline();});
  svg.addEventListener('pointermove',e=>{if(!points.has(e.pointerId)||!gesture)return;points.set(e.pointerId,position(e));const list=[...points.values()];if(list.length>1&&gesture.distance){const center={x:(list[0].x+list[1].x)/2,y:(list[0].y+list[1].y)/2},ratio=Math.hypot(list[0].x-list[1].x,list[0].y-list[1].y)/gesture.distance;view.scale=Math.max(.015,Math.min(4,gesture.view.scale*ratio));view.x=center.x-(gesture.center.x-gesture.view.x)*(view.scale/gesture.view.scale);view.y=center.y-(gesture.center.y-gesture.view.y)*(view.scale/gesture.view.scale);dragged=true;}else if(list.length===1){const dx=list[0].x-gesture.center.x,dy=list[0].y-gesture.center.y;if(Math.hypot(dx,dy)>4)dragged=true;view.x=gesture.view.x+dx;view.y=gesture.view.y+dy;}transform();});
  for(const event of ['pointerup','pointercancel'])svg.addEventListener(event,e=>{const follow=event==='pointerup'&&points.size===1&&!dragged&&downBlock;points.delete(e.pointerId);if(points.size)baseline();else gesture=null;if(follow)options.follow?.(rows.find(b=>b.start===follow));});
  function button(text,action){const b=document.createElement('button');b.className='action';b.textContent=text;b.onclick=action;controls.append(b);}
  button('Zoom in',()=>{view.scale*=1.25;transform();});button('Zoom out',()=>{view.scale/=1.25;transform();});button('Fit graph',()=>{Object.assign(view,{x:15,y:15,scale:Math.min(1,(frameWidth-30)/width,(frameHeight-30)/height)});transform();});
  const help=document.createElement('p');help.className='tiny';help.textContent='Drag to pan · pinch or use zoom buttons · tap a block to follow. Teal: taken branch. Amber: fallthrough. Unresolved destinations stay explicit.';host.append(controls,svg,help);transform();
 }
 root.GhidraGraph={render};
})(globalThis);
