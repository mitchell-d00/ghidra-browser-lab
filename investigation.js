/* Portable, uncompressed ZIP investigations. Reads only this bounded, hash-checked format. */
(function(root){
 'use strict';
 const enc=new TextEncoder(),dec=new TextDecoder('utf-8',{fatal:true}),MAX=128*1024*1024;
 const crcTable=Array.from({length:256},(_,n)=>{let c=n;for(let i=0;i<8;i++)c=c&1?0xedb88320^(c>>>1):c>>>1;return c>>>0;});
 function crc(bytes){let c=0xffffffff;for(const b of bytes)c=crcTable[(c^b)&255]^(c>>>8);return (c^0xffffffff)>>>0;}
 async function sha(bytes){return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');}
 const json=v=>enc.encode(JSON.stringify(v,null,2)+'\n');
 function header(length){return new DataView(new ArrayBuffer(length));}
 function zip(files){
  const chunks=[],central=[];let offset=0;
  for(const [name,bytes] of files){const n=enc.encode(name),checksum=crc(bytes),h=header(30);h.setUint32(0,0x04034b50,true);h.setUint16(4,20,true);h.setUint16(6,0x800,true);h.setUint16(12,0x5021,true);h.setUint32(14,checksum,true);h.setUint32(18,bytes.length,true);h.setUint32(22,bytes.length,true);h.setUint16(26,n.length,true);chunks.push(h.buffer,n,bytes);
   const c=header(46);c.setUint32(0,0x02014b50,true);c.setUint16(4,20,true);c.setUint16(6,20,true);c.setUint16(8,0x800,true);c.setUint16(14,0x5021,true);c.setUint32(16,checksum,true);c.setUint32(20,bytes.length,true);c.setUint32(24,bytes.length,true);c.setUint16(28,n.length,true);c.setUint32(42,offset,true);central.push(c.buffer,n);offset+=30+n.length+bytes.length;
  }
  const size=central.reduce((n,b)=>n+b.byteLength,0),end=header(22);end.setUint32(0,0x06054b50,true);end.setUint16(8,files.size,true);end.setUint16(10,files.size,true);end.setUint32(12,size,true);end.setUint32(16,offset,true);return new Blob([...chunks,...central,end.buffer],{type:'application/zip'});
 }
 function unzip(buffer){
  if(!(buffer instanceof ArrayBuffer)||buffer.byteLength<22||buffer.byteLength>MAX)throw Error('Investigation ZIP exceeds 128 MiB or is invalid');
  const v=new DataView(buffer),bytes=new Uint8Array(buffer),end=buffer.byteLength-22,files=new Map(),records=new Map();
  if(v.getUint32(end,true)!==0x06054b50||v.getUint16(end+4,true)||v.getUint16(end+6,true)||v.getUint16(end+20,true))throw Error('Unsupported ZIP structure');
  const count=v.getUint16(end+10,true),start=v.getUint32(end+16,true),size=v.getUint32(end+12,true);
  if(count!==v.getUint16(end+8,true)||![4,5].includes(count)||start+size!==end)throw Error('Invalid investigation directory');
  let pos=0;
  while(pos<start){
   if(pos+30>start||v.getUint32(pos,true)!==0x04034b50)throw Error('Invalid ZIP entry');
   const flags=v.getUint16(pos+6,true),method=v.getUint16(pos+8,true),length=v.getUint32(pos+18,true),unpacked=v.getUint32(pos+22,true),n=v.getUint16(pos+26,true),extra=v.getUint16(pos+28,true),checksum=v.getUint32(pos+14,true),data=pos+30+n+extra;
   if(flags!==0x800||method!==0||length!==unpacked||extra!==0||data+length>start)throw Error('Only bounded, stored investigation entries are supported');
   const name=dec.decode(bytes.subarray(pos+30,pos+30+n));if(!['manifest.json','workspace.json','current.bin','original.bin','REVIEW.md'].includes(name)||files.has(name))throw Error('Unexpected or duplicate investigation path');
   if((name.endsWith('.bin')&&length>32*1024*1024)||(name==='manifest.json'&&length>16384))throw Error('Oversized investigation entry');
   const content=bytes.slice(data,data+length);if(crc(content)!==checksum)throw Error('Investigation entry checksum mismatch: '+name);
   files.set(name,content);records.set(name,{offset:pos,length,checksum});pos=data+length;
  }
  pos=start;const seen=new Set();
  for(let i=0;i<count;i++){
   if(pos+46>end||v.getUint32(pos,true)!==0x02014b50)throw Error('Invalid ZIP directory record');
   const n=v.getUint16(pos+28,true),extra=v.getUint16(pos+30,true),comment=v.getUint16(pos+32,true),next=pos+46+n+extra+comment;
   if(next>end||extra||comment)throw Error('Unsupported ZIP directory fields');
   const name=dec.decode(bytes.subarray(pos+46,pos+46+n)),r=records.get(name);
   if(!r||seen.has(name)||v.getUint16(pos+8,true)!==0x800||v.getUint16(pos+10,true)||v.getUint16(pos+34,true)||v.getUint32(pos+42,true)!==r.offset||v.getUint32(pos+20,true)!==r.length||v.getUint32(pos+24,true)!==r.length||v.getUint32(pos+16,true)!==r.checksum)throw Error('Investigation directory mismatch');
   seen.add(name);pos=next;
  }
  if(pos!==end||files.size!==count)throw Error('Incomplete investigation ZIP');return files;
 }
 function review(snapshot,pins){
  // Indented code blocks neutralize Markdown; JSON quoting retains newlines as data.
  const literal=v=>'\n    '+JSON.stringify(v??null).replace(/[`<>]/g,c=>'\\u'+c.charCodeAt(0).toString(16).padStart(4,'0'));
  const lines=['# Browser Lab investigation review','','Saved evidence, NOT an execution attestation. Reports were not rerun. Reference/function candidates remain heuristic. All Ghidra edits below are NOT APPLIED.','Physical iPad/Pencil qualification is not established by this archive.','','## File identity',literal({name:snapshot.name,project:snapshot.projectName,current:pins['current.bin'],original:pins['original.bin']}),'','## Engine and source pins'];
  for(const [key,report]of Object.entries({pythonResult:snapshot.pythonResult,disassemblyResult:snapshot.disassemblyResult,realResult:snapshot.realResult,emulationResult:snapshot.emulationResult}))if(report)lines.push(literal({path:'workspace.json#/'+key,engine:report.engine||report.runtime,inputSha256:report.sha256||report.inputSha256,version:report.capstonePackage||report.packageVersion||report.ghidraVersion||report.analysisVersion,sourceSha256:report.recoverySourceSha256||report.sourceSha256,irSourceSha256:report.irSourceSha256,upstreamCommit:report.upstreamCommit,status:'included-not-rerun'}));
  lines.push('','## Candidate functions');for(const f of snapshot.disassemblyResult?.functions||[])lines.push(literal({entry:f.entry,offset:f.offset,name:f.name,evidence:f.evidence}));
  if(snapshot.disassemblyResult?.controlTargets){lines.push('','## Static indirect targets (candidates, not proven CFG edges)',literal(snapshot.disassemblyResult.controlTargets));}
  lines.push('','## Reference candidates (included index)');for(const r of snapshot.disassemblyResult?.crossReferences||[])lines.push(literal(r));
  lines.push('','## Bounded IR (saved, heuristic; not recovered source)');for(const f of snapshot.disassemblyResult?.functions||[])for(const r of f.lifted?.rows||[])lines.push(literal({functionEntry:f.entry,...r}));
  lines.push('','## CFG constant agreement (saved, not rerun)');for(const f of snapshot.disassemblyResult?.functions||[])if(f.lifted?.dataflow){const {blocks,...status}=f.lifted.dataflow;lines.push(literal({functionEntry:f.entry,...status}));for(const b of blocks)lines.push(literal({functionEntry:f.entry,...b}));}
  lines.push('','## Unresolved reference candidates');for(const r of snapshot.disassemblyResult?.unresolvedReferences||[])lines.push(literal(r));
  lines.push('','## Saved layout',literal({panelCollapsed:snapshot.panelCollapsed||{},compactMode:!!snapshot.compactMode,splitView:!!snapshot.splitView,view:snapshot.view,selected:snapshot.selected,capstoneFunction:snapshot.capstoneFunction}),'','## Local annotations');for(const n of snapshot.annotations||[])lines.push(literal(n));
  lines.push('','## Byte-change history (unverified local route labels)',literal({retained:snapshot.patchHistory?.length||0,olderRecordsDropped:snapshot.patchHistoryDropped||0,meaning:'Saved claimed routes only, not authenticated actor identity or an append-only audit log. Earlier unrecorded changes are not reconstructed.'}));for(const p of snapshot.patchHistory||[])lines.push(literal(p));
  lines.push('','## Address/file-keyed vector ink','Full pressure/point vectors are in workspace.json#/ink.');for(const s of snapshot.ink||[])lines.push(literal({view:s.view,source:s.source,anchor:s.anchor,tool:s.tool,points:s.points.length}));
  lines.push('','## Manual structure interpretations (not inferred types)',literal({definitions:snapshot.structures||[],bindings:snapshot.structureBindings||[]}),'','## Saved restricted Python passes (not executed on import)',literal(snapshot.scriptPasses||[]),'','## Restricted Python output (unverified, not rerun)',literal(snapshot.scriptResult||null),'','## Retained restricted Python failures (not replayed)',literal(snapshot.scriptFailures||[]),'','## Original/current patch window (independent decodes, not rerun)',literal(snapshot.diffResult||null));
  lines.push('','## Ghidra proposals — NOT APPLIED');if(snapshot.ghidraProposal){const {edits,...identity}=snapshot.ghidraProposal;lines.push(literal(identity));for(const e of edits)lines.push(literal(e));}else lines.push('No staged Ghidra proposal.');
  lines.push('','The pinned workspace.json carries the complete saved objects. No host changes, guest execution, or fresh analysis occurs when reading/importing this archive. Use a reader that supports this manifest version to retain every saved object.','');return enc.encode(lines.join('\n'));
 }
 async function pack(snapshot){
  const {bytes,original,...metadata}=snapshot,rich=!!(snapshot.scriptResult||snapshot.scriptFailures?.length||snapshot.diffResult||snapshot.structures?.length||snapshot.scriptPasses?.length||snapshot.emulationResult?.guestExtensions||snapshot.disassemblyResult?.controlTargets?.candidates.length||snapshot.disassemblyResult?.controlTargets?.dropped);
  const files=new Map([['current.bin',new Uint8Array(bytes)],['original.bin',new Uint8Array(original)],['workspace.json',json({...metadata,encoding:'investigation-v1'})]]),manifest={schema:rich?'browser-lab-investigation-v3':'browser-lab-investigation-v2',architecture:snapshot.disassemblyResult?.architecture||snapshot.pythonResult?.architecture||null,analysisPasses:[],reportStatus:'Included reports are not rerun by export; this manifest is not an execution attestation.',files:{}};
  for(const [name,content]of files)manifest.files[name]={bytes:content.length,sha256:await sha(content)};
  for(const [id,report,hashField]of[['python-static',snapshot.pythonResult,'sha256'],['capstone-recovery',snapshot.disassemblyResult,'sha256'],['ghidra-export',snapshot.realResult,'inputSha256'],['unicorn-fragment',snapshot.emulationResult,'sha256'],['restricted-python',snapshot.scriptResult,'sha256'],['patch-diff',snapshot.diffResult,'sha256']])if(report){
   if(report[hashField]!==manifest.files['current.bin'].sha256)throw Error('Stale analysis report cannot be exported against different bytes: '+id);
   manifest.analysisPasses.push({id,engine:report.runtime||report.engine,inputSha256:report[hashField],architecture:report.architecture||null,version:report.capstonePackage||report.packageVersion||report.ghidraVersion||report.analysisVersion||report.dialect||null,sourceSha256:report.recoverySourceSha256||report.sourceSha256||null,irSourceSha256:report.irSourceSha256||null,...(report.controlTargets?{indirectSourceSha256:report.indirectSourceSha256||null}:{}),upstreamCommit:report.upstreamCommit||null,reportPath:'workspace.json#/'+({'python-static':'pythonResult','capstone-recovery':'disassemblyResult','unicorn-fragment':'emulationResult','ghidra-export':'realResult','restricted-python':'scriptResult','patch-diff':'diffResult'}[id]),status:'report-included-not-rerun'});
  }
  if(snapshot.diffResult&&snapshot.diffResult.originalSha256!==manifest.files['original.bin'].sha256)throw Error('Stale original-byte patch diff');
  if(snapshot.scriptResult){const r=snapshot.scriptResult;if(r.scriptSha256!==await sha(enc.encode(r.script))||r.sliceSha256!==await sha(new Uint8Array(bytes).slice(r.offset,r.offset+r.length)))throw Error('Stale script source or slice');}
  if(snapshot.ghidraProposal){await GhidraExchange.check(snapshot.ghidraProposal,snapshot.realResult);if(snapshot.ghidraProposal.inputSha256!==manifest.files['current.bin'].sha256)throw Error('Stale Ghidra proposal');manifest.proposedChanges=[{kind:'ghidra-annotations',inputSha256:snapshot.ghidraProposal.inputSha256,basisReportSha256:snapshot.ghidraProposal.basisReportSha256,edits:snapshot.ghidraProposal.edits.length,status:'proposal-included-not-applied',path:'workspace.json#/ghidraProposal'}];}
  manifest.savedObjects={scriptFailures:snapshot.scriptFailures?.length||0,structures:snapshot.structures?.length||0,structureBindings:snapshot.structureBindings?.length||0,scriptPasses:snapshot.scriptPasses?.length||0,scriptOutputStatus:snapshot.scriptResult?'included-not-rerun':null,patchDiffStatus:snapshot.diffResult?'included-not-rerun':null,irRows:(snapshot.disassemblyResult?.functions||[]).reduce((n,f)=>n+(f.lifted?.rows.length||0),0),cfgBlocks:(snapshot.disassemblyResult?.functions||[]).reduce((n,f)=>n+(f.lifted?.dataflow?.blocks.length||0),0),references:snapshot.disassemblyResult?.crossReferences?.length||0,unresolvedReferences:snapshot.disassemblyResult?.unresolvedReferences?.length||0,annotations:snapshot.annotations?.length||0,patchRecords:snapshot.patchHistory?.length||0,patchHistoryDropped:snapshot.patchHistoryDropped||0,ink:snapshot.ink?.length||0,layoutPath:'workspace.json#/panelCollapsed',referencePath:'workspace.json#/disassemblyResult/crossReferences',status:'saved-not-rerun-not-applied'};
  files.set('REVIEW.md',review(snapshot,manifest.files));const content=files.get('REVIEW.md');manifest.files['REVIEW.md']={bytes:content.length,sha256:await sha(content)};
  files.set('manifest.json',json(manifest));if(files.get('manifest.json').length>(rich?16384:4096))throw Error('Investigation manifest exceeds its versioned size bound');const blob=zip(files);if(blob.size>MAX)throw Error('Investigation exceeds 128 MiB');return blob;
 }
 async function unpack(buffer){
  const files=unzip(buffer),manifest=JSON.parse(dec.decode(files.get('manifest.json')));
  const names=manifest.schema==='browser-lab-investigation-v1'?['current.bin','original.bin','workspace.json']:['browser-lab-investigation-v2','browser-lab-investigation-v3'].includes(manifest.schema)?['REVIEW.md','current.bin','original.bin','workspace.json']:[];
  if(!names.length||files.size!==names.length+1||!Array.isArray(manifest.analysisPasses)||manifest.analysisPasses.length>(manifest.schema==='browser-lab-investigation-v3'?6:4)||!manifest.files||Object.keys(manifest.files).sort().join(',')!==names.join(','))throw Error('Invalid investigation manifest');
  if(files.get('manifest.json').length>(manifest.schema==='browser-lab-investigation-v3'?16384:4096))throw Error('Versioned manifest bound exceeded');
  for(const name of names){const content=files.get(name),entry=manifest.files[name];if(!content||entry?.bytes!==content.length||entry.sha256!==await sha(content))throw Error('Investigation hash mismatch: '+name);}
  const metadata=JSON.parse(dec.decode(files.get('workspace.json')));if(metadata.encoding!=='investigation-v1')throw Error('Unsupported investigation workspace');
  if(metadata.disassemblyResult?.controlTargets){const pass=manifest.analysisPasses.find(p=>p.id==='capstone-recovery');if(!pass||pass.indirectSourceSha256!==(metadata.disassemblyResult.indirectSourceSha256||null))throw Error('Indirect candidate source pin differs from manifest');}
  if(metadata.diffResult&&metadata.diffResult.originalSha256!==manifest.files['original.bin'].sha256)throw Error('Stale original-byte patch diff');
  if(metadata.scriptResult){const r=metadata.scriptResult;if(r.sha256!==manifest.files['current.bin'].sha256||r.scriptSha256!==await sha(enc.encode(r.script))||r.sliceSha256!==await sha(files.get('current.bin').slice(r.offset,r.offset+r.length)))throw Error('Stale script source, slice or input');}
  if(metadata.ghidraProposal){await GhidraExchange.check(metadata.ghidraProposal,metadata.realResult);if(metadata.ghidraProposal.inputSha256!==manifest.files['current.bin'].sha256)throw Error('Stale Ghidra proposal');}
  return {...metadata,investigationManifest:manifest,bytes:files.get('current.bin').buffer,original:files.get('original.bin').buffer};
 }
 const api={pack,unpack,crc};root.GhidraInvestigation=api;if(typeof module==='object'&&module.exports)module.exports=api;
})(globalThis);
