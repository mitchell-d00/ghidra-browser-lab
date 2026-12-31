/* Portable, uncompressed ZIP investigations. Reads only this bounded, hash-checked format. */
(function(root){
 'use strict';
 const enc=new TextEncoder(),dec=new TextDecoder('utf-8',{fatal:true}),MAX=40*1024*1024;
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
  if(!(buffer instanceof ArrayBuffer)||buffer.byteLength<22||buffer.byteLength>MAX)throw Error('Investigation ZIP exceeds 40 MiB or is invalid');
  const v=new DataView(buffer),bytes=new Uint8Array(buffer),end=buffer.byteLength-22,files=new Map(),records=new Map();
  if(v.getUint32(end,true)!==0x06054b50||v.getUint16(end+4,true)||v.getUint16(end+6,true)||v.getUint16(end+20,true))throw Error('Unsupported ZIP structure');
  const count=v.getUint16(end+10,true),start=v.getUint32(end+16,true),size=v.getUint32(end+12,true);
  if(count!==v.getUint16(end+8,true)||count!==4||start+size!==end)throw Error('Invalid investigation directory');
  let pos=0;
  while(pos<start){
   if(pos+30>start||v.getUint32(pos,true)!==0x04034b50)throw Error('Invalid ZIP entry');
   const flags=v.getUint16(pos+6,true),method=v.getUint16(pos+8,true),length=v.getUint32(pos+18,true),unpacked=v.getUint32(pos+22,true),n=v.getUint16(pos+26,true),extra=v.getUint16(pos+28,true),checksum=v.getUint32(pos+14,true),data=pos+30+n+extra;
   if(flags!==0x800||method!==0||length!==unpacked||extra!==0||data+length>start)throw Error('Only bounded, stored investigation entries are supported');
   const name=dec.decode(bytes.subarray(pos+30,pos+30+n));if(!['manifest.json','workspace.json','current.bin','original.bin'].includes(name)||files.has(name))throw Error('Unexpected or duplicate investigation path');
   if((name.endsWith('.bin')&&length>8*1024*1024)||(name==='manifest.json'&&length>4096))throw Error('Oversized investigation entry');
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
  if(pos!==end||files.size!==4)throw Error('Incomplete investigation ZIP');return files;
 }
 async function pack(snapshot){
  const {bytes,original,...metadata}=snapshot;
  const files=new Map([['current.bin',new Uint8Array(bytes)],['original.bin',new Uint8Array(original)],['workspace.json',json({...metadata,encoding:'investigation-v1'})]]),manifest={schema:'browser-lab-investigation-v1',architecture:snapshot.disassemblyResult?.architecture||snapshot.pythonResult?.architecture||null,analysisPasses:[],reportStatus:'Included reports are not rerun by export; this manifest is not an execution attestation.',files:{}};
  for(const [name,content]of files)manifest.files[name]={bytes:content.length,sha256:await sha(content)};
  for(const [id,report,hashField]of[['python-static',snapshot.pythonResult,'sha256'],['capstone-recovery',snapshot.disassemblyResult,'sha256'],['ghidra-export',snapshot.realResult,'inputSha256'],['unicorn-fragment',snapshot.emulationResult,'sha256']])if(report){
   if(report[hashField]!==manifest.files['current.bin'].sha256)throw Error('Stale analysis report cannot be exported against different bytes: '+id);
   manifest.analysisPasses.push({id,engine:report.runtime||report.engine,inputSha256:report[hashField],architecture:report.architecture||null,version:report.capstonePackage||report.packageVersion||report.ghidraVersion||report.analysisVersion||null,sourceSha256:report.recoverySourceSha256||report.sourceSha256||null,upstreamCommit:report.upstreamCommit||null,reportPath:'workspace.json#/'+(id==='python-static'?'pythonResult':id==='capstone-recovery'?'disassemblyResult':id==='unicorn-fragment'?'emulationResult':'realResult'),status:'report-included-not-rerun'});
  }
  if(snapshot.ghidraProposal){await GhidraExchange.check(snapshot.ghidraProposal,snapshot.realResult);if(snapshot.ghidraProposal.inputSha256!==manifest.files['current.bin'].sha256)throw Error('Stale Ghidra proposal');manifest.proposedChanges=[{kind:'ghidra-annotations',inputSha256:snapshot.ghidraProposal.inputSha256,basisReportSha256:snapshot.ghidraProposal.basisReportSha256,edits:snapshot.ghidraProposal.edits.length,status:'proposal-included-not-applied',path:'workspace.json#/ghidraProposal'}];}
  files.set('manifest.json',json(manifest));const blob=zip(files);if(blob.size>MAX)throw Error('Investigation exceeds 40 MiB');return blob;
 }
 async function unpack(buffer){
  const files=unzip(buffer),manifest=JSON.parse(dec.decode(files.get('manifest.json')));
  if(manifest.schema!=='browser-lab-investigation-v1'||!Array.isArray(manifest.analysisPasses)||manifest.analysisPasses.length>4||!manifest.files||Object.keys(manifest.files).sort().join(',')!=='current.bin,original.bin,workspace.json')throw Error('Invalid investigation manifest');
  for(const name of ['current.bin','original.bin','workspace.json']){const content=files.get(name),entry=manifest.files[name];if(entry?.bytes!==content.length||entry.sha256!==await sha(content))throw Error('Investigation hash mismatch: '+name);}
  const metadata=JSON.parse(dec.decode(files.get('workspace.json')));if(metadata.encoding!=='investigation-v1')throw Error('Unsupported investigation workspace');
  return {...metadata,investigationManifest:manifest,bytes:files.get('current.bin').buffer,original:files.get('original.bin').buffer};
 }
 const api={pack,unpack,crc};root.GhidraInvestigation=api;if(typeof module==='object'&&module.exports)module.exports=api;
})(globalThis);
