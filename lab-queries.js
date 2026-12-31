/* Bounded read projections over current evidence. No worker execution or host access. */
(function(root){
 'use strict';
 const Tools=root.GhidraAnalysisTools||(typeof module==='object'&&module.exports?require('./analysis-tools.js'):null);
 const COMMANDS=['searchConstants','guestTrace','getSummary','searchStrings','searchBytes','listFunctions','disassembleRange','getCandidateGraph','getReferences','listAnnotations','patchHistory'];
 const LIMITS=Object.freeze({replyBytes:65536,pageBytes:49152,stringHits:100,instructions:50,graphBlocks:16,references:50,annotations:20,patchRecords:100,patternBytes:64,searchCandidates:65536});
 const error=(message,code='INVALID_ARGUMENT')=>{throw Object.assign(Error(message),{code});};
 const integer=(v,min,max,name)=>{if(!Number.isSafeInteger(v)||v<min||v>max)error(name+' must be an integer in ['+min+', '+max+']');return v;};
 const text=(v,max,name)=>{if(typeof v!=='string'||v.length>max)error(name+' must be a string of at most '+max+' characters');return v;};
 const clip=(v,n=256)=>typeof v==='string'?v.slice(0,n):null;
 const pick=(v,keys)=>Object.fromEntries(keys.filter(k=>v?.[k]!==undefined).map(k=>[k,typeof v[k]==='string'?clip(v[k],512):typeof v[k]==='number'||typeof v[k]==='boolean'||v[k]===null?v[k]:null]));
 const size=v=>new TextEncoder().encode(JSON.stringify(v)).length;
 function validate(command,p){
  if(!p||typeof p!=='object'||Array.isArray(p))error('Query parameters must be an object');
  const allowed={searchConstants:['value','limit','cursor'],guestTrace:['limit','cursor'],getSummary:[],searchStrings:['query','caseSensitive','encoding','limit','cursor'],searchBytes:['pattern','offset','end','limit','cursor'],listFunctions:['limit','cursor'],disassembleRange:['functionIndex','offset','limit','cursor'],getCandidateGraph:['functionIndex','limit','cursor'],getReferences:['address','offset','length','direction','includeUnresolved','limit','cursor'],listAnnotations:['query','limit','cursor'],patchHistory:['limit','cursor']}[command];
  if(!allowed)error('Unknown query command');for(const k of Object.keys(p))if(!allowed.includes(k))error('Unknown query parameter: '+k);
  const q={};if(command==='getSummary')return q;
  const max=({searchConstants:50,guestTrace:20,searchStrings:100,searchBytes:100,listFunctions:50,disassembleRange:50,getCandidateGraph:16,getReferences:50,listAnnotations:20,patchHistory:100})[command];
  q.limit=integer(p.limit??Math.min(20,max),1,max,'limit');if(p.cursor!==undefined)q.cursor=text(p.cursor,4096,'cursor');
  if(command==='searchConstants')q.value=text(p.value,24,'value');
  if(['searchStrings','listAnnotations'].includes(command))q.query=text(p.query??'',256,'query');
  if(command==='searchStrings'){
   if(p.caseSensitive!==undefined&&typeof p.caseSensitive!=='boolean')error('caseSensitive must be boolean');q.caseSensitive=p.caseSensitive??false;
   q.encoding=p.encoding??'any';if(!['any','ASCII','UTF-16LE','UTF-16BE'].includes(q.encoding))error('Unsupported string encoding');
  }
  if(command==='searchBytes'){
   const pattern=text(p.pattern,191,'pattern').trim().toUpperCase().split(/\s+/);
   if(!pattern.length||pattern.length>64||pattern.some(x=>!(/^(?:[0-9A-F]{2}|\?\?)$/.test(x))))error('Use 1–64 hex byte tokens or ?? wildcards');q.pattern=pattern.join(' ');
   q.offset=integer(p.offset??0,0,32*1024*1024-1,'offset');if(p.end!==undefined)q.end=integer(p.end,1,32*1024*1024,'end');
  }
  if(['disassembleRange','getCandidateGraph'].includes(command))q.functionIndex=integer(p.functionIndex??0,0,63,'functionIndex');
  if(command==='disassembleRange')q.offset=integer(p.offset??0,0,32*1024*1024-1,'offset');
  if(command==='getReferences'){
   if(p.offset!==undefined){q.offset=integer(p.offset,0,32*1024*1024-1,'offset');q.length=integer(p.length??1,1,4096,'length');}else if(p.length!==undefined)error('Reference length requires offset');
   if(p.address!==undefined){const a=text(p.address,18,'address');if(!/^0x[0-9a-f]{1,16}$/i.test(a))error('address must be an exact 0x-prefixed 64-bit hex string');q.address='0x'+BigInt(a).toString(16);}
   q.direction=p.direction??'either';if(!['from','to','either'].includes(q.direction))error('Unknown reference direction');
   if(p.includeUnresolved!==undefined&&typeof p.includeUnresolved!=='boolean')error('includeUnresolved must be boolean');q.includeUnresolved=p.includeUnresolved??true;
  }return q;
 }
 function create(getState){
  const session=globalThis.crypto?.randomUUID?.()||String(Math.random()).slice(2);let epoch=0,observed=[];
  function observe(s){const refs=[s.bytes,s.original,s.revision,s.name,s.pythonResult,s.disassemblyResult,s.realResult,s.emulationResult,s.scriptResult,s.diffResult,s.structures,s.structureBindings,s.scriptPasses,s.scriptFailures,s.ghidraProposal,s.patchHistoryDropped,...(s.annotations||[]),...(s.patchHistory||[])];if(refs.length!==observed.length||refs.some((v,i)=>v!==observed[i])){epoch++;observed=refs;}return epoch;}
  function token(k,p){return btoa(String.fromCharCode(...new TextEncoder().encode(JSON.stringify({v:1,s:session,e:epoch,k,p}))));}
  function position(q,k){
   if(q.cursor===undefined)return 0;let c;try{c=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(atob(q.cursor),c=>c.charCodeAt(0))));}catch{error('Malformed cursor','INVALID_CURSOR');}
   if(!c||c.v!==1||typeof c.s!=='string'||!Number.isSafeInteger(c.e)||typeof c.k!=='string'||!Number.isSafeInteger(c.p)||c.p<0)error('Malformed cursor','INVALID_CURSOR');
   if(c.s!==session||c.e!==epoch)error('Evidence changed or cursor belongs to another page session; restart the query','STALE_CURSOR');
   if(c.k!==k)error('Cursor belongs to different query parameters','INVALID_CURSOR');return c.p;
  }
  function pins(report){return {inputSha256:clip(report?.sha256||report?.inputSha256,64),sourceSha256:clip(report?.sourceSha256||report?.recoverySourceSha256,64),irSourceSha256:clip(report?.irSourceSha256,64),indirectSourceSha256:clip(report?.indirectSourceSha256,64),analysisVersion:clip(report?.analysisVersion,40)};}
  function saved(s,key){if(!s[key])error('No current '+key+'; run or import its matching analysis explicitly','NO_REPORT');return s[key];}
  function page(rows,q,k,project,meta){
   let at=position(q,k);if(at>rows.length)error('Cursor position outside retained results','INVALID_CURSOR');const items=[];let used=0;
   while(at<rows.length&&items.length<q.limit){const row=project(rows[at],at),bytes=size(row);if(items.length&&used+bytes>LIMITS.pageBytes)break;if(bytes>LIMITS.pageBytes)error('Projected row exceeds reply bound','RESULT_TOO_LARGE');items.push(row);used+=bytes;at++;}
   return {...meta,epoch,items,retainedTotal:rows.length,nextCursor:at<rows.length?token(k,at):null};
  }
  function execute(command,q){
   const s=getState();observe(s);const {cursor,limit,...identity}=q,k=JSON.stringify([command,identity]);if(q.cursor!==undefined)position(q,k);let result;
   const c=s.disassemblyResult,p=s.pythonResult;
   switch(command){
    case 'searchConstants':{const r=saved(s,'disassemblyResult');result=page(Tools.constants(r,q.value),q,k,x=>pick(x,['functionEntry','offset','address','mnemonic','operands','value','source','meaning']),{source:'Capstone rendered numeric operand candidates',pins:pins(r),heuristic:true});break;}
    case 'guestTrace':{const r=saved(s,'emulationResult');result=page(r.trace,q,k,t=>structuredClone(t),{source:'Unicorn WASM with explicitly labeled synthetic hooks when configured',pins:pins(r),scope:'Retained completed steps; saved evidence is not a live guest',status:r.status,engineDiscardRequired:!!r.engineDiscardRequired});break;}

    case 'getSummary':{
     const report=c||p||s.realResult||s.emulationResult||s.scriptResult||s.diffResult;
     result={epoch,source:'Browser decoder',scope:'Workbench inventory and saved report projections; no analysis rerun',file:{name:clip(s.name,130),size:s.bytes.length,byteRevision:s.revision},pins:pins(report),hashStatus:report?'included-report-pin-not-independent-attestation':'not-computed',
      browser:{source:'Browser decoder',...pick(s.fileInfo,['format','architecture','entry','details'])},
      reports:{script:!!s.scriptResult,diff:!!s.diffResult,python:!!p,capstone:!!c,ghidra:!!s.realResult,unicorn:!!s.emulationResult},
      python:p?{source:'Pyodide Python',pins:pins(p),...pick(p,['format','architecture','bits','endian','entryAddress','entryOffset','structureStatus','entropy','stringsTruncated']),magicMatches:(p.magicMatches||[]).slice(0,8).map(x=>clip(x,80)),sections:(p.sections||[]).slice(0,8).map(x=>pick(x,['name','address','offset','size','memorySize','flags'])),sectionCount:p.sections?.length||0,entropyPeaks:(p.entropyProfile||[]).slice().sort((a,b)=>b.entropy-a.entropy).slice(0,8).map(x=>pick(x,['offset','size','entropy'])),entropyMeaning:'Highest retained sample entropies; descriptive, not encryption or malware evidence',warnings:(p.warnings||[]).slice(0,4).map(x=>clip(x,256)),previewOnly:true}:null,
      capstone:c?{source:'Capstone WASM + Browser Lab bounded IR',pins:pins(c),architecture:clip(c.architecture,40),candidateFunctions:c.functions.length,retainedInstructions:c.functions.reduce((n,f)=>n+f.instructions.length,0),retainedReferences:c.crossReferences?.length||0,unresolvedReferences:c.unresolvedReferences?.length||0,heuristic:true,warnings:(c.warnings||[]).slice(0,4).map(x=>clip(x,256))}:null,
      ghidra:s.realResult?{source:'Real Ghidra',status:'included snapshot; not rerun or authenticated by API',pins:pins(s.realResult),functions:s.realResult.functions.length}:null,
      local:{structures:s.structures?.length||0,structureBindings:s.structureBindings?.length||0,scriptFailures:s.scriptFailures?.length||0,scriptPasses:s.scriptPasses?.length||0,annotations:s.annotations.length,patchRecords:s.patchHistory?.length||0,patchHistoryDropped:s.patchHistoryDropped||0,proposedHostEdits:s.ghidraProposal?.edits.length||0,hostStatus:'NOT APPLIED',originLabels:'unverified route claims; not actor authentication'},limits:LIMITS};break;
    }
    case 'searchStrings':{
     const r=saved(s,'pythonResult'),query=q.caseSensitive?q.query:q.query.toLowerCase();const rows=(r.strings||[]).filter(x=>(q.encoding==='any'||x.encoding===q.encoding)&&(q.caseSensitive?x.text:x.text.toLowerCase()).includes(query));
     result=page(rows,q,k,x=>({...pick(x,['offset','encoding','byteLength','textTruncated']),text:clip(x.text,256),projectionTruncated:x.text.length>256}),{source:'Pyodide Python',pins:pins(r),scope:'Literal match over retained string candidates only; saved text can be truncated',sourceTruncated:!!r.stringsTruncated});break;
    }
    case 'searchBytes':{
     const b=s.bytes,end=q.end??b.length;if(q.offset>=end||end>b.length)error('Search range must lie inside current bytes');const pattern=q.pattern.split(' ').map(x=>x==='??'?null:parseInt(x,16)),last=end-pattern.length+1,start=q.offset+position(q,k);let at=start,visits=0;const items=[];
     if(start<q.offset||start>Math.max(q.offset,last))error('Cursor position outside byte search','INVALID_CURSOR');
     while(at<last&&items.length<q.limit&&visits<LIMITS.searchCandidates){if(pattern.every((x,j)=>x===null||b[at+j]===x))items.push({offset:at,length:pattern.length});at++;visits++;}
     result={epoch,source:'Browser decoder',scope:'Bounded literal byte search in current file; no decoding or execution',byteRevision:s.revision,pattern:q.pattern,items,range:{offset:q.offset,end},scanned:{from:start,to:at,candidates:visits},scanComplete:at>=last,nextCursor:at<last?token(k,at-q.offset):null};break;
    }
    case 'listFunctions':{
     const r=saved(s,'disassemblyResult');result=page(r.functions,q,k,(f,index)=>({index,...pick(f,['name','entry','offset']),instructionCount:f.instructions.length,blockCount:f.blocks.length,evidence:clip(f.evidence,256),score:f.ranking?.score??null,heuristic:true}),{source:'Capstone WASM + Browser Lab bounded IR',pins:pins(r),scope:'Retained candidates; ranking is not a probability'});break;
    }
    case 'disassembleRange':{
     const r=saved(s,'disassemblyResult'),f=r.functions[q.functionIndex];if(!f)error('Candidate function not available');const rows=f.instructions.filter(i=>i.offset>=q.offset);
     result=page(rows,q,k,i=>({...pick(i,['offset','address','size','bytes','mnemonic','operands','targetAddress','call','jump','ret','conditional']),groups:(i.groups||[]).slice(0,8).map(x=>clip(x,40))}),{source:'Capstone WASM',pins:pins(r),functionIndex:q.functionIndex,entry:f.entry,scope:'Saved candidate instructions from requested file offset, not a fresh linear decode'});break;
    }
    case 'getCandidateGraph':{
     const r=saved(s,'disassemblyResult'),f=r.functions[q.functionIndex];if(!f)error('Candidate function not available');
     result=page(f.blocks,q,k,b=>({...pick(b,['id','start','end']),firstOffset:b.instructions[0]?.offset??null,lastOffset:b.instructions.at(-1)?.offset??null,instructionCount:b.instructions.length,edges:b.edges.map(e=>pick(e,['to','targetAddress','resolved','kind','type']))}),{source:'Capstone WASM + Browser Lab bounded recovery',pins:pins(r),functionIndex:q.functionIndex,entry:f.entry,heuristic:true,scope:'Retained block graph; unresolved/external edges remain explicit; instructions queried separately',dataflowStatus:clip(f.lifted?.dataflow?.status,40),dataflowReason:clip(f.lifted?.dataflow?.reason,256)});break;
    }
    case 'getReferences':{
     const r=saved(s,'disassemblyResult'),same=v=>{try{return v!==null&&v!==undefined&&'0x'+BigInt(v).toString(16)===q.address;}catch{return false;}};
     const rows=[...(r.crossReferences||[]).map(x=>({...x,resolution:'candidate'})),...(q.includeUnresolved?(r.unresolvedReferences||[]).map(x=>({...x,resolution:'unresolved'})):[])].filter(x=>(!q.address||(q.direction!=='to'&&same(x.from))||(q.direction!=='from'&&same(x.to)))&&(q.offset===undefined||(q.direction!=='to'&&x.fromOffset>=q.offset&&x.fromOffset<q.offset+q.length)||(q.direction!=='from'&&Number.isInteger(x.targetOffset)&&x.targetOffset>=q.offset&&x.targetOffset<q.offset+q.length)));
     result=page(rows,q,k,x=>pick(x,['from','to','fromOffset','targetOffset','functionEntry','kind','evidence','reason','mapped','ambiguousMapping','targetName','stringCandidate','resolution','candidateId','provenance','admission','decoded','pointerAddress','pointerOffset','pointerWidth','pointerBytes']),{source:'Capstone WASM + Browser Lab static reference candidates',pins:pins(r),heuristic:true,scope:'Retained static index only; no new data-flow or indirect-target proof',sourceTruncated:!!r.referenceTruncated});break;
    }
    case 'listAnnotations':{
     const query=q.query.toLowerCase(),rows=s.annotations.map((x,index)=>({...x,index})).filter(x=>(x.location+' '+x.text+' '+(x.kind||'note')).toLowerCase().includes(query));
     result=page(rows,q,k,x=>({...pick(x,['index','location','kind']),text:clip(x.text,512),projectionTruncated:x.text.length>512,origin:x.origin?{...x.origin}:null}),{source:'Workbench local annotations',scope:'Saved annotations; origin labels are unverified routes, not authenticated authors'});break;
    }
    case 'patchHistory':result=page(s.patchHistory||[],q,k,x=>({...pick(x,['offset','before','after','revision','at']),origin:{...x.origin}}),{source:'Workbench byte-change records',scope:'Last 500 actual local byte changes, oldest first; not append-only or authenticated; legacy unrecorded changes not reconstructed',olderRecordsDropped:s.patchHistoryDropped||0});break;
    default:error('Unknown query command');
   }
   if(size(result)>LIMITS.replyBytes)error('Projected reply exceeds 64 KiB','RESULT_TOO_LARGE');return result;
  }
  return Object.freeze({execute});
 }
 const api={COMMANDS,LIMITS,validate,create};root.GhidraLabQueries=api;if(typeof module==='object'&&module.exports)module.exports=api;
})(globalThis);
