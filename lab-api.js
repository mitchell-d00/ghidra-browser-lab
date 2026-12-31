/* Supported same-page automation API. Not an HTTP service or a script sandbox. */
(function(root){
 'use strict';
 const Q=root.GhidraLabQueries||(typeof module==='object'&&module.exports?require('./lab-queries.js'):null);
 const VERSION='1.3.0',MAX_BYTES=32*1024*1024;
 const READS=new Set(['status','missions','readBytes','report','pseudocode','inspectStructure',...Q.COMMANDS]);
 const COMMANDS=['status','missions','readBytes','report','pseudocode','load','loadMission','analyze','recover','select','annotate','patch','emulate','importGhidraReport','stageGhidraProposal','proposal','exportInvestigation','importInvestigation','save','cancel','runScript','scriptPasses','structures','inspectStructure','patchDiff',...Q.COMMANDS];
 const fail=(message,code='INVALID_ARGUMENT')=>{throw Object.assign(Error(message),{code});};
 const object=p=>{if(!p||typeof p!=='object'||Array.isArray(p))fail('Parameters must be an object');return p;};
 const number=(v,name,min,max)=>{if(!Number.isSafeInteger(v)||v<min||v>max)fail(name+' must be an integer in ['+min+', '+max+']');return v;};
 const string=(v,name,max=2000)=>{if(typeof v!=='string'||v.length>max)fail(name+' must be a string of at most '+max+' characters');return v;};
 function bytes(value,max=MAX_BYTES){
  if(value instanceof Uint8Array){if(value.length<1||value.length>max)fail('Byte input is empty or oversized');return value.slice();}
  if(Array.isArray(value)){if(value.length<1||value.length>max||value.some(x=>!Number.isInteger(x)||x<0||x>255))fail('Expected a bounded byte array');return Uint8Array.from(value);}
  if(typeof value==='string'){if(!value.length||value.length>Math.ceil(max/3)*4||value.length%4||!/^[A-Za-z0-9+/]*={0,2}$/.test(value))fail('Expected canonical bounded base64');let raw;try{raw=atob(value);}catch{fail('Invalid base64');}if(raw.length<1||raw.length>max||btoa(raw)!==value)fail('Noncanonical or oversized base64');return Uint8Array.from(raw,c=>c.charCodeAt(0));}
  fail('Supply Uint8Array, a byte array, or canonical base64');
 }
 function base64(value){let raw='';for(let i=0;i<value.length;i+=16384)raw+=String.fromCharCode(...value.subarray(i,i+16384));return btoa(raw);}
 function settings(s={}){object(s);const result={};for(const k of Object.keys(s)){
  if(k==='architecture'){if(!['auto','x86','x86-64','arm64'].includes(s[k]))fail('Unsupported architecture');result[k]=s[k];}
  else if(['start','base'].includes(k)){if(typeof s[k]==='number'&&!Number.isSafeInteger(s[k]))fail('Use a string for exact large addresses');const v=string(String(s[k]),k,30);if(v&&!/^(?:0x[0-9a-f]+|\d+)$/i.test(v))fail('Invalid '+k);result[k]=v;}
  else if(k==='sliceIndex')result[k]=s[k]===null?null:number(s[k],k,0,15);
  else fail('Unknown analysis setting: '+k);
 }return result;}
 function validate(command,p){
  object(p);
  if(Q.COMMANDS.includes(command))return Q.validate(command,p);
  switch(command){
   case 'load':return {name:string(p.name??'agent.bin','name',130),bytes:bytes(p.bytes),settings:settings(p.settings)};
   case 'loadMission':return {id:string(p.id,'id',80)};
   case 'analyze':return {settings:settings(p.settings),pattern:string(p.pattern??'','pattern',768)};
   case 'recover':return {settings:settings(p.settings)};
   case 'readBytes':return {offset:number(p.offset??0,'offset',0,MAX_BYTES-1),length:p.length===undefined?undefined:number(p.length,'length',1,4096)};
   case 'select':return {offset:number(p.offset,'offset',0,MAX_BYTES-1),view:p.view===undefined?undefined:string(p.view,'view',30),functionIndex:p.functionIndex===undefined?undefined:number(p.functionIndex,'functionIndex',0,63)};
   case 'report':if(!['python','capstone','ghidra','unicorn','script','diff','script-failures'].includes(p.engine))fail('Unknown report engine');return {engine:p.engine};
   case 'pseudocode':return {functionIndex:number(p.functionIndex??0,'functionIndex',0,63)};
   case 'annotate':if(!['note','poi','breakpoint'].includes(p.kind??'note'))fail('Unknown annotation kind');return {offset:number(p.offset,'offset',0,MAX_BYTES-1),text:string(p.text,'text'),kind:p.kind??'note'};
   case 'patch':return {offset:number(p.offset,'offset',0,MAX_BYTES-1),value:number(p.value,'value',0,255),expected:p.expected===undefined?undefined:number(p.expected,'expected',0,255)};
   case 'emulate':{
    if(!['initialize','step','run','register','memory','writeMemory','stop'].includes(p.action))fail('Unknown emulation action');const result={action:p.action};
    if(p.action==='initialize'){result.settings=settings(p.settings);if(p.loaderMode!==undefined){if(!['fragment','mapped-data'].includes(p.loaderMode))fail('Unknown loader mode');result.loaderMode=p.loaderMode;}for(const key of ['hooks','watches'])if(p[key]!==undefined){if(!Array.isArray(p[key])||p[key].length>(key==='hooks'?8:4))fail('Guest option bound exceeded');result[key]=p[key].map(v=>{object(v);const address=string(v.address,'guest address',18);if(!/^0x[0-9a-f]{1,16}$/i.test(address))fail('Use an exact hex guest address');if(key==='watches')return {address,length:number(v.length,'watch length',1,32)};if(!['memcpy','memset','strlen'].includes(v.kind)||!['sysv64','win64','cdecl32','aapcs64'].includes(v.abi))fail('Unknown hook kind or ABI');return {address,kind:v.kind,abi:v.abi};});}if(p.length!==undefined)result.length=number(p.length,'length',1,65536);}
    if(p.action==='run')result.count=number(p.count??1,'count',1,500);
    if(p.action==='register'){result.name=string(p.name,'name',8);result.value=string(p.value,'value',30);}
    if(['memory','writeMemory'].includes(p.action)){result.address=string(p.address,'address',30);if(p.action==='memory')result.length=number(p.length??64,'length',1,256);else result.hex=string(p.hex,'hex',768);}return result;
   }
   case 'runScript':return {offset:number(p.offset??0,'offset',0,MAX_BYTES-1),length:number(p.length??64,'length',1,65536),source:string(p.source,'source',4096)};
   case 'patchDiff':return {offset:number(p.offset??0,'offset',0,MAX_BYTES-1),length:number(p.length??32,'length',1,256),settings:settings(p.settings)};
   case 'scriptPasses':if(!['list','save','remove'].includes(p.action))fail('Unknown pass action');return {action:p.action,pass:p.action==='save'?structuredClone(object(p.pass)):undefined,name:p.action==='remove'?string(p.name,'name',40):undefined};
   case 'structures':if(!['list','define','bind','remove','unbind'].includes(p.action))fail('Unknown structure action');return {action:p.action,definition:p.action==='define'?structuredClone(object(p.definition)):undefined,name:['bind','remove','unbind'].includes(p.action)?string(p.name,'name',40):undefined,offset:['bind','unbind'].includes(p.action)?number(p.offset,'offset',0,MAX_BYTES-1):undefined,label:p.label===undefined?undefined:string(p.label,'label',120)};
   case 'inspectStructure':return {name:string(p.name,'name',40),offset:number(p.offset??0,'offset',0,MAX_BYTES-1)};
   case 'importInvestigation':return {bytes:bytes(p.bytes,128*1024*1024)};
   case 'importGhidraReport':return {report:structuredClone(object(p.report))};
   case 'stageGhidraProposal':return {address:string(p.address,'address',16),field:string(p.field,'field',8),value:p.value===null?null:string(p.value,'value')};
   case 'save':return {name:p.name===undefined?undefined:string(p.name,'name',120)};
   default:return {};
  }
 }
 function create(host){
  let busy=null;
  const response=(ok,value)=>({ok,apiVersion:VERSION,revision:host.revision(),...(ok?{result:structuredClone(value)}:{error:{code:value.code||'OPERATION_FAILED',message:String(value.message||value)}})});
  async function request(command,params={}){
   let acquired=false;
   try{
    if(!COMMANDS.includes(command))fail('Unknown API command: '+command,'UNKNOWN_COMMAND');
    await host.ready();const parsed=validate(command,params);
    if(command!=='cancel'&&!READS.has(command)){if(busy)fail('API operation already in progress: '+busy,'BUSY');busy=command;acquired=true;}
    const result=await host.execute(command,parsed);return response(true,result);
   }catch(error){return response(false,error);}finally{if(acquired)busy=null;}
  }
  const api={version:VERSION,commands:()=>({apiVersion:VERSION,commands:COMMANDS.slice(),access:'same-page JavaScript; no remote HTTP API',maxInputBytes:MAX_BYTES,nativeBridgeMaxBytes:8*1024*1024,maxInvestigationBytes:128*1024*1024,listingWindowRows:128,hostEdits:'proposals only; no apply endpoint',queries:{...Q.LIMITS,cursors:'page-session and evidence-epoch bound'},originLabels:'unverified local routes; not authenticated agent identity'}),request,ready:()=>request('status')};
  for(const command of COMMANDS)api[command]=params=>request(command,params);
  return Object.freeze(api);
 }
 const api={create,bytes,base64,validate,VERSION};root.GhidraLabAPI=api;if(typeof module==='object'&&module.exports)module.exports=api;
})(globalThis);
