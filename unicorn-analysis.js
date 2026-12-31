/* Bounded guest fragments over real Unicorn WASM; no operating-system personality. */
(function(root){
 'use strict';
 const LIMITS={codeBytes:65536,batch:500,total:10000,trace:512,wallMs:1500,memoryPreview:256,dataRegions:8,dataBytes:1048576,hooks:8,hookBytes:4096,hookTotalBytes:65536,watches:4,watchBytes:32};
 const invalidEngines=root.GhidraFaultedUnicornEngines||(root.GhidraFaultedUnicornEngines=new WeakSet());
 const hex=n=>'0x'+BigInt(n).toString(16),U64=(1n<<64n)-1n;
 function integer(v,label,max=U64){try{const n=BigInt(String(v));if(n<0n||n>max)throw Error();return n;}catch{throw Error('Invalid '+label);}}
 function dataPlan(bytes,metadata,mode='fragment'){
  if(mode==='fragment')return [];
  if(mode!=='mapped-data'||!['PE','ELF'].includes(metadata.format))throw Error('Mapped data requires an explicit supported PE or ELF image');
  const rows=metadata.format==='PE'?metadata.sections:metadata.segments,plan=[];let total=0;
  for(const r of rows||[]){const flags=BigInt(r.flags||0);if(metadata.format==='ELF'&&r.name!=='PT_1')continue;const executable=metadata.format==='PE'?!!(flags&0x20000000n):!!(flags&1n);if(executable)continue;
   const length=r.size||0,memorySize=Math.max(length,r.memorySize||0);if(!memorySize)continue;
   if(!Number.isSafeInteger(r.offset)||r.offset<0||!Number.isSafeInteger(length)||length<0||r.offset+length>bytes.length||!Number.isSafeInteger(memorySize)||memorySize>LIMITS.dataBytes)throw Error('Invalid or oversized loader data range');
   const address=integer(r.address,'data address'),page=address&~4095n,size=Number(((address+BigInt(memorySize)+4095n)&~4095n)-page);total+=size;
   if(page<4096n||address+BigInt(memorySize)>U64||total>LIMITS.dataBytes||plan.length>=LIMITS.dataRegions)throw Error('Loader data mapping limit exceeded');
   plan.push({name:'data'+plan.length,address:hex(page),size,permissions:(metadata.format==='PE'?!!(flags&0x80000000n):!!(flags&2n))?'rw-':'r--',fileOffset:r.offset,fileBytes:length,memoryBytes:memorySize,loadAddress:hex(address)});
  }return plan;
 }
 function create(u,cs,bytes,metadata,options={}){
  if(invalidEngines.has(u))throw Error('Unicorn instance trapped; create a fresh engine instance');
  if(!root.GhidraDisassembly)throw Error('Capstone adapter unavailable');
  if(metadata.format==='Mach-O universal')throw Error('Select a Mach-O slice explicitly before emulation');
  if(metadata.encryption?.active)throw Error('Encrypted Mach-O code is not available for emulation');
  const config=root.GhidraDisassembly.configuration(bytes,metadata,options),arch=config.architecture;
  if(config.endian==='big')throw Error('Big-endian emulation is not qualified');
  const start=config.start,region=config.regions.find(r=>start>=r.offset&&start<r.offset+r.size);
  const length=Number(options.length||Math.min(256,region.offset+region.size-start));
  if(!Number.isInteger(length)||length<1||length>LIMITS.codeBytes||start+length>region.offset+region.size)throw Error('Fragment length must fit an executable range and be 1–65536 bytes');
  const sourceAddress=BigInt(config.addressOf(start)),base=sourceAddress===0n?0x100000n:sourceAddress;
  const max=arch==='x86'?0xffffffffn:U64;
  if(base<4096n||base+BigInt(length)+4095n>max)throw Error('Code mapping is outside the supported address space');
  if(arch==='arm64'&&(base%4n||length%4))throw Error('ARM64 fragment address and length must be multiples of four');
  const page=base&~4095n,size=Number(((base+BigInt(length)+4095n)&~4095n)-page);
  const stack=0x70000000n,scratch=0x71000000n;
  for(const a of [stack,scratch])if(page<a+65536n&&page+BigInt(size)>a)throw Error('Code overlaps reserved stack or scratch mapping');
  const mappedData=dataPlan(bytes,metadata,options.loaderMode||'fragment');
  const fixed=[{address:hex(page),size},{address:hex(stack),size:65536},{address:hex(scratch),size:65536}];
  for(const m of mappedData){const a=BigInt(m.address);if(a+BigInt(m.size)-1n>max||fixed.some(r=>a<BigInt(r.address)+BigInt(r.size)&&a+BigInt(m.size)>BigInt(r.address)))throw Error('Loader data overlaps another guest mapping');fixed.push(m);}
  const hooks=structuredClone(options.hooks||[]),watches=structuredClone(options.watches||[]);
  if(!Array.isArray(hooks)||hooks.length>LIMITS.hooks||!Array.isArray(watches)||watches.length>LIMITS.watches)throw Error('Too many guest hooks or watches');
  const hookTargets=new Set();for(const h of hooks){if(!h||typeof h.address!=='string'||!/^0x[0-9a-f]{1,16}$/i.test(h.address)||Object.keys(h).some(k=>!['address','kind','abi'].includes(k)))throw Error('Invalid bounded hook declaration');const a=hex(integer(h.address,'hook address',max));if(!['memcpy','memset','strlen'].includes(h.kind)||!({x86:['cdecl32'],'x86-64':['sysv64','win64'],arm64:['aapcs64']})[arch].includes(h.abi)||hookTargets.has(a))throw Error('Invalid/duplicate direct-call hook or ABI');hookTargets.add(a);if(BigInt(a)<4096n||fixed.slice(1).some(r=>BigInt(a)>=BigInt(r.address)&&BigInt(a)<BigInt(r.address)+BigInt(r.size)))throw Error('Hook target overlaps non-code guest memory');}
  const watchRanges=watches.map(w=>{if(!w||typeof w.address!=='string'||!/^0x[0-9a-f]{1,16}$/i.test(w.address)||Object.keys(w).some(k=>!['address','length'].includes(k)))throw Error('Invalid bounded watch declaration');const address=integer(w.address,'watch address',max),length=w.length;if(!Number.isInteger(length)||length<1||length>LIMITS.watchBytes||!fixed.some(m=>address>=BigInt(m.address)&&address+BigInt(length)<=BigInt(m.address)+BigInt(m.size)))throw Error('Watch must fit a mapped guest range and be 1–32 bytes');return {address:hex(address),length};});
  const d=root.GhidraDisassembly.decoder(cs,arch,'little');
  const e=new u.Unicorn(arch==='arm64'?u.ARCH_ARM64:u.ARCH_X86,arch==='x86'?u.MODE_32:arch==='x86-64'?u.MODE_64:u.MODE_ARM);
  const names=arch==='arm64'?[...Array.from({length:29},(_,i)=>'X'+i),'X29','X30','SP','PC','NZCV']:arch==='x86'?['EAX','EBX','ECX','EDX','ESI','EDI','EBP','ESP','EIP','EFLAGS']:['RAX','RBX','RCX','RDX','RSI','RDI','RBP','RSP','R8','R9','R10','R11','R12','R13','R14','R15','RIP','EFLAGS'];
  const ids=Object.fromEntries(names.map(n=>[n,u[(arch==='arm64'?'ARM64_REG_':'X86_REG_')+n]]));
  const pcName=arch==='arm64'?'PC':arch==='x86'?'EIP':'RIP',spName=arch==='arm64'?'SP':arch==='x86'?'ESP':'RSP';
  let engineTrap=false,lastKnown=null,closed=false,total=0,status='ready',reason='Explicitly initialized; no instruction has run',trace=[],breakpoints=new Set(),syntheticCalls=0,hookBytes=0;
  const read=n=>BigInt.asUintN(arch==='x86'||n==='EFLAGS'||n==='NZCV'?32:64,e.reg_read_i64(ids[n]));
  const write=(n,value)=>{if(!Object.hasOwn(ids,n))throw Error('Unknown register');e.reg_write_i64(ids[n],integer(value,'register value',arch==='x86'||n==='EFLAGS'||n==='NZCV'?0xffffffffn:U64));};
  function close(){if(closed)return;closed=true;try{if(!engineTrap){try{e.close();u._free(e.handle_ptr);}catch(error){if(error instanceof WebAssembly.RuntimeError){engineTrap=true;invalidEngines.add(u);}else throw error;}}}finally{d.close();}}
  try{
   e.mem_map(page,size,u.PROT_READ|u.PROT_EXEC);e.mem_write(page,new Uint8Array(size));e.mem_write(base,bytes.subarray(start,start+length));
   for(const address of [stack,scratch]){e.mem_map(address,65536,u.PROT_READ|u.PROT_WRITE);e.mem_write(address,new Uint8Array(65536));}
   for(const m of mappedData){e.mem_map(BigInt(m.address),m.size,u.PROT_READ|(m.permissions==='rw-'?u.PROT_WRITE:0));e.mem_write(BigInt(m.address),new Uint8Array(m.size));if(m.fileBytes)e.mem_write(BigInt(m.loadAddress),bytes.subarray(m.fileOffset,m.fileOffset+m.fileBytes));}
   for(const name of names)write(name,name==='EFLAGS'?2n:0n);write(pcName,base);write(spName,stack+65520n);if(arch==='arm64')write('X30',0n);
   for(const [name,value]of Object.entries(options.registers||{}))write(name,value);
  }catch(error){close();throw error;}
  const mappings=[{name:'code',address:hex(page),size,permissions:'r-x'},{name:'stack',address:hex(stack),size:65536,permissions:'rw-'},{name:'scratch',address:hex(scratch),size:65536,permissions:'rw-'},...mappedData];
  function readRange(address,length,writeRequired=false){const a=integer(address,'guest address');if(!Number.isInteger(length)||length<0||length>LIMITS.hookBytes||!mappings.some(m=>a>=BigInt(m.address)&&a+BigInt(length)<=BigInt(m.address)+BigInt(m.size)&&(!writeRequired||m.permissions==='rw-')))throw Error('Guest range outside permitted mapped memory');return a;}
  const memoryHex=(a,n)=>Array.from(e.mem_read(BigInt(a),n),v=>v.toString(16).padStart(2,'0')).join(' ');
  const registers=()=>Object.fromEntries(names.map(n=>[n,hex(read(n))]));
  function watched(){return watchRanges.map(w=>({...w,hex:memoryHex(w.address,w.length)}));}
  function stackStrings(){const sp=read(spName),from=sp>=stack+128n&&sp<stack+65536n?sp-128n:stack,amount=Number(stack+65536n-from>512n?512n:stack+65536n-from),raw=e.mem_read(from,amount),out=[];let at=-1;for(let i=0;i<=raw.length;i++){if(i<raw.length&&raw[i]>=32&&raw[i]<=126){if(at<0)at=i;}else if(at>=0){if(i-at>=4)out.push({address:hex(from+BigInt(at)),text:String.fromCharCode(...raw.slice(at,Math.min(i,at+80)))});at=-1;if(out.length===16)break;}}return out;}
  function hookTarget(instruction,pc){
   if(!instruction.call)return null;if(instruction.targetAddress)return {target:BigInt(instruction.targetAddress),resolution:'direct-target'};
   const operand=instruction.operands.trim().toUpperCase();if(Object.hasOwn(ids,operand)&&operand!==pcName)return {target:read(operand),resolution:'register-target'};
   let pointer=null,m;if(arch==='x86-64'&&(m=operand.match(/^(?:QWORD PTR )?\[RIP(?: ([+-]) (0X[0-9A-F]+|[0-9]+))?\]$/))){pointer=pc+BigInt(instruction.size)+(m[2]?(m[1]==='-'?-1n:1n)*BigInt(m[2]):0n);}
   if(arch==='x86'&&(m=operand.match(/^(?:DWORD PTR )?\[(0X[0-9A-F]+|[0-9]+)\]$/)))pointer=BigInt(m[1]);
   if(pointer!==null){const width=arch==='x86'?4:8;readRange(pointer,width);const raw=Uint8Array.from(e.mem_read(pointer,width)),view=new DataView(raw.buffer);return {target:width===4?BigInt(view.getUint32(0,true)):view.getBigUint64(0,true),resolution:'mapped-pointer'};}return null;
  }
  function simulateHook(h,instruction,pc,resolution){
   const arg=n=>{if(h.abi==='cdecl32'){const a=read(spName)+BigInt(n*4);readRange(a,4);const v=e.mem_read(a,4);return BigInt(new DataView(Uint8Array.from(v).buffer).getUint32(0,true));}return read((h.abi==='sysv64'?['RDI','RSI','RDX']:h.abi==='win64'?['RCX','RDX','R8']:['X0','X1','X2'])[n]);};
   const destination=arg(0);let result=destination,used=0;
   if(h.kind==='strlen'){let n=0;for(;n<LIMITS.hookBytes;n++){readRange(destination+BigInt(n),1);if(e.mem_read(destination+BigInt(n),1)[0]===0)break;}if(n===LIMITS.hookBytes)throw Error('strlen terminator not found within hook bound');used=n+1;result=BigInt(n);}
   else{const count=arg(2);if(count>BigInt(LIMITS.hookBytes))throw Error('Hook byte count exceeds 4096');used=Number(count);readRange(destination,used,true);if(h.kind==='memcpy'){const source=arg(1);readRange(source,used);if(used&&destination<source+count&&destination+count>source)throw Error('Overlapping memcpy is outside this model');if(hookBytes+used>LIMITS.hookTotalBytes)throw Error('Hook session byte budget reached');if(used)e.mem_write(destination,e.mem_read(source,used));}else{const value=Number(arg(1)&255n);if(hookBytes+used>LIMITS.hookTotalBytes)throw Error('Hook session byte budget reached');if(used)e.mem_write(destination,new Uint8Array(used).fill(value));}}
   if(hookBytes+used>LIMITS.hookTotalBytes)throw Error('Hook session byte budget reached');hookBytes+=used;syntheticCalls++;write(arch==='arm64'?'X0':arch==='x86'?'EAX':'RAX',result);const next=pc+BigInt(instruction.size);if(arch==='arm64')write('X30',next);write(pcName,next);return {kind:h.kind,abi:h.abi,resolution,target:hex(integer(h.address,'hook address')),bytes:used,meaning:'Explicit synthetic call summary; preserves unspecified registers/flags; not real library code'};
  }
  function snapshot(){
   if(closed)throw Error('Emulation session is closed');if(engineTrap)return {...lastKnown,status:'engine-fault',reason,total,trace:trace.slice(),engineDiscardRequired:true};
   const pc=read(pcName),offset=pc>=base&&pc<base+BigInt(length)?start+Number(pc-base):null;
   return {schema:'browser-lab-emulation-v1',engine:'Unicorn WASM',architecture:arch,packageVersion:'2.1.4',status,reason,total,limits:LIMITS,
    fragment:{offset:start,length,address:hex(base),sourceAddress:hex(sourceAddress),relocated:base!==sourceAddress},
    registers:Object.fromEntries(names.map(n=>[n,hex(read(n))])),pc:hex(pc),offset,trace:trace.slice(),breakpoints:[...breakpoints],
    mappings:mappings.map(m=>({...m})),guestExtensions:{schema:'browser-lab-guest-extensions-v1',initialization:'zero-filled-before-load',loaderMode:options.loaderMode||'fragment',hooks:hooks.map(h=>({...h})),watches:watchRanges,syntheticCalls,hookBytes,stackStrings:stackStrings(),meaning:'Mapped non-executable PE/ELF data and explicitly configured synthetic call summaries; no OS loader or import auto-resolution'},
    warnings:['Isolated fragment, not a process debugger: optional bounded data mappings; no OS, syscalls, file or network services.','Registers and memory are synthetic. Configured hooks are synthetic call summaries with explicit ABI/target matching, not authentic libraries. Relocations, dynamic linking and process state are not supplied.','Faults may leave partial guest state; traces record completed instructions only.','The saved trace is a report, not a resumable VM snapshot.']};
  }
  function run({count=1,breaks=[]}={}){
   if(!Number.isInteger(count)||count<1||count>LIMITS.batch)throw Error('Run count must be 1–500');
   if(!Array.isArray(breaks)||breaks.length>500)throw Error('Too many breakpoints');
   breakpoints=new Set(breaks.map(b=>hex(integer(b,'breakpoint'))));
   if(['fault','engine-fault','blocked','returned','limit','outside-fragment'].includes(status))return snapshot();
   const resume=status==='breakpoint'?read(pcName):null,deadline=performance.now()+LIMITS.wallMs;
   status='paused';reason='Requested instruction count completed';
   for(let n=0;n<count;n++){
    const pc=read(pcName);
    if(total>=LIMITS.total){status='limit';reason='Session instruction limit reached';break;}
    if(performance.now()>deadline){reason='Batch wall-time budget reached';break;}
    if(pc===0n){status='returned';reason='Reached the zero return sentinel';break;}
    if(breakpoints.has(hex(pc))&&!(n===0&&resume===pc)){status='breakpoint';reason='Stopped before instruction';break;}
    if(pc<base||pc>=base+BigInt(length)){status='outside-fragment';reason='Control flow left the selected fragment';break;}
    const offset=start+Number(pc-base),instruction=d.nextInstruction(bytes,offset,pc);
    if(!instruction||pc+BigInt(instruction.size)>base+BigInt(length)){status='blocked';reason='No complete instruction inside fragment';break;}
    if(instruction.groups.some(g=>['interrupt','privileged','interrupt-return'].includes(g))||/^(?:syscall|sysenter|sysexit|sysret|svc|hvc|smc|brk|hlt|int|int3|ud2|wfi|wfe|msr|mrs|in|out|ins.*|outs.*)$/.test(instruction.mnemonic)){
     status='blocked';reason='OS, trap or privileged instruction is outside this runner: '+instruction.mnemonic;break;
    }
    lastKnown=snapshot();const before=lastKnown.registers,memoryBefore=watched();
    try{const target=hooks.length?hookTarget(instruction,pc):null,hook=target?hooks.find(h=>BigInt(h.address)===target.target):null;let modeled=null;if(hook)modeled=simulateHook(hook,instruction,pc,target.resolution);else e.emu_start(pc,0n,0,1);total++;const after=registers(),memoryAfter=watched();trace.push({step:total,offset,address:hex(pc),mnemonic:instruction.mnemonic,operands:instruction.operands,next:hex(read(pcName)),execution:modeled?'synthetic-hook':'native-unicorn',hook:modeled,registerChanges:Object.entries(after).filter(([name,value])=>before[name]!==value).map(([name,value])=>({name,before:before[name],after:value})),memoryChanges:memoryAfter.map((m,i)=>({...m,before:memoryBefore[i].hex})).filter(m=>m.hex!==m.before)});if(trace.length>LIMITS.trace)trace.shift();}
    catch(error){engineTrap=error instanceof WebAssembly.RuntimeError;if(engineTrap)invalidEngines.add(u);status=engineTrap?'engine-fault':'fault';reason=(engineTrap?'Pinned WASM engine trapped; last known pre-instruction state only; discard engine: ':'')+String(error.message||error).slice(0,500);break;}
   }
   if(status==='paused'&&read(pcName)===0n){status='returned';reason='Reached the zero return sentinel';}
   return snapshot();
  }
  function memory(address,length=64){if(closed||engineTrap)throw Error('Guest is closed or trapped; initialize a fresh instance');const a=integer(address,'memory address');if(!Number.isInteger(length)||length<1||length>LIMITS.memoryPreview)throw Error('Read limit is 256 bytes');return {address:hex(a),hex:Array.from(e.mem_read(a,length),v=>v.toString(16).padStart(2,'0')).join(' ')};}
  return {snapshot,run,close,memory,setRegister(name,value){if(['fault','engine-fault','blocked','limit'].includes(status))throw Error('Reset after a fault, blocked instruction or limit');write(name,value);status='paused';reason='Register edited explicitly';return snapshot();},writeMemory(address,values){if(closed||engineTrap)throw Error('Guest is closed or trapped; initialize a fresh instance');const a=integer(address,'memory address');if(!(values instanceof Uint8Array)||values.length<1||values.length>256)throw Error('Writes require 1–256 bytes');readRange(a,values.length,true);e.mem_write(a,values);return memory(a,values.length);}};
 }
 const api={create,dataPlan,LIMITS,engineFaulted:engine=>invalidEngines.has(engine)};root.GhidraEmulation=api;if(typeof module==='object'&&module.exports)module.exports=api;
})(globalThis);
