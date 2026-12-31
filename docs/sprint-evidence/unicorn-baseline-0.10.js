/* Bounded guest fragments over real Unicorn WASM; no operating-system personality. */
(function(root){
 'use strict';
 const LIMITS={codeBytes:65536,batch:500,total:10000,trace:512,wallMs:1500,memoryPreview:256};
 const hex=n=>'0x'+BigInt(n).toString(16),U64=(1n<<64n)-1n;
 function integer(v,label,max=U64){try{const n=BigInt(String(v));if(n<0n||n>max)throw Error();return n;}catch{throw Error('Invalid '+label);}}
 function create(u,cs,bytes,metadata,options={}){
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
  const d=root.GhidraDisassembly.decoder(cs,arch,'little');
  const e=new u.Unicorn(arch==='arm64'?u.ARCH_ARM64:u.ARCH_X86,arch==='x86'?u.MODE_32:arch==='x86-64'?u.MODE_64:u.MODE_ARM);
  const names=arch==='arm64'?[...Array.from({length:29},(_,i)=>'X'+i),'X29','X30','SP','PC','NZCV']:arch==='x86'?['EAX','EBX','ECX','EDX','ESI','EDI','EBP','ESP','EIP','EFLAGS']:['RAX','RBX','RCX','RDX','RSI','RDI','RBP','RSP','R8','R9','R10','R11','R12','R13','R14','R15','RIP','EFLAGS'];
  const ids=Object.fromEntries(names.map(n=>[n,u[(arch==='arm64'?'ARM64_REG_':'X86_REG_')+n]]));
  const pcName=arch==='arm64'?'PC':arch==='x86'?'EIP':'RIP',spName=arch==='arm64'?'SP':arch==='x86'?'ESP':'RSP';
  let closed=false,total=0,status='ready',reason='Explicitly initialized; no instruction has run',trace=[],breakpoints=new Set();
  const read=n=>BigInt.asUintN(arch==='x86'||n==='EFLAGS'||n==='NZCV'?32:64,e.reg_read_i64(ids[n]));
  const write=(n,value)=>{if(!Object.hasOwn(ids,n))throw Error('Unknown register');e.reg_write_i64(ids[n],integer(value,'register value',arch==='x86'||n==='EFLAGS'||n==='NZCV'?0xffffffffn:U64));};
  function close(){if(closed)return;closed=true;try{e.close();}finally{u._free(e.handle_ptr);d.close();}}
  try{
   e.mem_map(page,size,u.PROT_READ|u.PROT_EXEC);e.mem_write(base,bytes.subarray(start,start+length));
   for(const address of [stack,scratch])e.mem_map(address,65536,u.PROT_READ|u.PROT_WRITE);
   write(pcName,base);write(spName,stack+65520n);if(arch==='arm64')write('X30',0n);
   for(const [name,value]of Object.entries(options.registers||{}))write(name,value);
  }catch(error){close();throw error;}
  function snapshot(){
   if(closed)throw Error('Emulation session is closed');
   const pc=read(pcName),offset=pc>=base&&pc<base+BigInt(length)?start+Number(pc-base):null;
   return {schema:'browser-lab-emulation-v1',engine:'Unicorn WASM',architecture:arch,packageVersion:'2.1.4',status,reason,total,limits:LIMITS,
    fragment:{offset:start,length,address:hex(base),sourceAddress:hex(sourceAddress),relocated:base!==sourceAddress},
    registers:Object.fromEntries(names.map(n=>[n,hex(read(n))])),pc:hex(pc),offset,trace:trace.slice(),breakpoints:[...breakpoints],
    mappings:[{name:'code',address:hex(page),size,permissions:'r-x'},{name:'stack',address:hex(stack),size:65536,permissions:'rw-'},{name:'scratch',address:hex(scratch),size:65536,permissions:'rw-'}],
    warnings:['Isolated fragment, not a process debugger: no loader, OS, syscalls, file or network services.','Registers and memory are synthetic. Imported calls, relocations and environment state are not supplied.','Faults may leave partial guest state; traces record completed instructions only.','The saved trace is a report, not a resumable VM snapshot.']};
  }
  function run({count=1,breaks=[]}={}){
   if(!Number.isInteger(count)||count<1||count>LIMITS.batch)throw Error('Run count must be 1–500');
   if(!Array.isArray(breaks)||breaks.length>500)throw Error('Too many breakpoints');
   breakpoints=new Set(breaks.map(b=>hex(integer(b,'breakpoint'))));
   if(['fault','blocked','returned','limit','outside-fragment'].includes(status))return snapshot();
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
    try{e.emu_start(pc,0n,0,1);total++;trace.push({step:total,offset,address:hex(pc),mnemonic:instruction.mnemonic,operands:instruction.operands,next:hex(read(pcName))});if(trace.length>LIMITS.trace)trace.shift();}
    catch(error){status='fault';reason=String(error.message||error).slice(0,500);break;}
   }
   if(status==='paused'&&read(pcName)===0n){status='returned';reason='Reached the zero return sentinel';}
   return snapshot();
  }
  function memory(address,length=64){const a=integer(address,'memory address');if(!Number.isInteger(length)||length<1||length>LIMITS.memoryPreview)throw Error('Read limit is 256 bytes');return {address:hex(a),hex:Array.from(e.mem_read(a,length),v=>v.toString(16).padStart(2,'0')).join(' ')};}
  return {snapshot,run,close,memory,setRegister(name,value){if(['fault','blocked','limit'].includes(status))throw Error('Reset after a fault, blocked instruction or limit');write(name,value);status='paused';reason='Register edited explicitly';return snapshot();},writeMemory(address,values){const a=integer(address,'memory address');if(!(values instanceof Uint8Array)||values.length<1||values.length>256||![stack,scratch].some(b=>a>=b&&a+BigInt(values.length)<=b+65536n))throw Error('Writes require 1–256 bytes within stack or scratch');e.mem_write(a,values);return memory(a,values.length);}};
 }
 const api={create,LIMITS};root.GhidraEmulation=api;if(typeof module==='object'&&module.exports)module.exports=api;
})(globalThis);
