"""Bounded, standard-library static inspection, shared by CPython and Pyodide.

Parses file bytes only. It does not execute, emulate, unpack or decompile them.
Addresses are strings; file offsets are bounded integers, never virtual addresses.
"""
import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import re
import struct

MAX_BYTES = 32 * 1024 * 1024
MAX_ROWS = 512
SOURCE_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


class FormatError(ValueError):
    pass


class Reader:
    def __init__(self, data, endian='<'):
        self.data = data
        self.endian = endian

    def span(self, offset, size):
        if offset < 0 or size < 0 or offset + size > len(self.data):
            raise FormatError('Truncated or out-of-file structure at file offset ' + hex(offset))
        return self.data[offset:offset + size]

    def unpack(self, fmt, offset):
        fmt = self.endian + fmt
        return struct.unpack(fmt, self.span(offset, struct.calcsize(fmt)))

    def number(self, fmt, offset):
        return self.unpack(fmt, offset)[0]

    def string(self, offset, maximum=512):
        if offset < 0 or offset >= len(self.data):
            raise FormatError('String offset outside file')
        return self.data[offset:offset + maximum].split(b'\0', 1)[0].decode('utf-8', 'replace')


def entropy(data):
    if not data:
        return 0.0
    n = len(data)
    value = round(-sum((v/n) * math.log2(v/n) for v in Counter(data).values()), 5)
    return 0.0 if value == 0 else value


def scan_strings(data, minimum=4, limit=MAX_ROWS):
    """ASCII plus ASCII-range UTF-16 runs, with byte offsets and explicit encoding."""
    out = []
    patterns = [('ASCII', rb'[\x20-\x7e]{%d,}' % minimum),
                ('UTF-16LE', rb'(?:[\x20-\x7e]\x00){%d,}' % minimum),
                ('UTF-16BE', rb'(?:\x00[\x20-\x7e]){%d,}' % minimum)]
    truncated = False
    for encoding, pattern in patterns:
        count = 0
        for match in re.finditer(pattern, data):
            if count >= limit:
                truncated = True
                break
            count += 1
            raw = match.group()
            codec = {'ASCII': 'ascii', 'UTF-16LE': 'utf-16-le', 'UTF-16BE': 'utf-16-be'}[encoding]
            out.append({'offset': match.start(), 'encoding': encoding,
                        'text': raw[:1024].decode(codec), 'byteLength': len(raw),
                        'textTruncated': len(raw) > 1024})
    out.sort(key=lambda row: (row['offset'], row['encoding']))
    return out, truncated


def find_pattern(data, pattern, limit=MAX_ROWS):
    """Byte-aligned hex tokens and ?? wildcards. No regular expression execution."""
    if not isinstance(pattern, str) or len(pattern) > 768:
        raise ValueError('Pattern must be at most 256 hex byte tokens')
    tokens = pattern.split()
    if not tokens:
        return {'pattern': '', 'offsets': [], 'truncated': False}
    if len(tokens) > 256 or any(not re.fullmatch(r'(?:[0-9a-fA-F]{2}|\?\?)', t) for t in tokens):
        raise ValueError('Use hex byte pairs separated by spaces; ?? matches one byte')
    values = [None if t == '??' else int(t, 16) for t in tokens]
    # Anchor on one concrete byte rather than trying 256 comparisons at every byte.
    anchor = next((i for i, v in enumerate(values) if v is not None), None)
    matches = []
    start = 0
    while start <= len(data) - len(values):
        if anchor is not None:
            found = data.find(bytes([values[anchor]]), start + anchor)
            if found < 0:
                break
            start = found - anchor
            if start + len(values) > len(data):
                break
        if all(v is None or data[start+i] == v for i, v in enumerate(values)):
            if len(matches) == limit:
                return {'pattern': ' '.join(tokens).upper(), 'offsets': matches, 'truncated': True}
            matches.append(start)
        start += 1
    return {'pattern': ' '.join(tokens).upper(), 'offsets': matches, 'truncated': False}


def parse_elf(data):
    r = Reader(data)
    r.span(0, 16)
    bits = {1:32, 2:64}.get(data[4])
    if not bits or data[5] not in (1,2):
        raise FormatError('Unsupported ELF class or byte order')
    r.endian = '<' if data[5] == 1 else '>'
    fmt = 'HHIQQQIHHHHHH' if bits == 64 else 'HHIIIIIHHHHHH'
    typ, machine, version, entry, phoff, shoff, flags, hsize, phsize, phnum, shsize, shnum, names = r.unpack(fmt,16)
    result = {'format':'ELF', 'bits':bits, 'endian':'little' if r.endian=='<' else 'big',
              'architecture':{3:'x86',62:'x86-64',40:'ARM',183:'AArch64',243:'RISC-V'}.get(machine,'machine '+str(machine)),
              'entryAddress':hex(entry), 'entryOffset':None, 'sections':[], 'segments':[], 'symbols':[],
              'warnings':[], 'imports':[], 'exports':[]}
    if phnum > MAX_ROWS or shnum > MAX_ROWS:
        result['warnings'].append('Header tables capped at 512 entries')
    if phnum and phsize < (56 if bits==64 else 32):
        raise FormatError('Invalid ELF program-header size')
    for i in range(min(phnum, MAX_ROWS)):
        p = phoff + i*phsize
        if bits == 64:
            kind, pf, off, va, pa, filesz, memsz, align = r.unpack('IIQQQQQQ',p)
        else:
            kind, off, va, pa, filesz, memsz, pf, align = r.unpack('IIIIIIII',p)
        if filesz: r.span(off,filesz)
        result['segments'].append({'name':'PT_'+str(kind), 'offset':off, 'size':filesz,
                                   'address':hex(va), 'memorySize':memsz, 'flags':pf})
        if kind == 1 and va <= entry < va+filesz:
            result['entryOffset'] = off+entry-va
    if shnum and shsize < (64 if bits==64 else 40):
        raise FormatError('Invalid ELF section-header size')
    raw = [r.unpack('IIQQQQIIQQ' if bits==64 else 'IIIIIIIIII', shoff+i*shsize)
           for i in range(min(shnum,MAX_ROWS))]
    nametable = b''
    if names < len(raw):
        n = raw[names]
        nametable = r.span(n[4],n[5])
    def name_at(table, off):
        if off < 0 or off >= len(table): return ''
        return table[off:off+512].split(b'\0',1)[0].decode('utf-8','replace')
    for i,s in enumerate(raw):
        name, kind, sf, va, off, size, link, info, align, entsize = s
        if kind != 8 and size:r.span(off,size)  # SHT_NOBITS occupies no file bytes.
        result['sections'].append({'name':name_at(nametable,name) or 'section_'+str(i),
            'address':hex(va), 'offset':off, 'size':0 if kind==8 else size, 'memorySize':size,
            'flags':sf,'type':kind})
        if kind not in (2,11) or link >= len(raw):continue
        if entsize < (24 if bits==64 else 16):raise FormatError('Invalid ELF symbol size')
        table = r.span(raw[link][4],raw[link][5])
        for j in range(min(size//entsize, MAX_ROWS)):
            p=off+j*entsize
            if bits==64:sn,si,other,section,value,ssize=r.unpack('IBBHQQ',p)
            else:sn,value,ssize,si,other,section=r.unpack('IIIBBH',p)
            text=name_at(table,sn)
            if not text:continue
            symbol={'name':text,'address':hex(value),'size':ssize,'type':si&15,
                    'binding':si>>4,'section':section,'kind':'import' if section==0 else 'defined'}
            if len(result['symbols'])<MAX_ROWS:result['symbols'].append(symbol)
            if section==0 and len(result['imports'])<MAX_ROWS:result['imports'].append({'name':text})
    result['warnings'].append('ELF extended numbering and dynamic-linker resolution are not implemented')
    return result


def parse_pe(data):
    r=Reader(data);pe=r.number('I',0x3c)
    if r.span(pe,4)!=b'PE\0\0':raise FormatError('DOS MZ header has no valid PE signature')
    machine,count,stamp,symbols,nsymbols,optlen,flags=r.unpack('HHIIIHH',pe+4)
    opt=pe+24;r.span(opt,optlen);magic=r.number('H',opt)
    bits={0x10b:32,0x20b:64}.get(magic)
    if not bits:raise FormatError('Unsupported PE optional header')
    required=112 if bits==64 else 96
    if optlen<required:raise FormatError('Truncated PE optional header')
    entry=r.number('I',opt+16);base=r.number('Q',opt+24) if bits==64 else r.number('I',opt+28)
    header_size=r.number('I',opt+60)
    result={'format':'PE','bits':bits,'endian':'little','architecture':{0x14c:'x86',0x8664:'x86-64',0xaa64:'AArch64'}.get(machine,'machine '+hex(machine)),
            'imageBase':hex(base),'entryAddress':hex(base+entry),'entryOffset':None,
            'sections':[],'segments':[],'symbols':[],'imports':[],'exports':[],'warnings':[]}
    if count>MAX_ROWS:result['warnings'].append('Section table capped at 512 entries')
    section_raw=[]
    for i in range(min(count,MAX_ROWS)):
        p=opt+optlen+i*40;name=r.span(p,8).split(b'\0',1)[0].decode('ascii','replace')
        vs,va,size,off=r.unpack('IIII',p+8);sf=r.number('I',p+36)
        if size:r.span(off,size)
        section_raw.append((va,vs,off,size))
        result['sections'].append({'name':name,'address':hex(base+va),'offset':off,'size':size,'memorySize':vs,'flags':hex(sf)})
    def offset(rva):
        if rva<header_size and rva<len(data):return rva
        for va,vs,off,size in section_raw:
            if va<=rva<va+size:return off+rva-va
        raise FormatError('PE RVA does not map to file-backed bytes: '+hex(rva))
    if entry:
        try:result['entryOffset']=offset(entry)
        except FormatError as e:result['warnings'].append(str(e))
    directories=r.number('I',opt+(108 if bits==64 else 92))
    dstart=opt+required
    def directory(index):
        if directories<=index or dstart+(index+1)*8>opt+optlen:return (0,0)
        return r.unpack('II',dstart+index*8)
    er,_=directory(0)
    if er:
        e=offset(er);r.span(e,40);ordinal_base,nfunc,nname,funcs,names,ordinals=r.unpack('IIIIII',e+16)
        for i in range(min(nname,MAX_ROWS)):
            name=r.string(offset(r.number('I',offset(names)+i*4)))
            ordinal=r.number('H',offset(ordinals)+i*2)
            if ordinal>=nfunc:raise FormatError('PE export ordinal outside function table')
            address=r.number('I',offset(funcs)+ordinal*4)
            result['exports'].append({'name':name,'ordinal':ordinal_base+ordinal,'address':hex(base+address)})
    ir,isz=directory(1)
    if ir:
        start=offset(ir)
        for i in range(min(MAX_ROWS,max(1,isz//20))):
            lookup,time,chain,name,iat=r.unpack('IIIII',start+i*20)
            if not any((lookup,time,chain,name,iat)):break
            library=r.string(offset(name));table=offset(lookup or iat);width=bits//8
            for j in range(MAX_ROWS):
                v=r.number('Q' if bits==64 else 'I',table+j*width)
                if not v:break
                ordinal=bool(v&(1<<(bits-1)))
                symbol='#'+str(v&0xffff) if ordinal else r.string(offset(v)+2)
                if len(result['imports'])<MAX_ROWS:result['imports'].append({'library':library,'name':symbol})
    return result


MACHO_FORMS = {b'\xce\xfa\xed\xfe':('<',32), b'\xcf\xfa\xed\xfe':('<',64),
               b'\xfe\xed\xfa\xce':('>',32), b'\xfe\xed\xfa\xcf':('>',64)}
FAT_FORMS = {b'\xca\xfe\xba\xbe':('>',32), b'\xbe\xba\xfe\xca':('<',32),
             b'\xca\xfe\xba\xbf':('>',64), b'\xbf\xba\xfe\xca':('<',64)}
MACHO_CPUS = {7:'x86', 0x1000007:'x86-64', 12:'ARM', 0x100000c:'AArch64'}


def _parse_macho_thin(data):
    endian,bits=MACHO_FORMS[data[:4]];r=Reader(data,endian)
    magic,cpu,sub,kind,ncmd,size,flags=r.unpack('IIIIIII',0)
    start=32 if bits==64 else 28;r.span(0,start);r.span(start,size);end=start+size
    if ncmd>size//8:raise FormatError('Mach-O load-command count exceeds declared command area')
    result={'format':'Mach-O','bits':bits,'endian':'little' if endian=='<' else 'big',
            'architecture':MACHO_CPUS.get(cpu,'cpu '+str(cpu)),'cpuType':cpu,'cpuSubtype':sub,'fileType':kind,
            'entryAddress':None,'entryOffset':None,'entrySource':None,'sections':[],'segments':[],
            'symbols':[],'imports':[],'exports':[],'libraries':[],'rpaths':[],
            'loadCommands':[],'linkeditData':[],'warnings':[], 'encryption':{'active':False,'ranges':[]}}
    if ncmd>MAX_ROWS:result['warnings'].append('Load commands capped at 512 entries')
    symtab=None;main=None;thread_pc=None;p=start
    names={1:'LC_SEGMENT',0x19:'LC_SEGMENT_64',2:'LC_SYMTAB',5:'LC_UNIXTHREAD',
           0x80000028:'LC_MAIN',0x1b:'LC_UUID',0x32:'LC_BUILD_VERSION',0x8000001c:'LC_RPATH',
           0x21:'LC_ENCRYPTION_INFO',0x2c:'LC_ENCRYPTION_INFO_64',0x1d:'LC_CODE_SIGNATURE',
           0x80000033:'LC_DYLD_EXPORTS_TRIE',0x80000034:'LC_DYLD_CHAINED_FIXUPS'}
    dylibs={0xc:'LC_LOAD_DYLIB',0xd:'LC_ID_DYLIB',0x80000018:'LC_LOAD_WEAK_DYLIB',
            0x8000001f:'LC_REEXPORT_DYLIB',0x80000023:'LC_LOAD_UPWARD_DYLIB',0x20:'LC_LAZY_LOAD_DYLIB'}
    version=lambda value:f'{value>>16}.{(value>>8)&255}.{value&255}'
    def command_string(base,length,offset,minimum):
        if offset<minimum or offset>=length:raise FormatError('Mach-O command string offset is outside its command')
        raw=r.span(base+offset,length-offset)
        if b'\0' not in raw:raise FormatError('Unterminated Mach-O command string')
        return raw.split(b'\0',1)[0][:1024].decode('utf8','replace')
    for _ in range(min(ncmd,MAX_ROWS)):
        cmd,length=r.unpack('II',p)
        if length<8 or length%(8 if bits==64 else 4) or p+length>end:raise FormatError('Invalid Mach-O load-command size')
        result['loadCommands'].append({'name':names.get(cmd,dylibs.get(cmd,hex(cmd))),'command':hex(cmd),'offset':p,'size':length})
        if cmd in (1,0x19):
            is64=cmd==0x19;minimum=72 if is64 else 56
            if is64!=(bits==64) or length<minimum:raise FormatError('Truncated or mismatched Mach-O segment')
            name=r.span(p+8,16).split(b'\0',1)[0].decode('ascii','replace')
            va,vs,off,fs=r.unpack('QQQQ' if is64 else 'IIII',p+24)
            maxprot,prot,nsec,sflags=r.unpack('IIII',p+(56 if is64 else 40));stride=80 if is64 else 68
            if minimum+nsec*stride>length:raise FormatError('Sections exceed Mach-O command')
            if fs:r.span(off,fs)
            result['segments'].append({'name':name,'address':hex(va),'offset':off,'size':fs,'memorySize':vs,
                                       'maxProtection':maxprot,'protection':prot,'flags':sflags,
                                       'readable':bool(prot&1),'writable':bool(prot&2),'executable':bool(prot&4)})
            if nsec>MAX_ROWS-len(result['sections']):result['warnings'].append('Mach-O section table capped at 512 entries')
            for j in range(min(nsec,MAX_ROWS-len(result['sections']))):
                q=p+minimum+j*stride;sn=r.span(q,16).split(b'\0',1)[0].decode('ascii','replace')
                address,sz=r.unpack('QQ' if is64 else 'II',q+32);so=r.number('I',q+(48 if is64 else 40));sf=r.number('I',q+(64 if is64 else 56))
                backed=(sf&255) not in (1,12,18)
                if backed and sz:r.span(so,sz)
                result['sections'].append({'name':name+','+sn,'address':hex(address),'offset':so,'size':sz if backed else 0,'memorySize':sz,'flags':hex(sf),'executable':bool(prot&4) and bool(sf&0x80000400)})
        elif cmd==2:
            if length<24:raise FormatError('Truncated Mach-O symbol command')
            symtab=r.unpack('IIII',p+8)
        elif cmd==0x80000028:
            if length<24:raise FormatError('Truncated LC_MAIN command')
            main=r.number('Q',p+8)
        elif cmd==5:
            q=p+8
            while q<p+length:
                flavor,count=r.unpack('II',q);q+=8
                if q+count*4>p+length:raise FormatError('Truncated Mach-O thread state')
                if cpu==0x100000c and flavor==6 and count*4>=272:thread_pc=r.number('Q',q+256)
                elif cpu==0x1000007 and flavor==4 and count*4>=168:thread_pc=r.number('Q',q+128)
                q+=count*4
        elif cmd==0x1b:
            if length<24:raise FormatError('Truncated LC_UUID')
            value=r.span(p+8,16).hex();result['uuid']='-'.join([value[:8],value[8:12],value[12:16],value[16:20],value[20:]])
        elif cmd==0x32:
            if length<24:raise FormatError('Truncated LC_BUILD_VERSION')
            platform,minos,sdk,tools=r.unpack('IIII',p+8)
            if 24+tools*8>length:raise FormatError('Mach-O build tools exceed command')
            result['buildVersion']={'platform':platform,'minimumOS':version(minos),'sdk':version(sdk),
                                    'tools':[{'tool':r.number('I',p+24+i*8),'version':version(r.number('I',p+28+i*8))} for i in range(min(tools,32))]}
        elif cmd in (0x24,0x25,0x2f,0x30):
            if length<16:raise FormatError('Truncated minimum-version command')
            result['minimumVersion']={'command':hex(cmd),'minimumOS':version(r.number('I',p+8)),'sdk':version(r.number('I',p+12))}
        elif cmd in dylibs:
            if length<24:raise FormatError('Truncated Mach-O dylib command')
            no,stamp,current,compat=r.unpack('IIII',p+8)
            item={'name':command_string(p,length,no,24),'command':dylibs[cmd],'currentVersion':version(current),'compatibilityVersion':version(compat)}
            if cmd==0xd:result['dylibIdentity']=item
            else:result['libraries'].append(item)
        elif cmd==0x8000001c:
            if length<16:raise FormatError('Truncated LC_RPATH')
            result['rpaths'].append(command_string(p,length,r.number('I',p+8),12))
        elif cmd in (0x21,0x2c):
            if length<(24 if cmd==0x2c else 20):raise FormatError('Truncated encryption-info command')
            off,sz,cryptid=r.unpack('III',p+8)
            if sz:r.span(off,sz)
            result['encryption']['ranges'].append({'offset':off,'size':sz,'cryptId':cryptid})
            result['encryption']['active']|=cryptid!=0
        elif cmd in (0x1d,0x80000033,0x80000034):
            if length<16:raise FormatError('Truncated Mach-O linkedit-data command')
            off,sz=r.unpack('II',p+8)
            if sz:r.span(off,sz)
            result['linkeditData'].append({'name':names[cmd],'offset':off,'size':sz,'status':'range only; payload not verified or decoded'})
        p+=length
    if ncmd<=MAX_ROWS and p!=end:raise FormatError('Mach-O command count and area length disagree')
    if main is not None:
        for s in result['segments']:
            if s['offset']<=main<s['offset']+s['size']:
                result.update(entryOffset=main,entryAddress=hex(int(s['address'],16)+main-s['offset']),entrySource='LC_MAIN');break
        if result['entryOffset'] is None:result['warnings'].append('LC_MAIN entry is not mapped to file-backed segment bytes')
    elif thread_pc is not None:
        result['entryAddress']=hex(thread_pc);result['entrySource']='LC_UNIXTHREAD'
        for s in result['segments']:
            if int(s['address'],16)<=thread_pc<int(s['address'],16)+s['size']:
                result['entryOffset']=s['offset']+thread_pc-int(s['address'],16);break
        if result['entryOffset'] is None:result['warnings'].append('LC_UNIXTHREAD PC is not mapped to file-backed bytes')
    if symtab:
        off,count,strings,size=symtab;table=r.span(strings,size);stride=16 if bits==64 else 12
        if count>MAX_ROWS:result['warnings'].append('Mach-O symbol table capped at 512 records')
        r.span(off,count*stride)
        for i in range(min(count,MAX_ROWS)):
            sn,typ,section,desc,value=r.unpack('IBBHQ' if bits==64 else 'IBBHI',off+i*stride)
            if sn>=len(table):continue
            name=table[sn:sn+512].split(b'\0',1)[0].decode('utf8','replace')
            item={'name':name,'address':hex(value),'kind':'import' if typ&14==0 else 'defined','type':typ,'section':section,'source':'LC_SYMTAB'}
            result['symbols'].append(item)
            if not typ&0xe0 and typ&14==0 and name:
                ordinal=(desc>>8)&255
                result['imports'].append({'name':name,'libraryOrdinal':ordinal,'library':result['libraries'][ordinal-1]['name'] if 0<ordinal<=len(result['libraries']) else None,'source':'LC_SYMTAB undefined record'})
    if result['encryption']['active']:result['warnings'].append('Mach-O declares an encrypted payload. No decryption is performed; code recovery and emulation are unavailable for this selected image.')
    result['warnings'].append('Dyld binding/export tries and chained-fixup payloads are not decoded; linkedit ranges and symbol records are inspection metadata only.')
    return result


def parse_macho(data,slice_index=None):
    if data[:4] in MACHO_FORMS:
        if slice_index is not None:raise ValueError('Slice selection applies only to universal Mach-O containers')
        return _parse_macho_thin(data)
    if data[:4] not in FAT_FORMS:raise FormatError('Unrecognized Mach-O signature')
    endian,bits=FAT_FORMS[data[:4]];r=Reader(data,endian);count=r.number('I',4);stride=32 if bits==64 else 20
    if not 1<=count<=32:raise FormatError('Universal Mach-O must contain 1 to 32 slices')
    header=8+count*stride;r.span(0,header);slices=[];ranges=[];identities=set()
    for i in range(count):
        fields=r.unpack('IIQQII' if bits==64 else 'IIIII',8+i*stride);cpu,sub,off,size,align=fields[:5]
        if bits==64 and fields[5]!=0:raise FormatError('Nonzero reserved field in universal Mach-O directory')
        if align>(63 if bits==64 else 31) or off<header or size<28 or off%(1<<align):raise FormatError('Invalid universal Mach-O slice bounds/alignment')
        child=r.span(off,size)
        if child[:4] not in MACHO_FORMS:raise FormatError('Universal Mach-O slice is not a thin Mach-O image')
        child_order,child_bits=MACHO_FORMS[child[:4]];cr=Reader(child,child_order);cr.span(0,32 if child_bits==64 else 28)
        if cr.unpack('II',4)!=(cpu,sub):raise FormatError('Universal directory CPU does not match its slice header')
        if (cpu,sub) in identities or any(off<a+b and a<off+size for a,b in ranges):raise FormatError('Duplicate or overlapping universal Mach-O slices')
        identities.add((cpu,sub));ranges.append((off,size))
        slices.append({'index':i,'cpuType':cpu,'cpuSubtype':sub,'architecture':MACHO_CPUS.get(cpu,'cpu '+str(cpu)),
                       'bits':child_bits,'offset':off,'size':size,'alignment':align,'sha256':hashlib.sha256(child).hexdigest()})
    if slice_index is None:return {'format':'Mach-O universal','architecture':'Multiple slices','bits':bits,'slices':slices,'selectedSlice':None,'entryOffset':None,'entryAddress':None,'sections':[],'segments':[],'symbols':[],'imports':[],'exports':[],'warnings':['Choose a slice explicitly; no architecture is silently selected.']}
    if type(slice_index) is not int or not 0<=slice_index<count:raise ValueError('Selected Mach-O slice index is outside the container')
    selected=slices[slice_index];base=selected['offset'];result=_parse_macho_thin(r.span(base,selected['size']))
    for key in ('sections','segments','loadCommands','linkeditData'):
        for row in result[key]:row['offset']+=base
    for row in result['encryption']['ranges']:row['offset']+=base
    if result['entryOffset'] is not None:result['entryOffset']+=base
    result.update(containerFormat='Mach-O universal',offsetCoordinates='container file offsets',slices=slices,selectedSlice=selected)
    return result


def decode_x86(data, start=0, limit=128, bits=64):
    """Small linear decoder. Unknown bytes are db, never inferred instructions."""
    out=[];p=start
    while p<len(data) and len(out)<limit:
        op=data[p];length=1;mn='db';operand=hex(op);target=None
        if op in (0x90,0xc3,0xcc,0x55,0x5d):mn,operand={0x90:('nop',''),0xc3:('ret',''),0xcc:('int3',''),0x55:('push','rbp' if bits==64 else 'ebp'),0x5d:('pop','rbp' if bits==64 else 'ebp')}[op]
        elif 0xb8<=op<=0xbf and p+5<=len(data):
            length=5;mn='mov';operand=['eax','ecx','edx','ebx','esp','ebp','esi','edi'][op-0xb8]+', '+hex(struct.unpack_from('<I',data,p+1)[0])
        elif op in (0xe8,0xe9) and p+5<=len(data):
            length=5;mn='call' if op==0xe8 else 'jmp';target=p+5+struct.unpack_from('<i',data,p+1)[0];operand=hex(target)
        elif op in (0xeb,0x74,0x75) and p+2<=len(data):
            length=2;mn={0xeb:'jmp',0x74:'je',0x75:'jne'}[op];target=p+2+struct.unpack_from('b',data,p+1)[0];operand=hex(target)
        elif bits==64 and data[p:p+3]==b'\x48\x89\xe5':length=3;mn='mov';operand='rbp, rsp'
        out.append({'offset':p,'bytes':data[p:p+length].hex(' '),'mnemonic':mn,'operands':operand,'targetOffset':target})
        p+=length
    return out


def analyze(data, filename='sample.bin', pattern='', original=None, slice_index=None):
    if not isinstance(data,bytes):data=bytes(data)
    if not 0<len(data)<=MAX_BYTES:raise ValueError('Input must be between 1 byte and 32 MiB')
    result={'schema':'browser-lab-python-v1','engine':'Python static suite','analysisVersion':'0.4.0','sourceSha256':SOURCE_SHA256,'filename':str(filename)[:130],
            'size':len(data),'sha256':hashlib.sha256(data).hexdigest(),'entropy':entropy(data),
            'format':'Raw bytes','architecture':'Unknown','sections':[],'segments':[],
            'symbols':[],'imports':[],'exports':[],'warnings':[]}
    parser=None
    if data.startswith(b'\x7fELF'):parser=parse_elf
    elif data.startswith(b'MZ'):parser=parse_pe
    elif data[:4] in MACHO_FORMS or data[:4] in FAT_FORMS:parser=parse_macho
    if parser:
        try:result.update(parser(data,slice_index) if parser is parse_macho else parser(data))
        except (FormatError,struct.error,IndexError) as e:
            result['format']={parse_elf:'ELF',parse_pe:'PE',parse_macho:'Mach-O'}[parser]
            result['warnings'].append('Malformed/unsupported structure: '+str(e))
            result['structureStatus']='invalid_or_unsupported'
        else:result['structureStatus']='parsed_with_declared_limits'
    else:result['structureStatus']='unrecognized_magic'
    signatures=[(b'PK\x03\x04','ZIP'),(b'\x89PNG\r\n\x1a\n','PNG'),(b'%PDF-','PDF'),(b'\x1f\x8b','gzip'),(b'\x00asm','WebAssembly')]
    result['magicMatches']=[name for magic,name in signatures if data.startswith(magic)]
    result['strings'],result['stringsTruncated']=scan_strings(data)
    result['pattern']=find_pattern(data,pattern)
    stride=max(256,math.ceil(len(data)/64))
    result['entropyProfile']=[{'offset':p,'size':len(data[p:p+stride]),'entropy':entropy(data[p:p+stride])} for p in range(0,len(data),stride)]
    if result['architecture'] in ('x86','x86-64') and result.get('entryOffset') is not None:
        result['linearDecode']=decode_x86(data,result['entryOffset'],bits=result.get('bits',64))
    else:result['linearDecode']=[]
    result['limits']={'tableRows':MAX_ROWS,'stringsPerEncoding':MAX_ROWS,'patternMatches':MAX_ROWS,
                      'decode':'Limited x86 subset; unknown bytes are db. No decompilation or execution.',
                      'entropy':'Descriptive distribution only; not evidence of encryption or maliciousness.'}
    if original is not None:
        original=bytes(original)
        changed=[];count=0
        for i,(current,previous) in enumerate(zip(data,original)):
            if current!=previous:
                count+=1
                if len(changed)<MAX_ROWS:changed.append(i)
        result['changes']={'originalSha256':hashlib.sha256(original).hexdigest(),'changedByteCount':count+abs(len(data)-len(original)),
                           'offsets':changed,'truncated':count>MAX_ROWS,'lengthDelta':len(data)-len(original)}
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('file',type=Path);parser.add_argument('--pattern',default='')
    parser.add_argument('--output',type=Path);parser.add_argument('--slice-index',type=int)
    args=parser.parse_args()
    if args.file.stat().st_size>MAX_BYTES:parser.error('Input exceeds 32 MiB')
    try:result=analyze(args.file.read_bytes(),args.file.name,args.pattern,slice_index=args.slice_index)
    except ValueError as e:parser.error(str(e))
    text=json.dumps(result,ensure_ascii=False,indent=2)+'\n'
    if args.output:
        with args.output.open('x',encoding='utf-8') as f:f.write(text)
    else:print(text,end='')


if __name__=='__main__':main()
