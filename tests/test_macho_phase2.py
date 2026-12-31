import hashlib
import struct
import unittest
import lab_analysis as lab
from test_analysis import macho_fixture


def universal_fixture(order='>',bits=32):
    data=bytearray(0x4000);magic=0xcafebabf if bits==64 else 0xcafebabe
    struct.pack_into(order+'II',data,0,magic,2)
    for i,(cpu,sub,offset)in enumerate([(0x1000007,3,0x1000),(0x100000c,0,0x3000)]):
        child=bytearray(macho_fixture());struct.pack_into('<II',child,4,cpu,sub)
        if i:child[0x100:0x108]=bytes.fromhex('1f2003d5c0035fd6');struct.pack_into('<Q',child,144,8)
        args=(cpu,sub,offset,len(child),12)+( (0,) if bits==64 else () )
        struct.pack_into(order+('IIQQII' if bits==64 else 'IIIII'),data,8+i*(32 if bits==64 else 20),*args)
        data[offset:offset+len(child)]=child
    return bytes(data)


def rich_macho(encrypted=False):
    data=bytearray(0x800);commands=[]
    commands.append(struct.pack('<II16sQQQQIIII',0x19,152,b'__TEXT',0x100000000,0x1000,0,len(data),7,5,1,0)+struct.pack('<16s16sQQIIIIIIII',b'__text',b'__TEXT',0x100000500,8,0x500,2,0,0,0x80000400,0,0,0))
    commands.extend([struct.pack('<IIQQ',0x80000028,24,0x500,0),struct.pack('<IIIIII',2,24,0x600,2,0x680,14),struct.pack('<II',0x1b,24)+bytes(range(16)),struct.pack('<IIIIII',0x32,24,2,0x110200,0x120000,0)])
    name=b'/usr/lib/libSystem.B.dylib\0';length=(24+len(name)+7)//8*8
    commands.append(struct.pack('<IIIIII',0xc,length,24,0,0x10000,0x10000)+name+b'\0'*(length-24-len(name)))
    path=b'@loader_path/Frameworks\0';length=(12+len(path)+7)//8*8
    commands.append(struct.pack('<III',0x8000001c,length,12)+path+b'\0'*(length-12-len(path)))
    commands.extend([struct.pack('<IIIIII',0x2c,24,0x500,8,int(encrypted),0),struct.pack('<IIII',0x1d,16,0x700,16)])
    blob=b''.join(commands);struct.pack_into('<IIIIIIII',data,0,0xfeedfacf,0x100000c,0,2,len(commands),len(blob),0,0);data[32:32+len(blob)]=blob
    data[0x500:0x508]=bytes.fromhex('1f2003d5c0035fd6');data[0x680:0x68e]=b'\0_main\0_puts\0\0'
    struct.pack_into('<IBBHQ',data,0x600,1,0xf,1,0,0x100000500)
    struct.pack_into('<IBBHQ',data,0x610,7,1,0,0x100,0)
    return bytes(data)


def thread_macho(arm=True):
    data=bytearray(0x500);cpu=0x100000c if arm else 0x1000007
    state=bytearray(272 if arm else 168);struct.pack_into('<Q',state,256 if arm else 128,0x100000400)
    thread=struct.pack('<IIII',5,16+len(state),6 if arm else 4,len(state)//4)+state
    segment=struct.pack('<II16sQQQQIIII',0x19,72,b'__TEXT',0x100000000,len(data),0,len(data),7,5,0,0)
    struct.pack_into('<IIIIIIII',data,0,0xfeedfacf,cpu,0,2,2,len(segment)+len(thread),0,0)
    data[32:32+len(segment)+len(thread)]=segment+thread
    return bytes(data)


class MachOPhase2Tests(unittest.TestCase):
    def test_universal_requires_explicit_slice_and_keeps_container_offsets(self):
        for order in ('<','>'):
            for bits in (32,64):
                data=universal_fixture(order,bits);unselected=lab.analyze(data)
                self.assertEqual(unselected['format'],'Mach-O universal');self.assertIsNone(unselected['selectedSlice'])
                self.assertEqual(len(unselected['slices']),2)
                result=lab.analyze(data,slice_index=1)
                self.assertEqual(result['format'],'Mach-O');self.assertEqual(result['architecture'],'AArch64')
                self.assertEqual(result['entryOffset'],0x3100);self.assertEqual(result['sections'][0]['offset'],0x3100)
                self.assertEqual(result['entryAddress'],'0x100000100');self.assertEqual(result['selectedSlice']['index'],1)
                self.assertEqual(result['sha256'],hashlib.sha256(data).hexdigest())
                self.assertEqual(result['selectedSlice']['sha256'],hashlib.sha256(data[0x3000:0x3180]).hexdigest())
    def test_universal_directory_bounds_overlap_and_cpu_controls(self):
        cases=[]
        x=bytearray(universal_fixture());struct.pack_into('>I',x,4,33);cases.append(x)
        x=bytearray(universal_fixture());struct.pack_into('>I',x,8+20+8,0x1000);cases.append(x)
        x=bytearray(universal_fixture());struct.pack_into('>I',x,8+8,0x1001);cases.append(x)
        x=bytearray(universal_fixture());struct.pack_into('>I',x,8,0x100000c);cases.append(x)
        x=bytearray(universal_fixture());struct.pack_into('>I',x,8+12,0xffffffff);cases.append(x)
        x=bytearray(universal_fixture(bits=64));struct.pack_into('>I',x,8+28,1);cases.append(x)
        for data in cases:self.assertEqual(lab.analyze(data)['structureStatus'],'invalid_or_unsupported')
        with self.assertRaisesRegex(ValueError,'index'):lab.analyze(universal_fixture(),slice_index=2)
        with self.assertRaisesRegex(ValueError,'universal'):lab.analyze(macho_fixture(),slice_index=0)
    def test_load_commands_libraries_uuid_build_and_encryption_metadata(self):
        r=lab.analyze(rich_macho());self.assertEqual(r['architecture'],'AArch64')
        self.assertEqual(r['uuid'],'00010203-0405-0607-0809-0a0b0c0d0e0f')
        self.assertEqual(r['buildVersion']['minimumOS'],'17.2.0')
        self.assertEqual(r['rpaths'],['@loader_path/Frameworks'])
        self.assertEqual(r['imports'][0]['name'],'_puts');self.assertEqual(r['imports'][0]['library'],'/usr/lib/libSystem.B.dylib')
        self.assertEqual(r['entrySource'],'LC_MAIN');self.assertTrue(r['segments'][0]['executable'])
        self.assertFalse(r['encryption']['active']);self.assertEqual(r['linkeditData'][0]['size'],16)
        protected=lab.analyze(rich_macho(True));self.assertTrue(protected['encryption']['active'])
        self.assertTrue(any('No decryption' in w for w in protected['warnings']))
    def test_unixthread_pc_mapping(self):
        for arm in (True,False):
            r=lab.analyze(thread_macho(arm));self.assertEqual(r['entrySource'],'LC_UNIXTHREAD')
            self.assertEqual(r['entryOffset'],0x400);self.assertEqual(r['entryAddress'],'0x100000400')
    def test_command_string_and_thread_bounds_are_not_silently_read(self):
        data=bytearray(rich_macho());p=32
        while struct.unpack_from('<I',data,p)[0]!=0xc:p+=struct.unpack_from('<I',data,p+4)[0]
        struct.pack_into('<I',data,p+8,0xffff)
        self.assertEqual(lab.analyze(data)['structureStatus'],'invalid_or_unsupported')
        data=bytearray(thread_macho());struct.pack_into('<I',data,32+72+12,0xffffffff)
        self.assertEqual(lab.analyze(data)['structureStatus'],'invalid_or_unsupported')


if __name__=='__main__':unittest.main()
