import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lab_analysis as lab


def elf_fixture():
    data=bytearray(0x480)
    data[:16]=b'\x7fELF\x02\x01\x01'+b'\0'*9
    struct.pack_into('<HHIQQQIHHHHHH',data,16,2,62,1,0x400100,64,0x300,0,64,56,1,64,5,2)
    struct.pack_into('<IIQQQQQQ',data,64,1,5,0,0x400000,0x400000,len(data),len(data),0x1000)
    data[0x100:0x104]=b'\x90\xc3\0\0'
    names=b'\0.text\0.shstrtab\0.strtab\0.symtab\0';data[0x140:0x140+len(names)]=names
    data[0x180:0x186]=b'\0main\0'
    struct.pack_into('<IBBHQQ',data,0x1c0+24,1,0x12,0,1,0x400100,2)
    for i,row in enumerate([(1,1,6,0x400100,0x100,4,0,0,1,0),
                             (7,3,0,0,0x140,len(names),0,0,1,0),
                             (17,3,0,0,0x180,6,0,0,1,0),
                             (25,2,0,0,0x1c0,48,3,0,8,24)],1):
        struct.pack_into('<IIQQQQIIQQ',data,0x300+i*64,*row)
    return bytes(data)


def pe_fixture(bits=64):
    data=bytearray(0x600);data[:2]=b'MZ';struct.pack_into('<I',data,0x3c,0x80)
    data[0x80:0x84]=b'PE\0\0';optlen=240 if bits==64 else 224
    struct.pack_into('<HHIIIHH',data,0x84,0x8664 if bits==64 else 0x14c,1,0,0,0,optlen,0x22)
    opt=0x98;struct.pack_into('<H',data,opt,0x20b if bits==64 else 0x10b)
    struct.pack_into('<I',data,opt+16,0x1000)
    struct.pack_into('<Q' if bits==64 else '<I',data,opt+(24 if bits==64 else 28),0x140000000 if bits==64 else 0x400000)
    struct.pack_into('<I',data,opt+60,0x200)
    p=opt+optlen;data[p:p+8]=b'.text\0\0\0'
    struct.pack_into('<IIII',data,p+8,0x400,0x1000,0x400,0x200)
    struct.pack_into('<I',data,p+36,0x60000020);data[0x200:0x202]=b'\x90\xc3'
    return bytes(data)


def macho_fixture():
    data=bytearray(0x180)
    struct.pack_into('<IIIIIIII',data,0,0xfeedfacf,0x1000007,3,2,3,200,0,0)
    struct.pack_into('<II16sQQQQIIII',data,32,0x19,152,b'__TEXT',0x100000000,len(data),0,len(data),7,5,1,0)
    struct.pack_into('<16s16sQQIIIIIIII',data,104,b'__text',b'__TEXT',0x100000100,4,0x100,0,0,0,0x80000400,0,0,0)
    struct.pack_into('<IIQQ',data,184,0x80000028,24,0x100,0)
    struct.pack_into('<IIIIII',data,208,2,24,0x120,1,0x140,8)
    struct.pack_into('<IBBHQ',data,0x120,1,0xf,1,0,0x100000100)
    data[0x140:0x147]=b'\0_main\0';data[0x100:0x104]=b'\x90\xc3\0\0'
    return bytes(data)


class AnalysisTests(unittest.TestCase):
    def test_elf_sections_symbols_and_file_backed_entry(self):
        data=elf_fixture();r=lab.analyze(data)
        self.assertEqual(r['entryAddress'],'0x400100');self.assertEqual(r['entryOffset'],0x100)
        self.assertEqual(r['sections'][1]['name'],'.text')
        self.assertTrue(any(s['name']=='main' for s in r['symbols']))
        self.assertEqual(r['linearDecode'][0]['mnemonic'],'nop')
        self.assertEqual(r['sha256'],hashlib.sha256(data).hexdigest())

    def test_elf_big_endian_and_non_file_backed_entry(self):
        data=bytearray(160);data[:16]=b'\x7fELF\x01\x02\x01'+b'\0'*9
        struct.pack_into('>HHIIIIIHHHHHH',data,16,2,40,1,0x9000,52,0,0,52,32,1,40,0,0)
        struct.pack_into('>IIIIIIII',data,52,1,128,0x1000,0x1000,4,8,5,4)
        r=lab.analyze(data);self.assertEqual(r['endian'],'big');self.assertEqual(r['architecture'],'ARM')
        self.assertIsNone(r['entryOffset']);self.assertEqual(r['linearDecode'],[])

    def test_pe32_and_pe64_keep_large_virtual_addresses(self):
        for bits in (32,64):
            r=lab.analyze(pe_fixture(bits));self.assertEqual(r['entryOffset'],0x200)
            self.assertEqual(r['bits'],bits);self.assertEqual(r['sections'][0]['name'],'.text')
            self.assertEqual(r['entryAddress'],hex((0x140000000 if bits==64 else 0x400000)+0x1000))

    def test_pe_import_and_export_tables(self):
        data=bytearray(pe_fixture(32));opt=0x98
        struct.pack_into('<I',data,opt+92,16)
        struct.pack_into('<IIII',data,opt+96,0x1080,40,0x1100,40)
        struct.pack_into('<IIIIII',data,0x280+16,1,1,1,0x10b0,0x10b4,0x10b8)
        struct.pack_into('<I',data,0x2b0,0x1000);struct.pack_into('<I',data,0x2b4,0x10c0)
        struct.pack_into('<H',data,0x2b8,0);data[0x2c0:0x2c7]=b'export\0'
        struct.pack_into('<IIIII',data,0x300,0x1140,0,0,0x1130,0x1140)
        data[0x330:0x33d]=b'example.dll\0\0'
        struct.pack_into('<II',data,0x340,0x1160,0);data[0x362:0x367]=b'puts\0'
        r=lab.analyze(data)
        self.assertEqual(r['exports'][0]['name'],'export');self.assertEqual(r['imports'][0]['name'],'puts')

    def test_macho_sections_symbols_and_entry(self):
        r=lab.analyze(macho_fixture());self.assertEqual(r['entryOffset'],0x100)
        self.assertEqual(r['sections'][0]['name'],'__TEXT,__text')
        self.assertEqual(r['symbols'][0]['name'],'_main');self.assertEqual(r['entryAddress'],'0x100000100')

    def test_malformed_structures_do_not_invent_parsed_sections(self):
        for data in (b'MZ',b'\x7fELF',b'\xcf\xfa\xed\xfe'+b'\0'*7):
            r=lab.analyze(data);self.assertEqual(r['structureStatus'],'invalid_or_unsupported')
            self.assertTrue(r['warnings']);self.assertEqual(r['sections'],[])
        data=bytearray(macho_fixture());struct.pack_into('<I',data,36,0)
        self.assertEqual(lab.analyze(data)['structureStatus'],'invalid_or_unsupported')

    def test_ascii_and_utf16_offsets(self):
        data=b'alpha\0\0\0'+ 'LAB_NOTE=CEDAR'.encode('utf-16-le')+b'\0\0'
        rows,truncated=lab.scan_strings(data)
        self.assertFalse(truncated)
        self.assertTrue(any(s['text']=='alpha' and s['offset']==0 for s in rows))
        self.assertTrue(any(s['text']=='LAB_NOTE=CEDAR' and s['offset']==8 and s['encoding']=='UTF-16LE' for s in rows))

    def test_search_wildcards_overlaps_and_invalid_tokens(self):
        self.assertEqual(lab.find_pattern(b'\xaa\xaa\xaa','AA AA')['offsets'],[0,1])
        self.assertEqual(lab.find_pattern(b'\x48\x01\xc3\x48\xff\xc3','48 ?? C3')['offsets'],[0,3])
        self.assertEqual(lab.find_pattern(b'\0'*1000,'??',3)['truncated'],True)
        with self.assertRaises(ValueError):lab.find_pattern(b'abc','[a-z]+')

    def test_entropy_is_descriptive_and_changes_preserve_original(self):
        self.assertEqual(lab.entropy(b'\0'*100),0)
        self.assertEqual(lab.entropy(bytes(range(256))),8)
        r=lab.analyze(b'abc',original=b'axc');self.assertEqual(r['changes']['offsets'],[1])
        self.assertIn('not evidence',r['limits']['entropy'])
        changes=lab.analyze(b'a'*8192,original=b'b'*8192)['changes']
        self.assertEqual(changes['changedByteCount'],8192);self.assertEqual(len(changes['offsets']),512)
        self.assertTrue(changes['truncated'])

    def test_decoder_does_not_overread_truncated_operands(self):
        self.assertEqual(lab.decode_x86(b'\xe8\x01')[0]['mnemonic'],'db')
        self.assertEqual(lab.decode_x86(b'\xeb\xfe')[0]['targetOffset'],0)
        self.assertEqual(lab.decode_x86(b'\x55',bits=32)[0]['operands'],'ebp')
        self.assertEqual(lab.decode_x86(b'\x55',bits=64)[0]['operands'],'rbp')

    def test_cli_and_library_have_same_results_and_do_not_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/'fixture.elf';f.write_bytes(elf_fixture());out=Path(tmp)/'report.json'
            command=[sys.executable,str(Path(lab.__file__)),str(f),'--output',str(out)]
            subprocess.run(command,check=True,capture_output=True)
            self.assertEqual(json.loads(out.read_text()),lab.analyze(f.read_bytes(),f.name))
            before=out.read_bytes();r=subprocess.run(command,capture_output=True)
            self.assertNotEqual(r.returncode,0);self.assertEqual(out.read_bytes(),before)


if __name__=='__main__':unittest.main()
