import sys
import hashlib
import json
import subprocess
from unittest.mock import patch
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import launch

class LaunchTests(unittest.TestCase):
    def test_find_no_install(self):
        self.assertIsNone(launch.find_ghidra('/path/that/does/not/exist'))
    def test_magic(self):
        self.assertTrue(launch.is_executable(b'\x7fELF......'))
        self.assertTrue(launch.is_executable(b'MZ' + b'\x00'*60))
        self.assertFalse(launch.is_executable(b'\x55\x48\x89\xe5'))
    def test_report_is_bound_to_uploaded_bytes(self):
        raw=b'\x7fELF'+b'\0'*64
        def run(command, **kwargs):
            output=Path(command[command.index('WebExport.java')+1])
            output.write_text(json.dumps({'schema':'browser-lab-ghidra-v1','functions':[]}))
            return subprocess.CompletedProcess(command,0,'','')
        with patch('launch.subprocess.run',side_effect=run):
            result=launch.analyze(raw,'sample.elf',Path('/test/analyzeHeadless'))
        self.assertEqual(result['inputSha256'],hashlib.sha256(raw).hexdigest())
        self.assertEqual(result['engine'],'Real Ghidra')
        self.assertEqual(result['inputSize'],len(raw))
    def test_nonzero_process_cannot_qualify_partial_report(self):
        def run(command, **kwargs):
            Path(command[command.index('WebExport.java')+1]).write_text('{}')
            return subprocess.CompletedProcess(command,1,'failure','')
        with patch('launch.subprocess.run',side_effect=run):
            with self.assertRaisesRegex(RuntimeError,'could not analyze'):
                launch.analyze(b'\x7fELF','sample.elf',Path('/test/analyzeHeadless'))
    def test_wrong_export_schema_does_not_qualify(self):
        def run(command, **kwargs):
            Path(command[command.index('WebExport.java')+1]).write_text('{"functions":[]}')
            return subprocess.CompletedProcess(command,0,'','')
        with patch('launch.subprocess.run',side_effect=run):
            with self.assertRaisesRegex(RuntimeError,'invalid report'):
                launch.analyze(b'\x7fELF','sample.elf',Path('/test/analyzeHeadless'))
    def test_reject_raw(self):
        with self.assertRaisesRegex(ValueError, 'recognized executable'):
            launch.analyze(b'\x55\x48\x89\xe5', 'raw.bin', Path('/not/installed'))

if __name__ == '__main__':
    unittest.main()
