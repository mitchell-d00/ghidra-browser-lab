#!/usr/bin/env python3
"""Independent inspection of this test's owned late-offset ZIP specimen."""
import argparse
import hashlib
import json
import zipfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('archive')
args = parser.parse_args()
offset = 9 * 1024 * 1024
with zipfile.ZipFile(args.archive) as z:
    assert z.testzip() is None
    manifest = json.loads(z.read('manifest.json'))
    for name, pin in manifest['files'].items():
        content = z.read(name)
        assert len(content) == pin['bytes']
        assert hashlib.sha256(content).hexdigest() == pin['sha256']
    current, original = z.read('current.bin'), z.read('original.bin')
    workspace = json.loads(z.read('workspace.json'))
    assert len(current) == len(original) == offset + 1024
    assert current[offset + 750] == 0xcc and original[offset + 750] == 0x90
    assert sum(a != b for a, b in zip(current, original)) == 1
    assert workspace['annotations'][0]['location'] == 'file:0x' + format(offset + 750, 'x')
    assert workspace['patchHistory'][0]['offset'] == offset + 750
    assert workspace['patchHistory'][0]['origin']['route'] == 'javascript-api'
    assert workspace['disassemblyResult'] is None
    assert 'Byte-change history' in z.read('REVIEW.md').decode()
    print(json.dumps({'status': 'PASS', 'binaryBytes': len(current),
                      'memberHashesVerified': len(manifest['files']),
                      'changedByteCount': 1, 'patchOffset': offset + 750,
                      'originalSha256': hashlib.sha256(original).hexdigest(),
                      'currentSha256': hashlib.sha256(current).hexdigest()}, indent=2))
