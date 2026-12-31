#!/usr/bin/env python3
"""Opt-in real Ghidra qualification on an owned, compiled (never executed) fixture."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import launch


def main():
    analyzer=launch.find_ghidra()
    if analyzer is None:raise SystemExit('Set GHIDRA_HOME to a real installation; this check does not mock Ghidra')
    root=Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix='ghidra-fixture-') as tmp:
        fixture=Path(tmp)/'workbench.elf'
        subprocess.run(['gcc','-g','-O0','-fno-inline','-o',str(fixture),str(root/'tests/fixtures/workbench.c')],check=True)
        raw=fixture.read_bytes()
        report=launch.analyze(raw,fixture.name,analyzer)
        assert report['engine']=='Real Ghidra'
        assert report['inputSha256']==hashlib.sha256(raw).hexdigest()
        helper=next(f for f in report['functions'] if f['name']=='helper')
        main=next(f for f in report['functions'] if f['name']=='main')
        assert 'helper' in helper['signature'] and helper['variables']
        assert any(f['name']=='helper' for f in main['callees'])
        assert any(f['name']=='main' for f in helper['callers'])
        assert helper['references'] and len(helper['blocks'])>=3
        assert helper['decompiled'] and helper['decompileStatus']=='complete'
        assert any(s['name']=='helper' for s in report['symbols'])
        assert any(m['execute'] for m in report['memory'])
        out=root/'test-results/native';out.mkdir(parents=True,exist_ok=True)
        (out/'fixture.elf').write_bytes(raw)
        (out/'ghidra-report.json').write_text(json.dumps(report,indent=2)+'\n')
        result={'status':'PASS','ghidraVersion':report['ghidraVersion'],'fixtureSha256':report['inputSha256'],
                'functions':len(report['functions']),'symbols':len(report['symbols']),'memoryRegions':len(report['memory']),
                'helperBlocks':len(helper['blocks']),'checks':['actual Java exporter compilation','decompiler','signatures and variables','callers and callees','entry references','basic blocks','symbols','memory','byte-bound report']}
        (out/'qualification.json').write_text(json.dumps(result,indent=2)+'\n')
        print(json.dumps(result,indent=2))


if __name__=='__main__':main()
