#!/usr/bin/env python3
"""Package local application source plus the exact corresponding Unicorn source inputs."""
import hashlib
import json
from pathlib import Path
import zipfile
from unicorn_runtime import INPUTS,inputs,WRAPPER_COMMIT,ENGINE_COMMIT
ROOT=Path(__file__).resolve().parents[1]

def build(output):
    upstream=inputs(ROOT)
    excluded={'.git','.cache','dist','site','node_modules','test-results','__pycache__'}
    files={str(p.relative_to(ROOT)):p for p in ROOT.rglob('*') if p.is_file() and not excluded.intersection(p.relative_to(ROOT).parts) and p.suffix not in ('.pyc','.html')}
    files['index.html']=ROOT/'index.html'
    manifest={'schema':1,'unicornWrapperCommit':WRAPPER_COMMIT,'unicornEngineCommit':ENGINE_COMMIT,'upstreamInputs':{n:{'url':v[0],'sha256':v[1]}for n,v in INPUTS.items()},'files':{n:hashlib.sha256(p.read_bytes()).hexdigest()for n,p in sorted(files.items())}}
    output.parent.mkdir(parents=True,exist_ok=True)
    with zipfile.ZipFile(output,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for name,path in sorted(files.items()):
            info=zipfile.ZipInfo(name,date_time=(2020,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100644<<16
            z.writestr(info,path.read_bytes())
        z.writestr(zipfile.ZipInfo('SOURCE_MANIFEST.json',date_time=(2020,1,1,0,0,0)),json.dumps(manifest,indent=2)+'\n')
    return hashlib.sha256(output.read_bytes()).hexdigest()

if __name__=='__main__':print(build(ROOT/'dist/Ghidra_Browser_Lab_Source.zip'))
