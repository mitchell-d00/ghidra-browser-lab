#!/usr/bin/env python3
"""Bundle the shared Python suite and pinned Pyodide. Running needs no CDN."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import tarfile
import urllib.request
from unicorn_runtime import bundle as unicorn_bundle

ROOT=Path(__file__).resolve().parents[1]
VERSION='314.0.7'
CORE_SHA256='2abdcc2e35208af406e07724cffa85bc582ced97e9028383ecf5462541393f95'
CORE_URL=f'https://github.com/pyodide/pyodide/releases/download/{VERSION}/pyodide-core-{VERSION}.tar.bz2'
CAPSTONE_VERSION='5.0.9'
CAPSTONE_SHA256='7fea57d3771377fbddb7c91110c45329c8b646c063b00a2684972392f9429313'
CAPSTONE_URL='https://registry.npmjs.org/@alexaltea/capstone-js/-/capstone-js-5.0.9.tgz'
CAPSTONE_COMMIT='022575848782a4801fd150fdbc927effcbca0864'
FILES=('pyodide.js','pyodide.asm.mjs','pyodide.asm.wasm','python_stdlib.zip','pyodide-lock.json')


def build(archive, output, capstone_archive):
    raw=archive.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=CORE_SHA256:raise ValueError('Pyodide archive digest does not match pinned release')
    with tarfile.open(archive) as z:
        data={name:z.extractfile('pyodide/'+name).read() for name in FILES}
        license_data={m.name:z.extractfile(m).read() for m in z.getmembers()
                      if m.isfile() and ('license' in Path(m.name).name.lower() or 'copying' in Path(m.name).name.lower())}
    license_data.update({str(p.relative_to(ROOT)):p.read_bytes() for p in (ROOT/'browser/licenses').glob('*.txt')})
    if len(license_data)<2:raise ValueError('Pyodide and CPython license notices are required')
    capstone_raw=capstone_archive.read_bytes()
    if hashlib.sha256(capstone_raw).hexdigest()!=CAPSTONE_SHA256:raise ValueError('Capstone archive digest does not match pinned package')
    with tarfile.open(capstone_archive) as z:
        capstone={name:z.extractfile('package/dist/'+name).read() for name in ('capstone.js','capstone.wasm')}
    unicorn=unicorn_bundle(ROOT,output)
    source=(ROOT/'lab_analysis.py').read_bytes()
    encode=lambda b:base64.b64encode(b).decode('ascii')
    bundle={'schema':1,'version':VERSION,'coreSha256':CORE_SHA256,
            'runtime':{k:encode(v) for k,v in data.items()},
            'runtimeHashes':{k:hashlib.sha256(v).hexdigest() for k,v in data.items()},
            'python':encode(source),'pythonSha256':hashlib.sha256(source).hexdigest(),
            'scripts':encode((ROOT/'analysis_scripts.py').read_bytes()),'scriptsSha256':hashlib.sha256((ROOT/'analysis_scripts.py').read_bytes()).hexdigest(),
            'worker':(ROOT/'python-worker.js').read_text(),
            'disassembly':(ROOT/'capstone-analysis.js').read_bytes().decode('utf-8'),
            'disassemblySha256':hashlib.sha256((ROOT/'capstone-analysis.js').read_bytes()).hexdigest(),
            'indirect':(ROOT/'indirect-targets.js').read_text(),
            'indirectSha256':hashlib.sha256((ROOT/'indirect-targets.js').read_bytes()).hexdigest(),
            'ir':(ROOT/'bounded-ir.js').read_text(),
            'irSha256':hashlib.sha256((ROOT/'bounded-ir.js').read_bytes()).hexdigest(),
            'capstone':{'packageVersion':CAPSTONE_VERSION,'archiveSha256':CAPSTONE_SHA256,'upstreamCommit':CAPSTONE_COMMIT,
                        'assets':{k:encode(v) for k,v in capstone.items()},'hashes':{k:hashlib.sha256(v).hexdigest() for k,v in capstone.items()}},
            'unicorn':unicorn,
            'licenses':{k:v.decode('utf8','replace') for k,v in license_data.items()}}
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text('globalThis.GhidraPythonBundle='+json.dumps(bundle,separators=(',',':'),sort_keys=True).replace('<','\\u003c')+';\n')
    (output.parent/'capstone.cjs').write_bytes(capstone['capstone.js'])
    (output.parent/'capstone.wasm').write_bytes(capstone['capstone.wasm'])
    receipt={'capstonePackageVersion':CAPSTONE_VERSION,'capstoneArchiveSha256':CAPSTONE_SHA256,'runtime':'Pyodide '+VERSION,'coreSha256':CORE_SHA256,'pythonSha256':bundle['pythonSha256'],
             'runtimeHashes':bundle['runtimeHashes'],'bytes':output.stat().st_size,
             'bundleSha256':hashlib.sha256(output.read_bytes()).hexdigest()}
    output.with_suffix('.json').write_text(json.dumps(receipt,indent=2)+'\n')
    return receipt


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--core-archive',type=Path)
    p.add_argument('--capstone-archive',type=Path)
    p.add_argument('--output',type=Path,default=ROOT/'dist/python-runtime.bundle.js')
    args=p.parse_args();archive=args.core_archive or ROOT/'.cache'/f'pyodide-core-{VERSION}.tar.bz2'
    if not archive.exists():
        archive.parent.mkdir(parents=True,exist_ok=True)
        with urllib.request.urlopen(CORE_URL,timeout=120) as r:archive.write_bytes(r.read())
    capstone=args.capstone_archive or ROOT/'.cache'/f'capstone-js-{CAPSTONE_VERSION}.tgz'
    if not capstone.exists():
        capstone.parent.mkdir(parents=True,exist_ok=True)
        with urllib.request.urlopen(CAPSTONE_URL,timeout=120) as r:capstone.write_bytes(r.read())
    print(json.dumps(build(archive,args.output,capstone),indent=2))


if __name__=='__main__':main()
