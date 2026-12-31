#!/usr/bin/env python3
"""Prepare static Pages assets, an offline cache and a complete single-file ZIP."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import zipfile

from build_standalone import ROOT, render

ASSETS=('app.js','analyzer.js','workspace.js','python-client.js','style.css')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--python-bundle',type=Path,default=ROOT/'dist/python-runtime.bundle.js')
    parser.add_argument('--output',type=Path,default=ROOT/'site')
    args=parser.parse_args();out=args.output;out.mkdir(parents=True,exist_ok=True)
    for name in ASSETS:shutil.copyfile(ROOT/name,out/name)
    shutil.copyfile(args.python_bundle,out/'python-runtime.bundle.js')
    page=(ROOT/'index.html').read_text().replace('data-theme="dark"','data-theme="dark" data-offline-cache="true"',1)
    (out/'index.html').write_text(page)
    (out/'Ghidra_Browser_Lab.html').write_text(render(args.python_bundle))
    (out/'Ghidra_Browser_Lab_Light.html').write_text(render(lightweight=True))
    shutil.copyfile(ROOT/'LICENSE',out/'LICENSE')
    shutil.copytree(ROOT/'browser/licenses',out/'browser/licenses',dirs_exist_ok=True)
    names=['index.html',*ASSETS,'python-runtime.bundle.js']
    hashes={name:hashlib.sha256((out/name).read_bytes()).hexdigest() for name in names}
    revision=hashlib.sha256(json.dumps(hashes,sort_keys=True).encode()).hexdigest()[:20]
    (out/'service-worker.js').write_text('const CACHE='+json.dumps('ghidra-lab-'+revision)+''';
const ASSETS='''+json.dumps(['./'+n for n in names])+''';
self.addEventListener('install',event=>event.waitUntil(caches.open(CACHE).then(cache=>cache.addAll(ASSETS)).then(()=>self.skipWaiting())));
self.addEventListener('activate',event=>event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k.startsWith('ghidra-lab-')&&k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',event=>{
 if(event.request.method!=='GET')return;
 const url=new URL(event.request.url),base=new URL('./',self.location.href);
 if(url.origin!==base.origin||!url.pathname.startsWith(base.pathname))return;
 let name=url.pathname.slice(base.pathname.length)||'index.html';
 if(!ASSETS.includes('./'+name))return;
 event.respondWith(caches.open(CACHE).then(async cache=>(await cache.match(new URL(name,base).href))||fetch(event.request)));
});
''')
    archive=out/'Ghidra_Browser_Lab_Offline.zip'
    with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        z.write(out/'Ghidra_Browser_Lab.html','Ghidra_Browser_Lab.html')
        z.write(ROOT/'README.md','README.md');z.write(ROOT/'LICENSE','LICENSE')
    manifest={'schema':1,'appRevision':revision,'assets':hashes,
              'standaloneSha256':hashlib.sha256((out/'Ghidra_Browser_Lab.html').read_bytes()).hexdigest(),
              'offlineZipSha256':hashlib.sha256(archive.read_bytes()).hexdigest()}
    (out/'build-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps({'site':str(out),'revision':revision,'offlineZipBytes':archive.stat().st_size},indent=2))


if __name__=='__main__':main()
