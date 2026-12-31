#!/usr/bin/env python3
"""Prepare static Pages assets, an offline cache and a complete single-file ZIP."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import zipfile

from build_standalone import ROOT, render
from build_source_bundle import build as build_sources

ASSETS=('lab-queries.js','lab-api.js','sprint-ui.js','app.js','analyzer.js','ghidra-exchange.js','bounded-ir.js','indirect-targets.js','analysis-tools.js','workspace.js','python-client.js','graph-view.js','ink.js','investigation.js','workbench.js','emulation-ui.js','exchange-ui.js','navigation-ui.js','offline.js','style.css')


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
    shutil.copyfile(ROOT/'DISTRIBUTION-LICENSE.md',out/'DISTRIBUTION-LICENSE.md')
    shutil.copytree(ROOT/'docs',out/'docs',dirs_exist_ok=True)
    shutil.copytree(ROOT/'browser/licenses',out/'browser/licenses',dirs_exist_ok=True)
    names=['index.html',*ASSETS,'python-runtime.bundle.js']
    hashes={name:hashlib.sha256((out/name).read_bytes()).hexdigest() for name in names}
    revision=hashlib.sha256(json.dumps(hashes,sort_keys=True).encode()).hexdigest()[:20]
    stamped=page.replace('data-offline-cache="true"','data-offline-cache="true" data-offline-revision="'+revision+'"',1)
    (out/'index.html').write_text(stamped)
    hashes['index.html']=hashlib.sha256((out/'index.html').read_bytes()).hexdigest()
    (out/'service-worker.js').write_text('const CACHE='+json.dumps('ghidra-lab-'+revision)+''';
const ASSETS='''+json.dumps(['./'+n for n in names])+''';
async function announce(data){for(const client of await self.clients.matchAll({includeUncontrolled:true}))client.postMessage({cache:CACHE,...data});}
self.addEventListener('install',event=>event.waitUntil((async()=>{const cache=await caches.open(CACHE);let done=0;for(const asset of ASSETS){await cache.add(new Request(new URL(asset,self.location.href),{cache:'reload'}));await announce({type:'OFFLINE_PROGRESS',done:++done,total:ASSETS.length});}await self.skipWaiting();})()));
self.addEventListener('message',event=>{if(event.data?.type!=='OFFLINE_STATUS'||!event.ports[0])return;event.waitUntil((async()=>{const cache=await caches.open(CACHE),present=await Promise.all(ASSETS.map(name=>cache.match(new URL(name,self.location.href))));event.ports[0].postMessage({cache:CACHE,ready:event.data.expected===CACHE&&present.every(Boolean),assets:ASSETS.length});})());});
self.addEventListener('activate',event=>event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k.startsWith('ghidra-lab-')&&k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim()).then(()=>announce({type:'OFFLINE_READY'}))));
self.addEventListener('fetch',event=>{
 if(event.request.method!=='GET')return;
 const url=new URL(event.request.url),base=new URL('./',self.location.href);
 if(url.origin!==base.origin||!url.pathname.startsWith(base.pathname))return;
 let name=url.pathname.slice(base.pathname.length)||'index.html';
 if(!ASSETS.includes('./'+name))return;
 event.respondWith(caches.open(CACHE).then(async cache=>(await cache.match(new URL(name,base).href))||fetch(event.request)));
});
''')
    source_archive=out/'Ghidra_Browser_Lab_Source.zip'
    source_sha=build_sources(source_archive)
    archive=out/'Ghidra_Browser_Lab_Offline.zip'
    with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        entries={'Ghidra_Browser_Lab_Source.zip':source_archive,'DISTRIBUTION-LICENSE.md':ROOT/'DISTRIBUTION-LICENSE.md','docs/PHASE2.md':ROOT/'docs/PHASE2.md','docs/PHASE3.md':ROOT/'docs/PHASE3.md','Ghidra_Browser_Lab.html':out/'Ghidra_Browser_Lab.html','README.md':ROOT/'README.md','LICENSE':ROOT/'LICENSE','docs/VALIDATION.md':ROOT/'docs/VALIDATION.md','docs/phase1-qualification.json':ROOT/'docs/phase1-qualification.json','tests/fixtures/workbench.c':ROOT/'tests/fixtures/workbench.c'}
        entries.update({str(p.relative_to(ROOT)):p for p in (ROOT/'docs').rglob('*') if p.is_file()})
        entries.update({str(p.relative_to(ROOT)):p for p in (ROOT/'browser/licenses').glob('*.txt')})
        for name,path in sorted(entries.items()):
            info=zipfile.ZipInfo(name,date_time=(2020,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100644<<16
            z.writestr(info,path.read_bytes(),compresslevel=9)
    manifest={'schema':1,'appRevision':revision,'assets':hashes,
              'standaloneSha256':hashlib.sha256((out/'Ghidra_Browser_Lab.html').read_bytes()).hexdigest(),
              'sourceZipSha256':source_sha,
              'offlineZipSha256':hashlib.sha256(archive.read_bytes()).hexdigest()}
    (out/'build-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps({'site':str(out),'revision':revision,'offlineZipBytes':archive.stat().st_size},indent=2))


if __name__=='__main__':main()
