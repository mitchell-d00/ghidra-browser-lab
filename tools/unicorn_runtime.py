"""Pinned upstream binary/source inputs; no locally modified Unicorn binary."""
import base64
import hashlib
from pathlib import Path
import tarfile
import urllib.request

PACKAGE_VERSION='2.1.4'
WRAPPER_COMMIT='560284c59c11c8d6c94d537f4354339f069ddcdf'
ENGINE_COMMIT='8028ec436f2d9376525352dd38ed9ed6b9f6be10'
INPUTS={
 'unicorn-js-2.1.4.tgz':('https://registry.npmjs.org/@alexaltea/unicorn-js/-/unicorn-js-2.1.4.tgz','f071d202289df08859bbfa0abe4cfebc7de44bd92988ab747c55a937cdfa2c9b'),
 'unicorn-wrapper-source.tar.gz':(f'https://codeload.github.com/AlexAltea/unicorn.js/tar.gz/{WRAPPER_COMMIT}','d4db7801098a1aa4af2480efd00ca7364a7f3422a1a25ae7cf3a65fdc77a625e'),
 'unicorn-engine-source.tar.gz':(f'https://codeload.github.com/unicorn-engine/unicorn/tar.gz/{ENGINE_COMMIT}','9d2a2003f0307d0fc239af439654564fe6ef17b67f7c5a39b45fad4c69d6aec2'),
}

def inputs(root):
    paths={}
    for name,(url,sha) in INPUTS.items():
        path=root/('vendor/unicorn' if name.endswith('.tar.gz') else '.cache')/name
        if not path.exists():
            path.parent.mkdir(parents=True,exist_ok=True)
            with urllib.request.urlopen(url,timeout=120) as response:path.write_bytes(response.read())
        if hashlib.sha256(path.read_bytes()).hexdigest()!=sha:raise ValueError('Unicorn input digest mismatch: '+name)
        paths[name]=path
    return paths


def bundle(root,output):
    output.parent.mkdir(parents=True,exist_ok=True)
    paths=inputs(root)
    with tarfile.open(paths['unicorn-js-2.1.4.tgz']) as archive:
        assets={name:archive.extractfile('package/dist/'+name).read() for name in ('unicorn_x86.js','unicorn_aarch64.js')}
    for name,content in assets.items():(output.parent/name.replace('.js','.cjs')).write_bytes(content)
    adapter=(root/'unicorn-analysis.js').read_bytes()
    return {'packageVersion':PACKAGE_VERSION,'upstreamCommit':ENGINE_COMMIT,'wrapperCommit':WRAPPER_COMMIT,
            'inputs':{name:{'url':url,'sha256':sha} for name,(url,sha) in INPUTS.items()},
            'assets':{name:base64.b64encode(content).decode('ascii') for name,content in assets.items()},
            'hashes':{name:hashlib.sha256(content).hexdigest() for name,content in assets.items()},
            'adapter':adapter.decode(),'adapterSha256':hashlib.sha256(adapter).hexdigest()}
