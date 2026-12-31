#!/usr/bin/env python3
"""Build a full offline HTML, or an explicitly requested lightweight JS edition."""
import argparse
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
SCRIPTS=('analyzer.js','ghidra-exchange.js','bounded-ir.js','indirect-targets.js','analysis-tools.js','workspace.js','python-client.js','graph-view.js','ink.js','investigation.js','workbench.js','emulation-ui.js','exchange-ui.js','navigation-ui.js','lab-queries.js','lab-api.js','sprint-ui.js','app.js','offline.js')


def render(python_bundle=None, lightweight=False):
    page=(ROOT/'index.html').read_text()
    page=page.replace('id="offlineDownload"','id="offlineDownload" hidden')
    css=(ROOT/'style.css').read_text()
    assert '</style' not in css.lower()
    page=page.replace('<link rel="stylesheet" href="style.css">','<style>'+css+'</style>')
    for name in SCRIPTS:
        source=(ROOT/name).read_text()
        assert '</script' not in source.lower()
        prefix=''
        if name=='python-client.js' and not lightweight:
            if python_bundle is None or not python_bundle.is_file():
                raise ValueError('Build tools/build_python_runtime.py first, provide --python-bundle, or explicitly choose --lightweight.')
            payload=python_bundle.read_text()
            assert '</script' not in payload.lower()
            prefix='<script>'+payload+'</script>'
        page=page.replace('<script src="'+name+'"></script>',prefix+'<script>'+source+'</script>')
    if lightweight:
        page=page.replace('The first run starts the bundled Python runtime.','This explicit lightweight edition does not include Python. Use the full offline download for Python analysis.')
    return page


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--python-bundle',type=Path,default=ROOT/'dist/python-runtime.bundle.js')
    parser.add_argument('--lightweight',action='store_true')
    parser.add_argument('--output',type=Path)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    output=args.output or ROOT/('Ghidra_Browser_Lab_Light.html' if args.lightweight else 'Ghidra_Browser_Lab.html')
    page=render(args.python_bundle,args.lightweight)
    if args.check:
        if not output.is_file() or output.read_text()!=page:parser.exit(1,'Standalone HTML is stale; rebuild it.\n')
    else:
        output.parent.mkdir(parents=True,exist_ok=True);output.write_text(page)
    print(('Verified ' if args.check else 'Built ')+output.name+' ('+str(output.stat().st_size)+' bytes)')


if __name__=='__main__':main()
