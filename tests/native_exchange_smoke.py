#!/usr/bin/env python3
"""Real Ghidra annotation round-trip on a disposable owned fixture; no target execution."""
import hashlib,json,os,subprocess,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import launch
ROOT=Path(__file__).resolve().parents[1]

def main():
    analyzer=launch.find_ghidra()
    if not analyzer:raise SystemExit('Set GHIDRA_HOME; this check requires actual Ghidra')
    out=ROOT/'test-results/native-exchange';out.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='ghidra-exchange-')as tmp:
        work=Path(tmp);(work/'project').mkdir();binary=work/'owned.elf';subprocess.run(['gcc','-g','-O0','-fno-inline','-o',str(binary),str(ROOT/'tests/fixtures/workbench.c')],check=True)
        def run(name,extra):
            cmd=[str(analyzer),str(work/'project'),'Exchange',*extra,'-scriptPath',str(ROOT/'bridge'),'-max-cpu','2']
            p=subprocess.run(cmd,capture_output=True,text=True,errors='replace',timeout=360)
            (out/(name+'.log')).write_text(p.stdout+'\n'+p.stderr)
            if p.returncode:raise RuntimeError(name+' failed: '+(p.stdout+'\n'+p.stderr)[-2500:])
        first=work/'first.json';run('import',['-import',str(binary),'-analysisTimeoutPerFile','65','-postScript','WebExport.java',str(first)])
        report=json.loads(first.read_text());target=next(t for t in report['annotationTargets'] if t['values']['name']=='helper')
        packet={'schema':'browser-lab-ghidra-edits-v1','inputSha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'basisReportSha256':hashlib.sha256(first.read_bytes()).hexdigest(),'program':{'language':report['language'],'imageBase':report['imageBase']},'edits':[]}
        for field,value in [('name','reviewed_helper'),('eol','Reviewed on tablet'),('plate','Branch candidate checked'),('poi','Follow this branch')]:packet['edits'].append({'address':target['address'],'field':field,'expected':target['values'][field],'value':value,'expectedBytes':target['bytes']})
        proposal=work/'proposal.json';proposal.write_text(json.dumps(packet));receipt=work/'receipt.json';result=work/'after.json'
        def apply(label,payload,write=True):
            proposal.write_text(json.dumps(payload));extra=['-process','owned.elf','-noanalysis','-postScript','WebApplyAnnotations.java',str(proposal),str(receipt)]
            if write:extra.append('--apply')
            extra+=['-postScript','WebExport.java',str(result)];run(label,extra)
            if not receipt.exists():raise AssertionError(label+': no receipt; inspect native log')
            return json.loads(receipt.read_text()),json.loads(result.read_text())
        r,dry=apply('dry-run',packet,False);assert r['status']=='DRY_RUN' and not r['applied'];assert next(t for t in dry['annotationTargets'] if t['address']==target['address'])['values']==target['values']
        r,changed=apply('apply',packet);assert r['status']=='APPLIED' and r['applied'];updated=next(t for t in changed['annotationTargets'] if t['address']==target['address'])
        assert updated['values']=={'name':'reviewed_helper','eol':'Reviewed on tablet','plate':'Branch candidate checked','poi':'Follow this branch'}
        r,replay=apply('stale-replay',packet);assert r['status']=='REJECTED' and not r['applied'];assert next(t for t in replay['annotationTargets'] if t['address']==target['address'])['values']==updated['values']
        mixed=json.loads(json.dumps(packet));mixed['edits'][0]={'address':target['address'],'field':'eol','expected':'Reviewed on tablet','value':'MUST NOT APPLY','expectedBytes':target['bytes']}
        r,unchanged=apply('mixed-stale',mixed);assert r['status']=='REJECTED';assert next(t for t in unchanged['annotationTargets'] if t['address']==target['address'])['values']==updated['values']
        bad=json.loads(json.dumps(packet));bad['inputSha256']='0'*64;r,_=apply('wrong-file',bad);assert r['status']=='REJECTED'
        bad=json.loads(json.dumps(packet));bad['program']['language']='wrong:language';r,_=apply('wrong-language',bad);assert r['status']=='REJECTED'
        # Valid field precondition but changed instruction bytes still rejects.
        bad=json.loads(json.dumps(packet));bad['edits']=[{'address':target['address'],'field':'eol','expected':'Reviewed on tablet','value':'MUST NOT APPLY','expectedBytes':'90'}]
        r,unchanged=apply('wrong-bytes',bad);assert r['status']=='REJECTED';assert next(t for t in unchanged['annotationTargets'] if t['address']==target['address'])['values']==updated['values']
        (out/'fixture.elf').write_bytes(binary.read_bytes());(out/'before.json').write_text(json.dumps(report,indent=2)+'\n');(out/'after.json').write_text(json.dumps(changed,indent=2)+'\n');(out/'proposal.json').write_text(json.dumps(packet,indent=2)+'\n')
        qualification={'status':'PASS','ghidraVersion':report['ghidraVersion'],'inputSha256':packet['inputSha256'],'target':target['address'],'checks':['actual Java exporter and apply script compilation','dry-run performs no edits','transactional name/EOL/plate/POI application','updated report round-trip','stale replay rejected','mixed batch rejected before any mutation','wrong original hash rejected','changed instruction bytes rejected','wrong program language rejected'],'targetExecuted':False}
        (out/'qualification.json').write_text(json.dumps(qualification,indent=2)+'\n');print(json.dumps(qualification,indent=2))

if __name__=='__main__':main()
