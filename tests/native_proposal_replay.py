#!/usr/bin/env python3
"""Apply an actual browser-exported proposal in a disposable real-Ghidra project."""
import argparse,json,subprocess,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import launch

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--binary',type=Path,required=True);p.add_argument('--proposal',type=Path,required=True);args=p.parse_args()
    analyzer=launch.find_ghidra()
    if not analyzer:raise SystemExit('Set GHIDRA_HOME; no native mock is used')
    root=Path(__file__).resolve().parents[1];out=root/'test-results/native-browser-exchange';out.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='ghidra-browser-proposal-')as tmp:
        work=Path(tmp);(work/'project').mkdir();binary=work/'owned.elf';binary.write_bytes(args.binary.read_bytes());receipt=work/'receipt.json';report=work/'after.json'
        command=[str(analyzer),str(work/'project'),'BrowserProposal','-import',str(binary),'-analysisTimeoutPerFile','65','-postScript','WebApplyAnnotations.java',str(args.proposal.resolve()),str(receipt),'--apply','-postScript','WebExport.java',str(report),'-scriptPath',str(root/'bridge'),'-max-cpu','2']
        run=subprocess.run(command,capture_output=True,text=True,errors='replace',timeout=360);(out/'replay.log').write_text(run.stdout+'\n'+run.stderr)
        if run.returncode or not receipt.exists():raise RuntimeError('Actual browser proposal replay failed; inspect replay.log')
        result=json.loads(receipt.read_text());assert result['status']=='APPLIED' and result['applied'],result
        packet=json.loads(args.proposal.read_text());updated=json.loads(report.read_text())
        for edit in packet['edits']:
            target=next(t for t in updated['annotationTargets'] if t['address']==edit['address']);assert target['values'][edit['field']]==edit['value'],edit
        qualification={'status':'PASS','ghidraVersion':updated['ghidraVersion'],'inputSha256':packet['inputSha256'],'appliedEdits':len(packet['edits']),'checks':['actual Chromium-exported proposal consumed by actual Java host importer','all proposed fields match a fresh real Ghidra export'],'targetExecuted':False}
        (out/'qualification.json').write_text(json.dumps(qualification,indent=2)+'\n');print(json.dumps(qualification,indent=2))
if __name__=='__main__':main()
