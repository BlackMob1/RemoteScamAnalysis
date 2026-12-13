#!/usr/bin/env python3
"""Bounded target-only rescan of completed checkpoints; originals unchanged.

This is not a full rerun of implementation/flow analysis. No sample execution.
Each rescan has its own process and wall-clock limit, including input validation.
"""
import argparse,hashlib,json,math,os,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'src'))
from trace_analysis import ANALYSIS_ID
from trace_analysis.util import write_csv,write_json
from trace_analysis.network_targets import recover,tables,compatibility_rows

def worker(checkpoint,output,source_root):
    from trace_analysis.pipeline import _sample_tree_signature
    data=json.loads(checkpoint.read_text());prior=data['result'];manifest=prior['manifest']
    root=(source_root/manifest['category']/manifest['sample_id']) if source_root else Path(data['decompiled_root'])
    if root==output or root in output.parents:raise ValueError('output must not be inside input artifacts')
    if manifest.get('analysis_status')!='complete':raise ValueError('requires complete prior checkpoint; do not hide partial input')
    label=data.get('label_state',{});raw_manifest=label.get('raw_manifest_path','')
    if raw_manifest:
        raw_path=Path(raw_manifest)
        if not raw_path.is_file() or hashlib.sha256(raw_path.read_bytes()).hexdigest()!=label.get('raw_manifest_sha256'):
            raise ValueError('original Manifest evidence missing or changed; cannot reuse prior metadata')
    current=_sample_tree_signature(root)
    if current['signature']!=data['input_tree']['signature']:raise ValueError('input fingerprint changed; requires full analysis, not stale re-export')
    targets,review,status,symbolic=recover(manifest['sample_id'],manifest['set_name'],manifest['category'],root,
                                         prior.get('endpoints',[]),prior.get('recovery_inventory',[]))
    result={'manifest':manifest,'network_targets':targets,'network_target_review':review,'network_target_status':status,'network_target_symbolic':symbolic,
            'prior_analysis_version':data['version'],'target_rescan_version':ANALYSIS_ID,'input_fingerprint':current['signature'],
            'prior_checkpoint_sha256':hashlib.sha256(checkpoint.read_bytes()).hexdigest(),'source_root':str(root),
            'target_rescan_status':'complete'}
    write_json(output,result)

def run(results,out,jobs,timeout,source_root=None):
    if not math.isfinite(timeout) or timeout<=0 or jobs<1:raise ValueError('finite positive jobs and timeout required')
    if out.resolve()==results.resolve() or out.resolve() in results.resolve().parents or results.resolve() in out.resolve().parents:
        raise ValueError('rescan output must not overlap previous results')
    if out.exists() and any(out.iterdir()):raise ValueError('use a fresh, empty output directory')
    checkpoints=sorted((results/'checkpoints').glob('*.json'))
    if not checkpoints:raise ValueError('no checkpoints')
    out.mkdir(parents=True,exist_ok=True);rescan_dir=out/'target_checkpoints';rescan_dir.mkdir(exist_ok=True)
    active=[];todo=list(checkpoints);completed=[];failures=[];started=time.monotonic()
    while todo or active:
        while todo and len(active)<jobs:
            cp=todo.pop(0);dest=rescan_dir/cp.name
            if dest.exists():raise ValueError('use a fresh output directory; never reuse old target results')
            command=[sys.executable,'-S',str(Path(__file__).resolve()),'--worker',str(cp),'--worker-out',str(dest)]
            if source_root:command+=['--source-root',str(source_root)]
            log=dest.with_suffix('.log').open('w')
            process=subprocess.Popen(command,stdout=log,stderr=log,start_new_session=(os.name=='posix'))
            active.append({'process':process,'started':time.monotonic(),'cp':cp,'dest':dest,'log':log})
        for job in list(active):
            process=job['process'];elapsed=time.monotonic()-job['started'];code=process.poll()
            if code is None and elapsed<=timeout:continue
            if code is None:
                process.terminate()
                try:process.wait(timeout=2)
                except subprocess.TimeoutExpired:process.kill();process.wait(timeout=2)
                reason='single_sample_wall_clock_timeout'
            else:reason='' if code==0 and job['dest'].is_file() else 'target_rescan_failed'
            job['log'].close();active.remove(job)
            if reason:
                failure={'checkpoint':job['cp'].name,'stop_reason':reason,'elapsed_seconds':round(elapsed,3),'worker_returncode':process.returncode}
                failures.append(failure);write_json(job['dest'].with_suffix('.partial.json'),failure)
            else:completed.append(json.loads(job['dest'].read_text()))
            write_json(out/'target_rescan_status.json',{'phase':'running','complete':len(completed),'failures':failures,'remaining':len(todo)+len(active)})
            print(json.dumps({'completed':len(completed),'failed':len(failures),'remaining':len(todo)+len(active)},ensure_ascii=False),flush=True)
        if active:time.sleep(.1)
    remote,local,pending,symbolic,summary=tables(completed)
    for name,rows in [('recovered_network_targets.csv',remote),('local_network_targets.csv',local),
                      ('network_targets_review_only.csv',pending),('symbolic_network_routes.csv',symbolic)]:write_csv(out/name,rows)
    urls,iocs,paths,endpoint_view=compatibility_rows(remote)
    for name,rows in [('ch6_url_inventory.csv',urls),('ch6_static_ioc.csv',iocs),('ch6_api_paths.csv',paths),('ch6_endpoint_inventory.csv',endpoint_view)]:write_csv(out/name,rows)
    summary.update(prior_full_analysis_versions=sorted({r['prior_analysis_version'] for r in completed}),target_rescan_version=ANALYSIS_ID,
                   run_type='target_only_rescan_of_unchanged_completed_artifacts',failures=failures,attempted_samples=len(checkpoints),
                   sample_timeout_seconds=timeout,elapsed_seconds=round(time.monotonic()-started,3))
    write_json(out/'network_target_summary.json',summary)
    write_json(out/'target_rescan_status.json',{'phase':'complete' if not failures else 'partial','complete':len(completed),'failures':failures,'remaining':0})
    print(json.dumps(summary,ensure_ascii=False,indent=2))
    return 3 if failures else 0

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--existing-results',type=Path);p.add_argument('--out',type=Path)
    p.add_argument('--source-root',type=Path);p.add_argument('--jobs',type=int,default=4);p.add_argument('--sample-timeout',type=float,default=1800)
    p.add_argument('--worker',type=Path);p.add_argument('--worker-out',type=Path);a=p.parse_args()
    if a.worker:worker(a.worker,a.worker_out,a.source_root)
    elif a.existing_results and a.out:sys.exit(run(a.existing_results,a.out,a.jobs,a.sample_timeout,a.source_root))
    else:p.error('--existing-results and --out required')
