#!/usr/bin/env python3
from __future__ import annotations
import argparse,csv,hashlib,json,os,sys,tempfile,time,traceback
from concurrent.futures import ProcessPoolExecutor,as_completed
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'src'))
from trace_analysis.ch5_backward import (
    message_chain_rows,recovery_depth_row,recovery_depth_summary_rows,
    failure_taxonomy_rows,semantic_dedup_rows,
)

from trace_analysis.ch5_analysis import analyze_communication
from trace_analysis.ch5_onboarding import onboarding_summary_rows
from trace_analysis.ch5_communication import communication_summary_rows
from trace_analysis import ANALYSIS_ID
from trace_analysis.artifacts import artifact_session
from trace_analysis.util import write_csv

PACKER_MARKERS=('jiagu','secneo','bangcle','dexprotector','dexhelper','shell','protectclass','baiduprotect','ijiami')

def result_name(category: str, sample_id: str) -> str:
    """Use the full input identity so equal IDs in different sets cannot collide."""
    return f'{category}__{sample_id}.json'

def write_json_atomic(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=path.name+'.', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

def code_fingerprint() -> str:
    digest = hashlib.sha256()
    paths = sorted((ROOT/'src').rglob('*.py')) + [Path(__file__).resolve()]
    for path in paths:
        digest.update(path.relative_to(ROOT).as_posix().encode())
        digest.update(b'\0')
        digest.update(path.read_bytes())
        digest.update(b'\0')
    return digest.hexdigest()

def checkpoint_metadata(jobs: list, workers: int, skip_packed: bool) -> dict:
    return {
        'schema_version': 1,
        'trace_version': ANALYSIS_ID,
        'code_sha256': code_fingerprint(),
        'python_version': sys.version.split()[0],
        'workers': workers,
        'skip_packed': bool(skip_packed),
        'jobs': [{'sample_id': sid, 'category': category, 'root': root, 'route': route}
                 for sid,category,root,route,_skip in jobs],
    }

def load_checkpoints(per: Path, jobs: list) -> dict:
    expected = {(job[1], job[0]): job for job in jobs}
    completed = {}
    for path in per.glob('*.json'):
        try:
            result = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, ValueError) as exc:
            raise SystemExit(f'invalid checkpoint {path}: {exc}')
        key = (result.get('category'), result.get('sample_id'))
        if key not in expected or path.name != result_name(*key):
            raise SystemExit(f'unexpected checkpoint identity or filename: {path.name}')
        if result.get('status') in {'ok', 'skipped_packed'}:
            completed[key] = result
    return completed

def worker_failure(job, exc: BaseException) -> dict:
    sid,category,root_s,route,_skip_packed=job
    depth=recovery_depth_row(sid,'malicious',category,route or 'unresolved',[],root=Path(root_s))
    depth['stop_boundaries']='analysis_worker_failure'
    return {'sample_id':sid,'category':category,'status':'error','elapsed':0.0,
            'error':repr(exc),'traceback':traceback.format_exc(),'rows':[],'depth':depth}

def explicit_packer_marker(root: Path) -> str:
    res=root/'resources'
    if not res.is_dir(): return ''
    for p in res.rglob('*.so'):
        low=p.name.lower()
        for k in PACKER_MARKERS:
            if k in low:return p.name
    return ''

def load_profile(path: str|None) -> dict[str,str]:
    out={}
    if not path:return out
    p=Path(path)
    if not p.is_file():return out
    with p.open(encoding='utf-8-sig',newline='') as f:
        for r in csv.DictReader(f):
            sid=(r.get('sample_id') or '').strip()
            route=(r.get('named_tech_core') or r.get('tech_core') or r.get('technology_family') or '').strip()
            if sid and route:out[sid]=route
    return out

def one(job):
    sid,category,root_s,route,skip_packed=job
    root=Path(root_s);t=time.time()
    try:
        marker=explicit_packer_marker(root) if skip_packed else ''
        if marker:
            depth=recovery_depth_row(sid,'malicious',category,route or 'packed/protected',[],root=root)
            depth['packaging_class']='packed_or_protected';depth['stop_boundaries']='packed_code_boundary'
            return {'sample_id':sid,'category':category,'status':'skipped_packed','packer_marker':marker,'elapsed':time.time()-t,'rows':[],'depth':depth}
        with artifact_session() as access:
            report=analyze_communication(sid,'malicious',category,root,route)
            report['artifact_errors']=list(access['errors'].values())
        return {'sample_id':sid,'category':category,'status':'ok','elapsed':time.time()-t,'rows':report.pop('message_chains'),'depth':report.pop('recovery_depth'),**report}
    except Exception as e:
        depth=recovery_depth_row(sid,'malicious',category,route or 'unresolved',[],root=root)
        depth['stop_boundaries']='analysis_error'
        return {'sample_id':sid,'category':category,'status':'error','elapsed':time.time()-t,'error':repr(e),'traceback':traceback.format_exc(),'rows':[],'depth':depth}

def main():
    ap=argparse.ArgumentParser(description='TRACE Chapter-5 sink-driven pass over existing decompiled trees')
    ap.add_argument('--meeting-root')
    ap.add_argument('--nfc-root')
    ap.add_argument('--meeting-profile',help='existing ch6_implementation_profile.csv, optional')
    ap.add_argument('--nfc-profile',help='existing ch6_implementation_profile.csv, optional')
    ap.add_argument('--out',required=True)
    ap.add_argument('--workers',type=int,default=8)
    ap.add_argument('--skip-packed',action='store_true')
    ap.add_argument('--resume',action='store_true',help='resume from compatible per-sample checkpoints in --out')
    args=ap.parse_args()
    if not args.meeting_root and not args.nfc_root:ap.error('at least one root is required')
    out=Path(args.out);out.mkdir(parents=True,exist_ok=True);per=out/'per_sample';per.mkdir(exist_ok=True)
    mp=load_profile(args.meeting_profile);np=load_profile(args.nfc_profile)
    jobs=[]
    for cat,rs,prof in [('meeting',args.meeting_root,mp),('nfc',args.nfc_root,np)]:
        if not rs:continue
        root=Path(rs)
        for d in sorted(x for x in root.iterdir() if x.is_dir()):
            jobs.append((d.name,cat,str(d),prof.get(d.name,''),args.skip_packed))
    identities=[(job[1],job[0]) for job in jobs]
    if len(identities)!=len(set(identities)):
        ap.error('duplicate (category, sample_id) inputs are not allowed')
    workers=max(1,min(args.workers,64))
    metadata=checkpoint_metadata(jobs,workers,args.skip_packed)
    metadata_path=out/'RUN_METADATA.json'
    if args.resume:
        if not metadata_path.is_file():
            ap.error('--resume requires RUN_METADATA.json from a prior run')
        prior=json.loads(metadata_path.read_text(encoding='utf-8'))
        if prior!=metadata:
            ap.error('checkpoint metadata does not match inputs, code, budgets, or worker settings')
        completed=load_checkpoints(per,jobs)
    else:
        existing=list(per.glob('*.json'))
        if existing:
            ap.error('per-sample results already exist; use --resume or choose a new --out')
        completed={}
        write_json_atomic(metadata_path,metadata)
    done_keys=set(completed)
    pending=[job for job in jobs if (job[1],job[0]) not in done_keys or
             completed.get((job[1],job[0]),{}).get('status')=='error']
    started=time.time();results=list(completed.values())
    print(f'CH5_PARALLEL_START samples={len(jobs)} workers={workers} skip_packed={int(args.skip_packed)}',flush=True)
    if pending:
      with ProcessPoolExecutor(max_workers=workers) as ex:
        futs={ex.submit(one,j):j for j in pending}
        done=len(results)
        for fut in as_completed(futs):
            job=futs[fut]
            try:
                r=fut.result()
            except Exception as exc:
                r=worker_failure(job,exc)
            results=[x for x in results if (x['category'],x['sample_id'])!=(r['category'],r['sample_id'])]
            results.append(r);done+=1
            write_json_atomic(per/result_name(r['category'],r['sample_id']),r)
            if done%10==0 or done==len(jobs):
                ok=sum(x['status']=='ok' for x in results);err=sum(x['status']=='error' for x in results);sk=sum(x['status']=='skipped_packed' for x in results)
                print(f'PROCESS {done}/{len(jobs)} ok={ok} skipped_packed={sk} errors={err}',flush=True)
    results.sort(key=lambda r:(r['category'],r['sample_id']))
    chains=[x for r in results for x in r['rows']];depths=[r['depth'] for r in results]
    parameters=[x for r in results for x in r.get('connection_parameters',[])]
    relations=[x for r in results for x in r.get('communication_relations',[])]
    received=[x for r in results for x in r.get('receive_handlers',[])]
    native_boundaries=[x for r in results for x in r.get('native_value_boundaries',[])]
    diagnostics=[r['analysis_diagnostics'] for r in results if r.get('analysis_diagnostics')]
    from trace_analysis.ch5_measurements import communication_measurement_row, communication_measurement_summary
    measurements=[r.get('communication_measurement') or communication_measurement_row(
        r['sample_id'],'malicious',r['category'],r['depth'].get('technical_route',''),
        r.get('communication_relations',[]),r.get('connection_parameters',[]),r.get('receive_handlers',[]),r.get('native_value_boundaries',[])) for r in results]
    measurement_summary=communication_measurement_summary(measurements)
    write_csv(out/'ch5_communication_measurements.csv',measurements)
    write_csv(out/'ch5_communication_measurement_summary.csv',measurement_summary)
    write_csv(out/'ch5_analysis_diagnostics.csv',diagnostics)
    write_csv(out/'ch5_connection_parameters.csv',parameters)
    write_csv(out/'ch5_connection_summary.csv',onboarding_summary_rows(parameters))
    write_csv(out/'ch5_communication_relations.csv',relations)
    write_csv(out/'ch5_communication_summary.csv',communication_summary_rows(relations))
    write_csv(out/'ch5_receive_handlers.csv',received)
    write_csv(out/'ch5_native_value_boundaries.csv',native_boundaries)
    write_csv(out/'ch5_message_chains.csv',chains)
    write_csv(out/'ch5_message_chains_dedup.csv',semantic_dedup_rows(chains))
    write_csv(out/'ch5_recovery_depth.csv',depths)
    write_csv(out/'ch5_recovery_depth_summary.csv',recovery_depth_summary_rows(depths))
    write_csv(out/'ch5_failure_taxonomy.csv',failure_taxonomy_rows(depths))
    status=[{k:r.get(k,'') for k in ('sample_id','category','status','packer_marker','elapsed','error')} for r in results]
    write_csv(out/'ch5_run_status.csv',status)
    summary={
        'trace_version':ANALYSIS_ID,'samples':len(results),'ok':sum(r['status']=='ok' for r in results),
        'skipped_packed':sum(r['status']=='skipped_packed' for r in results),'errors':sum(r['status']=='error' for r in results),
        'connection_parameter_rows':len(parameters),'communication_relation_rows':len(relations),'receive_handler_rows':len(received),
        'native_value_boundary_rows':len(native_boundaries),
        'raw_chain_rows':len(chains),'semantic_dedup_rows':len(semantic_dedup_rows(chains)),
        'L5_samples':sum(int(r['depth'].get('L5') or 0) for r in results),
        'complete_chain_samples':sum(int((r['depth'].get('complete_chain_count') or 0)>0) for r in results),
        'session_setup_samples':sum(int((r['depth'].get('session_setup_count') or 0)>0) for r in results),
        'request_execution_samples':sum(int((r['depth'].get('request_execution_sample') or 0)>0) for r in results),
        'response_read_samples':sum(int((r['depth'].get('response_read_sample') or 0)>0) for r in results),
        'request_preparation_samples':sum(int((r['depth'].get('request_preparation_count') or 0)>0) for r in results),
        'payload_send_samples':sum(int((r['depth'].get('payload_send_count') or 0)>0) for r in results),
        'payload_send_bound_flow_samples':sum(int((r['depth'].get('payload_send_bound_flow_sample') or 0)>0) for r in results),
        'payload_send_complete_chain_samples':sum(int((r['depth'].get('payload_send_complete_chain_sample') or 0)>0) for r in results),
        'elapsed_seconds':time.time()-started,'workers':workers,
        'communication_task_coverage':next((r for r in measurement_summary if r['scope']=='all'),{}),
        'legacy_depth_label_boundary':'L0-L5 and complete_chain are legacy diagnostics; reader-facing task coverage separates local construction from original source resolution and excludes known library scope',
        'resume_used':bool(args.resume),
        'claim_boundary':'each sample has an atomic checkpoint; wall-time and resource caps may truncate analysis, and parallel scheduling can affect which capped paths finish'
    }
    (out/'RUN_SUMMARY.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding='utf-8')
    print('CH5_PARALLEL_OK '+json.dumps(summary,ensure_ascii=False),flush=True)
    return 2 if summary['errors'] else 0
if __name__=='__main__':raise SystemExit(main())
