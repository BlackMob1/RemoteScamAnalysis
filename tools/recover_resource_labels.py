#!/usr/bin/env python3
"""Optional, generic post-analysis resource label recovery; originals preserved.

python3 -S tools/recover_resource_labels.py --labels labels.csv --results results
Explicit raw_manifest_path associates original resource tables with each sample.
"""
import argparse,csv,json,re
from pathlib import Path
from resource_label_reader import lookup

def recover(labels,results):
    csv.field_size_limit(20_000_000)
    with labels.open(encoding='utf-8-sig',newline='') as f:associations={r['sample_id']:r for r in csv.DictReader(f)}
    with (results/'ch6_app_info.csv').open(encoding='utf-8-sig',newline='') as f:apps=list(csv.DictReader(f))
    if not apps:return {'samples':0,'supplemental_labels_recovered':0}
    errors=[];recovered=0
    for app in apps:
        app['paper_app_name']=app.get('app_name','');app['paper_label_status']=app.get('app_label_status','')
        app['paper_label_evidence_json']=''
        if app['paper_app_name']:continue
        ref=re.fullmatch(r'@0x([0-9a-fA-F]{8})',app.get('application_label_reference',''))
        association=associations.get(app['sample_id'],{})
        if not ref or not association.get('raw_manifest_path'):continue
        path=Path(association['raw_manifest_path']).parent/'resources.arsc'
        try:
            proof=lookup(path,int(ref[1],16),app.get('packageName',''))
            values=proof['default_values']
            if len(values)!=1:raise ValueError('default resource label not uniquely resolved')
            app.update(paper_app_name=values[0],paper_label_status='bounded_original_resource_table',paper_label_evidence_json=json.dumps(proof,ensure_ascii=False))
            recovered+=1
        except (OSError,ValueError,UnicodeError) as exc:
            errors.append({'sample_id':app['sample_id'],'resource_id':ref.group(),'source_path':str(path),'stop_reason':str(exc)})
    output=results/'paper_app_information.csv';temporary=output.with_suffix('.csv.tmp')
    with temporary.open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(apps[0]));w.writeheader();w.writerows(apps)
    temporary.replace(output)
    status={'samples':len(apps),'supplemental_labels_recovered':recovered,'paper_names_recovered':sum(bool(a['paper_app_name']) for a in apps),
            'errors':errors,'original_app_info_preserved':True,'original_artifacts_modified':False,
            'claim_boundary':'optional bounded resource-table evidence, not heuristic naming or repaired APK'}
    p=results/'paper_resource_label_status.json';temp=p.with_suffix('.json.tmp');temp.write_text(json.dumps(status,ensure_ascii=False,indent=2)+'\n');temp.replace(p)
    return status

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--labels',type=Path,required=True);parser.add_argument('--results',type=Path,required=True)
    args=parser.parse_args();print(json.dumps(recover(args.labels,args.results),ensure_ascii=False))
