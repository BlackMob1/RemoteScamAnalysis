"""Explicit logical-identity comparison; no inferred chronology or actor linkage."""
from __future__ import annotations
import json,re
from collections import defaultdict
from decimal import Decimal, InvalidOperation

DIMENSIONS=('implementation_core','SDK','protocol','URL','IP','host_port','API_path','native_libs','application')

def snapshots(results, observation_id):
    rows=[]
    for r in results:
        m=r['manifest'];endpoints=r.get('endpoints',[])
        usable=[e for e in endpoints if int(e.get('actionable_static_ioc') or 0)]
        fields={
          'implementation_core':sorted({m.get('tech_core',''),m.get('named_tech_core','')} - {''}),
          'SDK':sorted({s['sdk']+(':'+s['version'] if s.get('version') else '') for s in r.get('sdk_inventory',[])}),
          'protocol':sorted(k for k,v in r.get('protocol',{}).items() if isinstance(v,int) and v and k not in {'rtc_session_confirmed','nfc_relay_confirmed'}),
          'URL':sorted({e['endpoint_raw'] for e in usable if e.get('scheme')}),
          'IP':sorted({e['host'] for e in usable if e.get('endpoint_kind')=='ip'}),
          'host_port':sorted({e.get('host','')+':'+str(e['port']) for e in usable if e.get('host') and e.get('port')}),
          'API_path':sorted({e['api_path'] for e in r.get('api_paths_for_snapshot',[])}),
          'native_libs':sorted({n['relative_path']+'#'+n.get('sha256','') for n in r.get('native_libraries',[])}),
          'application':sorted(k+'='+str(m.get(k,'')) for k in ('app_name','packageName','versionName','versionCode','minSdk','targetSdk') if m.get(k,'')),
        }
        address_policy='heuristic_static_ioc_v1'
        if 'network_targets' in r:
            targets=[e for e in r['network_targets'] if e.get('target_kind')!='auxiliary_resource_configuration'];address_policy='use_bound_full_targets_v1'
            fields.update(URL=sorted({re.sub(r'\{[^{}]*\}','{dynamic}',e['url_template']) for e in targets}),
                          IP=sorted({e['host'] for e in targets if e.get('ip_scope') not in {'domain',''}}),
                          host_port=sorted({e['host']+':'+str(e['port']) for e in targets if e.get('port')}),
                          API_path=sorted({re.sub(r'\{[^{}]*\}','{dynamic}',e['api_path']) for e in targets if e.get('api_path')}))
        rows.append({'sample_id':m['sample_id'],'logical_sample_id':m.get('logical_sample_id') or m['sample_id'],
          'identity_basis':'explicit_label' if m.get('logical_sample_id') else 'exact_sample_id_only',
          'set_name':m['set_name'],'category':m['category'],'sample_stage':m.get('sample_stage',''),'stage_order':m.get('stage_order',''),
          'observation_id':observation_id,'analysis_status':m.get('analysis_status',''),'manifest_status':m.get('manifest_status',''),
          'dimensions':fields,'address_evidence_policy':address_policy,
          'claim_boundary':'an observation snapshot; related names/packages do not establish the same logical sample'})
    return rows

def compare_snapshots(before, after, comparison_kind):
    out=[]
    for dimension in DIMENSIONS:
        available=before.get('analysis_status')=='complete' and after.get('analysis_status')=='complete'
        if dimension=='application':available=available and before.get('manifest_status')==after.get('manifest_status')=='decoded_xml'
        b=set(before.get('dimensions',{}).get(dimension,[]));a=set(after.get('dimensions',{}).get(dimension,[]))
        policy_changed=dimension in {'URL','IP','host_port','API_path'} and before.get('address_evidence_policy','heuristic_static_ioc_v1')!=after.get('address_evidence_policy','heuristic_static_ioc_v1')
        if policy_changed:available=False
        out.append({'logical_sample_id':after['logical_sample_id'],'set_name':after['set_name'],'category':after['category'],
          'before_sample_id':before['sample_id'],'after_sample_id':after['sample_id'],
          'before_stage':before.get('sample_stage',''),'after_stage':after.get('sample_stage',''),
          'before_observation':before.get('observation_id',''),'after_observation':after.get('observation_id',''),
          'comparison_kind':comparison_kind,'dimension':dimension,'comparison_status':'method_change_not_sample_change' if policy_changed else ('comparable' if available else 'incomplete_evidence'),
          'change':('changed' if a!=b else 'unchanged') if available else 'not_claimed',
          'added_json':json.dumps(sorted(a-b),ensure_ascii=False),'removed_json':json.dumps(sorted(b-a),ensure_ascii=False),
          'before_json':json.dumps(sorted(b),ensure_ascii=False),'after_json':json.dumps(sorted(a),ensure_ascii=False),
          'claim_boundary':'set differences in recovered static evidence; removal is not runtime behavior absence; incomplete evidence is not a confirmed change'})
    return out

def changes(current, previous=()):
    rows=[];audit=[];key=lambda r:(r['set_name'],r['category'],r['logical_sample_id'])
    old=defaultdict(list);groups=defaultdict(list)
    for r in previous:old[key(r)].append(r)
    for r in current:groups[key(r)].append(r)
    for k,items in sorted(groups.items()):
        if len(items)==1 and len(old[k])==1:
            rows.extend(compare_snapshots(old[k][0],items[0],'successive_observations_not_build_chronology'))
        if len(items)>1:
            try:
                ordered=sorted(items,key=lambda r:Decimal(str(r.get('stage_order',''))))
                orders=[Decimal(str(r['stage_order'])) for r in ordered]
                if any(not n.is_finite() for n in orders) or len(set(orders))!=len(orders):raise ValueError('duplicate/nonfinite stage order')
                if any(r.get('identity_basis')!='explicit_label' for r in ordered):raise ValueError('logical identity must be explicitly labelled')
                for b,a in zip(ordered,ordered[1:]):rows.extend(compare_snapshots(b,a,'explicit_logical_identity_and_stage_order'))
            except (InvalidOperation,ValueError,KeyError):
                audit.append({'set_name':k[0],'category':k[1],'logical_sample_id':k[2],'comparison_status':'needs_explicit_unique_stage_order','sample_ids':';'.join(r['sample_id'] for r in items)})
        elif not old[k]:
            audit.append({'set_name':k[0],'category':k[1],'logical_sample_id':k[2],'comparison_status':'baseline_only_no_prior_observation','sample_ids':items[0]['sample_id']})
        elif len(old[k])>1:
            audit.append({'set_name':k[0],'category':k[1],'logical_sample_id':k[2],'comparison_status':'ambiguous_prior_observations','sample_ids':items[0]['sample_id']})
    return rows,audit
