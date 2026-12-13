"""Evidence-stratified address counts. Addresses are NOT physical servers.

No DNS lookup, traffic, or server-liveness probe. Every unit is explicit:
occurrence, sample/host, unique host, or sample/canonical-endpoint.
"""
import re, json
from collections import defaultdict, Counter
from pathlib import Path
from .scanner import _canonical_endpoint_value, _third_party_file, _reference_file

EXCLUDED={'code_or_build_artifact','version_or_numeric_artifact','reference_or_example',
          'non_routable_artifact','binary_table_artifact','static_remote_resource',
          'dynamic_url_template','defensive_parse_fallback','loopback_artifact','private_address_artifact'}

def evidence_layer(e):
    role=e.get('endpoint_role','');raw=e.get('endpoint_raw','');ctx=e.get('context','')
    if role in EXCLUDED:return 'excluded_non_server_artifact'
    # DNS, telemetry, push, bundled SDK endpoints do not become the application's
    # deployment backend just because a connection call exists inside that SDK.
    file=e.get('relative_path') or e.get('file','')
    dependency=_third_party_file(file) or _reference_file(file) or bool(re.search(
        r'(?i)(?:^|/)sources/(?:com/(?:xiaomi|meizu|zx/|tencent/smtt|microsoft/identity)|cn/bmob|io/netty|org/apache|org/eclipse)/',file))
    if dependency or role in {'third_party_sdk_service','shared_public_infrastructure','connectivity_probe'}:
        return 'dependency_or_shared_service'
    if e.get('derived_constant'):return 'derived_static_address_candidate'
    linked=int(e.get('connection_linked') or 0)
    ev=e.get('linkage_evidence','')
    if linked:
        if re.search(r'(?:new\s+)?\bURL\s*\(|\b(?:URI\.create|HttpUrl\.parse)\s*\(',ev):
            return 'address_construction_only'
        return 'client_target_binding'
    if e.get('linkage_level')=='named_endpoint_config_literal' or role=='configuration_source':
        return 'named_configuration_candidate'
    if e.get('scheme') or e.get('port'):
        return 'static_address_candidate'
    return 'unlinked_low_confidence_artifact'

def tables(results, use_bound=False):
    occurrences=[];groups=defaultdict(list);samples=[]
    for result in results:
        m=result['manifest'];base={k:m.get(k,'') for k in ('sample_id','set_name','category')}
        selected=[]
        endpoints=result.get('endpoints',[])
        if use_bound:
            from .network_targets import compatibility_rows
            endpoints=compatibility_rows([t for t in result.get('network_targets',[]) if t.get('target_kind')!='auxiliary_resource_configuration'])[3]
        for e in endpoints:
            if not e.get('host'):continue
            layer=evidence_layer(e)
            if use_bound:
                layer=('excluded_non_server_artifact' if e.get('ip_scope') not in {'global','domain'} else
                       'dependency_or_shared_service' if e.get('origin')=='recognized_sdk_code' else
                       'client_target_binding' if e.get('target_kind')=='request_target_configuration' else 'named_configuration_candidate')
            item={**base,**{k:e.get(k,'') for k in ('host','port','scheme','endpoint_raw','endpoint_kind','relative_path','file_type','in_assets',
                    'offset','offset_unit','encoding','context','endpoint_role','endpoint_confidence','quality_reason','linkage_level','linkage_evidence','source_sha256','evidence_locations_json','target_kind','origin')},
                  'evidence_layer':layer,'canonical_endpoint':e['endpoint_raw'] if use_bound else _canonical_endpoint_value(e),
                  'application_server_confirmed':'not_established','runtime_contact_confirmed':'not_measured',
                  'claim_boundary':'static address and client target evidence; not live/unique physical server count'}
            occurrences.append(item);selected.append(item)
            groups[tuple(base.values())+(layer,item['host'])].append(item)
        counts=Counter(x['evidence_layer'] for x in selected)
        row={**base,'app_name':m.get('app_name',''),'packageName':m.get('packageName',''),
             'metadata_status':m.get('manifest_status',''),'analysis_status':m.get('analysis_status',''),
             'address_occurrences':len(selected),'raw_unique_hosts':len({x['host'] for x in selected}),
             'permission_count':len([p for p in m.get('permissions','').split(';') if p]),
             'component_count':len(json.loads(m.get('components_json') or '[]')),
             'app_label_recovered':int(bool(m.get('app_name'))),'implementation':m.get('tech_core',''),
             'runtime_confirmed_server_count':'not_measured','full_original_implementation_recovered':0,
             'claim_boundary':'missing fields / native boundaries remain explicit; no overall accuracy claim without annotated ground truth'}
        for layer in ('client_target_binding','address_construction_only','named_configuration_candidate','derived_static_address_candidate',
                      'static_address_candidate','dependency_or_shared_service','excluded_non_server_artifact','unlinked_low_confidence_artifact'):
            row[layer+'_occurrences']=counts[layer]
            row[layer+'_unique_hosts']=len({x['host'] for x in selected if x['evidence_layer']==layer})
        samples.append(row)
    dedup=[]
    for key,rs in sorted(groups.items()):
        r=rs[0]
        dedup.append({**{k:r[k] for k in ('sample_id','set_name','category','host','evidence_layer')},
                      'occurrence_count':len(rs),'unique_canonical_endpoints':len({x['canonical_endpoint'] for x in rs}),
                      'canonical_endpoints_json':json.dumps(sorted({x['canonical_endpoint'] for x in rs}),ensure_ascii=False),
                      'source_file_count':len({x['relative_path'] for x in rs}),
                      'evidence_locations_json':json.dumps([{k:x[k] for k in ('relative_path','offset','offset_unit','file_type')} for x in rs],ensure_ascii=False),
                      'claim_boundary':'one sample/host/evidence-layer pair, not a physical server'})
    totals={}
    for layer in sorted({x['evidence_layer'] for x in occurrences}):
        rs=[x for x in occurrences if x['evidence_layer']==layer]
        totals[layer]={'occurrences':len(rs),'unique_hosts':len({x['host'] for x in rs}),
                       'sample_host_pairs':len({(x['set_name'],x['category'],x['sample_id'],x['host']) for x in rs}),
                       'sample_canonical_endpoint_pairs':len({(x['set_name'],x['category'],x['sample_id'],x['canonical_endpoint']) for x in rs}),
                       'sample_count':len({(x['set_name'],x['category'],x['sample_id']) for x in rs})}
    summary={'sample_count':len(results),'address_occurrences':len(occurrences),'evidence_layers':totals,
             'address_evidence_policy':'use_bound_full_targets_v1' if use_bound else 'heuristic_candidate_audit_v1',
             'runtime_confirmed_server_count':'not_measured','physical_server_count':'not_inferable_from_static_hosts',
             'count_boundary':'Evidence layers can overlap on the same host; do not sum their unique-host counts. Do not call static candidates deployed servers.',
             'paper_validation_requirement':'representative independently annotated positive AND negative evidence; no overall precision/recall from these counts alone'}
    return occurrences,dedup,samples,summary
