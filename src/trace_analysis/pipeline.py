from __future__ import annotations
import os,sys,json,shutil,traceback,zipfile,statistics,re,multiprocessing,hashlib,datetime,gc,time,signal
from pathlib import Path
from urllib.parse import urlsplit
from collections import defaultdict,Counter,deque
from .corpus import discover,Sample,validate_included_digest_uniqueness
from .metadata import extract as extract_metadata, identifier_rows, native_library_rows
from .scanner import scan_endpoints,detect_protocols,detect_boundary_markers,_canonical_endpoint_value,_third_party_file,_normalize_service_path
from .classify import classify, refine_with_recovered_behavior
from .flows import strict_data_flows,meeting_strict_paths,nfc_paths,baseline_predictions,workflow_validation_predictions,_prediction_scan_facts
from .clustering import complete_link,same_name_diff_impl,same_impl_diff_name
from .infrastructure import enrich,reader_status
from .util import write_csv,write_json,read_csv,run,ratio
from .reference import evaluate_external_reference
from .constants import PROTOCOL_PATTERNS, DATA_SOURCES, NETWORK_SINK_PATTERNS
from . import ANALYSIS_ID
from .artifacts import ArtifactPath, artifact_session, source_fields
from .inventory import sdk_inventory, communication_rows, protocol_evidence_rows, message_schema_rows, source_statistics, application_rows, component_inventory, network_declaration_statistics
from .evolution import snapshots, changes
from .ch5_backward import message_chain_rows as sink_driven_message_chain_rows, recovery_depth_row as sink_recovery_depth_row, failure_taxonomy_rows as sink_failure_taxonomy_rows, recovery_depth_summary_rows as sink_recovery_depth_summary_rows, semantic_dedup_rows as sink_semantic_dedup_rows

from .ch5_analysis import analyze_communication
from .ch5_onboarding import onboarding_summary_rows
from .ch5_communication import communication_summary_rows
from .chapter4_features import application_feature_rows, protection_marker_rows, baseline_difference_rows, baseline_readiness
from .chapter_measurements import (communication_channel_rows, channel_summary_rows, session_data_rows,
    platform_configuration_rows, platform_reuse_rows, deployment_template_rows, deployment_heatmap_rows, validation_readiness)
from .heatmap import write_heatmap_svg

VERSION=ANALYSIS_ID

def resolve_sample_root(s:Sample,project_root:Path):
    """Return the existing reverse-analysis directory.

    TRACE intentionally does not invoke JADX or any other decompiler.  The
    production corpus already lives under the static-pipeline decompiled_keep
    tree.  Failing here is safer than silently creating a second, differently
    decompiled corpus whose evidence locations would no longer match the
    original TRACE experiments.
    """
    if s.decompiled_root and s.decompiled_root.is_dir():
        return ArtifactPath(s.decompiled_root)
    raise RuntimeError(f'TRACE requires an existing reverse-analysis sample directory; raw APK decompilation is intentionally disabled')

def _legacy_modules(project_root:Path):
    from ._legacy import trace_incremental as ti
    from ._legacy import trace_server_linkage as tsl
    return ti,tsl

def analyze_one(s:Sample,project_root:Path,progress=None):
    with artifact_session() as access:
        result=_analyze_one_inner(s,project_root,progress)
        root=s.decompiled_root
        result['artifact_errors']=[{**{k:result['manifest'].get(k,'') for k in ('sample_id','set_name','category')},**e,
          'relative_path':str(Path(e['relative_path']).relative_to(root)) if Path(e['relative_path']).is_relative_to(root) else e['relative_path']} for e in access['errors'].values()]
        if result['artifact_errors']:
            result['manifest'].update(analysis_status='partial',stop_reason='artifact_access_errors',artifact_error_count=len(result['artifact_errors']))
            result['protocol']['analysis_status']='partial';result['topology']['analysis_status']='partial'
        return result

def _analyze_one_inner(s,project_root,progress):
    root=resolve_sample_root(s,project_root)
    partial=_failed_result(s,'');partial['manifest'].update(analysis_status='partial',stop_reason='analysis_in_progress')
    def stage(name,**fields):
        partial.update(fields);partial['manifest']['last_completed_phase']=name
        if progress:progress(partial)
    stage('started')
    meta=extract_metadata(root,raw_manifest_path=s.raw_manifest_path)
    partial['manifest'].update(meta);stage('metadata')
    native_libraries=native_library_rows(s.sample_id,s.set_name,s.category,root)
    sdks=sdk_inventory(s.sample_id,s.set_name,s.category,root)
    from .recovery_inventory import recover as recover_boundaries
    recovery=recover_boundaries(s.sample_id,s.set_name,s.category,root)
    stage('static_inventory',native_libraries=native_libraries,sdk_inventory=sdks,recovery_inventory=recovery)
    tech=classify(s.category,root,meta,sdks)
    if tech.get('tech_core')=='ByteRTC/Volcengine RTC' and sdks and not any(x['sdk_key']=='bytertc' and x['distribution_status']=='identified' for x in sdks):
        tech.update(tech_core='ByteRTC/BytePlus shared SDK family',named_tech_core='',tech_core_evidence='canonical shared namespace; distribution branding not recovered',tech_attribution_level='family_only')
    partial['manifest'].update(tech);stage('implementation')
    if tech.get('tech_core')=='RustDesk-derived remote-control' and not any(x['sdk_key']=='rustdesk' for x in sdks):
        evidence=tech.get('tech_core_evidence','');match=re.search(r'renamed_core:([^;]+)',evidence)
        paths=match.group(1).split(',') if match else ['']
        for path in paths:
            sdks.append(source_fields({'sample_id':s.sample_id,'set_name':s.set_name,'category':s.category,'sdk':'RustDesk-derived remote-control','sdk_key':'rustdesk','protocol_key':'rustdesk','evidence_kind':'multiple_project_specific_signature_groups','evidence':evidence,'file':path,'provenance':'native_so' if path.endswith('.so') else 'source','offset':'','context':evidence,'version':'','version_status':'not_recovered','distribution_status':'identified_derived_core','claim_boundary':'project-level multi-signature core; not a runtime use/liveness claim'}))
    protocols=detect_protocols(root)
    if tech.get('tech_core')=='RustDesk-derived remote-control':protocols['rustdesk']=1
    stage('protocol_presence')
    raw_urls=[];derived_constants=[]
    endpoints=scan_endpoints(s.sample_id,s.category,s.set_name,root,url_rows=raw_urls,derived_rows=derived_constants)
    stage('endpoint_recovery',endpoints=endpoints,raw_urls=raw_urls,derived_constants=derived_constants)
    from .network_targets import recover as recover_network_targets
    network_targets,network_review,network_status,network_symbolic=recover_network_targets(s.sample_id,s.set_name,s.category,root,endpoints,recovery)
    message_fields=message_schema_rows(s.sample_id,s.set_name,s.category,root)
    from .interproc import project_flow_index, message_chain_rows as schema_strict_message_chain_rows
    interproc_index=project_flow_index(root)
    # Preserve the schema-first strict chain for audit/regression,
    # while Chapter 5's primary output is now sink-driven and degrades by L1-L5.
    message_chains_schema_strict=schema_strict_message_chain_rows(s.sample_id,s.set_name,s.category,root)
    ch5_report=analyze_communication(s.sample_id,s.set_name,s.category,root,tech.get('named_tech_core') or tech.get('tech_core',''))
    message_chains=ch5_report['message_chains'];recovery_depth=ch5_report['recovery_depth']
    connection_parameters=ch5_report['connection_parameters'];communication_relations=ch5_report['communication_relations'];receive_handlers=ch5_report['receive_handlers'];analysis_diagnostics=ch5_report['analysis_diagnostics']
    communication_measurement=ch5_report['communication_measurement']
    native_value_boundaries=ch5_report['native_value_boundaries']
    interproc_summary=[interproc_index.summary_row(s.sample_id,s.set_name,s.category)]
    stage('network_target_binding',network_targets=network_targets,network_target_review=network_review,
          network_target_status=network_status,network_target_symbolic=network_symbolic,message_fields=message_fields,
          message_chains=message_chains,message_chains_schema_strict=message_chains_schema_strict,recovery_depth=recovery_depth,interproc_summary=interproc_summary,connection_parameters=connection_parameters,communication_relations=communication_relations,receive_handlers=receive_handlers,analysis_diagnostics=analysis_diagnostics,communication_measurement=communication_measurement,native_value_boundaries=native_value_boundaries)
    strict=strict_data_flows(s.sample_id,s.category,s.set_name,root)
    for flow in strict:
        if _third_party_file(flow.get('file') or flow.get('source_file','')):flow.update(evidence_origin='sdk_internal')
    stage('generic_flows',strict_flows=strict)
    boundary_markers=detect_boundary_markers(root)
    ti,tsl=_legacy_modules(project_root)
    legacy={'flows':[]}; server={'linkages':[]}
    try:
        raw_legacy=(ti.process_sample_flows_only(s.category,s.sample_id,root) if hasattr(ti,'process_sample_flows_only') else ti.process_sample(s.category,s.sample_id,root)) or {}
        # Only flows are consumed after this point. Do not send/checkpoint the
        # legacy evidence/sdk/replay payloads when they are not part of TRACE output.
        legacy={'flows':raw_legacy.get('flows',[]) or []}
        legacy_error=''
    except Exception as e:
        legacy_error=repr(e)
    try:
        raw_server=(tsl.process_sample_linkages_only(s.category,s.sample_id,root) if hasattr(tsl,'process_sample_linkages_only') else tsl.process_sample(s.category,s.sample_id,root)) or {}
        # The old server analyzer can emit very large endpoint-artifact arrays.
        # TRACE has its own provenance-aware endpoint scanner; retain only the
        # E2/E3-capable linkage rows needed for Chapter 5 and discard legacy
        # endpoint artifacts before inter-process transfer/checkpointing.
        server={'linkages':raw_server.get('linkages',[]) or []}
        server_error=''
    except Exception as e:
        server_error=repr(e)
    stage('legacy_flows',server=server)
    meeting=meeting_strict_paths(s.sample_id,s.set_name,root,legacy.get('flows',[]),server.get('linkages',[])) if s.category=='meeting' else []
    nfc=nfc_paths(s.sample_id,s.set_name,legacy.get('flows',[])) if s.category=='nfc' else []
    for row in meeting:
        if _third_party_file(row.get('file','')):
            row.update(evidence_origin='sdk_internal',sdk_internal_confirmed=int(row.get('confirmed') or 0),confirmed=0,stop_reason='sdk_internal_not_application_flow')
        else:row['evidence_origin']='application'
    stage('specialist_flows',meeting=meeting,nfc=nfc)
    tech=refine_with_recovered_behavior(s.category,tech,nfc)
    if s.category=='meeting':tech=_meeting_capability_refinement(tech,meeting)
    prediction_facts=_prediction_scan_facts(root,strict)
    preds=baseline_predictions(s.sample_id,s.category,root,strict,prediction_facts)
    preds.extend(workflow_validation_predictions(s.sample_id,s.category,root,protocols,strict,meeting,nfc,server.get('linkages',[]),tech.get('tech_core',''),prediction_facts))
    for pr in preds:pr['set_name']=s.set_name
    ids=identifier_rows(s.sample_id,s.set_name,s.category,root,meta)
    analysis_status='partial' if (legacy_error or server_error) else 'complete'
    manifest={'sample_id':s.sample_id,'set_name':s.set_name,'category':s.category,'input_path':str(s.input_path),'apk_path':str(s.apk_path or ''),'decompiled_root':str(root),'md5':s.md5,'sha256':s.sha256,'case_id':s.case_id,'source_ref':s.source_ref,'include':s.include,'exclusion_reason':s.exclusion_reason,'label_origin':s.label_origin,'duplicate_paths':s.duplicate_paths,'analysis_status':analysis_status,'core_analysis_ok':1,'legacy_analysis_ok':int(not legacy_error),'server_analysis_ok':int(not server_error),'legacy_error':legacy_error,'server_error':server_error,'logical_sample_id':s.logical_sample_id,'sample_stage':s.sample_stage,'stage_order':s.stage_order,'stop_reason':'','last_completed_phase':'complete',**meta,**tech}
    protocol_row=_protocol_evidence_row(s.sample_id,s.set_name,s.category,protocols,strict,meeting,nfc,server.get('linkages',[]),endpoints,tech.get('tech_core',''),communication_relations)
    protocol_row['analysis_status']=analysis_status
    topology=_topology(protocol_row);topology['analysis_status']=analysis_status
    return {'manifest':manifest,'protocol':protocol_row,'topology':topology,'endpoints':endpoints,'raw_urls':raw_urls,'derived_constants':derived_constants,'recovery_inventory':recovery,
            'network_targets':network_targets,'network_target_review':network_review,'network_target_status':network_status,'network_target_symbolic':network_symbolic,
            'native_libraries':native_libraries,'sdk_inventory':sdks,'message_fields':message_fields,'message_chains':message_chains,'connection_parameters':connection_parameters,'communication_relations':communication_relations,'receive_handlers':receive_handlers,'analysis_diagnostics':analysis_diagnostics,'communication_measurement':communication_measurement,'native_value_boundaries':native_value_boundaries,'message_chains_schema_strict':message_chains_schema_strict,'recovery_depth':recovery_depth,'interproc_summary':interproc_summary,'artifact_errors':[],'strict_flows':strict,'meeting':meeting,'nfc':nfc,'predictions':preds,'identifiers':ids,'boundary_markers':boundary_markers,'server':server}


def _failed_result(s:Sample,error_text:str):
    """Represent a failed sample without silently removing it from denominators."""
    manifest={'sample_id':s.sample_id,'set_name':s.set_name,'category':s.category,'input_path':str(s.input_path),'apk_path':str(s.apk_path or ''),'decompiled_root':str(s.decompiled_root or ''),'md5':s.md5,'sha256':s.sha256,'case_id':s.case_id,'source_ref':s.source_ref,'include':s.include,'exclusion_reason':s.exclusion_reason,'label_origin':s.label_origin,'duplicate_paths':s.duplicate_paths,'analysis_status':'failed','core_analysis_ok':0,'legacy_analysis_ok':0,'server_analysis_ok':0,'legacy_error':'not_run_due_to_core_failure','server_error':'not_run_due_to_core_failure','manifest_package':'','application_label':'','main_activity':'','manifest_components':'','manifest_path':'','cert_sha256':'','cert_subject':'','cert_source':'','icon_reference':'','icon_path':'','icon_sha256':'','icon_phash':'','icon_selection':'','tech_core':'Analysis failed/unresolved','tech_core_evidence':'sample analysis raised an exception; retained in denominator','named_tech_core':'','tech_attribution_level':'unresolved','communication_substrate':'','architecture_profile':'','technology_family':'unresolved','accessibility_evidence_level':'unavailable','accessibility_service_declared':0,'ui_actuator_confirmed':0,'gesture_or_global_action_confirmed':0,'node_action_confirmed':0,'accessibility_evidence_files':'','screen_capture_evidence_level':'unavailable','screen_capture_code_present':0,'screen_capture_service_declared':0,'screen_capture_evidence_files':'','remote_message_to_local_control_confirmed':0,'screen_source_to_rtc_publish_confirmed':0,'rtc_join_context_complete':0,'control_evidence_level':'unavailable','screen_share_evidence_level':'unavailable','subtype_seed':'','packaging_profile':'','normalized_native_profile':'','workflow_signature':'','stable_code_tokens':'','technical_version_evidence':'','raw_native_libraries':'','analysis_error':error_text}
    prot={'sample_id':s.sample_id,'set_name':s.set_name,'category':s.category,'analysis_status':'failed'}
    for q in PROTOCOL_PATTERNS:
        prot[q]=0;prot[q+'_confirmed']=0;prot[q+'_evidence']='analysis_failed'
    prot.update({'nfc_relay_confirmed':0,'rtc_session_confirmed':0,'protocol_combination':'','protocol_combination_present':'','protocol_combination_confirmed':'','protocol_combination_workflow_confirmed':'','protocol_combination_endpoint_candidates':''})
    top={'sample_id':s.sample_id,'set_name':s.set_name,'category':s.category,'topology':'unresolved','topology_evidence_level':'analysis_failed','confirmed_components':'','candidate_topology':'unresolved','observed_components':'','claim_boundary':'sample retained in denominator; no absence claim is made because analysis failed','analysis_status':'failed'}
    manifest.update(logical_sample_id=s.logical_sample_id,sample_stage=s.sample_stage,stage_order=s.stage_order)
    return {'manifest':manifest,'protocol':prot,'topology':top,'endpoints':[],'raw_urls':[],'derived_constants':[],'recovery_inventory':[],
            'network_targets':[],'network_target_review':[],'network_target_status':[],'network_target_symbolic':[],
            'native_libraries':[],'sdk_inventory':[],'message_fields':[],'message_chains':[],'connection_parameters':[],'communication_relations':[],'receive_handlers':[],'analysis_diagnostics':{},'message_chains_schema_strict':[],'recovery_depth':sink_recovery_depth_row(s.sample_id,s.set_name,s.category,'Analysis failed/unresolved',[],root=None),'interproc_summary':[],'artifact_errors':[],'strict_flows':[],'meeting':[],'nfc':[],'predictions':[],'identifiers':[],'boundary_markers':{},'server':{'linkages':[]}}

_ENDPOINT_SCHEME_PROTOCOL = {
    'http': 'http', 'https': 'http', 'ws': 'websocket', 'wss': 'websocket',
    'mqtt': 'mqtt', 'mqtts': 'mqtt', 'tcp': 'socket', 'udp': 'socket',
}
_REMOTE_DESTINATION_ROLES = {'server', 'broker', 'peer', 'host', 'endpoint'}
_RESOLVED_DESTINATION_STATES = {'chain_bound_endpoint', 'fixed_parameter'}
_NON_TRANSPORT_PROTOCOL_MARKERS = {'device_discovery', 'relay'}


def _workflow_payload_protocols(communication_relations):
    """Protocols with an application-side payload-send sink in a remote workflow.

    An unresolved source-scope candidate is retained as a client communication
    candidate, but it only supports a core workflow claim when a payload-send
    relation is bound to a remote destination. This lets recovered application
    APIs count without treating every unidentified SDK connection as business
    traffic. Canonical/recognized third-party code is never promoted here.
    """
    transports = {
        'http': 'http', 'https': 'http', 'http/tls': 'http',
        'mqtt': 'mqtt', 'mqtt/tls': 'mqtt', 'mqtts': 'mqtt',
        'websocket': 'websocket', 'websocket/tls': 'websocket', 'ws': 'websocket', 'wss': 'websocket',
        'socket': 'socket', 'socket/tls': 'socket', 'tcp': 'socket', 'udp': 'socket',
    }
    confirmed = set()
    for row in communication_relations or ():
        if str(row.get('communication_operation') or '') != 'payload_send':
            continue
        scope = str(row.get('code_scope') or '')
        if scope in {'canonical_third_party', 'recognized_third_party', 'unresolved'}:
            continue
        if scope not in {'application_owned', 'application_scope_candidate'}:
            continue
        if str(row.get('evidence_level') or '') not in {'bound_flow', 'complete_chain'}:
            continue
        role = str(row.get('destination_role') or '').lower()
        destination = str(row.get('destination') or '').strip()
        if role not in _REMOTE_DESTINATION_ROLES or not destination or destination.lower() == 'unresolved':
            continue
        # A method parameter name such as ``str`` can be labelled as a server
        # destination by surrounding call context without resolving to an actual
        # endpoint. Keep it as evidence, but do not count it as a confirmed
        # application protocol until the value is endpoint-bound or fixed.
        if str(row.get('destination_resolution') or '') not in _RESOLVED_DESTINATION_STATES:
            continue
        protocol = transports.get(str(row.get('transport') or '').strip().lower())
        if protocol:
            confirmed.add(protocol)
    return confirmed


def _protocol_evidence_row(sample_id,set_name,category,protocols,strict,meeting,nfc,server_linkages,endpoints,tech_core,communication_relations=()):
    confirmed=set();basis=defaultdict(list)
    strict_protos={str(x.get('protocol','')) for x in strict if not _third_party_file(x.get('file') or x.get('source_file',''))}
    if 'mqtt_publish' in strict_protos:confirmed.add('mqtt');basis['mqtt'].append('strict_source_to_mqtt_publish')
    if 'websocket_send' in strict_protos:confirmed.add('websocket');basis['websocket'].append('strict_source_to_websocket_send')
    if 'http_request' in strict_protos:confirmed.add('http');basis['http'].append('strict_source_to_http_request')
    if 'socket_send' in strict_protos:confirmed.add('socket');basis['socket'].append('strict_source_to_socket_send')
    for protocol in sorted(_workflow_payload_protocols(communication_relations)):
        confirmed.add(protocol)
        basis[protocol].append('application_payload_send_bound_to_remote_destination')
    rtc_rows=[x for x in meeting if int(x.get('confirmed') or 0) and str(x.get('path_type','')).startswith('rtc_join:') and not _third_party_file(x.get('file',''))]
    rtc_confirmed=bool(rtc_rows)
    rtc_text='\n'.join(str(x.get('sink',''))+' '+str(x.get('path',''))+' '+str(x.get('file','')) for x in rtc_rows).lower()
    # Vendor confirmation is deliberately narrower than generic RTC-session confirmation:
    # an unused bundled WebRTC/RTC library does not become "used" merely because another
    # RTC engine has a confirmed join path.
    core_to_proto={'TRTC/TXLiteAV':'trtc','NetEase NERtc':'nertc','NetEase NRTC legacy':'nrtc','Agora':'agora','Zego RTC':'zego','ByteRTC/Volcengine RTC':'bytertc','BytePlus RTC':'byteplus','Jitsi':'jitsi','Zoom-derived conference':'zoom','Cisco Webex':'webex'}
    cp=core_to_proto.get(tech_core)
    if rtc_confirmed and cp and protocols.get(cp):confirmed.add(cp);basis[cp].append('strict_rtc_join_contract+identified_core')
    if rtc_confirmed and tech_core=='TRTC + Agora hybrid':
        if 'enterroom' in rtc_text and protocols.get('trtc'):confirmed.add('trtc');basis['trtc'].append('strict_TRTC_enterRoom')
        if ('agora' in rtc_text or 'rtcengine' in rtc_text) and protocols.get('agora'):confirmed.add('agora');basis['agora'].append('strict_Agora_join')
    if protocols.get('webrtc') and tech_core=='WebRTC substrate only':
        if any(int(x.get('confirmed') or 0) and x.get('path_type')=='screen_source_to_rtc_publish' for x in meeting) or 'rtc_publish' in strict_protos:
            confirmed.add('webrtc');basis['webrtc'].append('value_linked_WebRTC_publish/data_send')
    strong_roles=[]
    for l in server_linkages or []:
        if _third_party_file(l.get('file','')):continue
        if l.get('evidence_level') in {'E2_object_bound_to_sink','E3_direct_value_to_sink'}:
            role=str(l.get('service_role','')).lower();strong_roles.append(role)
    if any('rendezvous' in x or 'discovery' in x for x in strong_roles):confirmed.add('device_discovery');basis['device_discovery'].append('server_coupling_E2_E3')
    if any('relay' in x for x in strong_roles):confirmed.add('relay');basis['relay'].append('server_coupling_E2_E3')
    # A recognized full remote-control core can support architecture presence, but this
    # is explicitly marked core-signature evidence rather than live-server evidence.
    endpoint_candidates={
        _ENDPOINT_SCHEME_PROTOCOL[str(e.get('scheme') or '').lower()]
        for e in endpoints or ()
        if int(e.get('connection_linked') or 0)
        and str(e.get('scheme') or '').lower() in _ENDPOINT_SCHEME_PROTOCOL
    }
    row={'sample_id':sample_id,'set_name':set_name,'category':category}
    for q,v in protocols.items():
        row[q]=int(bool(v));row[q+'_confirmed']=int(q in confirmed);row[q+'_evidence']=';'.join(dict.fromkeys(basis.get(q,[])))
    row['nfc_relay_confirmed']=int(any(int(x.get('confirmed') or 0) for x in nfc))
    row['rtc_session_confirmed']=int(rtc_confirmed)
    row['protocol_combination']=';'.join(sorted(q for q,v in protocols.items() if v))
    row['protocol_combination_present']=row['protocol_combination']
    workflow_confirmed=confirmed-_NON_TRANSPORT_PROTOCOL_MARKERS
    row['protocol_combination_confirmed']=';'.join(sorted(workflow_confirmed))
    row['protocol_combination_workflow_confirmed']=row['protocol_combination_confirmed']
    row['protocol_combination_endpoint_candidates']=';'.join(sorted(endpoint_candidates))
    return row

def _topology(p):
    def modes(suffix=''):
        out=[];get=lambda q:bool(p.get(q+suffix))
        if get('device_discovery') or get('relay'):out.append('device-discovery/relay')
        if any(get(x) for x in ['trtc','agora','nertc','nrtc','zego','webrtc','bytertc','byteplus','jitsi','zoom','webex']):out.append('RTC-session')
        if get('mqtt'):out.append('NFC-MQTT-relay' if p.get('category')=='nfc' and p.get('nfc_relay_confirmed') else 'MQTT-channel')
        if get('websocket'):out.append('NFC-WebSocket-relay' if p.get('category')=='nfc' and p.get('nfc_relay_confirmed') else 'WebSocket-channel')
        if get('http'):out.append('HTTP/API')
        if get('socket'):out.append('direct-socket')
        return out
    present=modes('');confirmed=modes('_confirmed')
    def label(xs):return 'mixed' if len(xs)>1 else (xs[0] if xs else 'unresolved')
    return {'sample_id':p['sample_id'],'set_name':p['set_name'],'category':p['category'],'topology':label(confirmed),'topology_evidence_level':'confirmed_client_side_relation' if confirmed else 'unresolved_no_confirmed_relation','confirmed_components':';'.join(confirmed),'candidate_topology':label(present),'observed_components':';'.join(present),'claim_boundary':'candidate topology uses protocol/core presence; topology uses confirmed client-side relations and does not imply server liveness'}

def _protocol_summary(rows):
    out=[]
    protos=list(PROTOCOL_PATTERNS)
    for (setn,cat),vals in sorted(_group2(rows,'set_name','category').items()):
        sample_total=len({x['sample_id'] for x in vals}); complete_total=len({x['sample_id'] for x in vals if x.get('analysis_status')=='complete'}); partial_failed=sample_total-complete_total
        for q in protos:
            pres={x['sample_id'] for x in vals if int(x.get(q) or 0)}
            conf={x['sample_id'] for x in vals if int(x.get(q+'_confirmed') or 0)}
            out.append({'set_name':setn,'category':cat,'protocol':q,'sample_total':sample_total,'fully_analyzed_sample_count':complete_total,'partial_or_failed_sample_count':partial_failed,'present_sample_count':len(pres),'confirmed_sample_count':len(conf),'present_fraction':ratio(len(pres),sample_total),'confirmed_fraction':ratio(len(conf),sample_total),'claim_boundary':'present=code/config/native signature; confirmed=client-side sink/join/coupling evidence, not historical server liveness; failed/partial samples remain in the denominator'})
    return out

def _group2(rows,k1,k2):
    d=defaultdict(list)
    for r in rows:d[(r.get(k1,''),r.get(k2,''))].append(r)
    return d

def _summary_count(rows,keys):
    d=defaultdict(set)
    for r in rows:
        d[tuple(r.get(k,'') for k in keys)].add(r['sample_id'])
    return [{**{k:v for k,v in zip(keys,key)},'sample_count':len(sids)} for key,sids in sorted(d.items())]


def _protocol_combination_summary(rows):
    keys=('set_name','category','protocol_combination_present',
          'protocol_combination_endpoint_candidates','protocol_combination_confirmed',
          'protocol_combination_workflow_confirmed')
    grouped=defaultdict(set)
    for row in rows:
        grouped[tuple(row.get(key,'') for key in keys)].add(row['sample_id'])
    boundary=('present=project/static protocol or architecture markers; endpoint_candidates=connection-linked endpoint schemes retained as candidates; '
              'workflow_confirmed=application payload-send bound to a remote destination or a confirmed RTC session; '
              'no historical server liveness is inferred')
    return [{**dict(zip(keys,key)),'sample_count':len(sample_ids),'claim_boundary':boundary}
            for key,sample_ids in sorted(grouped.items())]

def _data_flow_summary(manifest,flows):
    out=[];cohorts=defaultdict(list)
    for m in manifest:
        if int(m.get('include') or 0)==1:cohorts[(m.get('set_name',''),m.get('category',''))].append(m)
    for (setn,cat),ms in sorted(cohorts.items()):
        total={m['sample_id'] for m in ms};complete={m['sample_id'] for m in ms if m.get('analysis_status')=='complete'}
        subset=[r for r in flows if r.get('set_name')==setn and r.get('category')==cat and r.get('direction')=='source_to_network']
        observed={(r.get('data_category',''),r.get('protocol','')) for r in subset}
        matrix={(dc,proto) for dc in DATA_SOURCES for proto in NETWORK_SINK_PATTERNS}
        for dc,proto in sorted(matrix|observed):
            sids={r['sample_id'] for r in subset if r.get('data_category')==dc and r.get('protocol')==proto}
            out.append({'set_name':setn,'category':cat,'data_category':dc,'protocol':proto,'direction':'source_to_network','sample_total':len(total),'fully_analyzed_sample_count':len(complete),'partial_or_failed_sample_count':len(total-complete),'sample_count':len(sids),'sample_fraction':ratio(len(sids),len(total)),'claim_boundary':'counts require a recovered source-to-network relation; zero means not statically recovered, not evidence the data was never transmitted at runtime'})
    return out


def _path_recovery_summary(manifest,rows,category,relation_field,expected_relations):
    """Sample-denominator-aware recovery summary for measurement tables.

    A missing confirmed path is reported as "not recovered", not as evidence the
    behavior is absent. Partial/failed samples remain in the denominator and are
    exposed explicitly.
    """
    out=[]
    cohorts=defaultdict(list)
    for m in manifest:
        if int(m.get('include') or 0)==1 and m.get('category')==category:
            cohorts[m.get('set_name','')].append(m)
    for setn,ms in sorted(cohorts.items()):
        total_ids={m['sample_id'] for m in ms};complete_ids={m['sample_id'] for m in ms if m.get('analysis_status')=='complete'}
        subset=[r for r in rows if r.get('set_name')==setn and r.get('category')==category]
        relations=list(expected_relations)
        for rel in sorted({r.get(relation_field,'') for r in subset if r.get(relation_field)}):
            if rel not in relations:relations.append(rel)
        for rel in relations:
            rr=[r for r in subset if r.get(relation_field)==rel]
            confirmed={r['sample_id'] for r in rr if int(r.get('confirmed') or 0)==1}
            stopped={r['sample_id'] for r in rr if int(r.get('confirmed') or 0)!=1 and r.get('stop_reason')} - confirmed
            attempted={r['sample_id'] for r in rr}
            out.append({'set_name':setn,'category':category,relation_field:rel,'sample_total':len(total_ids),'fully_analyzed_sample_count':len(complete_ids),'partial_or_failed_sample_count':len(total_ids-complete_ids),'confirmed_sample_count':len(confirmed),'sample_count':len(confirmed),'stopped_sample_count':len(stopped),'no_confirmed_relation_sample_count':len(total_ids-confirmed),'no_path_candidate_row_sample_count':len(total_ids-attempted),'confirmed_fraction':ratio(len(confirmed),len(total_ids)),'claim_boundary':'denominator is all included samples in this set/category; no confirmed relation means not statically recovered, not behavior proven absent'})
    return out


def _meeting_capability_refinement(tech,meeting_rows):
    """Keep capability presence separate from a recovered end-to-end workflow."""
    out=dict(tech)
    remote=any(str(r.get('path_type'))=='remote_message_to_local_control' and int(r.get('confirmed') or 0)==1 for r in meeting_rows)
    screen=any(str(r.get('path_type'))=='screen_source_to_rtc_publish' and int(r.get('confirmed') or 0)==1 for r in meeting_rows)
    rtc_parts={str(r.get('path_type','')).split(':',1)[1] for r in meeting_rows if str(r.get('path_type','')).startswith('rtc_join:') and int(r.get('confirmed') or 0)==1}
    rtc_session=all(x in rtc_parts for x in ['room_or_channel','auth_token','device_or_peer'])
    out['remote_message_to_local_control_confirmed']=int(remote)
    out['screen_source_to_rtc_publish_confirmed']=int(screen)
    out['rtc_join_context_complete']=int(rtc_session)
    if remote:
        out['control_evidence_level']='remote_path_confirmed'
    elif int(out.get('ui_actuator_confirmed') or 0) and out.get('tech_core')=='RustDesk-derived remote-control':
        out['control_evidence_level']='remote_control_core_plus_local_actuator'
    elif int(out.get('ui_actuator_confirmed') or 0):
        out['control_evidence_level']='local_ui_automation_only'
    elif str(out.get('accessibility_evidence_level') or '')=='service_declared':
        out['control_evidence_level']='accessibility_declared_only'
    elif out.get('tech_core')=='RustDesk-derived remote-control':
        out['control_evidence_level']='remote_control_core_only'
    else:
        out['control_evidence_level']='none_visible'
    if screen:
        out['screen_share_evidence_level']='source_to_publish_confirmed'
    elif int(out.get('screen_capture_code_present') or 0):
        out['screen_share_evidence_level']='capture_code_present'
    elif int(out.get('screen_capture_service_declared') or 0):
        out['screen_share_evidence_level']='service_declared'
    else:
        out['screen_share_evidence_level']='none_visible'
    return out


def _api_path_role(path):
    p=str(path or '').lower().split('?',1)[0]
    if 'appinfo.aspx' in p or any(x in p for x in ['/config/','/conf/']) or p.endswith('/config') or p.endswith('/conf'):
        return 'configuration'
    if any(x in p for x in ['/heartbeat','/status','/health','/keepalive']):
        return 'status_or_heartbeat'
    if any(x in p for x in ['/login','/logout','/token','/auth','/currentuser','/users','/user/']):
        return 'authentication_or_identity'
    if any(x in p for x in ['/chat/','/message','/messages','/ws']):
        return 'chat_or_realtime_messaging'
    if any(x in p for x in ['/room/','/client/join','/participant/','/meeting/','/session/']):
        return 'session_or_room'
    if any(x in p for x in ['/upload','/file','/image']):
        return 'upload_or_file'
    if p.endswith('/ab') or any(x in p for x in ['/peer','/peers','/device','/address','/ab/']):
        return 'peer_or_address_book'
    if any(x in p for x in ['/audit','/record']):
        return 'audit_or_recording'
    return 'generic_service_api'


def _sample_network_profiles(static_ioc,api_paths,identity):
    """Per-sample static control-plane view without guessing runtime liveness."""
    by_ioc=defaultdict(list);by_path=defaultdict(list);idmap={}
    for r in static_ioc:by_ioc[(r.get('set_name',''),r.get('category',''),r.get('sample_id',''))].append(r)
    for r in api_paths:by_path[(r.get('set_name',''),r.get('category',''),r.get('sample_id',''))].append(r)
    for r in identity:idmap[(r.get('set_name',''),r.get('category',''),r.get('sample_id',''))]=r
    out=[]
    for k in sorted(set(idmap)|set(by_ioc)|set(by_path)):
        eps=by_ioc.get(k,[]);paths=by_path.get(k,[]);ident=idmap.get(k,{})
        roles=Counter(str(x.get('role') or '') for x in eps)
        has_cfg=roles.get('configuration_source',0)>0
        has_local=roles.get('local_gateway',0)>0
        has_rdv=(roles.get('remote_control_rendezvous',0)+roles.get('remote_control_relay',0))>0
        has_backend=roles.get('application_backend',0)>0
        transport_candidates=[]
        if ident.get('named_tech_core')=='RustDesk-derived remote-control':
            transport_candidates=sorted({str(x.get('representative_value') or '') for x in eps if str(x.get('endpoint_kind') or '')=='ip' and x.get('port')})
        has_transport_candidates=bool(transport_candidates)
        if has_local and has_cfg:model='local_gateway_plus_remote_configuration'
        elif has_cfg and has_rdv:model='remote_control_plus_remote_configuration'
        elif has_cfg:model='remote_configuration_or_server_list'
        elif has_rdv and has_backend:model='custom_remote_control_infrastructure_plus_app_backend'
        elif has_rdv:model='custom_remote_control_infrastructure'
        elif has_transport_candidates and has_backend:model='remote_control_transport_candidates_plus_app_backend'
        elif has_transport_candidates:model='remote_control_transport_candidates'
        elif has_backend:model='embedded_application_backend'
        elif eps:model='embedded_network_endpoints'
        elif 'protector' in str(ident.get('packaging_profile','')).lower() or 'loader' in str(ident.get('packaging_profile','')).lower():model='protected_or_hidden_network_configuration'
        else:model='no_high_confidence_static_endpoint'
        out.append({
            'sample_id':k[2],'set_name':k[0],'category':k[1],
            'technology_family':ident.get('technology_family',''),'named_tech_core':ident.get('named_tech_core',''),
            'control_plane_model':model,'high_confidence_endpoint_count':len(eps),
            'use_bound_endpoint_count':len(eps),
            'request_target_configuration_count':sum(x.get('target_kind')=='request_target_configuration' for x in eps),
            'referenced_configuration_count':sum(x.get('target_kind')=='referenced_configuration' for x in eps),
            'recognized_sdk_endpoint_count':sum(x.get('origin')=='recognized_sdk_code' for x in eps),
            'configuration_source_count':roles.get('configuration_source',0),'application_backend_count':roles.get('application_backend',0),
            'remote_control_infrastructure_count':roles.get('remote_control_rendezvous',0)+roles.get('remote_control_relay',0),
            'local_gateway_count':roles.get('local_gateway',0),'api_path_count':len(paths),
            'api_path_roles':';'.join(sorted({str(x.get('path_role') or '') for x in paths if x.get('path_role')})),
            'remote_control_transport_endpoint_candidates':';'.join(transport_candidates),
            'static_endpoints':';'.join(sorted({str(x.get('representative_value') or '') for x in eps if x.get('representative_value')})),
            'claim_boundary':'static embedded/configuration evidence; does not assert current server liveness or that every listed endpoint is contacted in one execution'
        })
    return out



def _detection_profiles(network_profiles, static_ioc, api_paths, identity):
    """Structured per-sample detection features with evidence layers kept separate.

    This table is deliberately descriptive.  It does not collapse a named SDK/core,
    a communication substrate, local device capabilities and infrastructure behavior
    into a single family label.  That separation makes the exported features usable
    for family matching without turning common RTC/accessibility primitives into a
    project attribution.
    """
    key=lambda r:(str(r.get('set_name','')),str(r.get('category','')),str(r.get('sample_id','')))
    nmap={key(r):r for r in network_profiles}
    imap={key(r):r for r in identity}
    by_ioc=defaultdict(list);by_path=defaultdict(list)
    for r in static_ioc:by_ioc[key(r)].append(r)
    for r in api_paths:by_path[key(r)].append(r)
    out=[]
    for k in sorted(set(nmap)|set(imap)|set(by_ioc)|set(by_path)):
        n=nmap.get(k,{});i=imap.get(k,{});eps=by_ioc.get(k,[]);paths=by_path.get(k,[])
        remote=int(i.get('remote_message_to_local_control_confirmed') or 0)
        actuator=int(i.get('ui_actuator_confirmed') or 0)
        declared=int(i.get('accessibility_service_declared') or 0)
        if remote:access='remote_network_to_local_actuator_confirmed'
        elif actuator:access='local_ui_actuator_confirmed'
        elif declared:access='accessibility_service_declared'
        else:access='none_visible'
        screen=str(i.get('screen_share_evidence_level') or i.get('screen_capture_evidence_level') or 'none_visible')
        strict=[]
        if remote:strict.append('remote_message_to_local_control')
        if int(i.get('screen_source_to_rtc_publish_confirmed') or 0):strict.append('screen_source_to_rtc_publish')
        if int(i.get('rtc_join_context_complete') or 0):strict.append('rtc_join_context_complete')
        out.append({
            'sample_id':k[2],'set_name':k[0],'category':k[1],
            'technology_family':i.get('technology_family',''),
            'named_tech_core':i.get('named_tech_core',''),
            'tech_attribution_level':i.get('tech_attribution_level',''),
            'communication_substrate':i.get('communication_substrate',''),
            'architecture_profile':i.get('architecture_profile',''),
            'packaging_profile':i.get('packaging_profile',''),
            'control_plane_model':n.get('control_plane_model',''),
            'high_confidence_endpoint_count':len(eps),
            'use_bound_endpoint_count':len(eps),
            'request_target_configuration_count':sum(x.get('target_kind')=='request_target_configuration' for x in eps),
            'referenced_configuration_count':sum(x.get('target_kind')=='referenced_configuration' for x in eps),
            'recognized_sdk_endpoint_count':sum(x.get('origin')=='recognized_sdk_code' for x in eps),
            'network_blockable_endpoint_count':sum(int(x.get('network_blockable') or 0) for x in eps),
            'remote_control_transport_candidate_count':len([x for x in str(n.get('remote_control_transport_endpoint_candidates') or '').split(';') if x]),
            'remote_control_transport_endpoint_candidates':n.get('remote_control_transport_endpoint_candidates',''),
            'endpoint_roles':';'.join(sorted({str(x.get('role') or '') for x in eps if x.get('role')})),
            'endpoint_provenance':';'.join(sorted({str(x.get('provenance') or '') for x in eps if x.get('provenance')})),
            'static_endpoints':';'.join(sorted({str(x.get('representative_value') or '') for x in eps if x.get('representative_value')})),
            'api_path_count':len(paths),
            'api_path_roles':';'.join(sorted({str(x.get('path_role') or '') for x in paths if x.get('path_role')})),
            'api_paths':';'.join(sorted({str(x.get('api_path') or '') for x in paths if x.get('api_path')})),
            'accessibility_state':access,
            'screen_share_state':screen,
            'remote_message_to_local_control_confirmed':remote,
            'screen_source_to_rtc_publish_confirmed':int(i.get('screen_source_to_rtc_publish_confirmed') or 0),
            'rtc_join_context_complete':int(i.get('rtc_join_context_complete') or 0),
            'strict_workflow_relations':';'.join(strict),
            'claim_boundary':'named core, substrate, local capabilities, strict recovered workflows and infrastructure are separate evidence layers; absent evidence means not statically recovered, not runtime absence'
        })
    return out

def _url_inventory_rows(endpoint_rows):
    """Low-noise, occurrence-level URL inventory derived from endpoint evidence.

    The exhaustive URI audit is exported separately.  This table retains URLs
    whose authority could be parsed/repaired by the endpoint scanner and whose
    quality layer is at least medium.  It therefore remains useful for
    implementation comparison without importing documentation/AOT garbage.
    """
    out=[];seen=set()
    for r in endpoint_rows:
        if not r.get('scheme') or r.get('endpoint_kind') not in {'ip','domain'}:continue
        if str(r.get('endpoint_confidence') or '') not in {'high','medium'}:continue
        if str(r.get('endpoint_role') or '')=='unlinked_artifact':continue
        if (str(r.get('provenance') or '')=='resources' and str(r.get('endpoint_confidence') or '')=='medium'
                and not int(r.get('connection_linked') or 0)
                and str(r.get('endpoint_role') or '') in {'network_endpoint','artifact'}):
            # Plain links in string resources are commonly help/commerce/content
            # destinations.  Keep them in ch6_url_audit, but require either high
            # confidence or explicit network/configuration semantics for the
            # low-noise URL inventory.
            continue
        canonical=_canonical_endpoint_value(r)
        if not canonical or '://' not in canonical:continue
        k=(r.get('sample_id',''),r.get('set_name',''),r.get('category',''),canonical,r.get('file',''),str(r.get('offset','')))
        if k in seen:continue
        seen.add(k)
        try:
            u=urlsplit(canonical);path=u.path or '';query=u.query or ''
        except Exception:path='';query=''
        out.append({'sample_id':r.get('sample_id',''),'set_name':r.get('set_name',''),'category':r.get('category',''),
                    'url':canonical,'scheme':r.get('scheme',''),'host':r.get('host',''),'port':r.get('port',''),
                    'path':path,'query':query,'role':r.get('endpoint_role',''),'confidence':r.get('endpoint_confidence',''),
                    'provenance':r.get('provenance',''),'file':r.get('file',''),'line':r.get('line',''),'offset':r.get('offset',''),
                    'connection_linked':r.get('connection_linked',0),'linkage_level':r.get('linkage_level',''),
                    'quality_reason':r.get('quality_reason',''),'evidence_scope':'static_artifact','use_bound':0})
    return out


def _low_noise_endpoint_rows(endpoint_rows):
    """Occurrence-level static endpoint view with recall preserved and obvious noise removed.

    This is intentionally broader than ``recovered_network_targets.csv``: compiled
    Flutter/native code often contains operational endpoints that cannot be proven
    by source-level def-use.  It is intentionally narrower than the raw audit: low
    confidence/reference/build artifacts remain available only under ``audit/`` and
    ``ch6_url_audit.csv``.

    ``endpoint_raw`` is retained for forensic reproducibility. ``canonical_value``
    is the normalized value analysts should aggregate; this is important for AOT
    string pools where the raw printable string can concatenate the endpoint with a
    following diagnostic token.
    """
    out=[]
    excluded_roles={
        'unlinked_artifact','reference_or_example','third_party_sdk_service',
        'code_or_build_artifact','non_routable_artifact','binary_table_artifact',
        'version_or_numeric_artifact','static_remote_resource','connectivity_probe',
        'shared_public_infrastructure','defensive_parse_fallback'
    }
    accepted_paths={(str(x.get('sample_id','')),str(x.get('set_name','')),str(x.get('category','')),str(x.get('api_path','')))
                    for x in _api_path_rows(endpoint_rows)}
    for original in endpoint_rows:
        r=dict(original)
        kind=str(r.get('endpoint_kind') or '')
        if kind not in {'ip','domain','api_path'}:
            continue
        if kind=='api_path':
            path=_normalize_service_path(str(r.get('endpoint_raw') or ''))
            if path and len(path)>1 and '?' not in path:path=path.rstrip('/')
            if (str(r.get('sample_id','')),str(r.get('set_name','')),str(r.get('category','')),path) not in accepted_paths:
                continue
            r['canonical_value']=path
        else:
            r['canonical_value']=_canonical_endpoint_value(r)
        if str(r.get('endpoint_confidence') or '') not in {'high','medium'}:
            continue
        if str(r.get('endpoint_role') or '') in excluded_roles:
            continue
        if (str(r.get('provenance') or '')=='resources' and str(r.get('endpoint_confidence') or '')=='medium'
                and not int(r.get('connection_linked') or 0)
                and str(r.get('endpoint_role') or '') in {'network_endpoint','artifact'}):
            continue
        actionable=int(r.get('actionable_static_ioc') or 0)
        linked=int(r.get('connection_linked') or 0)
        if int(r.get('domain_noise_candidate') or 0) and not actionable and kind!='api_path':
            continue
        # A bare native token like ``permissions.In`` or ``required.In`` can be
        # lexically domain-shaped while actually belonging to localized prose.
        # Keep bare hosts only when the scanner has an operational/configuration
        # reason to promote them. Full URLs and explicit host:port literals remain
        # eligible without source-level flow.
        if kind in {'ip','domain'} and not r.get('scheme') and not r.get('port') and not actionable and not linked:
            continue
        r['evidence_scope']='static_artifact'
        r['use_bound']=0
        out.append(r)
    return out


def _merge_balanced_address_views(endpoint_rows, network_targets):
    """Build the analyst-facing address tables from two complementary evidence layers.

    * static artifact layer: high/medium-confidence concrete values from source,
      resources, DEX, Flutter AOT and native binaries;
    * use-bound layer: concrete targets whose value is statically tied to a request,
      socket, client configuration or recognized network API.

    The union prevents the native-recall loss without turning raw
    audit strings into operational IOCs.  Strict endpoint and communication tables remain
    based on ``recovered_network_targets.csv`` and are not broadened here.
    """
    from .network_targets import compatibility_rows

    endpoint_view=_low_noise_endpoint_rows(endpoint_rows)
    urls=_url_inventory_rows(endpoint_rows)
    iocs=_static_ioc_rows(endpoint_rows)
    paths=_api_path_rows(endpoint_rows)
    strict_urls,strict_iocs,strict_paths,strict_eps=compatibility_rows(network_targets)

    # --- occurrence endpoint view ---
    # Match a strict target to an already recovered static occurrence by concrete
    # authority.  Do not duplicate every occurrence; annotate matching occurrences.
    strict_by_authority=defaultdict(list)
    for t in strict_eps:
        key=(str(t.get('sample_id','')),str(t.get('set_name','')),str(t.get('category','')),
             str(t.get('host','')).lower(),str(t.get('port','')),str(t.get('scheme','')).lower())
        strict_by_authority[key].append(t)
    matched=set()
    for r in endpoint_view:
        if r.get('endpoint_kind') not in {'ip','domain'}:continue
        key=(str(r.get('sample_id','')),str(r.get('set_name','')),str(r.get('category','')),
             str(r.get('host','')).lower(),str(r.get('port','')),str(r.get('scheme','')).lower())
        candidates=strict_by_authority.get(key,[])
        if not candidates and not r.get('scheme'):
            # A strict target may add scheme while a host:port static occurrence did not.
            candidates=[]
            prefix=key[:5]
            for sk,vals in strict_by_authority.items():
                if sk[:5]==prefix:candidates.extend(vals)
        if candidates:
            r['use_bound']=1;r['evidence_scope']='static_artifact+use_bound'
            r['connection_linked']=1
            levels={str(r.get('linkage_level') or '')}
            levels.update(str(x.get('linkage_level') or '') for x in candidates)
            r['linkage_level']=';'.join(sorted(x for x in levels if x))
            matched.update(id(x) for x in candidates)
    for t in strict_eps:
        if id(t) in matched:continue
        x=dict(t)
        x['canonical_value']=str(t.get('endpoint_raw') or '')
        x['evidence_scope']='use_bound';x['use_bound']=1
        # compatibility rows already represent concrete, use-bound targets.  Keep
        # their role but avoid pretending scanner quality heuristics produced them.
        x['endpoint_confidence']='use_bound_static_evidence'
        endpoint_view.append(x)

    # --- URL inventory ---
    url_map={}
    for r in urls:
        x=dict(r);x.setdefault('evidence_scope','static_artifact');x.setdefault('use_bound',0)
        k=(x.get('sample_id',''),x.get('set_name',''),x.get('category',''),x.get('url',''))
        url_map[k]=x
    for t in strict_urls:
        url=str(t.get('url') or t.get('url_template') or '')
        k=(t.get('sample_id',''),t.get('set_name',''),t.get('category',''),url)
        if k in url_map:
            x=url_map[k];x['use_bound']=1;x['evidence_scope']='static_artifact+use_bound'
            x['connection_linked']=1
            if t.get('linkage_level'):x['linkage_level']=t.get('linkage_level')
        else:
            url_map[k]={
                'sample_id':t.get('sample_id',''),'set_name':t.get('set_name',''),'category':t.get('category',''),
                'url':url,'scheme':t.get('scheme',''),'host':t.get('host',''),'port':t.get('port',''),
                'path':t.get('api_path',''),'query':t.get('query_template',''),'role':t.get('role','configured_network_endpoint'),
                'confidence':'use_bound_static_evidence','provenance':t.get('provenance') or t.get('file_type',''),
                'file':t.get('file') or t.get('relative_path',''),'line':'','offset':t.get('offset',''),
                'connection_linked':1,'linkage_level':t.get('linkage_level') or t.get('binding_evidence',''),
                'quality_reason':'strict concrete target tied to network use','evidence_scope':'use_bound','use_bound':1,
            }
    urls=sorted(url_map.values(),key=lambda x:(x.get('set_name',''),x.get('category',''),x.get('sample_id',''),x.get('url','')))

    # --- IOC inventory ---
    ioc_map={}
    for r in iocs:
        x=dict(r);x.setdefault('evidence_scope','static_artifact');x.setdefault('use_bound',0)
        k=(x.get('sample_id',''),x.get('set_name',''),x.get('category',''),x.get('endpoint_kind',''),
           str(x.get('host','')).lower(),str(x.get('port','')),str(x.get('scheme','')).lower())
        ioc_map[k]=x
    for t in strict_iocs:
        k=(t.get('sample_id',''),t.get('set_name',''),t.get('category',''),t.get('endpoint_kind',''),
           str(t.get('host','')).lower(),str(t.get('port','')),str(t.get('scheme','')).lower())
        if k in ioc_map:
            x=ioc_map[k];x['use_bound']=1;x['evidence_scope']='static_artifact+use_bound'
            ev=';'.join(z for z in [str(x.get('evidence') or ''),str(t.get('evidence') or '')] if z)
            x['evidence']=ev
        else:
            x=dict(t);x['use_bound']=1;x['evidence_scope']='use_bound'
            # A use-bound concrete target is high-confidence static evidence, but
            # network_blockable remains conservative unless the static quality layer
            # separately marked it operationally blockable.
            x['network_blockable']=0
            ioc_map[k]=x
    iocs=sorted(ioc_map.values(),key=lambda x:(x.get('set_name',''),x.get('category',''),x.get('sample_id',''),x.get('host',''),x.get('port','')))

    # --- API paths ---
    path_map={}
    for r in paths:
        x=dict(r);x.setdefault('evidence_scope','static_artifact');x.setdefault('use_bound',0)
        k=(x.get('sample_id',''),x.get('set_name',''),x.get('category',''),x.get('api_path',''))
        path_map[k]=x
    for t in strict_paths:
        k=(t.get('sample_id',''),t.get('set_name',''),t.get('category',''),t.get('api_path',''))
        if k in path_map:
            x=path_map[k];x['use_bound']=1
            x['evidence_scope']='static_artifact+use_bound'
            x['endpoint_bound']=1
            if t.get('bound_endpoints'):x['bound_endpoints']=t.get('bound_endpoints')
        else:
            x=dict(t);x['use_bound']=1;x['evidence_scope']='use_bound'
            path_map[k]=x
    paths=sorted(path_map.values(),key=lambda x:(x.get('set_name',''),x.get('category',''),x.get('sample_id',''),x.get('api_path','')))
    return urls,iocs,paths,endpoint_view

def _implementation_profiles(identity,url_inventory,native_libraries,api_paths):
    """Fine-grained, descriptive implementation evidence.

    Top-level technology attribution remains project/module based.  URL hosts and
    API path families are exported here as implementation/deployment evidence so
    they can support clustering without turning a changing domain into a product
    attribution rule.
    """
    key=lambda r:(str(r.get('set_name','')),str(r.get('category','')),str(r.get('sample_id','')))
    imap={key(r):r for r in identity}; byu=defaultdict(list); byn=defaultdict(list); byp=defaultdict(list)
    for r in url_inventory:byu[key(r)].append(r)
    for r in native_libraries:byn[key(r)].append(r)
    for r in api_paths:byp[key(r)].append(r)
    out=[]
    for k in sorted(set(imap)|set(byu)|set(byn)|set(byp)):
        i=imap.get(k,{});urls=byu.get(k,[]);libs=byn.get(k,[]);paths=byp.get(k,[])
        distinctive=sorted({str(x.get('so_filename') or '') for x in libs if not int(x.get('common_runtime_library') or 0) and x.get('so_filename')})
        all_libs=sorted({str(x.get('so_filename') or '') for x in libs if x.get('so_filename')})
        network_urls=urls
        app_urls=[x for x in network_urls if str(x.get('role') or '') not in {'unlinked_artifact','third_party_sdk_service'}]
        hosts=sorted({str(x.get('host') or '') for x in app_urls if x.get('host')})
        schemes=sorted({str(x.get('scheme') or '') for x in network_urls if x.get('scheme')})
        path_families=set()
        for x in paths:
            q=str(x.get('api_path') or '').split('?',1)[0].strip('/')
            seg=[z for z in q.split('/') if z]
            if seg:path_families.add('/'+'/'.join(seg[:2]))
        # Keep the implementation-method identity structural.  Capability
        # evidence (Accessibility/screen capture) is exported separately so a
        # decompiler/evidence visibility difference does not by itself split the
        # same transport/architecture into a new implementation method.
        method_parts={
            'core':i.get('named_tech_core') or i.get('tech_core',''),
            'transport':i.get('communication_substrate',''),
            'architecture':i.get('architecture_profile',''),
            'packaging':i.get('packaging_profile',''),
        }
        capability_parts={
            'control':i.get('control_evidence_level',''),
            'accessibility':i.get('accessibility_evidence_level',''),
            'screen':i.get('screen_share_evidence_level',''),
        }
        method_class=' | '.join(f'{a}={b}' for a,b in method_parts.items() if b)
        method_sig=hashlib.sha256(json.dumps(method_parts,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode('utf-8')).hexdigest()[:20]
        capability_profile=' | '.join(f'{a}={b}' for a,b in capability_parts.items() if b)
        out.append({'sample_id':k[2],'set_name':k[0],'category':k[1],
                    'technology_family':i.get('technology_family',''),'named_tech_core':i.get('named_tech_core',''),
                    'tech_attribution_level':i.get('tech_attribution_level',''),'subtype_seed':i.get('subtype_seed',''),
                    'communication_substrate':i.get('communication_substrate',''),'architecture_profile':i.get('architecture_profile',''),
                    'packaging_profile':i.get('packaging_profile',''),'control_evidence_level':i.get('control_evidence_level',''),
                    'screen_share_evidence_level':i.get('screen_share_evidence_level',''),
                    'implementation_method_class':method_class,'implementation_method_signature':method_sig,
                    'capability_profile':capability_profile,
                    'native_library_count':len(libs),'unique_so_filename_count':len(all_libs),
                    'all_so_filenames':';'.join(all_libs),'distinctive_so_filenames':';'.join(distinctive),
                    'raw_url_occurrence_count':len(urls),'network_url_occurrence_count':len(network_urls),
                    'application_url_occurrence_count':len(app_urls),'application_url_hosts':';'.join(hosts),
                    'url_schemes':';'.join(schemes),'api_path_count':len(paths),'api_path_families':';'.join(sorted(path_families)),
                    'claim_boundary':'descriptive implementation/deployment evidence for comparison and clustering; implementation_method_class/signature use structural core+transport+architecture+packaging only, while capability_profile carries control/screen evidence separately; none proves runtime execution, and URL/domain variation does not change named-core attribution by itself'})
    return out





def _sample_evidence_coverage(results, identity, endpoint_view, static_ioc, url_inventory, api_paths,
                              components, native_libraries, network_remote, network_local=None):
    """Per-sample coverage/gap table for large-corpus review.

    Counts describe recovered static evidence only.  Missing rows are surfaced as
    review reasons rather than silently converted into negative findings.
    """
    network_local=network_local or []
    def k(r):return (str(r.get('set_name','')),str(r.get('category','')),str(r.get('sample_id','')))
    maps=[]
    for rows in (endpoint_view,static_ioc,url_inventory,api_paths,components,native_libraries,network_remote,network_local):
        d=defaultdict(list)
        for r in rows:d[k(r)].append(r)
        maps.append(d)
    epm,iocm,urlm,pathm,compm,libm,remm,locm=maps
    rmap={k(r.get('manifest',{})):r for r in results}
    out=[]
    for i in sorted(identity,key=lambda x:k(x)):
        key=k(i);rr=rmap.get(key,{});raw=rr.get('endpoints',[]) or []
        comps=compm.get(key,[]);app_comps=[x for x in comps if x.get('component_origin')=='application_package']
        services=[x for x in comps if x.get('component_type')=='service']
        app_services=[x for x in services if x.get('component_origin')=='application_package']
        disabled=[x for x in app_services if int(x.get('effective_manifest_enabled') or 0)==0]
        impl_found=[x for x in app_comps if str(x.get('implementation_present')) in {'1','True','true'}]
        impl_missing=[x for x in app_comps if str(x.get('implementation_present')) in {'0','False','false'}]
        impl_unknown=[x for x in app_comps if str(x.get('implementation_present')) not in {'0','1','False','false','True','true'}]
        remote=remm.get(key,[]);local=locm.get(key,[]);iocs=iocm.get(key,[]);eps=epm.get(key,[])
        if remote:net_state='use_bound_remote_targets_recovered'
        elif iocs:net_state='static_ioc_without_use_bound_remote'
        elif eps:net_state='low_noise_static_endpoint_only'
        elif raw:net_state='raw_endpoint_only_after_low_noise_filter'
        elif local:net_state='local_target_only'
        else:net_state='no_static_network_evidence_recovered'
        level=str(i.get('tech_attribution_level') or '')
        impl_state=('named_core_confirmed' if level=='named_core_confirmed' else
                    'family_or_substrate_only' if level in {'family_only','substrate_only'} else
                    'unresolved_or_partial')
        if not comps:comp_state='no_manifest_component_rows'
        elif app_comps and len(impl_unknown)==len(app_comps):comp_state='implementation_presence_unavailable_in_checkpoint'
        elif impl_missing:comp_state='some_app_components_without_recovered_class_file'
        elif app_comps:comp_state='app_component_files_recovered_or_manifest_disabled'
        else:comp_state='external_components_only'
        reasons=[]
        status=str(i.get('analysis_status') or '')
        if status and status!='complete':reasons.append('analysis_'+status)
        if impl_state=='unresolved_or_partial':reasons.append('technical_core_unresolved_or_partial')
        if net_state in {'no_static_network_evidence_recovered','raw_endpoint_only_after_low_noise_filter'}:reasons.append(net_state)
        if impl_missing:reasons.append('manifest_component_class_not_recovered:'+str(len(impl_missing)))
        boundaries=rr.get('boundary_markers',{}) or {}
        strict=rr.get('strict_flows',[]) or []
        chains=rr.get('message_chains',[]) or []
        interproc=(rr.get('interproc_summary',[]) or [{}])[0]
        if boundaries and not strict:reasons.append('static_boundary_markers_without_strict_flow')
        if raw and not eps:reasons.append('raw_endpoints_filtered_from_low_noise_view')
        if rr.get('message_fields') and not chains:reasons.append('message_schema_without_value_bound_transport_chain')
        if int(interproc.get('reflection_unresolved_count') or 0):reasons.append('unresolved_reflection_dispatch:'+str(interproc.get('reflection_unresolved_count')))
        if int(interproc.get('virtual_ambiguous_count') or 0):reasons.append('ambiguous_virtual_dispatch:'+str(interproc.get('virtual_ambiguous_count')))
        if int(interproc.get('resource_cap_hit') or 0):reasons.append('interprocedural_resource_cap_hit')
        out.append({'sample_id':key[2],'set_name':key[0],'category':key[1],'analysis_status':status,
            'tech_core':i.get('named_tech_core') or i.get('tech_core',''),'tech_attribution_level':level,
            'raw_endpoint_count':len(raw),'low_noise_endpoint_count':len(eps),'static_ioc_count':len(iocs),
            'url_inventory_count':len(urlm.get(key,[])),'api_path_count':len(pathm.get(key,[])),
            'use_bound_remote_target_count':len(remote),'local_network_target_count':len(local),
            'message_schema_count':len(rr.get('message_fields',[]) or []),'message_chain_count':len(chains),
            'complete_message_chain_count':sum(1 for x in chains if x.get('evidence_level')=='complete_chain' or int(x.get('complete_schema_to_transport_chain') or 0)),
            'strict_flow_count':len(strict),'interproc_max_hops':int(interproc.get('max_resolved_hops_to_sink') or 0),
            'interproc_resource_cap_hit':int(interproc.get('resource_cap_hit') or 0),
            'boundary_marker_type_count':len(boundaries),'native_library_count':len(libm.get(key,[])),
            'component_count':len(comps),'application_component_count':len(app_comps),'application_service_count':len(app_services),
            'manifest_disabled_application_service_count':len(disabled),'component_implementation_found_count':len(impl_found),
            'component_implementation_not_found_count':len(impl_missing),'component_implementation_unknown_count':len(impl_unknown),
            'network_recovery_state':net_state,'implementation_recovery_state':impl_state,'component_recovery_state':comp_state,
            'review_reasons':';'.join(reasons),
            'claim_boundary':'coverage/gap inventory of recovered static evidence; zero counts do not prove runtime absence, and review reasons are triage hints rather than malware verdicts'})
    return out

def _component_state_summary(rows):
    grouped=defaultdict(lambda:{'samples':set(),'components':0})
    for r in rows:
        k=(str(r.get('set_name','')),str(r.get('category','')),str(r.get('tech_core','')),
           str(r.get('component_type','')),str(r.get('component_origin','')),str(r.get('manifest_enabled_state','')),
           str(r.get('static_component_recovery_state','')))
        grouped[k]['samples'].add(str(r.get('sample_id','')));grouped[k]['components']+=1
    return [{'set_name':k[0],'category':k[1],'tech_core':k[2],'component_type':k[3],'component_origin':k[4],
             'manifest_enabled_state':k[5],'static_component_recovery_state':k[6],
             'sample_count':len(v['samples']),'component_count':v['components'],
             'claim_boundary':'Manifest-declared/static effective state plus reverse-tree class-file recovery state only; external_namespace does not imply malicious or unused code; class not found is not proof of runtime absence, and current device PackageManager state is not observed'}
            for k,v in sorted(grouped.items())]

def _same_core_variation(identity,implementation_profiles,static_ioc,api_paths,components):
    """Describe within-core variation without inventing chronology or actor identity."""
    key=lambda r:(str(r.get('set_name','')),str(r.get('category','')),str(r.get('sample_id','')))
    imap={key(r):r for r in identity}; pmap={key(r):r for r in implementation_profiles}
    iby=defaultdict(list); pby=defaultdict(list); cby=defaultdict(list)
    for r in static_ioc: iby[key(r)].append(r)
    for r in api_paths: pby[key(r)].append(r)
    for r in components: cby[key(r)].append(r)
    members=[]; groups=defaultdict(list)
    dimensions=('implementation_method','packaging','native','network_hosts','network_ports','api_path_families','accessibility','screen_share','service_state')
    for k,i in sorted(imap.items()):
        core=str(i.get('named_tech_core') or i.get('tech_core') or '').strip()
        if not core:continue
        p=pmap.get(k,{})
        iocs=iby.get(k,[]); paths=pby.get(k,[]); comps=cby.get(k,[])
        hosts=sorted({str(x.get('host') or '') for x in iocs if x.get('host')})
        ports=sorted({str(x.get('port') or '') for x in iocs if x.get('port')},key=lambda x:(not x.isdigit(),int(x) if x.isdigit() else x))
        path_families=set()
        for x in paths:
            q=str(x.get('api_path') or '').split('?',1)[0].strip('/')
            seg=[z for z in q.split('/') if z]
            if seg:path_families.add('/'+'/'.join(seg[:2]))
        service_states=Counter(str(x.get('manifest_enabled_state') or '') for x in comps if x.get('component_type')=='service')
        dim={
            'implementation_method':str(p.get('implementation_method_signature') or ''),
            'packaging':str(p.get('packaging_profile') or i.get('packaging_profile') or ''),
            'native':str(p.get('distinctive_so_filenames') or ''),
            'network_hosts':';'.join(hosts),
            'network_ports':';'.join(ports),
            'api_path_families':';'.join(sorted(path_families)),
            'accessibility':str(i.get('accessibility_evidence_level') or ''),
            'screen_share':str(i.get('screen_share_evidence_level') or ''),
            'service_state':';'.join(f'{a}:{n}' for a,n in sorted(service_states.items())),
        }
        fingerprint=hashlib.sha256(json.dumps(dim,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode('utf-8')).hexdigest()[:20]
        def subfp(names):
            obj={name:dim[name] for name in names}
            return hashlib.sha256(json.dumps(obj,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode('utf-8')).hexdigest()[:16]
        impl_fp=subfp(('implementation_method','packaging'))
        deployment_fp=subfp(('network_hosts','network_ports'))
        api_fp=subfp(('api_path_families',))
        capability_fp=subfp(('accessibility','screen_share','service_state'))
        native_fp=subfp(('native',))
        row={'sample_id':k[2],'set_name':k[0],'category':k[1],'tech_core':core,'variant_fingerprint':fingerprint,
             'implementation_variant_id':impl_fp,'deployment_variant_id':deployment_fp,'api_surface_variant_id':api_fp,
             'capability_variant_id':capability_fp,'native_variant_id':native_fp,
             'implementation_method_class':p.get('implementation_method_class',''),'packaging_profile':dim['packaging'],
             'distinctive_so_filenames':dim['native'],'network_hosts':dim['network_hosts'],'network_ports':dim['network_ports'],
             'api_path_families':dim['api_path_families'],'accessibility_state':dim['accessibility'],
             'screen_share_state':dim['screen_share'],'service_state_profile':dim['service_state'],'_dimensions':dim}
        groups[(k[0],k[1],core)].append(row);members.append(row)
    summaries=[]
    for gk,vals in sorted(groups.items()):
        modes={};unique_counts={};variable=[]
        for d in dimensions:
            cnt=Counter(v['_dimensions'][d] for v in vals)
            # Empty remains an explicit recovered-evidence state; it is not filled from peers.
            mode=sorted(cnt.items(),key=lambda z:(-z[1],z[0]))[0][0] if cnt else ''
            modes[d]=mode;unique_counts[d]=len(cnt)
            if len(cnt)>1:variable.append(d)
        fp=Counter(v['variant_fingerprint'] for v in vals)
        impl_fp=Counter(v['implementation_variant_id'] for v in vals)
        dep_fp=Counter(v['deployment_variant_id'] for v in vals)
        api_fp=Counter(v['api_surface_variant_id'] for v in vals)
        cap_fp=Counter(v['capability_variant_id'] for v in vals)
        nat_fp=Counter(v['native_variant_id'] for v in vals)
        dom_fp,dom_n=sorted(fp.items(),key=lambda z:(-z[1],z[0]))[0] if fp else ('',0)
        for v in vals:
            v['variant_group_size']=fp[v['variant_fingerprint']]
            v['is_dominant_variant']=int(v['variant_fingerprint']==dom_fp)
            v['changed_dimensions_vs_core_mode']=';'.join(d for d in dimensions if v['_dimensions'][d]!=modes[d])
            v['claim_boundary']='same-core cross-sample descriptive comparison; differences are recovered static evidence differences, not chronology, actor attribution, or proof of runtime behavior change'
            v.pop('_dimensions',None)
        pattern=[]
        if len(impl_fp)>1:pattern.append('implementation_changed')
        if len(dep_fp)>1:pattern.append('deployment_changed')
        if len(api_fp)>1:pattern.append('api_surface_changed')
        if len(cap_fp)>1:pattern.append('capability_changed')
        if len(nat_fp)>1:pattern.append('native_packaging_changed')
        if not pattern:pattern=['no_recovered_variation']
        summaries.append({'set_name':gk[0],'category':gk[1],'tech_core':gk[2],'sample_count':len(vals),
            'variant_count':len(fp),'implementation_variant_count':len(impl_fp),'deployment_variant_count':len(dep_fp),
            'api_surface_variant_count':len(api_fp),'capability_variant_count':len(cap_fp),'native_variant_count':len(nat_fp),'variation_pattern':';'.join(pattern),
            'dominant_variant_sample_count':dom_n,'dominant_variant_fraction':ratio(dom_n,len(vals)),
            'variable_dimension_count':len(variable),'variable_dimensions':';'.join(variable),
            'dimension_unique_counts_json':json.dumps(unique_counts,ensure_ascii=False,sort_keys=True,separators=(',',':')),
            'dimension_mode_values_json':json.dumps(modes,ensure_ascii=False,sort_keys=True,separators=(',',':')),
            'claim_boundary':'variation is within the same recovered named/core classification and is descriptive only; no temporal order or common actor is inferred'})
    return summaries,members

def _static_ioc_rows(rows):
    """Aggregate high-confidence static endpoints for operational use.

    Raw candidates remain in ch6_endpoint_inventory.csv.  This table suppresses
    bare duplicates when the same sample already contains a stronger URL/host:port
    binding for that host.
    """
    actionable=[r for r in rows if str(r.get('endpoint_kind','')) in {'ip','domain'} and int(r.get('actionable_static_ioc') or 0)==1]
    explicit_hosts={(r.get('sample_id',''),str(r.get('host') or '').lower()) for r in actionable if r.get('scheme') or r.get('port')}
    grouped={}
    for r in actionable:
        host=str(r.get('host') or '').lower();port=str(r.get('port') or '')
        if not host:continue
        if not r.get('scheme') and not port and (r.get('sample_id',''),host) in explicit_hosts:continue
        k=(r.get('sample_id',''),r.get('set_name',''),r.get('category',''),r.get('endpoint_kind',''),r.get('scheme',''),host,port)
        x=grouped.setdefault(k,{'sample_id':r.get('sample_id',''),'set_name':r.get('set_name',''),'category':r.get('category',''),'endpoint_kind':r.get('endpoint_kind',''),'scheme':r.get('scheme',''),'host':host,'port':port,'representative_value':'','confidence':'high','role':r.get('endpoint_role','network_endpoint'),'network_blockable':0,'occurrence_count':0,'provenance':'','files':'','evidence':'','contexts':'','evidence_scope':'static_artifact','use_bound':0})
        x['occurrence_count']+=1
        x['network_blockable']=max(int(x.get('network_blockable') or 0),int(r.get('network_blockable') or 0))
        normalized=_canonical_endpoint_value(r)
        if not x['representative_value'] or r.get('scheme'):x['representative_value']=normalized
        priority={'configuration_source':6,'remote_control_rendezvous':5,'remote_control_relay':5,'application_backend':4,'configured_network_endpoint':4,'local_gateway':4,'network_endpoint':3}
        if priority.get(str(r.get('endpoint_role') or ''),0)>priority.get(str(x.get('role') or ''),0):x['role']=r.get('endpoint_role','')
        for dst,src in [('provenance','provenance'),('files','file'),('evidence','quality_reason')]:
            vals=set(filter(None,(str(x.get(dst,''))+';'+str(r.get(src,'') or '')).split(';')))
            x[dst]=';'.join(sorted(vals))
        ctx=' '.join(str(r.get('context','') or '').split())
        if ctx and ctx not in x['contexts'] and len(x['contexts'])<1200:x['contexts']=(x['contexts']+' || '+ctx).strip(' |')[-1200:]
    return sorted(grouped.values(),key=lambda x:(x['set_name'],x['category'],x['sample_id'],x['host'],x['port']))


def _api_path_rows(rows):
    grouped={}
    rank={'low':0,'medium':1,'high':2}

    # A service path can be present only as part of a complete URL.  This is
    # especially common in Flutter/native string pools (for example
    # https://host:port/AppInfo.aspx?x=y).  Derive that path from the already
    # parsed URL endpoint instead of requiring an independent '/path' literal.
    # This is generic URL structure recovery; it does not depend on product- or
    # sample-specific domains/paths.
    derived=[]
    for r in rows:
        if r.get('endpoint_kind') not in {'ip','domain'} or not r.get('scheme'):
            continue
        raw=_canonical_endpoint_value(r)
        try:
            u=urlsplit(raw)
        except Exception:
            continue
        path=str(u.path or '')
        low=path.lower()
        if not path.startswith('/'):
            continue
        if not (low.startswith('/api/') or re.match(r'^/v\d{1,3}/',low) or re.search(r'\.(?:aspx?|php|jsp|jspx|ashx|do)$',low)):
            continue
        if u.query:
            path += '?' + str(u.query)[:220]
        x=dict(r)
        x['endpoint_kind']='api_path';x['endpoint_raw']=path
        x['linkage_level']='service_path_from_full_url'
        x['linkage_evidence']='service path derived from a complete static URL literal'
        derived.append(x)

    for r in list(rows)+derived:
        if r.get('endpoint_kind')!='api_path':continue
        conf=str(r.get('endpoint_confidence') or 'medium')
        if rank.get(conf,0)<1:continue
        path=_normalize_service_path(str(r.get('endpoint_raw') or ''))
        if not path:continue
        if not path.startswith('/'):path='/'+path
        if len(path)>1 and '?' not in path:path=path.rstrip('/')
        lowpath=path.lower()
        if not (lowpath.startswith('/api/') or re.match(r'^/v\d{1,3}/',lowpath) or re.search(r'\.(?:aspx?|php|jsp|jspx|ashx|do)(?:\?|$)',lowpath)):continue
        lowfile=str(r.get('file') or '').replace('\\','/').lower()
        if any(x in lowfile for x in ['resources/google/protobuf/','flutter_assets/packages/','sources/com/google/','sources/androidx/','resources/kotlin/','meta-inf/']):continue
        if lowfile.endswith(('.svg','.mf','.sf','.rsa','.dsa','.ec')):continue
        if str(r.get('provenance') or '')=='decompiled_binary':
            lowctx=str(r.get('contexts') or r.get('context') or '').lower()
            if not any(x in lowctx for x in ['http','server','endpoint','socket','websocket','mqtt','api','request','response','upstream','config']):continue
        if _third_party_file(lowfile):continue
        # Source-file noise checks apply to the URL path component only.  Query
        # values may legitimately contain domains such as ``s=example.com``;
        # treating the '.c' of '.com' as a C-source suffix would drop a real
        # service path.
        path_component=path.split('?',1)[0]
        if len(path)>260 or '{' in path_component or '}' in path_component or '**' in path_component or '/src/' in path_component.lower() or re.search(r'\.(?:rs|java|kt|cpp|cc|c|h)(?:/|$)',path_component,re.I):continue
        k=(r.get('sample_id',''),r.get('set_name',''),r.get('category',''),path)
        scope='full_url_bound' if str(r.get('linkage_level') or '')=='service_path_from_full_url' else ('source_literal' if str(r.get('provenance') or '')=='source' else 'binary_or_resource_literal')
        x=grouped.setdefault(k,{'sample_id':r.get('sample_id',''),'set_name':r.get('set_name',''),'category':r.get('category',''),'api_path':path,'path_role':_api_path_role(path),'evidence_scope':scope,'confidence':conf,'occurrence_count':0,'provenance':'','files':'','contexts':'','evidence_scope':'static_artifact','use_bound':0})
        if x.get('evidence_scope')!='full_url_bound' and scope=='full_url_bound':x['evidence_scope']=scope
        x['occurrence_count']+=1
        if rank.get(conf,0)>rank.get(x['confidence'],0):x['confidence']=conf
        for dst,src in [('provenance','provenance'),('files','file')]:
            vals=set(filter(None,(str(x.get(dst,''))+';'+str(r.get(src,'') or '')).split(';')));x[dst]=';'.join(sorted(vals))
        ctx=' '.join(str(r.get('context','') or '').split())
        if ctx and ctx not in x['contexts'] and len(x['contexts'])<1000:x['contexts']=(x['contexts']+' || '+ctx).strip(' |')[-1000:]
    return sorted(grouped.values(),key=lambda x:(x['set_name'],x['category'],x['sample_id'],x['api_path']))


def _operational_infrastructure_endpoints(rows):
    """Keep the Chapter-6 infrastructure table operational and low-noise."""
    out=[];seen=set()
    for r in rows:
        if str(r.get('endpoint_kind') or '')!='ip':continue
        if str(r.get('endpoint_confidence') or '')!='high':continue
        if int(r.get('actionable_static_ioc') or 0)!=1:continue
        if int(r.get('is_global_ip') or 0)!=1:continue
        k=(r.get('sample_id',''),r.get('set_name',''),r.get('category',''),r.get('host',''),r.get('port',''))
        if k not in seen:seen.add(k);out.append(r)
    return out


def _endpoint_summary(rows):
    d={}
    for r in rows:
        k=(r['sample_id'],r['set_name'],r['category'],r['host'],r['port'],r['endpoint_kind'])
        x=d.setdefault(k,{'sample_id':r['sample_id'],'set_name':r['set_name'],'category':r['category'],'host':r['host'],'port':r['port'],'endpoint_kind':r['endpoint_kind'],'occurrence_count':0,'provenance':'','connection_linked':0,'best_linkage_level':'','files':'','contexts':'','version_like_occurrences':0,'domain_noise_occurrences':0})
        x['occurrence_count']+=1;x['version_like_occurrences']+=int(r.get('version_like_noise_candidate') or 0);x['domain_noise_occurrences']+=int(r.get('domain_noise_candidate') or 0);x['connection_linked']=max(x['connection_linked'],int(r.get('connection_linked') or 0))
        x['provenance']=';'.join(sorted(set(filter(None,(x['provenance']+';'+r.get('provenance','')).split(';')))))
        x['files']=';'.join(sorted(set(filter(None,(x['files']+';'+r.get('file','')).split(';')))))
        levels=['artifact_only','named_port_artifact','connection_api_nearby_not_linked','native_file_network_capable_not_value_linked','assigned_value_to_connection','field_value_to_connection','direct_literal_to_connection']
        cur=x['best_linkage_level'];new=r.get('linkage_level','')
        if not cur or (new in levels and levels.index(new)>levels.index(cur) if cur in levels else True):x['best_linkage_level']=new
        if len(x['contexts'])<1500:x['contexts']=(x['contexts']+' || '+r.get('context',''))[-1500:]
    return list(d.values())

def _identifier_stats(rows,tech_by_key):
    d=defaultdict(list)
    for r in rows:
        core=tech_by_key.get((r.get('set_name',''),r.get('category',''),r.get('sample_id','')),'')
        d[(r['set_name'],r['category'],core,r['identifier_type'])].append(r)
    out=[]
    for k,v in sorted(d.items()):
        # Count reuse across APKs rather than duplicate rows inside one APK.
        value_samples=defaultdict(set)
        for x in v:value_samples[x['value']].add(x['sample_id'])
        cnt={val:len(sids) for val,sids in value_samples.items()}
        sample_ids={x['sample_id'] for x in v};n_samples=len(sample_ids)
        dominant=max(cnt.values()) if cnt else 0
        lengths=[int(x.get('length') or 0) for x in v]
        lf=[float(x.get('letter_fraction') or 0) for x in v];df=[float(x.get('digit_fraction') or 0) for x in v];of=[float(x.get('other_fraction') or 0) for x in v]
        out.append({'set_name':k[0],'category':k[1],'tech_core':k[2],'identifier_type':k[3],'sample_count_with_value':n_samples,'sample_value_rows':len(v),'unique_values':len(cnt),'reused_values':sum(1 for n in cnt.values() if n>1),'reuse_sample_fraction':ratio(sum(1 for sid in sample_ids if any(sid in sids and len(sids)>1 for sids in value_samples.values())),n_samples),'dominant_value_sample_fraction':ratio(dominant,n_samples),'within_core_change_fraction':1-ratio(dominant,n_samples) if n_samples else 0,'median_length':statistics.median(lengths) if lengths else 0,'median_letter_fraction':statistics.median(lf) if lf else 0,'median_digit_fraction':statistics.median(df) if df else 0,'median_other_fraction':statistics.median(of) if of else 0,'charset_classes':';'.join(f'{x}:{n}' for x,n in Counter(x.get('charset_class','') for x in v).most_common(10)),'templates':';'.join(f'{x}:{n}' for x,n in Counter(x.get('template','') for x in v).most_common(10)),'shapes':';'.join(f'{x}:{n}' for x,n in Counter(x.get('shape','') for x in v).most_common(10)),'claim_boundary':'dispersion/template statistics are descriptive; random generation requires field-linked generator evidence, not entropy/appearance'})
    return out

def _technical_summary(identity,groups=None):
    d=defaultdict(list)
    for r in identity:d[(r['set_name'],r['category'],r['tech_core'])].append(r)
    gby=defaultdict(list)
    for g in groups or []:gby[(g.get('category',''),g.get('tech_core',''))].append(g)
    out=[]
    for k,v in sorted(d.items()):
        gg=gby.get((k[1],k[2]),[]) if k[0]=='malicious' else []
        confirmed_ids={x['technical_sublineage_candidate'] for x in gg if int(x.get('group_confirmed') or 0)==1}
        unconfirmed_ids={x['technical_sublineage_candidate'] for x in gg if int(x.get('group_confirmed') or 0)!=1}
        confirmed_samples={x['sample_id'] for x in gg if int(x.get('group_confirmed') or 0)==1}
        out.append({'set_name':k[0],'category':k[1],'tech_core':k[2],'sample_count':len(v),'visible_name_count':len({x.get('application_label') for x in v if x.get('application_label')}),'package_count':len({x.get('manifest_package') for x in v if x.get('manifest_package')}),'technical_subtype_seed_count':len({x.get('subtype_seed') for x in v if x.get('subtype_seed')}),'packaging_profile_count':len({x.get('packaging_profile') for x in v if x.get('packaging_profile')}),'raw_native_profile_count':len({x.get('raw_native_libraries') for x in v if x.get('raw_native_libraries')}),'normalized_native_profile_count':len({x.get('normalized_native_profile') for x in v if x.get('normalized_native_profile')}),'technical_version_evidence_count':len({x.get('technical_version_evidence') for x in v if x.get('technical_version_evidence')}),'confirmed_sublineage_count':len(confirmed_ids),'confirmed_sublineage_sample_count':len(confirmed_samples),'unconfirmed_candidate_group_count':len(unconfirmed_ids),'claim_boundary':'confirmed_sublineage is a technical lineage candidate satisfying configured similarity/evidence thresholds; not a gang/developer count'})
    return out

def _deployment_change_matrix(identity,groups,endpoints,identifier_rows_all):
    imap={(r.get('set_name',''),r.get('category',''),r['sample_id']):r for r in identity};gmap=defaultdict(list)
    for a in groups:gmap[a['technical_sublineage_candidate']].append(a)
    ep_by=defaultdict(list)
    for e in endpoints:ep_by[(e.get('set_name',''),e.get('category',''),e.get('sample_id',''))].append(e)
    id_by=defaultdict(list)
    for r in identifier_rows_all:id_by[(r.get('set_name',''),r.get('category',''),r.get('sample_id',''))].append(r)
    out=[]
    for gid,members in sorted(gmap.items()):
        member_keys={(x.get('set_name',''),x.get('category',''),x['sample_id']) for x in members};sids={x[2] for x in member_keys};vals=[imap[x] for x in member_keys if x in imap]
        eps=[e for key in member_keys for e in ep_by.get(key,[])]
        linked=[e for e in eps if int(e.get('connection_linked') or 0)]
        # Keep observations grouped by APK.  A union across the whole group is
        # useful for the *_unique inventory columns, but it cannot establish
        # between-sample variation: one APK may contain many libraries/hosts.
        # Missing observations remain unknown and are excluded from pairwise
        # variation comparisons rather than being treated as an empty set.
        by_sample={key:defaultdict(set) for key in member_keys}
        for key in member_keys:
            for r in id_by.get(key,[]):
                if r.get('value'):by_sample[key][r.get('identifier_type','')].add(str(r['value']))
        for e in eps:
            key=(e.get('set_name',''),e.get('category',''),e.get('sample_id',''))
            if key not in by_sample:continue
            if e.get('host'):
                by_sample[key]['endpoint_host_artifact'].add(str(e['host']))
                if int(e.get('connection_linked') or 0):
                    by_sample[key]['endpoint_host_confirmed'].add(str(e['host']))
            if e.get('port') and int(e.get('connection_linked') or 0):
                by_sample[key]['endpoint_port_confirmed'].add(str(e['port']))
        dimensions={
            'app_name':'app_name','package':'package_name','main_activity':'main_activity',
            'so_filename':'so_filename','asset_config_filename':'asset_config_filename',
            'certificate_sha256':'certificate_sha256','icon_sha256':'icon_sha256',
            'endpoint_host_artifact':'endpoint_host_artifact',
            'endpoint_host_confirmed':'endpoint_host_confirmed',
            'endpoint_port_confirmed':'endpoint_port_confirmed',
        }
        fields={
            dimension:len(set().union(*(sample.get(identifier_type,set()) for sample in by_sample.values())))
            for dimension,identifier_type in dimensions.items()
        }
        changed=[]
        for dimension,identifier_type in dimensions.items():
            # Compare only samples with observed values.  A missing source is
            # not evidence that the APK lacks that property.
            signatures={frozenset(sample[identifier_type]) for sample in by_sample.values()
                        if sample.get(identifier_type)}
            if len(signatures)>1:changed.append(dimension)
        out.append({'technical_sublineage_candidate':gid,'category':members[0].get('category','') if members else '', 'tech_core':members[0].get('tech_core','') if members else '', 'group_confirmed':int(all(int(x.get('group_confirmed') or 0) for x in members)),'sample_count':len(sids),'endpoint_artifact_sample_count':len({e.get('sample_id') for e in eps}),'connection_linked_endpoint_sample_count':len({e.get('sample_id') for e in linked}),'connection_linked_ip_unique':len({e.get('host','') for e in linked if e.get('endpoint_kind')=='ip' and e.get('host')}),'connection_linked_domain_unique':len({e.get('host','') for e in linked if e.get('endpoint_kind')=='domain' and e.get('host')}),**{k+'_unique':v for k,v in fields.items()},'variable_dimension_count':len(changed),'variable_dimensions':';'.join(changed),'claim_boundary':'network/identity variation inside a technical sublineage candidate; endpoint artifacts and connection-linked endpoints are reported separately; variation does not prove random generation or actor identity'})
    return out

def _review_candidates(manifest,protocols):
    pmap={(x.get('set_name',''),x.get('category',''),x.get('sample_id','')):x for x in protocols};out=[]
    for r in manifest:
        # Cohort review is primarily for malicious candidates. Benign samples are kept
        # in controls and should not flood the manual-removal queue.
        if r.get('set_name')=='benign':continue
        reason=[]
        if r.get('analysis_status') in {'partial','failed'}:reason.append(f"analysis_status={r.get('analysis_status')}; inspect component failure before interpreting absence")
        if r.get('set_name') not in {'malicious','benign'}:reason.append('unknown set_name; provide explicit labels.csv before main analysis')
        if r.get('category') not in {'meeting','nfc'}:reason.append('unknown category; provide explicit labels.csv before main analysis')
        if r['category']=='nfc':
            core=r.get('tech_core','')
            if str(r.get('manifest_package','')).lower()=='com.android.nfc':reason.append('manifest package is Android system NFC service; verify cohort membership')
            if core in {'AOSP NFC service lineage','AOSP NFC service-derived remote-forwarding','AOSP NFC service network-capable candidate','Local NFC implementation','NFC unresolved/low-signal','Custom NFC network-capable candidate'}:reason.append(core)
            p=pmap.get((r.get('set_name',''),r.get('category',''),r.get('sample_id','')), {})
            if any(p.get(x) for x in ['trtc','agora','nertc','zego','webrtc']) and core=='NFC unresolved/low-signal':reason.append('possible Meeting/cross-domain sample')
            if (p.get('device_discovery') and p.get('relay')) and core=='NFC unresolved/low-signal':reason.append('possible remote-control/Meeting sample')
        if r.get('tech_core') in {'WebRTC substrate only','Unresolved/custom residual','Custom NFC remote-forwarding','Custom NFC network-capable candidate'}:reason.append('technical subtype requires semantic review')
        if reason:
            out.append({'sample_id':r['sample_id'],'set_name':r['set_name'],'category':r['category'],'application_label':r.get('application_label',''),'manifest_package':r.get('manifest_package',''),'tech_core':r.get('tech_core',''),'technical_version_evidence':r.get('technical_version_evidence',''),'review_reason':';'.join(dict.fromkeys(reason)),'automatic_action':'none','claim_boundary':'review candidate only; do not auto-delete or relabel'})
    return out

def _same_name_diff_core(identity):
    d=defaultdict(list)
    for r in identity:
        name=str(r.get('application_label','')).strip();category=str(r.get('category',''))
        if name:d[(category,name)].append(r)
    out=[]
    for (category,name),v in d.items():
        cores=sorted({x.get('tech_core','') for x in v if x.get('tech_core')})
        if len(cores)>1:
            dist=Counter(x.get('tech_core','') for x in v)
            out.append({'category':category,'application_label':name,'sample_count':len(v),'tech_core_count':len(cores),'tech_core_distribution':' | '.join(f'{k}:{n}' for k,n in dist.most_common()),'sample_ids':';'.join(x['sample_id'] for x in v),'claim_boundary':'exact display-name match within the same study category; different named technical cores, not actor attribution'})
    return sorted(out,key=lambda x:(x['category'],-x['sample_count'],x['application_label']))

def _same_core_diff_names(identity):
    d=defaultdict(list)
    for r in identity:d[(str(r.get('category','')),r.get('tech_core',''))].append(r)
    out=[]
    for (category,core),v in d.items():
        names=sorted({str(x.get('application_label','')).strip() for x in v if str(x.get('application_label','')).strip()})
        if len(names)>1:
            cnt=Counter(str(x.get('application_label','')).strip() for x in v if str(x.get('application_label','')).strip())
            out.append({'category':category,'tech_core':core,'sample_count':len(v),'name_count':len(names),'name_distribution':' | '.join(f'{k}:{n}' for k,n in cnt.most_common()),'claim_boundary':'same main technical core within the same study category; this alone does not prove byte-identical implementation or common actor'})
    return sorted(out,key=lambda x:(x['category'],-x['sample_count'],x['tech_core']))

def _validation(preds,gt_path):
    if not gt_path:return [],[],[]
    gt_path=Path(gt_path)
    if not gt_path.is_file():raise FileNotFoundError(f'validation ground-truth file does not exist: {gt_path}')
    gt=read_csv(gt_path)
    # Merge duplicate prediction rows conservatively by max prediction.  Include
    # set/category in the key so a benign control or cross-domain duplicate can
    # never overwrite the malicious prediction with the same sample ID.
    pidx={}; by_unscoped=defaultdict(list)
    for p in preds:
        key=(p.get('set_name',''),p.get('category',''),p.get('sample_id',''),p.get('relation_type','data_to_network'),p.get('data_category',''))
        x=pidx.setdefault(key,dict(p))
        for sysname in ['baseline_a','baseline_b','trace']:x[sysname]=max(int(x.get(sysname) or 0),int(p.get(sysname) or 0))
    for k in pidx:by_unscoped[k[2:]].append(k)
    joined=[]
    for g in gt:
        sid=g.get('sample_id','');rel=g.get('relation_type','data_to_network');dat=g.get('data_category','')
        setn=str(g.get('set_name','') or '');cat=str(g.get('category','') or '')
        if setn or cat:
            # Missing one scope component may still be resolved uniquely.
            candidates=[k for k in pidx if k[2:]==(sid,rel,dat) and (not setn or k[0]==setn) and (not cat or k[1]==cat)]
        else:
            candidates=by_unscoped.get((sid,rel,dat),[])
        if len(candidates)>1:
            raise ValueError(f'ambiguous validation ground truth for sample={sid} relation={rel} data_category={dat}; add set_name/category')
        key=candidates[0] if candidates else (setn,cat,sid,rel,dat)
        p=pidx.get(key,{'sample_id':sid,'relation_type':rel,'data_category':dat,'category':cat,'set_name':setn,'baseline_a':0,'baseline_b':0,'trace':0})
        truth_raw=g.get('ground_truth')
        if truth_raw in (None,''):truth_raw=g.get('relation_correct','0')
        truth=int(str(truth_raw).strip() or 0)
        if truth not in {0,1}:raise ValueError(f'ground_truth must be 0/1 for sample={sid}: {truth!r}')
        joined.append({**p,'ground_truth':truth,'annotation_note':g.get('note',''),'gt_source_present':1,'prediction_row_present':int(key in pidx)})
    def metric(rows,scope='overall',value='all'):
        out=[]
        for system in ['baseline_a','baseline_b','trace']:
            tp=sum(1 for r in rows if int(r[system])==1 and r['ground_truth']==1);fp=sum(1 for r in rows if int(r[system])==1 and r['ground_truth']==0);tn=sum(1 for r in rows if int(r[system])==0 and r['ground_truth']==0);fn=sum(1 for r in rows if int(r[system])==0 and r['ground_truth']==1)
            pr=tp/(tp+fp) if tp+fp else 0;rec=tp/(tp+fn) if tp+fn else 0;f1=2*pr*rec/(pr+rec) if pr+rec else 0
            out.append({'metric_scope':scope,'scope_value':value,'system':system,'n':len(rows),'tp':tp,'fp':fp,'tn':tn,'fn':fn,'precision':pr,'recall':rec,'f1':f1,'claim_boundary':'manual validation set only; missing prediction rows count as negative predictions; not full-corpus ground truth'})
        return out
    overall=metric(joined);strat=[]
    for field in ['relation_type','category','set_name']:
        vals=defaultdict(list)
        for r in joined:vals[str(r.get(field,''))].append(r)
        for val,rows in sorted(vals.items()):strat.extend(metric(rows,field,val))
    return joined,overall,strat

def _review_bundle(out:Path):
    rb=out/'review_bundle';rb.mkdir(exist_ok=True)
    mapping=[('ch6_endpoint_inventory.csv','ENDPOINT_CONTEXT_REVIEW.csv'),('ch6_identifier_inventory.csv','IDENTIFIER_SEMANTIC_REVIEW.csv'),('cohort_review_candidates.csv','TECHNICAL_SUBTYPE_REVIEW.csv'),('analysis_partial_failures.csv','ANALYSIS_PARTIAL_FAILURES_REVIEW.csv'),('analysis_worker_crashes.csv','WORKER_CRASH_REVIEW.csv'),('ch6_technical_identity.csv','TECHNICAL_IDENTITY_AND_VERSION_REVIEW.csv'),('ch6_same_name_different_core.csv','SAME_NAME_DIFFERENT_CORE_REVIEW.csv'),('ch6_deployment_change_matrix.csv','DEPLOYMENT_CHANGE_REVIEW.csv'),('ch5_stop_reason_summary.csv','STOP_REASON_REVIEW.csv'),('ch5_boundary_marker_summary.csv','BOUNDARY_MARKER_REVIEW.csv'),('candidate_group_audit.csv','CLUSTER_ASSIGNMENT_REVIEW.csv')]
    for src,dst in mapping:
        if (out/src).exists():shutil.copy2(out/src,rb/dst)
    for name in ['ch6_app_info.csv','ch6_component_inventory.csv','ch6_component_state_summary.csv','ch6_sdk_inventory.csv','ch5_protocol_evidence.csv','ch5_communication_inventory.csv','ch5_message_schema.csv','ch6_endpoint_source_statistics.csv','ch6_network_declaration_statistics.csv','ch6_same_core_variation_summary.csv','ch6_same_core_variation_members.csv','ch6_stage_changes.csv','ch6_stage_comparison_audit.csv','analysis_artifact_errors.csv']:
        if (out/name).exists():shutil.copy2(out/name,rb/name)
    z=out/'TRACE_SEMANTIC_REVIEW_BUNDLE.zip';tmp=z.with_suffix(z.suffix+'.tmp')
    with zipfile.ZipFile(tmp,'w',zipfile.ZIP_DEFLATED) as zz:
        for p in rb.rglob('*'):
            if p.is_file():zz.write(p,p.relative_to(rb))
    tmp.replace(z);return z

def _release_worker_memory():
    """Best-effort release of large per-sample allocations before worker reuse."""
    gc.collect()
    try:
        import ctypes
        libc=ctypes.CDLL(None)
        trim=getattr(libc,'malloc_trim',None)
        if trim is not None:trim(0)
    except Exception:
        pass


def _analyze_worker(s:Sample, project_root_text:str, checkpoint_path_text:str,resume=False):
    """Analyze one sample and commit its checkpoint *inside the worker*.

    If the supervisor is killed by
    OOM/session/host failure, an already-running worker can still finish its sample
    and atomically preserve the result. The parent receives only a small receipt,
    not the full endpoint/flow payload.
    """
    cp=Path(checkpoint_path_text);partial_path=_partial_file(cp)
    initial=_failed_result(s,'');initial['manifest'].update(analysis_status='partial',last_completed_phase='worker_started',stop_reason='input_fingerprint_in_progress')
    write_json(partial_path,{'version':VERSION,'input_tree':{},'result':initial})
    if os.environ.get('TRACE_TEST_SIGNATURE_DELAY_SAMPLE')==s.sample_id:
        time.sleep(float(os.environ.get('TRACE_TEST_SIGNATURE_DELAY_SECONDS','20')))
    input_tree=_sample_tree_signature(ArtifactPath(s.decompiled_root))
    if resume:
        cached=_load_checkpoint(cp,s,input_tree=input_tree)
        if cached is not None:
            try:partial_path.unlink()
            except FileNotFoundError:pass
            return {'sample_id':s.sample_id,'set_name':s.set_name,'category':s.category,'analysis_status':cached['manifest']['analysis_status'],
              'error':cached['manifest'].get('analysis_error','') if cached['manifest']['analysis_status']=='failed' else '',
              'traceback':'','checkpoint':str(cp),'worker_pid':os.getpid(),'resumed_checkpoint':1}
    def progress(result):
        write_json(partial_path,{'version':VERSION,'input_tree':input_tree,'result':result})
        delayed=os.environ.get('TRACE_TEST_DELAY_SAMPLE','')
        phase=os.environ.get('TRACE_TEST_DELAY_PHASE','metadata')
        if delayed==s.sample_id and result['manifest'].get('last_completed_phase')==phase:
            time.sleep(float(os.environ.get('TRACE_TEST_WORKER_DELAY_SECONDS','0') or 0))
    if not os.environ.get('TRACE_TEST_DELAY_SAMPLE'):
        delay=float(os.environ.get('TRACE_TEST_WORKER_DELAY_SECONDS','0') or 0)
        if delay>0:time.sleep(delay)
    error='';tb=''
    try:
        result=analyze_one(s,Path(project_root_text),progress=progress)
    except Exception as exc:
        error=repr(exc);tb=traceback.format_exc()[-6000:]
        try:result=json.loads(partial_path.read_text(encoding='utf-8'))['result']
        except (OSError,ValueError,KeyError):result=_failed_result(s,error)
        result['manifest'].update(analysis_status='failed',stop_reason='analysis_exception',analysis_error=error,core_analysis_ok=0)
        result['protocol']['analysis_status']='failed';result['topology']['analysis_status']='failed'
    _save_checkpoint(cp,s,result,input_tree=input_tree)
    try:partial_path.unlink()
    except FileNotFoundError:pass
    status=str(result.get('manifest',{}).get('analysis_status',''))
    receipt={'sample_id':s.sample_id,'set_name':s.set_name,'category':s.category,'analysis_status':status,'error':error,'traceback':tb,'checkpoint':checkpoint_path_text,'worker_pid':os.getpid()}
    # Drop the potentially large result before this worker picks up another sample.
    del result
    _release_worker_memory()
    return receipt




def _worker_process_entry(s:Sample, project_root_text:str, checkpoint_path_text:str, receipt_path_text:str,resume=False):
    """One OS process == one sample attempt.

    This removes the ProcessPoolExecutor failure cascade: an abrupt exit of one
    worker no longer invalidates every other worker/future.  The durable checkpoint
    remains the source of truth; the receipt is only a small supervisor progress
    message written after checkpoint commit.
    """
    if os.name=='posix':os.setsid()
    receipt_path=Path(receipt_path_text)
    # Deterministic crash injection is test-only and disabled in production.
    once=os.environ.get('TRACE_TEST_CRASH_ONCE_SAMPLE','')
    always=os.environ.get('TRACE_TEST_ALWAYS_CRASH_SAMPLE','')
    if s.sample_id==always:
        os._exit(97)
    if s.sample_id==once:
        marker=Path(checkpoint_path_text).with_suffix('.test_crash_once_done')
        try:
            fd=os.open(marker,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
            os._exit(96)
        except FileExistsError:
            pass
    try:
        receipt=_analyze_worker(s,project_root_text,checkpoint_path_text,resume=resume)
        write_json(receipt_path,{'ok':1,**receipt})
    except BaseException as exc:
        try:
            write_json(receipt_path,{'ok':0,'sample_id':s.sample_id,'set_name':s.set_name,'category':s.category,'error':repr(exc),'traceback':traceback.format_exc()[-6000:],'worker_pid':os.getpid()})
        except Exception:
            pass
        raise


def _sample_key_obj(s:Sample):
    return (s.set_name,s.category,s.sample_id)


def _terminate_sample_worker(proc):
    """Only terminate this worker's verified private process group."""
    if os.name=='posix':
        try:
            if os.getpgid(proc.pid)==proc.pid:
                os.killpg(proc.pid,signal.SIGKILL)
            elif proc.is_alive():proc.kill()
        except ProcessLookupError:pass
    elif proc.is_alive():proc.kill()
    proc.join(timeout=1)


def _partial_file(checkpoint_path):
    folder=checkpoint_path.parent.parent/'partial';folder.mkdir(exist_ok=True)
    return folder/checkpoint_path.name


def _timeout_checkpoint(sample,proc,checkpoint_path,elapsed,timeout):
    partial_path=_partial_file(checkpoint_path);payload={}
    try:payload=json.loads(partial_path.read_text(encoding='utf-8'))
    except (OSError,ValueError):pass
    result=payload.get('result') or _failed_result(sample,'sample_wall_clock_timeout')
    m=result['manifest']
    m.update(analysis_status='timeout',stop_reason='sample_wall_clock_timeout',
             sample_timeout_seconds=timeout,elapsed_seconds=round(elapsed,3),
             last_completed_phase=m.get('last_completed_phase','worker_start'),
             analysis_error='sample_wall_clock_timeout; previously completed stages retained')
    result['protocol']['analysis_status']='timeout';result['topology']['analysis_status']='timeout'
    _save_checkpoint(checkpoint_path,sample,result,input_tree=payload.get('input_tree') or {})
    write_json(partial_path,{'version':VERSION,'input_tree':payload.get('input_tree') or {},'result':result})
    return {'ok':1,'sample_id':sample.sample_id,'set_name':sample.set_name,'category':sample.category,
            'analysis_status':'timeout','error':'sample_wall_clock_timeout','traceback':'',
            'worker_pid':proc.pid,'checkpoint':str(checkpoint_path),'elapsed_seconds':round(elapsed,3)}


def _run_resilient_workers(samples,jobs,project_root,checkpoint_dir,out,completed_count,cached_count,
                           heartbeat_seconds,supervisor_pid,sample_timeout=1800,resume=False):
    """Independent processes, monotonic deadlines, isolated crash recovery."""
    ctx=multiprocessing.get_context('spawn');jobs=max(1,int(jobs))
    retry_limit=max(0,int(os.environ.get('TRACE_WORKER_CRASH_RETRIES','2') or 2))
    recovery_jobs=max(1,int(os.environ.get('TRACE_RECOVERY_JOBS','1') or 1))
    receipt_dir=out/'.worker_receipts';receipt_dir.mkdir(exist_ok=True)
    active={};attempts=Counter();receipts=[];crash_rows=[];deferred=[];last_heartbeat=0.

    def launch(sample):
        key=_sample_key_obj(sample);attempts[key]+=1;attempt=attempts[key]
        cp=_checkpoint_file(checkpoint_dir,sample);rp=receipt_dir/(cp.stem+f'.attempt{attempt}.json')
        for stale in (rp,_partial_file(cp)):
            try:stale.unlink()
            except FileNotFoundError:pass
        # Remove a previous failed/timeout checkpoint only for this new attempt.
        # A killed attempt must never fall back to an old checkpoint as success.
        if cp.is_file() and resume:
            prior=out/'partial'/('prior_'+cp.name)
            try:
                prior.unlink(missing_ok=True);os.link(cp,prior)
            except OSError:pass
        elif not resume:
            try:cp.unlink()
            except FileNotFoundError:pass
        proc=ctx.Process(target=_worker_process_entry,args=(sample,str(project_root),str(cp),str(rp),resume),name=f'trace-{sample.sample_id[:12]}')
        started=time.monotonic();proc.start()
        active[proc.pid]=(proc,sample,attempt,rp,cp,started)

    try:
        queue=deque(samples);recovery=False;final_unresolved=[]
        while True:
            limit=recovery_jobs if recovery else jobs
            while queue and len(active)<limit:launch(queue.popleft())
            finished=[]
            for pid,(proc,sample,attempt,rp,cp,started) in list(active.items()):
                elapsed=time.monotonic()-started
                # A committed checkpoint + receipt wins even if the worker is
                # still releasing memory. The deadline covers hash/metadata/flows
                # and checkpoint commit, not idle process teardown.
                row=None
                if rp.is_file():
                    try:row=json.loads(rp.read_text(encoding='utf-8'))
                    except (OSError,ValueError):pass
                committed=isinstance(row,dict) and int(row.get('ok') or 0)==1 and cp.is_file()
                if proc.is_alive() and not committed and elapsed<sample_timeout:continue
                if proc.is_alive() and committed:
                    proc.join(timeout=.1)
                    if proc.is_alive():_terminate_sample_worker(proc)
                elif proc.is_alive():
                    _terminate_sample_worker(proc)
                    receipts.append(_timeout_checkpoint(sample,proc,cp,elapsed,sample_timeout))
                    finished.append(pid);continue
                else:proc.join(timeout=0)
                finished.append(pid)
                if committed:
                    receipts.append(row)
                else:
                    crash_rows.append({'sample_id':sample.sample_id,'set_name':sample.set_name,'category':sample.category,
                        'decompiled_root':str(sample.decompiled_root),'attempt':attempt,'worker_pid':pid,'exitcode':proc.exitcode,
                        'error':(row or {}).get('error','worker exited before successful receipt'),'traceback':(row or {}).get('traceback','')})
                    if recovery:final_unresolved.append(sample)
                    elif attempt<=retry_limit:queue.append(sample)
                    else:deferred.append(sample)
            for pid in finished:
                entry=active.pop(pid)
                try:entry[3].unlink()
                except OSError:pass
            now=time.monotonic()
            if finished or now-last_heartbeat>=heartbeat_seconds:
                _write_progress(out,state='recovery' if recovery else 'analyzing',
                    completed_samples=completed_count+len(receipts),failed_samples=sum(bool(r.get('error')) for r in receipts),
                    timeout_samples=sum(r.get('analysis_status')=='timeout' for r in receipts),
                    sample_timeout_seconds=sample_timeout,running_process_count=len(active),running_future_count=len(active),
                    active_worker_pids=list(active),queued_sample_count=len(queue),queued_future_count=len(queue),
                    pending_samples=len(queue)+len(active)+len(deferred),worker_crash_count=len(crash_rows),
                    deferred_recovery_count=len(deferred),recovery_jobs=recovery_jobs,supervisor_pid=supervisor_pid)
                last_heartbeat=now
            if not queue and not active:
                if deferred and not recovery:
                    queue=deque(deferred);deferred=[];recovery=True
                else:break
            if not finished:time.sleep(min(.2,max(.02,heartbeat_seconds/10),sample_timeout/10))
        return receipts,crash_rows,final_unresolved
    finally:
        for proc,*_ in active.values():_terminate_sample_worker(proc)
        shutil.rmtree(receipt_dir,ignore_errors=True)


_CHECKPOINT_RELEVANT_HASH_EXT={
    '.java','.kt','.smali','.xml','.json','.txt','.properties','.yaml','.yml','.js','.dart','.html','.css','.cfg','.conf','.ini','.gradle',
    '.so','.dex','.arsc','.bin','.dat','.png','.webp','.jpg','.jpeg','.rsa','.dsa','.ec'
}

def _stream_sha256(path:Path,chunk=1024*1024):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda:f.read(chunk),b''):h.update(b)
    return h.digest()

def _sample_tree_signature(root:Path):
    """Fingerprint every file that can affect a TRACE result.

    Exact content SHA-256 is used for source/config/native/DEX/icon/certificate inputs.
    Size+mtime alone is retained only for file types the current analyzers never read.
    This costs one streaming read on resume, but avoids stale checkpoints when a
    reverse-analysis artifact is replaced while preserving its size/timestamp.
    """
    h=hashlib.sha256(); file_count=0; total_size=0; hashed_file_count=0
    root=ArtifactPath(root)
    files=sorted((p for p in root.rglob('*') if p.is_file()), key=lambda p:str(p.relative_to(root)))
    for p in files:
        try:st=p.stat();rel=str(p.relative_to(root)).replace('\\','/')
        except OSError:continue
        file_count+=1;total_size+=st.st_size
        h.update(rel.encode('utf-8','surrogateescape'));h.update(b'\0')
        h.update(str(st.st_size).encode());h.update(b'\0');h.update(str(st.st_mtime_ns).encode());h.update(b'\0')
        if p.suffix.lower() in _CHECKPOINT_RELEVANT_HASH_EXT or p.name=='AndroidManifest.xml':
            try:h.update(_stream_sha256(p));hashed_file_count+=1
            except OSError as exc:h.update(('UNREADABLE:'+str(exc)).encode('utf-8','replace'))
        h.update(b'\n')
    return {'signature':h.hexdigest(),'file_count':file_count,'total_size':total_size,'content_hashed_file_count':hashed_file_count,'mode':'path_size_mtime_ns+full_sha256_for_all_analysis_relevant_files'}

def _checkpoint_file(checkpoint_dir:Path, s:Sample):
    import hashlib
    token=hashlib.sha1(f"{s.set_name}\0{s.category}\0{s.sample_id}".encode('utf-8','replace')).hexdigest()[:12]
    safe=re.sub(r'[^A-Za-z0-9_.-]+','_',s.sample_id).strip('._') or 'sample'
    return checkpoint_dir/f"{s.set_name}__{s.category}__{safe[:90]}__{token}.json"


def _label_state(s):
    return {'include':int(s.include),'case_id':s.case_id,'source_ref':s.source_ref,'exclusion_reason':s.exclusion_reason,'label_origin':s.label_origin,
            'logical_sample_id':s.logical_sample_id,'sample_stage':s.sample_stage,'stage_order':s.stage_order,
            'raw_manifest_path':str(s.raw_manifest_path or ''),'raw_manifest_sha256':_stream_sha256(s.raw_manifest_path).hex() if s.raw_manifest_path else ''}

def _load_checkpoint(path:Path,s:Sample,allow_timeout=False,verify_input=True,input_tree=None):
    if not path.is_file(): return None
    try:
        d=json.loads(path.read_text(encoding='utf-8'))
        if d.get('version') != VERSION:return None
        if d.get('sample_id')!=s.sample_id or d.get('category')!=s.category or d.get('set_name')!=s.set_name:return None
        if Path(d.get('decompiled_root','')).resolve()!=s.decompiled_root.resolve():return None
        label_state=d.get('label_state') or {}
        expected=_label_state(s)
        if label_state!=expected:return None
        if d.get('result',{}).get('manifest',{}).get('analysis_status')=='timeout':
            return d['result'] if allow_timeout else None
        if verify_input:
            current=_sample_tree_signature(s.decompiled_root) if input_tree is None else input_tree
            saved=d.get('input_tree') or {}
            if saved.get('signature')!=current.get('signature'):return None
        return d.get('result') if isinstance(d.get('result'),dict) else None
    except Exception:return None


def _save_checkpoint(path:Path,s:Sample,result:dict,input_tree=None):
    payload={'version':VERSION,'sample_id':s.sample_id,'category':s.category,'set_name':s.set_name,'decompiled_root':str(s.decompiled_root.resolve()),'input_tree':_sample_tree_signature(s.decompiled_root) if input_tree is None else input_tree,'label_state':_label_state(s),'result':result}
    tmp=path.with_suffix(path.suffix+'.tmp')
    with tmp.open('w',encoding='utf-8') as f:
        json.dump(payload,f,ensure_ascii=False,default=str)
        f.flush();os.fsync(f.fileno())
    tmp.replace(path)


_GENERATED_PREFIXES=('ch5_','ch6_','analysis_','corpus_','cohort_','validation_','external_reference_')
_GENERATED_NAMES={'candidate_group_audit.csv','clustering_config.json','SUMMARY.json','TRACE_SEMANTIC_REVIEW_BUNDLE.zip','RUN_STATUS.json',
                 'recovered_network_targets.csv','local_network_targets.csv','network_targets_review_only.csv','symbolic_network_routes.csv','network_target_summary.json'}
_GENERATED_DIRS={'review_bundle','controls'}


def _prepare_output_dir(out:Path):
    """Remove stale finalized artifacts while preserving resumable checkpoints."""
    out.mkdir(parents=True,exist_ok=True)
    for p in list(out.iterdir()):
        if p.name=='checkpoints':continue
        if p.is_dir() and p.name in _GENERATED_DIRS:
            shutil.rmtree(p,ignore_errors=True);continue
        if p.is_file() and (p.name in _GENERATED_NAMES or p.name.startswith(_GENERATED_PREFIXES) or p.name.endswith('.tmp')):
            try:p.unlink()
            except OSError:pass


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _write_progress(out:Path,**fields):
    current={}
    path=out/'RUN_STATUS.json'
    if path.is_file():
        try:current=json.loads(path.read_text(encoding='utf-8'))
        except Exception:current={}
    current.update(fields);current['updated_at_utc']=_utc_now();write_json(path,current)


def _install_supervisor_signal_status(out:Path):
    previous={}
    def handler(signum,frame):
        try:_write_progress(out,state='interrupted_signal',signal=signum,supervisor_pid=os.getpid())
        finally:raise KeyboardInterrupt(f'supervisor received signal {signum}')
    for sig in (signal.SIGTERM,signal.SIGINT):
        try:previous[sig]=signal.getsignal(sig);signal.signal(sig,handler)
        except Exception:pass
    return previous

def _restore_supervisor_signals(previous):
    for sig,h in previous.items():
        try:signal.signal(sig,h)
        except Exception:pass


def run_pipeline(input_root:Path,out:Path,project_root:Path,labels=None,gt=None,jobs=10,archive=False,city_mmdb=None,asn_mmdb=None,external_reference=None,country_mmdb=None,default_set_name='malicious',benign_root=None,benign_labels=None,resume=False,sample_timeout=1800,default_category=None,compare_with=None,feature_baselines=None):
    # Explicit optional inputs must exist; a misspelled labels/GT/reference path
    # must not silently turn into an unlabeled or unvalidated analysis.
    for label,path in [('labels',labels),('validation_ground_truth',gt),('external_reference',external_reference),('benign_labels',benign_labels if benign_root else None),('feature_baselines',feature_baselines)]:
        if path and not Path(path).is_file():raise FileNotFoundError(f'{label} file does not exist: {path}')
    import math
    sample_timeout=float(sample_timeout)
    if not math.isfinite(sample_timeout) or sample_timeout<=0:raise ValueError('sample_timeout must be a finite positive number of seconds')
    previous=[]
    comparison_path=Path(compare_with) if compare_with else out/'ch6_stage_snapshots.json'
    if comparison_path.is_dir():comparison_path=comparison_path/'ch6_stage_snapshots.json'
    if comparison_path.is_file():
        previous=json.loads(comparison_path.read_text(encoding='utf-8'))
        if not isinstance(previous,list):raise ValueError('comparison snapshots must be a JSON list')
    elif compare_with:raise FileNotFoundError(f'comparison snapshots missing: {comparison_path}')
    for source in (input_root,benign_root):
        if source and (out.resolve().is_relative_to(Path(source).resolve()) or Path(source).resolve().is_relative_to(out.resolve())):
            raise ValueError('input/output trees must be separate, non-overlapping directories')
    samples=discover(input_root,labels,default_set_name=default_set_name,default_category=default_category)
    if benign_root:samples.extend(discover(Path(benign_root),benign_labels,default_set_name='benign',default_category=default_category))
    if not samples:raise RuntimeError('no decompiled samples discovered; check input layout/category/labels')
    validate_included_digest_uniqueness(samples)
    jobs=max(1,int(jobs));_prepare_output_dir(out)
    supervisor_pid=os.getpid();run_token=os.environ.get('TRACE_RUN_TOKEN','');heartbeat_seconds=max(0.2,float(os.environ.get('TRACE_HEARTBEAT_SECONDS','10') or 10))
    previous_signals=_install_supervisor_signal_status(out)
    _write_progress(out,state='discovering',version=VERSION,started_at_utc=_utc_now(),input_root=str(input_root),output_dir=str(out),jobs=jobs,supervisor_pid=supervisor_pid,supervisor_ppid=os.getppid(),run_token=run_token,heartbeat_seconds=heartbeat_seconds)
    seen_keys={}
    for s in samples:
        k=(s.set_name,s.category,s.sample_id.lower())
        prior=seen_keys.get(k)
        if prior and prior.decompiled_root.resolve()!=s.decompiled_root.resolve():
            raise RuntimeError(f'ambiguous sample across roots {k}: {prior.decompiled_root} vs {s.decompiled_root}')
        seen_keys[k]=s
    samples=list(seen_keys.values())
    validate_included_digest_uniqueness(samples)
    checkpoint_dir=out/'checkpoints';checkpoint_dir.mkdir(exist_ok=True)
    # Resume fingerprint checks must also run under the sample watchdog. Doing
    # them in the supervisor would let a slow/hung artifact block every sample.
    pending=list(samples);cached_count=0
    completed_count=cached_count;worker_failures=[]
    _write_progress(out,state='analyzing',discovered_samples=len(samples),cached_samples=cached_count,pending_samples=len(pending),completed_samples=completed_count,failed_samples=0,running_process_count=0,running_future_count=0,queued_sample_count=len(pending),queued_future_count=len(pending),supervisor_pid=supervisor_pid)
    try:
        if pending:
            receipts,transport_crashes,unresolved=_run_resilient_workers(pending,jobs,project_root,checkpoint_dir,out,completed_count,cached_count,heartbeat_seconds,supervisor_pid,sample_timeout=sample_timeout,resume=resume)
            cached_count=sum(int(r.get('resumed_checkpoint') or 0) for r in receipts)
            completed_count += len(receipts)
            for receipt in receipts:
                if receipt.get('error'):
                    worker_failures.append({'sample_id':receipt.get('sample_id',''),'set_name':receipt.get('set_name',''),'category':receipt.get('category',''),'decompiled_root':'','error':receipt.get('error',''),'traceback':receipt.get('traceback','')})
            # Keep infrastructure crashes separate from sample-analysis failures.
            if transport_crashes:
                write_csv(out/'analysis_worker_crashes.csv',transport_crashes)
            if unresolved:
                _write_progress(out,state='incomplete_worker_crashes',completed_samples=completed_count,failed_samples=len(worker_failures),unresolved_worker_crash_count=len(unresolved),unresolved_sample_ids=[x.sample_id for x in unresolved[:50]],supervisor_pid=supervisor_pid,claim_boundary='other samples completed independently; unresolved samples have no valid checkpoint and are not silently finalized')
        else:
            transport_crashes=[];unresolved=[]
        _write_progress(out,state='loading_checkpoints',completed_samples=completed_count,pending_samples=max(0,len(samples)-completed_count),supervisor_pid=supervisor_pid)
        # Load large results only after the worker pool has exited. This avoids the
        # memory peak where 100 workers and hundreds of completed result dictionaries
        # simultaneously occupied RAM in the supervisor.
        results=[];missing=[]
        unresolved_keys={_sample_key_obj(s) for s in unresolved}
        for sample in samples:
            if _sample_key_obj(sample) in unresolved_keys:
                missing.append(sample);continue
            result=_load_checkpoint(_checkpoint_file(checkpoint_dir,sample),sample,allow_timeout=True,verify_input=False)
            if result is None:
                missing.append(sample)
            else:results.append(result)
        if missing:
            _write_progress(out,state='incomplete_missing_checkpoints',missing_checkpoint_count=len(missing),missing_sample_ids=[x.sample_id for x in missing[:50]],supervisor_pid=supervisor_pid,claim_boundary='run is not finalized; restart with --resume')
            raise RuntimeError(f'{len(missing)} samples have no valid checkpoint after worker phase; restart with --resume')
        # Reconstruct the error table from durable checkpoints so cached failed
        # samples remain visible on resume.
        errors=list(worker_failures)
        seen_error={(x.get('set_name',''),x.get('category',''),x.get('sample_id','')) for x in errors}
        for result in results:
            m=result.get('manifest',{})
            if m.get('analysis_status') in {'failed','timeout'}:
                key=(m.get('set_name',''),m.get('category',''),m.get('sample_id',''))
                if key not in seen_error:
                    errors.append({'sample_id':m.get('sample_id',''),'set_name':m.get('set_name',''),'category':m.get('category',''),'decompiled_root':m.get('decompiled_root',''),'error':m.get('analysis_error','analysis_failed'),'traceback':''})
                    seen_error.add(key)
    except KeyboardInterrupt:
        _write_progress(out,state='interrupted',completed_samples=completed_count,failed_samples=len(worker_failures),pending_samples=max(0,len(samples)-completed_count),supervisor_pid=supervisor_pid)
        raise
    finally:
        _restore_supervisor_signals(previous_signals)
    results.sort(key=lambda x:(x['manifest'].get('set_name',''),x['manifest'].get('category',''),x['manifest']['sample_id']))
    manifest=[r['manifest'] for r in results]
    component_status=[{'sample_id':m['sample_id'],'set_name':m['set_name'],'category':m['category'],'analysis_status':m.get('analysis_status',''),'core_analysis_ok':m.get('core_analysis_ok',0),'legacy_analysis_ok':m.get('legacy_analysis_ok',0),'server_analysis_ok':m.get('server_analysis_ok',0),'legacy_error':m.get('legacy_error',''),'server_error':m.get('server_error',''),'claim_boundary':'partial/failed component status distinguishes unavailable analysis from evidence absence'} for m in manifest]
    for row,m in zip(component_status,manifest):row.update(stop_reason=m.get('stop_reason',''),last_completed_phase=m.get('last_completed_phase',''),sample_timeout_seconds=m.get('sample_timeout_seconds',''),elapsed_seconds=m.get('elapsed_seconds',''))
    partial_failures=[x for x in component_status if x.get('analysis_status') in {'partial','failed','timeout'}]
    def mkey(m): return (str(m.get('set_name','')),str(m.get('category','')),str(m.get('sample_id','')))
    included_keys={mkey(r) for r in manifest if int(r.get('include') or 0)==1}
    def result_included(r): return mkey(r['manifest']) in included_keys
    protocols=[r['protocol'] for r in results if result_included(r)]
    topology=[r['topology'] for r in results if result_included(r)]
    endpoints=[x for r in results if result_included(r) for x in r['endpoints']]
    raw_urls=[x for r in results if result_included(r) for x in r.get('raw_urls',[])]
    native_libraries=[x for r in results if result_included(r) for x in r.get('native_libraries',[])]
    flows=[x for r in results if result_included(r) for x in r['strict_flows']]
    meeting=[x for r in results if result_included(r) for x in r['meeting']]
    nfc=[x for r in results if result_included(r) for x in r['nfc']]
    preds=[x for r in results if result_included(r) for x in r['predictions']]
    ids=[x for r in results if result_included(r) for x in r['identifiers']]
    server=[]
    for r in results:
        if not result_included(r):continue
        for x in r['server'].get('linkages',[]):server.append({'set_name':r['manifest']['set_name'],**x})
    # Actual stop reasons come only from an attempted path reconstruction that
    # stopped, plus whole-sample analysis failure. Mere presence of reflection,
    # serializer, native or bridge syntax is a potential boundary marker and is
    # reported separately; calling those markers 'stop reasons' would overclaim.
    stop_rows=[]; boundary_rows=[]
    tech_by_key={(r.get('set_name',''),r.get('category',''),r.get('sample_id','')):r['tech_core'] for r in manifest}
    for r in results:
        sid=r['manifest']['sample_id']; m=r['manifest']
        if mkey(m) not in included_keys:continue
        for reason,n in r.get('boundary_markers',{}).items():
            boundary_rows.append({'sample_id':sid,'set_name':m['set_name'],'category':m['category'],'tech_core':m['tech_core'],'boundary_marker':reason,'evidence_count':n})
        if m.get('analysis_status') in {'failed','timeout'}:
            stop_rows.append({'sample_id':sid,'set_name':m['set_name'],'category':m['category'],'tech_core':m['tech_core'],'stop_reason':m.get('stop_reason') or 'analysis_failure','evidence_count':1})
        for x in r['meeting']+r['nfc']:
            if x.get('stop_reason'):
                stop_rows.append({'sample_id':sid,'set_name':m['set_name'],'category':m['category'],'tech_core':m['tech_core'],'stop_reason':x['stop_reason'],'evidence_count':1})
    stop_summary=[];dd=defaultdict(lambda:{'samples':set(),'evidence':0})
    for r in stop_rows:
        k=(r['set_name'],r['category'],r['tech_core'],r['stop_reason']);dd[k]['samples'].add(r['sample_id']);dd[k]['evidence']+=int(r['evidence_count'])
    for k,v in sorted(dd.items()):stop_summary.append({'set_name':k[0],'category':k[1],'tech_core':k[2],'stop_reason':k[3],'sample_count':len(v['samples']),'evidence_count':v['evidence']})
    boundary_summary=[];bd=defaultdict(lambda:{'samples':set(),'evidence':0})
    for r in boundary_rows:
        k=(r['set_name'],r['category'],r['tech_core'],r['boundary_marker']);bd[k]['samples'].add(r['sample_id']);bd[k]['evidence']+=int(r['evidence_count'])
    for k,v in sorted(bd.items()):
        boundary_summary.append({'set_name':k[0],'category':k[1],'tech_core':k[2],'boundary_marker':k[3],'sample_count':len(v['samples']),'evidence_count':v['evidence'],'claim_boundary':'potential static-analysis boundary marker observed in code; not evidence that this marker actually caused a particular path to stop'})
    # write ch5
    write_csv(out/'corpus_manifest.csv',manifest);write_csv(out/'cohort_exclusions.csv',[r for r in manifest if int(r.get('include') or 0)!=1]);write_csv(out/'analysis_errors.csv',errors);write_csv(out/'analysis_component_status.csv',component_status);write_csv(out/'analysis_partial_failures.csv',partial_failures)
    included_results=[r for r in results if result_included(r)]
    from .network_targets import tables as network_tables
    network_remote,network_local,network_pending,network_symbolic,network_summary=network_tables(included_results)
    write_csv(out/'recovered_network_targets.csv',network_remote)
    write_csv(out/'local_network_targets.csv',network_local)
    write_csv(out/'network_targets_review_only.csv',network_pending)
    write_csv(out/'symbolic_network_routes.csv',network_symbolic)
    write_json(out/'network_target_summary.json',network_summary)
    from .paper_inventory import tables as paper_tables
    paper_occ,paper_hosts,paper_samples,paper_summary=paper_tables(included_results,use_bound=True)
    write_csv(out/'paper_endpoint_evidence.csv',paper_occ)
    write_csv(out/'paper_hosts_deduplicated.csv',paper_hosts)
    write_csv(out/'paper_sample_coverage.csv',paper_samples)
    write_json(out/'paper_address_count_summary.json',paper_summary)
    write_csv(out/'derived_constant_inventory.csv',[x for r in included_results for x in r.get('derived_constants',[])])
    write_csv(out/'implementation_recovery_inventory.csv',[x for r in included_results for x in r.get('recovery_inventory',[])])
    write_csv(out/'ch6_app_info.csv',application_rows(included_results))
    component_rows=component_inventory(included_results)
    write_csv(out/'ch6_component_inventory.csv',component_rows)
    write_csv(out/'ch6_component_state_summary.csv',_component_state_summary(component_rows))
    write_csv(out/'ch6_sdk_inventory.csv',[s for r in included_results for s in r.get('sdk_inventory',[])])
    write_csv(out/'ch5_protocol_evidence.csv',[s for r in included_results for s in protocol_evidence_rows(r)])
    write_csv(out/'ch5_communication_inventory.csv',[s for r in included_results for s in communication_rows(r)])
    # Chapter 4.3 records application-side capabilities and protection markers;
    # reference deltas are only emitted when a versioned, source-backed profile
    # was explicitly supplied.
    baseline_rows=read_csv(Path(feature_baselines)) if feature_baselines else []
    ch4_features=application_feature_rows(included_results)
    write_csv(out/'ch4_application_feature_evidence.csv',ch4_features)
    write_csv(out/'ch4_protection_markers.csv',protection_marker_rows(included_results))
    ch4_differences=baseline_difference_rows(ch4_features,baseline_rows)
    write_csv(out/'ch4_feature_baseline_differences.csv',ch4_differences)
    ch4_readiness=baseline_readiness(included_results,baseline_rows,ch4_features)
    ch4_readiness['baseline_file']=str(feature_baselines or '')
    write_json(out/'ch4_baseline_comparison_status.json',ch4_readiness)
    # Chapter 5.2: one evidence-backed row per recovered client communication
    # component. Scheme-default ports are kept distinct from literal ports.
    ch5_channels=communication_channel_rows(included_results)
    write_csv(out/'ch5_communication_components.csv',ch5_channels)
    write_csv(out/'ch5_communication_component_summary.csv',channel_summary_rows(ch5_channels))
    # Chapter 5.3: session inputs, fields at client operations, declared schemas,
    # and provider project identifiers remain separate evidence types.
    write_csv(out/'ch5_session_data_evidence.csv',session_data_rows(included_results))
    ch5_platform=platform_configuration_rows(included_results)
    write_csv(out/'ch5_platform_configurations.csv',ch5_platform)
    write_csv(out/'ch5_platform_config_reuse.csv',platform_reuse_rows(ch5_platform))
    write_json(out/'ch5_validation_readiness.json',validation_readiness(included_results,gt))
    write_csv(out/'ch5_message_schema.csv',[s for r in included_results for s in r.get('message_fields',[])])
    ch5_chains=[s for r in included_results for s in r.get('message_chains',[])]
    parameters=[s for r in included_results for s in r.get('connection_parameters',[])]
    relations=[s for r in included_results for s in r.get('communication_relations',[])]
    from .ch5_measurements import communication_measurement_row, communication_measurement_summary
    measurements=[r.get('communication_measurement') or communication_measurement_row(
        r['manifest']['sample_id'],r['manifest']['set_name'],r['manifest']['category'],r['manifest'].get('tech_core',''),
        r.get('communication_relations',[]),r.get('connection_parameters',[]),r.get('receive_handlers',[]),r.get('native_value_boundaries',[])) for r in included_results]
    for measured,result in zip(measurements,included_results):
        measured['analysis_status']=result['manifest'].get('analysis_status','unknown')
    write_csv(out/'ch5_communication_measurements.csv',measurements)
    write_csv(out/'ch5_communication_measurement_summary.csv',communication_measurement_summary(measurements))
    write_csv(out/'ch5_connection_parameters.csv',parameters)
    write_csv(out/'ch5_connection_summary.csv',onboarding_summary_rows(parameters))
    write_csv(out/'ch5_communication_relations.csv',relations)
    write_csv(out/'ch5_communication_summary.csv',communication_summary_rows(relations))
    write_csv(out/'ch5_receive_handlers.csv',[s for r in included_results for s in r.get('receive_handlers',[])])
    write_csv(out/'ch5_native_value_boundaries.csv',[s for r in included_results for s in r.get('native_value_boundaries',[])])
    write_csv(out/'ch5_analysis_diagnostics.csv',[r['analysis_diagnostics'] for r in included_results if r.get('analysis_diagnostics')])
    write_csv(out/'ch5_message_chains.csv',ch5_chains)
    write_csv(out/'ch5_message_chains_dedup.csv',sink_semantic_dedup_rows(ch5_chains))
    write_csv(out/'ch5_message_chains_schema_strict.csv',[s for r in included_results for s in r.get('message_chains_schema_strict',[])])
    write_csv(out/'ch5_interprocedural_summary.csv',[s for r in included_results for s in r.get('interproc_summary',[])])
    ch5_depth=[r.get('recovery_depth') for r in included_results if r.get('recovery_depth')]
    write_csv(out/'ch5_recovery_depth.csv',ch5_depth)
    write_csv(out/'ch5_recovery_depth_summary.csv',sink_recovery_depth_summary_rows(ch5_depth))
    write_csv(out/'ch5_failure_taxonomy.csv',sink_failure_taxonomy_rows(ch5_depth))
    write_csv(out/'ch6_endpoint_source_statistics.csv',source_statistics(included_results))
    write_csv(out/'analysis_artifact_errors.csv',[s for r in results for s in r.get('artifact_errors',[])])
    observation_id=_utc_now();current_snapshots=snapshots([{**r,'api_paths_for_snapshot':_api_path_rows(r['endpoints'])} for r in included_results],observation_id)
    changes_rows,changes_audit=changes(current_snapshots,previous)
    write_json(out/'ch6_stage_snapshots.json',current_snapshots)
    history=out/'history';history.mkdir(exist_ok=True)
    write_json(history/(observation_id.replace(':','-')+'.json'),current_snapshots)
    write_csv(out/'ch6_stage_changes.csv',changes_rows);write_csv(out/'ch6_stage_comparison_audit.csv',changes_audit)
    write_csv(out/'ch5_protocol_usage.csv',protocols);write_csv(out/'ch5_protocol_summary.csv',_protocol_summary(protocols));write_csv(out/'ch5_protocol_combination_summary.csv',_protocol_combination_summary(protocols),fields=['set_name','category','protocol_combination_present','protocol_combination_endpoint_candidates','protocol_combination_confirmed','protocol_combination_workflow_confirmed','sample_count','claim_boundary'])
    write_csv(out/'ch5_data_flows.csv',flows);write_csv(out/'ch5_data_flow_summary.csv',_data_flow_summary(manifest,flows))
    write_csv(out/'ch5_topology.csv',topology);write_csv(out/'ch5_topology_summary.csv',_summary_count(topology,['set_name','category','topology']))
    write_csv(out/'ch5_meeting_paths.csv',meeting);write_csv(out/'ch5_meeting_path_summary.csv',_path_recovery_summary(manifest,meeting,'meeting','path_type',['remote_message_to_local_control','screen_source_to_rtc_publish','rtc_join:room_or_channel','rtc_join:auth_token','rtc_join:device_or_peer','rtc_join:session']))
    write_csv(out/'ch5_nfc_paths.csv',nfc);write_csv(out/'ch5_nfc_path_summary.csv',_path_recovery_summary(manifest,nfc,'nfc','direction',['local_card_data_to_network','network_to_phone_card_emulation','network_to_local_card_to_network']))
    write_csv(out/'ch5_server_coupling_paths.csv',server);write_csv(out/'ch5_stop_reason_summary.csv',stop_summary);write_csv(out/'ch5_boundary_marker_summary.csv',boundary_summary)
    # validation candidate stratification: disagreements prioritized
    val_candidates=sorted(preds,key=lambda x:(-(int(x['baseline_a'])!=int(x['trace'])),-(int(x['baseline_b'])!=int(x['trace'])),x['sample_id']))
    write_csv(out/'validation_predictions.csv',preds);write_csv(out/'validation_candidates_to_label.csv',val_candidates)
    joined,metrics,metrics_strat=_validation(preds,gt);write_csv(out/'ch5_validation.csv',joined);write_csv(out/'ch5_validation_metrics.csv',metrics);write_csv(out/'ch5_validation_metrics_stratified.csv',metrics_strat)
    # ch6 identity
    identity=[{k:v for k,v in r.items() if k not in {'input_path','decompiled_root'}} for r in manifest if mkey(r) in included_keys]
    write_csv(out/'ch6_technical_identity.csv',identity)
    # Keep three evidence layers separate:
    #   1) audit/raw occurrences (maximum recall, may contain references/noise),
    #   2) low-noise static artifacts (includes native/Flutter endpoints even when
    #      source-level value binding cannot be proven), and
    #   3) recovered_network_targets.csv (strict use-bound communication targets).
    # Include native-only endpoints in the normal URL/IOC outputs without
    # weakening the strict use-bound target layer or measurement tables.
    audit_dir=out/'audit';audit_dir.mkdir(exist_ok=True)
    audit_paper_occ,audit_paper_hosts,audit_paper_samples,audit_paper_summary=paper_tables(included_results)
    write_csv(audit_dir/'paper_endpoint_evidence.csv',audit_paper_occ)
    write_csv(audit_dir/'paper_hosts_deduplicated.csv',audit_paper_hosts)
    write_csv(audit_dir/'paper_sample_coverage.csv',audit_paper_samples)
    write_json(audit_dir/'paper_address_count_summary.json',audit_paper_summary)
    write_csv(audit_dir/'communication_candidates.csv',[s for r in included_results for s in communication_rows(r,audit=True)])
    audit_message=[]
    for r in included_results:
        mr=r.get('manifest',{}); rr=Path(mr.get('decompiled_root',''))
        if rr.is_dir():audit_message.extend(message_schema_rows(mr.get('sample_id',''),mr.get('set_name',''),mr.get('category',''),rr,audit=True))
    write_csv(audit_dir/'message_field_candidates.csv',audit_message)
    write_csv(audit_dir/'heuristic_url_candidates.csv',_url_inventory_rows(endpoints))
    write_csv(audit_dir/'heuristic_static_ioc_candidates.csv',_static_ioc_rows(endpoints))
    write_csv(audit_dir/'unbound_api_path_candidates.csv',_api_path_rows(endpoints))
    write_csv(audit_dir/'endpoint_occurrences.csv',endpoints)

    url_inventory,static_ioc,api_paths,static_endpoint_view=_merge_balanced_address_views(endpoints,network_remote)
    network_profiles=_sample_network_profiles(static_ioc,api_paths,identity)
    detection_profiles=_detection_profiles(network_profiles,static_ioc,api_paths,identity)
    implementation_profiles=_implementation_profiles(identity,url_inventory,native_libraries,api_paths)
    declaration_stats=network_declaration_statistics(static_endpoint_view)
    core_variation_summary,core_variation_members=_same_core_variation(identity,implementation_profiles,static_ioc,api_paths,component_rows)
    evidence_coverage=_sample_evidence_coverage(included_results,identity,static_endpoint_view,static_ioc,url_inventory,api_paths,component_rows,native_libraries,network_remote,network_local)
    write_csv(out/'ch6_endpoint_inventory.csv',static_endpoint_view);write_csv(out/'ch6_url_audit.csv',raw_urls);write_csv(out/'ch6_url_inventory.csv',url_inventory);write_csv(out/'ch6_native_library_inventory.csv',native_libraries);write_csv(out/'ch6_implementation_profile.csv',implementation_profiles);write_csv(out/'ch6_static_ioc.csv',static_ioc);write_csv(out/'ch6_api_paths.csv',api_paths);write_csv(out/'ch6_network_declaration_statistics.csv',declaration_stats);write_csv(out/'ch6_same_core_variation_summary.csv',core_variation_summary);write_csv(out/'ch6_same_core_variation_members.csv',core_variation_members);write_csv(out/'ch6_sample_evidence_coverage.csv',evidence_coverage);write_csv(out/'ch6_sample_network_profile.csv',network_profiles);write_csv(out/'ch6_detection_profile.csv',detection_profiles);eps=_endpoint_summary([e for e in static_endpoint_view if e.get('endpoint_kind')!='api_path']);write_csv(out/'ch6_endpoint_summary.csv',eps)
    infra=enrich(_operational_infrastructure_endpoints(endpoints),city_mmdb,asn_mmdb,country_mmdb);write_csv(out/'ch6_infrastructure.csv',infra)
    # summaries by country/asn org
    infra_sum=[]
    for (setn,cat),vals in sorted(_group2(infra,'set_name','category').items()):
        for field in ['country','region','asn','asn_organization']:
            c=Counter(str(r.get(field,'')) for r in vals if str(r.get(field,'')))
            lc=Counter(str(r.get(field,'')) for r in vals if str(r.get(field,'')) and int(r.get('connection_linked_sample_count') or 0)>0)
            for val,n in c.most_common():infra_sum.append({'set_name':setn,'category':cat,'dimension':field,'value':val,'unique_ip_count':n,'connection_linked_ip_count':lc.get(val,0),'claim_boundary':'IP counts within this study set/category; not prevalence, server lifetime, ownership, or actor attribution'})
    write_csv(out/'ch6_infrastructure_summary.csv',infra_sum)
    write_csv(out/'ch6_identifier_inventory.csv',ids);write_csv(out/'ch6_identifier_stats.csv',_identifier_stats(ids,tech_by_key))
    # clusters only malicious included, by stable technical features
    cl_input=[r for r in identity if r['set_name']=='malicious' and r.get('analysis_status') not in {'failed','timeout'}]
    groups,audit,config=complete_link(cl_input)
    write_csv(out/'ch6_sublineage_candidates.csv',groups);write_csv(out/'candidate_group_audit.csv',audit);write_json(out/'clustering_config.json',config);write_csv(out/'ch6_technical_summary.csv',_technical_summary(identity,groups))
    write_csv(out/'ch6_same_name_different_core.csv',_same_name_diff_core(cl_input));write_csv(out/'ch6_same_core_different_names.csv',_same_core_diff_names(cl_input))
    write_csv(out/'ch6_same_name_different_implementation.csv',same_name_diff_impl(cl_input,groups));write_csv(out/'ch6_same_implementation_different_names.csv',same_impl_diff_name(cl_input,groups))
    # identity changes per sublineage
    amap={(x.get('set_name',''),x.get('category',''),x['sample_id']):x for x in groups};g=defaultdict(list)
    for r in cl_input:
        key=(r.get('set_name',''),r.get('category',''),r['sample_id'])
        if key in amap:g[amap[key]['technical_sublineage_candidate']].append(r)
    chg=[]
    for gid,v in sorted(g.items()):
        dims={'app_name':len({x.get('application_label','') for x in v if x.get('application_label')}),'package':len({x.get('manifest_package','') for x in v if x.get('manifest_package')}),'main_activity':len({x.get('main_activity','') for x in v if x.get('main_activity')}),'certificate':len({x.get('cert_sha256','') for x in v if x.get('cert_sha256')}),'icon':len({x.get('icon_sha256','') for x in v if x.get('icon_sha256')}),'packaging_profile':len({x.get('packaging_profile','') for x in v if x.get('packaging_profile')}),'technical_version_evidence':len({x.get('technical_version_evidence','') for x in v if x.get('technical_version_evidence')})}
        changed=[k for k,n in dims.items() if n>1]
        chg.append({'technical_sublineage_candidate':gid,'category':v[0].get('category','') if v else '', 'tech_core':v[0].get('tech_core','') if v else '', 'sample_count':len(v),**{k+'_unique':n for k,n in dims.items()},'simultaneously_variable_dimension_count':len(changed),'simultaneously_variable_dimensions':';'.join(changed),'claim_boundary':'variation within technical sublineage; does not prove build-time random generation or actor identity'})
    write_csv(out/'ch6_identity_change_matrix.csv',chg)
    write_csv(out/'ch6_deployment_change_matrix.csv',_deployment_change_matrix(cl_input,groups,[e for e in endpoints if e.get('set_name')=='malicious'],[i for i in ids if i.get('set_name')=='malicious']))
    # Chapter 6.2: keep the figures focused on three differences with direct
    # measurement value: a target bound to a client operation, reuse of a host
    # pattern within a route/cluster, and a candidate RTC project identifier.
    # The companion CSV retains the detailed feature inventory for audit.
    dep_members,dep_summary=deployment_template_rows(included_results,groups,ch5_platform)
    write_csv(out/'ch6_deployment_template_members.csv',dep_members)
    write_csv(out/'ch6_deployment_template_summary.csv',dep_summary)
    route_heatmap=deployment_heatmap_rows(dep_members,'route')
    cluster_heatmap=deployment_heatmap_rows(dep_members,'cluster')
    write_csv(out/'ch6_route_deployment_heatmap.csv',route_heatmap)
    write_csv(out/'ch6_cluster_deployment_heatmap.csv',cluster_heatmap)
    ch6_deployment_heatmaps={
        'technical_route':write_heatmap_svg(route_heatmap,out/'ch6_route_deployment_heatmap.svg','Selected deployment differences by technical route',max_groups=10,
            focus_disagreements=True,focus_features=('use_bound_target','shared_hostname_template','platform_app_id')),
        'implementation_cluster':write_heatmap_svg(cluster_heatmap,out/'ch6_cluster_deployment_heatmap.svg','Selected deployment differences within implementation clusters',max_groups=10,
            focus_disagreements=True,focus_features=('use_bound_target','shared_hostname_template','platform_app_id')),
    }
    # Older candidate runs used Sankey filenames; remove only these generated
    # stale outputs so users do not mistake them for the current figures.
    for stale in out.glob('ch6_sankey_*'):
        if stale.is_file():stale.unlink()
    external_ref_summary=evaluate_external_reference(external_reference,identity,out)
    review=_review_candidates(manifest,protocols);write_csv(out/'cohort_review_candidates.csv',review)
    # controls mirror
    controls=out/'controls';controls.mkdir(exist_ok=True)
    for name in ['ch5_protocol_usage.csv','ch5_data_flows.csv','ch5_topology.csv','ch5_meeting_paths.csv','ch5_nfc_paths.csv']:
        rows=read_csv(out/name);write_csv(controls/name,[r for r in rows if r.get('set_name')=='benign'])
    reviewzip=_review_bundle(out)
    mmdb=reader_status(city_mmdb,asn_mmdb,country_mmdb)
    status_counts=Counter(m.get('analysis_status','') for m in manifest)
    summary={'version':VERSION,'discovered_samples':len(samples),'attempted_samples':len(results),'analyzed_samples':len(results),'analysis_complete_samples':status_counts.get('complete',0),'analysis_partial_samples':status_counts.get('partial',0),'analysis_failed_samples':status_counts.get('failed',0),'analysis_errors':len(errors),'included_samples':len(included_keys),'sample_parallel_jobs':jobs,'sample_executor':'ResilientSpawnScheduler','input_mode':'existing_decompiled_directories','jadx_invoked':False,'python_dependency_mode':'stdlib_only','third_party_python_required':False,'network_required':False,'resume_enabled':bool(resume),'checkpoint_dir':'checkpoints','checkpoint_input_signature':'path_size_mtime_ns+full_sha256_for_all_analysis_relevant_files','checkpoint_commit_location':'worker_before_receipt','checkpoint_compatible_versions':VERSION+' only; incompatible prior checkpoints are reanalyzed','supervisor_heartbeat_seconds':heartbeat_seconds,'supervisor_result_retention':'receipts_only_during_worker_phase','worker_failure_isolation':'one process per sample attempt; single worker crash does not invalidate other workers','worker_crash_retries':max(0,int(os.environ.get('TRACE_WORKER_CRASH_RETRIES','2') or 2)),'recovery_jobs':max(1,int(os.environ.get('TRACE_RECOVERY_JOBS','1') or 1)),'included_by_set_category':dict(Counter(f"{r['set_name']}:{r['category']}" for r in manifest if mkey(r) in included_keys)),**mmdb,'claim_boundaries':['failed samples remain in the included denominator and are explicitly marked analysis_failed rather than silently dropped','partial component failures are not interpreted as evidence absence','connection-linked endpoint != historical server liveness','strict source-to-network flow != recovered historical packet bytes','technical sublineage != actor/gang attribution','technical version evidence is context-bound descriptive evidence, not authoritative SDK inventory unless manually confirmed','current DNS is not historical DNS'],'chapter_feature_counts':{'ch4_feature_rows':len(ch4_features),'ch4_protection_marker_rows':len(read_csv(out/'ch4_protection_markers.csv')),'ch4_baseline_profiles':len(baseline_rows),'ch5_communication_components':len(ch5_channels),'ch5_session_data_rows':len(read_csv(out/'ch5_session_data_evidence.csv')),'ch5_platform_configuration_rows':len(ch5_platform),'ch6_deployment_cluster_rows':len(dep_summary),'ch6_deployment_heatmap_rows':len(route_heatmap)+len(cluster_heatmap),'ch6_deployment_heatmap_complete_samples':sum(int(r.get('eligible_for_deployment_prevalence') or 0) for r in dep_members)},'review_bundle':str(reviewzip.name),'external_reference_coverage':external_ref_summary}
    summary['ch6_deployment_heatmaps']=ch6_deployment_heatmaps
    if archive:
        z=out.parent/(out.name+'_RESULTS.zip');summary['results_archive']=str(z)
    summary.update(analysis_timeout_samples=status_counts.get('timeout',0),sample_timeout_seconds=sample_timeout,
      cached_samples=cached_count,resume_validation_location='sample_worker_under_watchdog',
      checkpoint_compatible_versions=VERSION+' only',timeout_policy='monotonic per-worker wall clock; kill private worker group only; no timeout retry cascade; --resume retries timed-out samples',
      sdk_presence_policy='canonical project namespaces/modules/dependencies; generic words never attribute vendors',
      stage_comparison_rows=len(changes_rows),stage_comparison_policy='explicit logical identity/order or exact-ID successive observations; no inferred build chronology')
    summary.update(primary_network_targets='recovered_network_targets.csv',network_target_counts=network_summary,
                   legacy_url_ioc_tables='low-noise static artifact inventories; strict use-bound targets remain recovered_network_targets.csv; no automatic blocking',
                   raw_address_audit='audit/endpoint_occurrences.csv; audit/heuristic_*; ch6_url_audit.csv; paper_endpoint_evidence.csv; not server counts')
    write_json(out/'SUMMARY.json',summary)
    _write_progress(out,state='finalizing',completed_samples=len(results),failed_samples=len(errors),included_samples=len(included_keys))
    if archive:
        tmp=z.with_suffix(z.suffix+'.tmp')
        with zipfile.ZipFile(tmp,'w',zipfile.ZIP_DEFLATED) as zz:
            for p in out.rglob('*'):
                if p.is_file() and p.name!='RUN_STATUS.json' and '_work' not in p.parts:zz.write(p,p.relative_to(out))
        tmp.replace(z)
    _write_progress(out,state='completed',completed_at_utc=_utc_now(),completed_samples=len(results),failed_samples=len(errors),cached_samples=cached_count,included_samples=len(included_keys),results_archive=str(z) if archive else '')
    return summary
