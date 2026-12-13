"""Application-side feature and hardening evidence for Chapter 4.3.

The module records observations separately from reference comparisons. A feature
absence in a packed or incomplete sample is never called a deletion.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Mapping, Sequence

from .scanner import _third_party_file

FEATURES = (
    'rtc_session_setup', 'rtc_media_publish', 'screen_capture',
    'remote_message_to_local_control', 'accessibility_control',
    'nfc_reader', 'nfc_hce', 'network_message_relay',
)

PROTECTION_MARKERS = {
    'debugger_detection': re.compile(r'\b(?:isDebuggerConnected|TracerPid|ptrace|Debug\.WAITING|Debug\.waitingForDebugger)\b', re.I),
    'emulator_environment_check': re.compile(r'\b(?:ro\.kernel\.qemu|goldfish|ranchu|isEmulator|Build\.FINGERPRINT|Build\.HARDWARE)\b', re.I),
    'root_or_hook_detection': re.compile(r'\b(?:magisk|xposed|frida|substrate|su\s+-c|/system/xbin/su)\b', re.I),
    'tamper_signature_check': re.compile(r'\b(?:tamper|signature\s*(?:check|verify)|verifySignature|integrityCheck)\b', re.I),
}
_SOURCE_SUFFIXES = {'.java', '.kt', '.smali', '.dart', '.js', '.xml', '.json', '.properties', '.cfg', '.conf', '.ini'}
_MAX_BYTES = 4 * 1024 * 1024


def application_feature_rows(results: Sequence[dict]) -> list[dict]:
    rows = []
    for result in results:
        m = result.get('manifest', {})
        sid = m.get('sample_id', '')
        category = m.get('category', '')
        evidence: dict[str, list[dict]] = {key: [] for key in FEATURES}
        for row in result.get('meeting', []):
            if not int(row.get('confirmed') or 0):
                continue
            kind = row.get('path_type', '')
            feature = ('rtc_session_setup' if kind.startswith('rtc_join:') else
                       'remote_message_to_local_control' if kind == 'remote_message_to_local_control' else
                       'rtc_media_publish' if kind == 'screen_source_to_rtc_publish' else '')
            if feature and not _third_party_file(row.get('file', '')):
                evidence[feature].append(row)
        # A typed provider publish call establishes media publication even when
        # this slice cannot link it to a screen-capture source.
        for row in result.get('communication_relations', []):
            sink = str(row.get('network_sink', ''))
            if (row.get('communication_operation') == 'payload_send'
                    and sink.endswith('ZegoExpressEngine.startPublishingStream')
                    and row.get('code_scope') in {'application_owned', 'application_scope_candidate'}):
                evidence['rtc_media_publish'].append({
                    'relative_path': row.get('relative_path', ''), 'line': row.get('line', ''),
                    'evidence_level': 'typed_rtc_media_publish_call',
                    'scope': row.get('code_scope', ''),
                })
        if m.get('screen_capture_code_present'):
            evidence['screen_capture'].append({'file': ';'.join(filter(None, str(m.get('screen_capture_evidence_files', '')).split(';'))), 'evidence_level':m.get('screen_capture_evidence_level','code_present')})
        if m.get('ui_actuator_confirmed') or m.get('gesture_or_global_action_confirmed') or m.get('node_action_confirmed'):
            evidence['accessibility_control'].append({'file':m.get('accessibility_evidence_files',''), 'evidence_level':m.get('control_evidence_level','marker_present')})
        for row in result.get('nfc', []):
            if not int(row.get('confirmed') or 0) or _third_party_file(row.get('file', '')):
                continue
            direction = str(row.get('direction', '')).lower()
            text = (direction+' '+str(row.get('source',''))+' '+str(row.get('sink',''))).lower()
            if (direction in {'local_card_data_to_network', 'network_to_local_card_to_network'}
                    or any(term in text for term in ('reader', 'transceive'))):
                evidence['nfc_reader'].append(row)
            if any(term in text for term in ('hce', 'hostapduservice', 'processcommandapdu')):
                evidence['nfc_hce'].append(row)
        for row in result.get('communication_relations', []):
            if (row.get('communication_operation') != 'payload_send'
                    or row.get('transport','').lower() not in {'websocket','mqtt','socket','socket/tls','datagram'}):
                continue
            if row.get('code_scope') in {'application_owned', 'application_scope_candidate'}:
                evidence['network_message_relay'].append(row)
        for feature in FEATURES:
            witnesses = evidence[feature]
            rows.append({
                'sample_id':sid,'set_name':m.get('set_name',''),'category':category,
                'tech_core':m.get('named_tech_core') or m.get('tech_core',''),
                'feature':feature,'observation':('observed_with_application_path' if witnesses else 'not_recovered'),
                'witness_count':len(witnesses),
                'witness_files':';'.join(sorted({str(x.get('file') or x.get('relative_path') or '') for x in witnesses if x.get('file') or x.get('relative_path')})),
                'evidence_levels':';'.join(sorted({str(x.get('evidence_level') or '') for x in witnesses if x.get('evidence_level')})),
                'application_scope_evidence':';'.join(sorted({str(x.get('scope') or '') for x in witnesses if x.get('scope')})),
                'visibility':('partial_or_protected' if m.get('packaging_profile') else ('manifest_or_source_incomplete' if m.get('analysis_status') in {'partial','failed','timeout'} else 'visible_static_artifacts')),
                'claim_boundary':'static application-scope evidence; candidate ownership is not confirmed; not proof of runtime reachability or remote delivery; not_recovered is not feature absence',
            })
    return rows


def protection_marker_rows(results: Sequence[dict]) -> list[dict]:
    out = []
    for result in results:
        m = result.get('manifest', {}); root = Path(str(m.get('decompiled_root') or ''))
        if not root.is_dir():
            continue
        for path in root.rglob('*'):
            if not path.is_file() or path.suffix.lower() not in _SOURCE_SUFFIXES or _third_party_file(path.as_posix()):
                continue
            try:
                if path.stat().st_size > _MAX_BYTES:
                    continue
                lines = path.read_text(encoding='utf-8', errors='ignore').splitlines()
            except OSError:
                continue
            relative = path.relative_to(root).as_posix()
            for number, line in enumerate(lines, 1):
                for marker, pattern in PROTECTION_MARKERS.items():
                    hit = pattern.search(line)
                    if hit:
                        out.append({'sample_id':m.get('sample_id',''),'set_name':m.get('set_name',''),'category':m.get('category',''),
                                    'tech_core':m.get('named_tech_core') or m.get('tech_core',''),'marker_family':marker,
                                    'marker':hit.group(0),'relative_path':relative,'line':number,'file_type':path.suffix.lower(),
                                    'evidence_level':'code_or_string_marker','claim_boundary':'marker indicates a candidate check only; execution and protective effect are unverified'})
    return out


def baseline_difference_rows(feature_rows: Sequence[dict], baseline_rows: Sequence[Mapping]) -> list[dict]:
    """Compare application observations to an explicitly measured reference catalog.

    Catalog schema: baseline_id, tech_core, feature, observed_state (present or
    absent), evidence_file, evidence_line, baseline_version. An optional
    target_sample_id scopes a profile row to one exact sample; scoped rows are
    never extrapolated to other samples. Only a verified absent state can yield
    an added-feature candidate. Sample non-observation is always reported as
    unknown because static visibility can be incomplete.
    """
    catalog: dict[tuple[str, str], list[Mapping]] = {}
    for reference in baseline_rows:
        key = (str(reference.get('tech_core','')).strip(), str(reference.get('feature','')).strip())
        if key[0] and key[1]:
            catalog.setdefault(key, []).append(reference)
    out=[]
    for row in feature_rows:
        all_refs=catalog.get((str(row.get('tech_core','')),str(row.get('feature',''))),[])
        sid=str(row.get('sample_id','')).strip()
        refs=[ref for ref in all_refs
              if not str(ref.get('target_sample_id','')).strip()
              or str(ref.get('target_sample_id','')).strip()==sid]
        if not refs:
            out.append({**row,'baseline_id':'','baseline_version':'',
                        'baseline_state':'outside_target_scope' if all_refs else 'not_supplied',
                        'difference':'not_comparable','baseline_evidence':'',
                        'claim_boundary':('baseline is scoped to different sample_id(s); no extrapolation' if all_refs else
                                          'no paired original-version feature evidence supplied; no deletion/addition claim')})
            continue
        for ref in refs:
            base=str(ref.get('observed_state','')).strip().lower()
            sample_seen=str(row.get('observation','')).startswith('observed_with_application')
            if base=='absent' and sample_seen: difference='application_addition_candidate'
            elif base=='present' and sample_seen: difference='retained_or_reimplemented'
            elif base=='present' and not sample_seen: difference='not_recovered_in_sample'
            elif base=='absent' and not sample_seen: difference='unresolved_sample_visibility'
            else: difference='baseline_state_unresolved'
            out.append({**row,'baseline_id':ref.get('baseline_id',''),'baseline_version':ref.get('baseline_version',''),
                        'baseline_state':base or 'unknown','difference':difference,
                        'baseline_evidence':f"{ref.get('evidence_file','')}:{ref.get('evidence_line','')}",
                        'claim_boundary':'candidate code difference against a versioned baseline; absence in a packed sample remains unresolved'})
    return out


def baseline_readiness(results: Sequence[dict], baseline_rows: Sequence[Mapping], feature_rows: Sequence[dict] | None = None) -> dict:
    feature_rows=list(feature_rows) if feature_rows is not None else application_feature_rows(results)
    comparable=[r for r in baseline_rows
                if r.get('baseline_id') and str(r.get('observed_state','')).strip().lower() in {'present','absent'}]
    comparable_observations=sum(any(
        str(ref.get('tech_core','')).strip()==str(row.get('tech_core','')).strip()
        and str(ref.get('feature','')).strip()==str(row.get('feature','')).strip()
        and (not str(ref.get('target_sample_id','')).strip()
             or str(ref.get('target_sample_id','')).strip()==str(row.get('sample_id','')).strip())
        for ref in comparable) for row in feature_rows)
    return {'sample_count':len(results),'baseline_profile_rows':len(baseline_rows),
            'feature_observation_rows':len(feature_rows),'comparable_feature_observation_rows':comparable_observations,
            'not_comparable_feature_observation_rows':len(feature_rows)-comparable_observations,
            'baseline_state_values':sorted({str(r.get('observed_state','')) for r in baseline_rows}),
            'status':'usable_reference_profiles_supplied' if baseline_rows else 'reference_profiles_missing',
            'required_profile_columns':['baseline_id','tech_core','feature','observed_state','evidence_file','evidence_line','baseline_version','target_sample_id (optional exact sample scope)'],
            'claim_boundary':'route/API presence does not substitute for a version-matched original application; missing baseline rows stay unresolved'}
