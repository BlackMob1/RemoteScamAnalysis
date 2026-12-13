#!/usr/bin/env python3
"""Build analyst-facing summary tables from existing TRACE checkpoints.

This is a report-only path: it never scans the original reverse-analysis tree and
never invents evidence missing from the checkpoint JSON. Older checkpoint schemas
may therefore leave newly-added declaration-location fields blank.
"""
from __future__ import annotations
import argparse,json,sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
if str(ROOT/'src') not in sys.path: sys.path.insert(0,str(ROOT/'src'))

from trace_analysis.pipeline import (_merge_balanced_address_views,_implementation_profiles,
                                  _same_core_variation,_component_state_summary,_sample_evidence_coverage)
from trace_analysis.inventory import component_inventory,network_declaration_statistics
from trace_analysis.util import write_csv,write_json
from trace_analysis import ANALYSIS_ID
from trace_analysis.network_targets import tables as network_tables


def _load(checkpoint_dir:Path):
    results=[];versions=set();files=[];invalid=[]
    for p in sorted(checkpoint_dir.rglob('*.json')):
        try:d=json.loads(p.read_text(encoding='utf-8'))
        except Exception as exc:
            invalid.append({'file':str(p),'reason':'json_parse_error:'+type(exc).__name__});continue
        if not isinstance(d,dict) or not isinstance(d.get('result'),dict) or not isinstance(d['result'].get('manifest'),dict):
            invalid.append({'file':str(p),'reason':'not_trace_checkpoint'});continue
        m=d['result']['manifest']
        if not m.get('sample_id'):
            invalid.append({'file':str(p),'reason':'missing_sample_id'});continue
        versions.add(str(d.get('version') or 'unknown'));results.append(d['result']);files.append(str(p))
    return results,versions,files,invalid


def build_reports(checkpoint_dir:Path,out:Path,allow_mixed_versions=False):
    checkpoint_dir=Path(checkpoint_dir);out=Path(out)
    if not checkpoint_dir.is_dir():raise FileNotFoundError(checkpoint_dir)
    results,versions,files,invalid=_load(checkpoint_dir)
    if not results:raise RuntimeError('no TRACE checkpoint JSON with result.manifest found')
    if len(versions)>1 and not allow_mixed_versions:
        raise RuntimeError('multiple checkpoint versions found: '+','.join(sorted(versions))+'; use --allow-mixed-versions only for descriptive cross-version reporting')
    out.mkdir(parents=True,exist_ok=True)
    identity=[r['manifest'] for r in results]
    endpoints=[e for r in results for e in r.get('endpoints',[])]
    libs=[e for r in results for e in r.get('native_libraries',[])]
    message_fields=[e for r in results for e in r.get('message_fields',[])]
    message_chains=[e for r in results for e in r.get('message_chains',[])]
    interproc_summary=[e for r in results for e in r.get('interproc_summary',[])]
    network_remote,network_local,_pending,_symbolic,_network_summary=network_tables(results)
    urls,iocs,paths,endpoint_view=_merge_balanced_address_views(endpoints,network_remote)
    components=component_inventory(results)
    profiles=_implementation_profiles(identity,urls,libs,paths)
    declarations=network_declaration_statistics(endpoint_view)
    variation_summary,variation_members=_same_core_variation(identity,profiles,iocs,paths,components)
    coverage=_sample_evidence_coverage(results,identity,endpoint_view,iocs,urls,paths,components,libs,network_remote,network_local)
    write_csv(out/'ch6_component_inventory.csv',components)
    write_csv(out/'ch6_component_state_summary.csv',_component_state_summary(components))
    write_csv(out/'ch6_network_declaration_statistics.csv',declarations)
    write_csv(out/'ch6_implementation_profile.csv',profiles)
    write_csv(out/'ch6_same_core_variation_summary.csv',variation_summary)
    write_csv(out/'ch6_same_core_variation_members.csv',variation_members)
    write_csv(out/'ch6_sample_evidence_coverage.csv',coverage)
    write_csv(out/'ch5_message_schema.csv',message_fields)
    write_csv(out/'ch5_message_chains.csv',message_chains)
    write_csv(out/'ch5_interprocedural_summary.csv',interproc_summary)
    write_csv(out/'ch6_static_ioc.csv',iocs)
    write_csv(out/'ch6_url_inventory.csv',urls)
    write_csv(out/'ch6_api_paths.csv',paths)
    write_json(out/'REPORT_SUMMARY.json',{
        'report_tool_version':ANALYSIS_ID,'source_checkpoint_versions':sorted(versions),
        'checkpoint_file_count':len(files),'sample_count':len(results),'invalid_json_count':len(invalid),
        'low_noise_endpoint_occurrence_count':len(endpoint_view),'static_ioc_count':len(iocs),
        'url_inventory_count':len(urls),'api_path_count':len(paths),'component_count':len(components),
        'message_schema_count':len(message_fields),'message_chain_count':len(message_chains),'interprocedural_summary_count':len(interproc_summary),'use_bound_remote_target_count':len(network_remote),'local_network_target_count':len(network_local),
        'network_declaration_group_count':len(declarations),'same_core_group_count':len(variation_summary),'sample_evidence_coverage_count':len(coverage),
        'claim_boundary':'report-only reconstruction from checkpoint JSON; no original reverse-analysis files are rescanned, so evidence absent from checkpoints cannot be recovered and older checkpoints may lack newly-added source-location fields',
        'invalid_inputs':invalid[:1000],
    })
    return out


def main(argv=None):
    ap=argparse.ArgumentParser()
    ap.add_argument('checkpoint_dir')
    ap.add_argument('output_dir')
    ap.add_argument('--allow-mixed-versions',action='store_true')
    ns=ap.parse_args(argv)
    out=build_reports(Path(ns.checkpoint_dir),Path(ns.output_dir),ns.allow_mixed_versions)
    print('REPORT_FROM_CHECKPOINTS_OK',out)

if __name__=='__main__':main()
