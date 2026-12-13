from __future__ import annotations
import csv, hashlib, json, os, re, shutil, subprocess, tempfile, zipfile, mmap
from pathlib import Path
from typing import Iterable, Mapping, Sequence

def md5_file(p: Path, chunk=1024*1024):
    h=hashlib.md5();
    with p.open('rb') as f:
        for b in iter(lambda:f.read(chunk), b''): h.update(b)
    return h.hexdigest()

def sha256_file(p: Path, chunk=1024*1024):
    h=hashlib.sha256();
    with p.open('rb') as f:
        for b in iter(lambda:f.read(chunk), b''): h.update(b)
    return h.hexdigest()


# Stable headers for intentionally empty deliverables. This prevents downstream pandas/R
# readers from failing with EmptyDataError and makes the one-click output contract usable
# even when a relation is absent in a particular corpus.
EMPTY_CSV_FIELDS={
 'ch5_native_value_boundaries.csv':['sample_id','set_name','category','technical_route','relative_path','line','native_method','argument_expression','value_bound','source_type','stop_boundary','claim_boundary'],
 'ch5_communication_measurements.csv':['sample_id','set_name','category','technical_route','request_execution_count','session_setup_count','send_api_count','send_value_binding_count','local_message_structure_count','send_field_origins_resolved_count','send_scalar_origin_resolved_count','send_nonconstant_origin_count','request_target_bound_count','send_target_bound_count','session_selector_count','session_selector_origin_resolved_count','session_selector_handoff_count','session_selector_mixed_origin_count','mqtt_topic_parameter_count','mqtt_topic_origin_resolved_count','mqtt_topic_static_count','mqtt_topic_user_input_count','mqtt_publish_broker_setup_candidate_count','user_input_connection_parameter_count','configured_connection_parameter_count','response_connection_parameter_count','persisted_connection_parameter_count','receive_callback_count','receive_registration_verified_count','receive_control_action_bound_count','native_value_handoff_count','known_library_relation_count','claim_boundary'],
 'ch5_communication_measurement_summary.csv':['set_name','scope','scope_value','sample_count','claim_boundary'],
 'ch6_url_audit.csv':['sample_id','set_name','category','url_raw','scheme','host','port','path','query','fragment','provenance','file','relative_path','file_type','in_assets','offset','offset_unit','encoding','parse_status','third_party_file','reference_reason','url_role','context'],
 'ch6_native_library_inventory.csv':['sample_id','set_name','category','so_filename','relative_path','abi','size_bytes','sha256','common_runtime_library','evidence'],
 'ch6_url_inventory.csv':['sample_id','set_name','category','url','scheme','host','port','path','query','role','confidence','provenance','file','line','offset','connection_linked','linkage_level','quality_reason','evidence_scope','use_bound'],
 'analysis_artifact_errors.csv':['sample_id','set_name','category','relative_path','errno','error'],
 'ch6_app_info.csv':['sample_id','set_name','category','analysis_status','app_name','packageName','versionName','versionCode','minSdk','targetSdk','permissions','components_json','application_enabled','abi','native_libs','sdk_dependencies','namespace_evidence','manifest_status','claim_boundary'],
 'ch6_sdk_inventory.csv':['sample_id','set_name','category','sdk','sdk_key','protocol_key','evidence_kind','evidence','version','version_status','distribution_status','relative_path','file_type','offset','offset_unit','context','claim_boundary'],
 'ch5_communication_inventory.csv':['sample_id','set_name','category','record_type','protocol','url','host','port','host_port','api_path','role','role_evidence','confirmation','relative_path','file_type','offset','offset_unit','context','evidence_scope','use_bound','claim_boundary'],
 'ch5_protocol_evidence.csv':['sample_id','set_name','category','protocol','present','confirmed','evidence_level','evidence','files','claim_boundary'],
 'ch5_message_schema.csv':['sample_id','set_name','category','record_type','field_name','field_role','http_method','api_path','local_symbol','declared_type','relative_path','file_type','line','offset','offset_unit','context','transform_chain','evidence_level','claim_boundary'],
 'ch5_message_chains.csv':['sample_id','set_name','category','technical_route','transport','session_semantics','payload_semantics','payload_source','source_type','schema_fields','serializer','encoding','compression','crypto','transform_chain','network_sink','endpoint_if_available','topic_expression','topic_argument_index','evidence_level','interprocedural_hops','stop_boundary','artifact_provenance','relative_path','line','sink_relative_path','sink_line','sink_location_status','payload_use_relative_path','payload_use_line','recovery_depth','evidence'],
 'ch5_message_chains_dedup.csv':['sample_id','set_name','category','technical_route','transport','session_semantics','payload_semantics','payload_source','source_type','schema_fields','serializer','encoding','compression','crypto','transform_chain','network_sink','endpoint_if_available','topic_expression','topic_argument_index','evidence_level','interprocedural_hops','stop_boundary','artifact_provenance','relative_path','line','sink_relative_path','sink_line','sink_location_status','payload_use_relative_path','payload_use_line','recovery_depth','evidence','occurrence_count','dedup_other_locations'],
 'ch5_message_chains_schema_strict.csv':['sample_id','set_name','category','source_kind','source_symbol','source_type','schema_fields','field_count','serialization_state','serializer_chain','encryption_state','crypto_chain','encoding_or_compression_chain','transform_chain','transport_protocol','transport_sink','source_file','source_method','sink_file','sink_method','interprocedural_hops','dispatch_chain','complete_schema_to_transport_chain','evidence_level','claim_boundary'],
 'ch5_recovery_depth.csv':['sample_id','set_name','category','technical_route','packaging_class','L0','L1','L2','L3','L4','L5','max_recovery_depth','message_chain_count','presence_count','reachable_use_count','bound_flow_count','complete_chain_count','stop_boundaries','claim_boundary'],
 'ch5_recovery_depth_summary.csv':['set_name','scope','scope_value','sample_count','L0_sample_count','L0_sample_fraction','L1_sample_count','L1_sample_fraction','L2_sample_count','L2_sample_fraction','L3_sample_count','L3_sample_fraction','L4_sample_count','L4_sample_fraction','L5_sample_count','L5_sample_fraction','bound_flow_sample_count','complete_chain_sample_count','claim_boundary'],
 'ch5_failure_taxonomy.csv':['set_name','category','technical_route','packaging_class','failure_or_boundary','sample_count','claim_boundary'],
 'ch5_interprocedural_summary.csv':['sample_id','set_name','category','application_source_files_indexed','class_count','method_count','call_site_count','resolved_call_site_count','direct_same_class_count','static_exact_count','constructed_receiver_exact_count','virtual_unique_count','virtual_allocation_exact_count','reflection_literal_exact_count','virtual_ambiguous_count','reflection_unresolved_count','sink_summary_binding_count','return_summary_binding_count','return_fixed_point_steps','max_resolved_return_hops','fixpoint_iterations','max_resolved_hops_to_sink','resource_cap_hit','claim_boundary'],
 'ch6_endpoint_source_statistics.csv':['sample_id','set_name','category','inventory','file_type','occurrence_count','count_basis'],
 'ch6_component_inventory.csv':['sample_id','set_name','category','tech_core','manifest_package','component_type','component_name','component_origin','declared_enabled','application_declared_enabled','effective_manifest_enabled','manifest_enabled_state','exported','permission','authorities','process','direct_boot_aware','isolated_process','foreground_service_type','stop_with_task','external_service','manifest_path','manifest_status','declaration_line','declaration_offset','offset_unit','implementation_present','implementation_relative_path','implementation_language','implementation_recovery_status','static_component_recovery_state','recovery_status','claim_boundary'],
 'ch6_component_state_summary.csv':['set_name','category','tech_core','component_type','component_origin','manifest_enabled_state','static_component_recovery_state','sample_count','component_count','claim_boundary'],
 'ch6_network_declaration_statistics.csv':['set_name','category','sample_id','endpoint_kind','canonical_value','host','port','scheme','best_role','best_confidence','occurrence_count','distinct_file_count','host_total_occurrence_count','host_distinct_canonical_value_count','use_bound_occurrence_count','actionable_occurrence_count','network_blockable_occurrence_count','evidence_tier','dominant_declaration_scope','declaration_scope_distribution','location_with_line_count','location_with_offset_count','provenance_distribution','file_type_distribution','source_files','locations_json','claim_boundary'],
 'ch6_same_core_variation_summary.csv':['set_name','category','tech_core','sample_count','variant_count','implementation_variant_count','deployment_variant_count','api_surface_variant_count','capability_variant_count','native_variant_count','variation_pattern','dominant_variant_sample_count','dominant_variant_fraction','variable_dimension_count','variable_dimensions','dimension_unique_counts_json','dimension_mode_values_json','claim_boundary'],
 'ch6_same_core_variation_members.csv':['sample_id','set_name','category','tech_core','variant_fingerprint','implementation_variant_id','deployment_variant_id','api_surface_variant_id','capability_variant_id','native_variant_id','implementation_method_class','packaging_profile','distinctive_so_filenames','network_hosts','network_ports','api_path_families','accessibility_state','screen_share_state','service_state_profile','variant_group_size','is_dominant_variant','changed_dimensions_vs_core_mode','claim_boundary'],
 'ch6_implementation_profile.csv':['sample_id','set_name','category','technology_family','named_tech_core','tech_attribution_level','subtype_seed','communication_substrate','architecture_profile','packaging_profile','control_evidence_level','screen_share_evidence_level','implementation_method_class','implementation_method_signature','capability_profile','native_library_count','unique_so_filename_count','all_so_filenames','distinctive_so_filenames','raw_url_occurrence_count','network_url_occurrence_count','application_url_occurrence_count','application_url_hosts','url_schemes','api_path_count','api_path_families','claim_boundary'],
 'ch6_sample_evidence_coverage.csv':['sample_id','set_name','category','analysis_status','tech_core','tech_attribution_level','raw_endpoint_count','low_noise_endpoint_count','static_ioc_count','url_inventory_count','api_path_count','use_bound_remote_target_count','local_network_target_count','message_schema_count','message_chain_count','complete_message_chain_count','strict_flow_count','interproc_max_hops','interproc_resource_cap_hit','boundary_marker_type_count','native_library_count','component_count','application_component_count','application_service_count','manifest_disabled_application_service_count','component_implementation_found_count','component_implementation_not_found_count','component_implementation_unknown_count','network_recovery_state','implementation_recovery_state','component_recovery_state','review_reasons','claim_boundary'],
 'ch6_stage_changes.csv':['logical_sample_id','set_name','category','before_sample_id','after_sample_id','before_stage','after_stage','before_observation','after_observation','comparison_kind','dimension','comparison_status','change','added_json','removed_json','before_json','after_json','claim_boundary'],
 'ch6_stage_comparison_audit.csv':['set_name','category','logical_sample_id','comparison_status','sample_ids'],
 'analysis_errors.csv':['sample_id','set_name','category','decompiled_root','error','traceback'],
 'analysis_component_status.csv':['sample_id','set_name','category','analysis_status','core_analysis_ok','legacy_analysis_ok','server_analysis_ok','legacy_error','server_error','claim_boundary'],
 'analysis_partial_failures.csv':['sample_id','set_name','category','analysis_status','legacy_error','server_error','claim_boundary'],
 'analysis_worker_crashes.csv':['sample_id','set_name','category','decompiled_root','attempt','worker_pid','exitcode','error','traceback'],
 'cohort_exclusions.csv':['sample_id','set_name','category','include','exclusion_reason'],
 'ch5_protocol_usage.csv':['sample_id','set_name','category','protocol_combination_present','protocol_combination_confirmed'],
 'ch5_protocol_summary.csv':['set_name','category','protocol','sample_total','fully_analyzed_sample_count','partial_or_failed_sample_count','present_sample_count','confirmed_sample_count','present_fraction','confirmed_fraction','claim_boundary'],
 'ch5_protocol_combination_summary.csv':['set_name','category','protocol_combination_present','protocol_combination_confirmed','sample_count'],
 'ch5_data_flows.csv':['sample_id','set_name','category','data_category','exact_source','source_origin','source_file','source_method','source_line','transform','protocol','sink','sink_line','direction','evidence_level','path','stop_reason','variables','interprocedural_hops','dispatch_chain','sink_file','sink_method'],
 'ch5_data_flow_summary.csv':['set_name','category','data_category','protocol','direction','sample_total','fully_analyzed_sample_count','partial_or_failed_sample_count','sample_count','sample_fraction','claim_boundary'],
 'ch5_topology.csv':['sample_id','set_name','category','topology','topology_evidence_level','confirmed_components','candidate_topology','observed_components','claim_boundary'],
 'ch5_topology_summary.csv':['set_name','category','topology','sample_count'],
 'ch5_meeting_paths.csv':['sample_id','set_name','category','path_type','confirmed','source','sink','file','method','source_line','sink_line','evidence_level','path','stop_reason'],
 'ch5_meeting_path_summary.csv':['set_name','category','path_type','sample_total','fully_analyzed_sample_count','partial_or_failed_sample_count','confirmed_sample_count','sample_count','stopped_sample_count','no_confirmed_relation_sample_count','no_path_candidate_row_sample_count','confirmed_fraction','claim_boundary'],
 'ch5_nfc_paths.csv':['sample_id','set_name','category','direction','confirmed','source','sink','file','method','source_line','sink_line','evidence_level','path','stop_reason'],
 'ch5_nfc_path_summary.csv':['set_name','category','direction','sample_total','fully_analyzed_sample_count','partial_or_failed_sample_count','confirmed_sample_count','sample_count','stopped_sample_count','no_confirmed_relation_sample_count','no_path_candidate_row_sample_count','confirmed_fraction','claim_boundary'],
 'ch5_server_coupling_paths.csv':['set_name','sample_id','category','linkage_type','binding_semantic','service_role','source_expression','sink_call','file','method','source_line','sink_line','evidence_level','path'],
 'ch5_stop_reason_summary.csv':['set_name','category','tech_core','stop_reason','sample_count','evidence_count'],
 'ch5_boundary_marker_summary.csv':['set_name','category','tech_core','boundary_marker','sample_count','evidence_count','claim_boundary'],
 'validation_predictions.csv':['sample_id','set_name','category','relation_type','data_category','baseline_a','baseline_b','trace','validation_scope'],
 'validation_candidates_to_label.csv':['sample_id','set_name','category','relation_type','data_category','baseline_a','baseline_b','trace','validation_scope'],
 'ch5_validation.csv':['sample_id','set_name','category','relation_type','data_category','baseline_a','baseline_b','trace','ground_truth','annotation_note','gt_source_present','prediction_row_present'],
 'ch5_validation_metrics.csv':['metric_scope','scope_value','system','n','tp','fp','tn','fn','precision','recall','f1','claim_boundary'],
 'ch5_validation_metrics_stratified.csv':['metric_scope','scope_value','system','n','tp','fp','tn','fn','precision','recall','f1','claim_boundary'],
 'ch6_endpoint_inventory.csv':['sample_id','set_name','category','endpoint_raw','canonical_value','endpoint_kind','scheme','host','port','provenance','file','class_name','method','line','offset','context','version_like_noise_candidate','domain_noise_candidate','domain_noise_reason','connection_linked','linkage_level','linkage_evidence','native_network_capable_file','native_network_symbols','ip_scope','is_global_ip','endpoint_confidence','endpoint_role','actionable_static_ioc','network_blockable','quality_reason','evidence_scope','use_bound'],
 'ch6_static_ioc.csv':['sample_id','set_name','category','endpoint_kind','scheme','host','port','representative_value','confidence','role','network_blockable','occurrence_count','provenance','files','evidence','contexts','evidence_scope','use_bound'],
 'ch6_api_paths.csv':['sample_id','set_name','category','api_path','confidence','occurrence_count','provenance','files','contexts','evidence_scope','use_bound','endpoint_bound','bound_endpoints'],
 'ch6_detection_profile.csv':['sample_id','set_name','category','technology_family','named_tech_core','tech_attribution_level','communication_substrate','architecture_profile','packaging_profile','control_plane_model','high_confidence_endpoint_count','network_blockable_endpoint_count','remote_control_transport_candidate_count','remote_control_transport_endpoint_candidates','endpoint_roles','endpoint_provenance','static_endpoints','api_path_count','api_path_roles','api_paths','accessibility_state','screen_share_state','remote_message_to_local_control_confirmed','screen_source_to_rtc_publish_confirmed','rtc_join_context_complete','strict_workflow_relations','claim_boundary'],
 'ch6_endpoint_summary.csv':['sample_id','set_name','category','host','port','endpoint_kind','occurrence_count','provenance','connection_linked','best_linkage_level','files','contexts','version_like_occurrences','domain_noise_occurrences'],
 'ch6_infrastructure.csv':['set_name','category','ip','ip_version','ip_scope','is_global_ip','sample_count','connection_linked_sample_count','sample_ids','connection_linked_sample_ids','country','country_iso_code','registered_country','registered_country_iso_code','continent','continent_code','region','city','latitude','longitude','time_zone','accuracy_radius_km','asn','asn_organization','provider_candidate','provider_semantics','geo_mmdb_source','asn_mmdb_source','mmdb_lookup_status','mmdb_lookup_notes','claim_boundary'],
 'ch6_infrastructure_summary.csv':['set_name','category','dimension','value','unique_ip_count','connection_linked_ip_count','claim_boundary'],
 'ch6_identifier_inventory.csv':['sample_id','set_name','category','identifier_type','value','location','evidence','length','letters','digits','other','letter_fraction','digit_fraction','other_fraction','charset_class','shape','template','generation_api_sample_evidence'],
 'ch6_identifier_stats.csv':['set_name','category','tech_core','identifier_type','sample_count_with_value','sample_value_rows','unique_values','reused_values','reuse_sample_fraction','dominant_value_sample_fraction','within_core_change_fraction','median_length','median_letter_fraction','median_digit_fraction','median_other_fraction','charset_classes','templates','shapes','claim_boundary'],
 'ch6_sublineage_candidates.csv':['sample_id','set_name','category','tech_core','technical_sublineage_candidate','group_size','group_confirmed','failure_reason'],
 'candidate_group_audit.csv':['candidate_group','category','tech_core','size','confirmed','failure_reason','min_internal_similarity','mean_internal_similarity','min_evidence_weight','threshold','required_evidence_weight','required_comparable_features','members'],
 'ch6_same_name_different_core.csv':['category','application_label','sample_count','tech_core_count','tech_core_distribution','sample_ids','claim_boundary'],
 'ch6_same_core_different_names.csv':['category','tech_core','sample_count','name_count','name_distribution','claim_boundary'],
 'ch6_same_name_different_implementation.csv':['category','application_label','sample_count','implementation_count','implementations','sample_ids','claim_boundary'],
 'ch6_same_implementation_different_names.csv':['category','technical_sublineage_candidate','sample_count','name_count','application_labels','sample_ids','claim_boundary'],
 'ch6_identity_change_matrix.csv':['technical_sublineage_candidate','category','tech_core','sample_count','app_name_unique','package_unique','main_activity_unique','certificate_unique','icon_unique','packaging_profile_unique','technical_version_evidence_unique','simultaneously_variable_dimension_count','simultaneously_variable_dimensions','claim_boundary'],
 'ch6_deployment_change_matrix.csv':['technical_sublineage_candidate','category','tech_core','group_confirmed','sample_count','endpoint_artifact_sample_count','connection_linked_endpoint_sample_count','connection_linked_ip_unique','connection_linked_domain_unique','variable_dimension_count','variable_dimensions','claim_boundary'],
 'cohort_review_candidates.csv':['sample_id','set_name','category','application_label','manifest_package','tech_core','technical_version_evidence','review_reason','automatic_action','claim_boundary'],
 'external_reference_coverage.csv':['reference_id','app_family','matched','match_level','match_basis','matched_sample_count','matched_sample_ids','matched_tech_cores','claim_boundary'],
 'external_reference_family_coverage.csv':['app_family','reference_item_count','covered','matched_sample_ids','matched_tech_cores','claim_boundary'],
}

EMPTY_CSV_FIELDS['ch6_endpoint_inventory.csv'].extend(['relative_path','file_type','in_assets','offset_unit','encoding'])

EMPTY_CSV_FIELDS.update({
 'recovered_network_targets.csv':['sample_id','set_name','category','host','port','scheme','api_path','query_template','query_keys_json','url_template','dynamic_parameters','target_kind','origin','binding_evidence','http_method','relative_path','offset','offset_unit','file_type','source_sha256','evidence_locations_json','source_occurrence_count','runtime_contact','claim_boundary'],
 'local_network_targets.csv':['sample_id','host','port','url_template','target_kind','binding_evidence','relative_path','offset','offset_unit','evidence_locations_json'],
 'network_targets_review_only.csv':['sample_id','host','port','url_template','relative_path','offset','offset_unit','evidence','source_sha256','context'],
 'symbolic_network_routes.csv':['sample_id','url_template','target_kind','relative_path','offset','offset_unit','source_sha256','expression','name','stop_reason','concrete_host','claim_boundary'],
 'paper_endpoint_evidence.csv':['sample_id','set_name','category','host','canonical_endpoint','evidence_layer','relative_path','offset','offset_unit'],
 'paper_hosts_deduplicated.csv':['sample_id','set_name','category','host','evidence_layer','occurrence_count','unique_canonical_endpoints'],
 'paper_sample_coverage.csv':['sample_id','set_name','category','analysis_status','address_occurrences','raw_unique_hosts'],
 'derived_constant_inventory.csv':['sample_id','set_name','category','record_type','relative_path','status','stop_reason','offset','offset_unit','encoded_call','decoded_constant','source_sha256'],
 'implementation_recovery_inventory.csv':['sample_id','set_name','category','record_type','relative_path','offset','offset_unit','expression','evidence_level','stop_reason','claim_boundary'],
 'ch4_application_feature_evidence.csv':['sample_id','set_name','category','tech_core','feature','observation','witness_count','witness_files','evidence_levels','visibility','claim_boundary'],
 'ch4_protection_markers.csv':['sample_id','set_name','category','tech_core','marker_family','marker','relative_path','line','file_type','evidence_level','claim_boundary'],
 'ch4_feature_baseline_differences.csv':['sample_id','set_name','category','tech_core','feature','observation','baseline_id','baseline_version','baseline_state','difference','baseline_evidence','claim_boundary'],
 'ch5_communication_components.csv':['sample_id','set_name','category','tech_core','communication_component_id','transport','component_role_candidate','role_evidence','operation_types','network_target','network_target_role','url_or_target_template','schemes','explicit_ports','scheme_default_ports','unresolved_port_states','port_evidence','logical_selectors','visible_message_fields','callsite_count','callsites_json','source_value_evidence_json','code_ownership','coexisting_components_in_app','failover_or_backup','claim_boundary'],
 'ch5_communication_component_summary.csv':['sample_id','set_name','category','communication_component_count','transports','component_roles','components_with_target_count','components_with_explicit_port_count','components_with_inferred_default_port_count','multi_transport_co_presence','co_presence_does_not_prove_failover','claim_boundary'],
 'ch5_session_data_evidence.csv':['sample_id','set_name','category','tech_core','observation_type','field_role','field_name','literal_value','value_sha256','value_redacted','source_type','is_fixed','expression','transport','api','file','line','evidence_level','stop_boundary','claim_boundary'],
 'ch5_platform_configurations.csv':['sample_id','set_name','category','tech_core','platform_sdk','configuration_type','value','value_sha256','literal_or_resolved','sensitive_value_redacted','placeholder_value','evidence_kind','binding_status','relative_path','line','file_type','evidence_excerpt','claim_boundary'],
 'ch5_platform_config_reuse.csv':['set_name','category','platform_sdk','configuration_type','value_sha256','sample_count','sample_ids','tech_cores','locations','claim_boundary'],
 'ch6_deployment_template_members.csv':['sample_id','set_name','category','analysis_status','eligible_for_deployment_prevalence','tech_core','technical_sublineage_candidate','cluster_confirmed','application_label','package_name','sdk_version_evidence','use_bound_host_count','hosts_json','hostname_templates_json','use_bound_ipv4_count','ipv4_json','path_template_count','path_templates_json','deployment_template_count','deployment_templates_json','network_entrance_count','network_entrances_json','explicit_port_values','endpoint_declaration_layers','platform_configuration_rows','app_id_sha256_values','claim_boundary'],
 'ch6_deployment_template_summary.csv':['technical_sublineage_candidate','category','tech_core','sample_count','confirmed_cluster','use_bound_host_count','host_template_count','use_bound_ipv4_count','path_template_count','deployment_template_count','network_entrance_count','explicit_port_count','app_id_configuration_fingerprint_count','endpoint_source_layers','sample_ids','claim_boundary'],
 'ch6_route_deployment_heatmap.csv':['group_type','group_id','category','tech_core','technical_sublineage_candidate','feature','feature_label','sample_count','sample_count_with_feature','prevalence_pct','claim_boundary'],
 'ch6_cluster_deployment_heatmap.csv':['group_type','group_id','category','tech_core','technical_sublineage_candidate','feature','feature_label','sample_count','sample_count_with_feature','prevalence_pct','claim_boundary'],
})

# Unicode General_Category=Cc consists of the C0 and C1 control ranges.
# Precomputing their visible escapes avoids a Unicode category lookup for every
# character in every CSV cell while preserving the historical output exactly.
_CSV_CONTROL_TRANSLATION = {
    codepoint: f'\\x{codepoint:02x}'
    for start, end in ((0x00, 0x20), (0x7f, 0xa0))
    for codepoint in range(start, end)
}

def write_csv(path: Path, rows: Sequence[Mapping], fields=None):
    """Write a CSV atomically so an interrupted finalization never leaves a half file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if not isinstance(rows, list):
        rows=list(rows)
    if fields is None:
        fields=list(EMPTY_CSV_FIELDS.get(path.name,[]))
        seen=set(fields)
        for r in rows:
            for k in r:
                if k not in seen: seen.add(k); fields.append(k)
    tmp=path.with_name(path.name+'.tmp')
    with tmp.open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore'); w.writeheader()
        # Native/binary context can contain NUL and other C0/C1 control bytes.
        # Preserve their location as visible escapes instead of aborting an
        # otherwise complete corpus report or emitting unsafe multiline cells.
        def csv_safe(value):
            if not isinstance(value,str):return value
            return value.translate(_CSV_CONTROL_TRANSLATION)
        w.writerows({key:csv_safe(value) for key,value in row.items()} for row in rows)
        f.flush(); os.fsync(f.fileno())
    tmp.replace(path)

def read_csv(path: Path):
    if not path.exists(): return []
    with path.open('r',newline='',encoding='utf-8-sig') as f: return list(csv.DictReader(f))

def write_json(path: Path, obj):
    """Write JSON atomically for resumable/background server runs."""
    path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_name(path.name+'.tmp')
    with tmp.open('w',encoding='utf-8') as f:
        json.dump(obj,f,ensure_ascii=False,indent=2)
        f.flush(); os.fsync(f.fileno())
    tmp.replace(path)

def run(cmd, *, cwd=None, timeout=None, check=True, env=None):
    cp=subprocess.run([str(x) for x in cmd],cwd=cwd,timeout=timeout,text=True,capture_output=True,env=env)
    if check and cp.returncode!=0:
        raise RuntimeError(f"command failed rc={cp.returncode}: {' '.join(map(str,cmd))}\nSTDOUT:\n{cp.stdout[-4000:]}\nSTDERR:\n{cp.stderr[-4000:]}")
    return cp

def printable_strings(data: bytes, min_len=4, detailed=False):
    # ASCII + simple UTF-16LE/BE printable strings.  The BE branch matters for
    # native/config blobs produced by some packers and avoids silently missing
    # hard-coded endpoints that are not stored as ordinary ASCII.
    for m in re.finditer(rb'[\x20-\x7e]{%d,}'%min_len,data):
        row=(m.start(), m.group().decode('ascii','ignore'))
        yield (*row,'ascii') if detailed else row
    rx_le=re.compile((rb'(?:[\x20-\x7e]\x00){%d,}'%min_len))
    for m in rx_le.finditer(data):
        row=(m.start(), m.group().decode('utf-16le','ignore'))
        yield (*row,'utf-16le') if detailed else row
    rx_be=re.compile((rb'(?:\x00[\x20-\x7e]){%d,}'%min_len))
    for m in rx_be.finditer(data):
        row=(m.start(), m.group().decode('utf-16be','ignore'))
        yield (*row,'utf-16be') if detailed else row

def printable_strings_file(path: Path, min_len=4, detailed=False):
    """Yield printable strings from a binary without loading the whole file.

    Native libraries and DEX files in the real corpus can be hundreds of megabytes.
    mmap keeps the scan bounded by the OS page cache instead of allocating one giant
    Python bytes object per worker. The returned offsets are byte offsets in the file.
    """
    try:
        with path.open('rb') as f:
            size=os.fstat(f.fileno()).st_size
            if size <= 0:
                return
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                yield from printable_strings(mm, min_len=min_len,detailed=detailed)
    except (OSError, ValueError):
        return

def read_prefix(path: Path, limit: int):
    """Read at most *limit* bytes; unlike Path.read_bytes()[:limit], no full-file allocation."""
    with path.open('rb') as f:
        return f.read(max(0, int(limit)))

def safe_rel(p: Path, root: Path):
    try:return str(p.relative_to(root))
    except:return str(p)

def norm_bool(v, default=1):
    if v is None or str(v).strip()=='': return default
    return 0 if str(v).strip().lower() in {'0','false','no','exclude','n'} else 1

def shape(s: str):
    out=[]; last=None
    for c in s:
        t='A' if c.isupper() else 'a' if c.islower() else '9' if c.isdigit() else c
        if t!=last: out.append(t); last=t
    return ''.join(out)

def ratio(n,d): return (float(n)/d) if d else 0.0

def charset_class(s: str):
    """Coarse, descriptive character-set class for identity fields."""
    if not s:return 'empty'
    has_ascii_alpha=any(('A'<=c<='Z') or ('a'<=c<='z') for c in s)
    has_digit=any(c.isdigit() for c in s)
    has_cjk=any('\u3400'<=c<='\u9fff' for c in s)
    has_other_alpha=any(c.isalpha() and not (('A'<=c<='Z') or ('a'<=c<='z')) and not ('\u3400'<=c<='\u9fff') for c in s)
    has_symbol=any(not c.isalnum() for c in s)
    kinds=sum(bool(x) for x in [has_ascii_alpha,has_digit,has_cjk,has_other_alpha,has_symbol])
    if has_ascii_alpha and not any([has_digit,has_cjk,has_other_alpha,has_symbol]):return 'ascii_alpha'
    if has_digit and not any([has_ascii_alpha,has_cjk,has_other_alpha,has_symbol]):return 'digits'
    if has_cjk and not any([has_ascii_alpha,has_digit,has_other_alpha,has_symbol]):return 'cjk'
    if has_ascii_alpha and has_digit and not any([has_cjk,has_other_alpha,has_symbol]):return 'ascii_alnum'
    return 'mixed'

def identifier_template(s: str):
    """Normalize runs for repeated-template analysis; not a randomness detector.

    Examples: abc1.def2.ghi3 -> a9.a9.a9, 示例12 -> 中9.
    The template deliberately collapses run lengths so it captures construction shape,
    not exact identity.
    """
    out=[];last=None
    for c in s:
        if 'A'<=c<='Z':t='A'
        elif 'a'<=c<='z':t='a'
        elif c.isdigit():t='9'
        elif '\u3400'<=c<='\u9fff':t='中'
        elif c.isalpha():t='L'
        else:t=c
        if t!=last:out.append(t);last=t
    return ''.join(out)
