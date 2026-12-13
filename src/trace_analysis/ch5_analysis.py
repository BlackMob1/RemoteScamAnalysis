"""One TRACE Chapter-5 entry point used by both runners and checkpoints."""
from __future__ import annotations
import json
import time

from .ch5_backward import message_chain_rows, recovery_depth_row
from .ch5_onboarding import onboarding_rows
from .ch5_communication import communication_relation_rows
from .ch5_measurements import communication_measurement_row


def analyze_communication(sample_id, set_name, category, root, technical_route=''):
    started=time.perf_counter()
    chains = message_chain_rows(sample_id, set_name, category, root, technical_route)
    chain_end=time.perf_counter()
    parameters = onboarding_rows(sample_id, set_name, category, root, technical_route, chains)
    parameter_end=time.perf_counter()
    from .ch5_receive import receive_rows
    received = receive_rows(sample_id, set_name, category, root, technical_route)
    from .ch5_native_boundary import native_boundary_rows
    native_boundaries = native_boundary_rows(sample_id, set_name, category, root, technical_route)
    relations = communication_relation_rows(chains, parameters)
    stage_by_call={(r.get('relative_path',''),int(r.get('line') or 0),r.get('network_sink','')):r.get('communication_stage','unresolved') for r in relations}
    for row in chains:
        key=(row.get('relative_path',''),int(row.get('line') or 0),row.get('network_sink',''))
        row['communication_stage']=stage_by_call.get(key,'unresolved')
    from .interproc import project_flow_index
    from .ch5_socket import socket_diagnostic_stats
    graph=project_flow_index(root).summary_row(sample_id,set_name,category)
    socket=socket_diagnostic_stats(root)
    depth=recovery_depth_row(sample_id,set_name,category,technical_route,chains,root=root)
    boundaries=set(filter(None,depth['stop_boundaries'].split(';')))
    if graph['resource_cap_hit'] or socket.get('resource_cap_hit'):boundaries.add('resource_cap')
    if graph['source_read_failures'] or socket.get('source_read_failures'):boundaries.add('decompilation_loss')
    if graph.get('virtual_ambiguous_count'):boundaries.add('ambiguous_dispatch')
    depth['stop_boundaries']=';'.join(sorted(boundaries))
    return {
        'message_chains': chains,
        'recovery_depth': depth,
        'connection_parameters': parameters,
        'communication_relations': relations,
        'receive_handlers': received,
        'native_value_boundaries': native_boundaries,
        'communication_measurement': communication_measurement_row(
            sample_id, set_name, category, technical_route, relations, parameters, received, native_boundaries),
        'analysis_diagnostics':{'sample_id':sample_id,'set_name':set_name,'category':category,
            'chain_seconds':round(chain_end-started,4),'parameter_seconds':round(parameter_end-chain_end,4),
            'receive_relation_seconds':round(time.perf_counter()-parameter_end,4),
            'interproc_resource_cap_hit':graph['resource_cap_hit'],'socket_resource_cap_hit':socket.get('resource_cap_hit',0),
            'interproc_stats_json':json.dumps(graph,ensure_ascii=False),'socket_stats_json':json.dumps(socket,ensure_ascii=False)},
    }
