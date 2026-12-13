"""Partial implementation recovery with explicit symbolic/native boundaries."""
import re,json,bisect
from .artifacts import ArtifactPath
from .source_lex import lexical_spans,string_spans,bounded_evidence
from .scanner import _third_party_file,_reference_file

def recover(sample_id,set_name,category,root):
    root=ArtifactPath(root);rows=[];base={'sample_id':sample_id,'set_name':set_name,'category':category}
    route_name=re.compile(r'(?i)(?:url|uri|host|endpoint|server|broker|gateway|base_url|ws_url)')
    assignment=re.compile(r'(?P<name>[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*=\s*(?P<expr>[^;\n]{1,1500})')
    for p in root.rglob('*'):
        if not p.is_file() or p.suffix.lower() not in {'.java','.kt','.js','.dart'}:continue
        try:
            if p.stat().st_size>6*1024*1024:continue
            text=p.read_text(encoding='utf-8',errors='replace')
        except OSError:continue
        rel=str(p.relative_to(root)).replace('\\','/')
        if _third_party_file(rel) or _reference_file(rel):continue
        markers=[(m.start(),m.group(),'native_or_bridge_boundary') for m in re.finditer(
            r'\bnative\s+[\w.$<>\[\]]+\s+\w+\s*\([^;\n]*\)|@(?:UniJSMethod|JSMethod|JavascriptInterface)\b|System\.loadLibrary\s*\([^)]+\)',text)]
        spans=list(lexical_spans(text,p.suffix.lower()=='.js'));starts=[a for a,b,k in spans]
        def is_code(pos):
            index=bisect.bisect_right(starts,pos)-1
            return index<0 or not (spans[index][0]<=pos<spans[index][1])
        # Boundaries are declarations, not automatic source-to-network proof.
        for pos,value,kind in markers:
            if not is_code(pos):continue
            rows.append({**base,'record_type':kind,'relative_path':rel,'offset':pos,'offset_unit':'unicode_character',
                         'expression':bounded_evidence(value),'evidence_level':'static_bridge_or_native_declaration',
                         'stop_reason':'native_or_cross_language_body_not_reconstructed',
                         'claim_boundary':'bridge/ABI presence, not a confirmed application network flow'})
        if p.suffix.lower() not in {'.js','.dart','.java','.kt'}:continue
        # Report symbolic composition without inventing a host, order or value.
        for m in assignment.finditer(text):
            if not is_code(m.start()):continue
            name=m['name'];expr=m['expr']
            if not route_name.search(name) or len(expr)>1490:continue
            fixed=[expr[a:b] for a,b in string_spans(expr,javascript=p.suffix.lower()=='.js')]
            if not any(v.startswith(('/', 'http:', 'https:', 'ws:', 'wss:')) for v in fixed):continue
            if not any(op in expr for op in ('+','?','${')):continue
            masked=expr
            for a,b,_ in reversed(list(lexical_spans(expr,True))):masked=masked[:a]+' '*(b-a)+masked[b:]
            dependencies=sorted(set(re.findall(r'\b[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*',masked)) - {'var','let','const','return','null','true','false'})
            if not dependencies:continue
            rows.append({**base,'record_type':'symbolic_endpoint_composition','relative_path':rel,'offset':m.start('expr'),
                         'offset_unit':'unicode_character','name':name,'expression':bounded_evidence(expr),
                         'fixed_segments_json':json.dumps(fixed,ensure_ascii=False),'unresolved_dependencies_json':json.dumps(dependencies,ensure_ascii=False),
                         'protocol_candidates':';'.join(s for s in ('http','https','ws','wss') if any(v.startswith(s+':') for v in fixed)),
                         'evidence_level':'symbolic_assignment_only','concrete_host':'','stop_reason':'runtime_values_unresolved',
                         'claim_boundary':'conditional symbolic composition, not a concrete server or a proven connection'})
    return rows
