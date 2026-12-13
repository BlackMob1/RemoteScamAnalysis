"""Separate local message construction from recovered original value origins.

Legacy depth/evidence labels remain diagnostic. Explicit origin counts prevent
a visible serializer, constant header or field expression from being presented
as an end-to-end business flow.
"""
from __future__ import annotations
import json
import re
from pathlib import Path


def qualify_field_sources(rows, root):
    from .ch5_backward import _method_blocks, _safe_text, _code_mask, _call_content, _split_args, _line_of
    from .ch5_onboarding import classify_value
    root=Path(root);documents={}
    for row in rows:
        try:bindings=json.loads(row.get('field_bindings_json') or '[]')
        except (ValueError,TypeError):bindings=[]
        body_bindings=None
        if 'body_field_bindings_json' in row:
            try:body_bindings=json.loads(row['body_field_bindings_json'])
            except (ValueError,TypeError):body_bindings=[]
        partition_valid=body_bindings is not None and bindings[:len(body_bindings)]==body_bindings
        origins=[]
        rel=str(row.get('payload_use_relative_path') or row.get('relative_path',''))
        path=root/rel
        if bindings and path.suffix in {'.java','.kt'} and path.is_file():
            if rel not in documents:
                text=_safe_text(path);documents[rel]=(text,_method_blocks(path,root))
            text,blocks=documents[rel]
            line=int(row.get('payload_use_line') or row.get('line') or 0)
            candidates=[b for b in blocks if _line_of(text,b.start)<=line<=_line_of(text,b.end)]
            block=min(candidates,key=lambda b:b.end-b.start) if candidates else None
            lines=[0]+[m.end() for m in re.finditer('\n',text)]
            cutoff=lines[line] if 0<line<len(lines) else len(text)
            prefix=text[block.start:cutoff] if block else ''
            code=_code_mask(prefix)
            for binding_index,(name,expr) in enumerate(bindings):
                positions=[]
                header=partition_valid and binding_index>=len(body_bindings)
                if header:
                    # Header and body can have the same name/expression while
                    # reading it at different times. Their occurrences differ.
                    for m in re.finditer(r'\.\s*(?:header|addHeader)\s*\(',code):
                        raw,_end=_call_content(prefix,code.find('(',m.start()));args=_split_args(raw)
                        if len(args)==2 and args[0].strip('"\'')==name and args[1].strip()==expr.strip():
                            positions.append(block.start+code.find('(',m.start())+1+raw.rfind(args[1]))
                # Original JSON value read. Wire key and value must both match.
                for m in ([] if header else re.finditer(r'\.\s*put\s*\(',code)):
                    raw,_end=_call_content(prefix,code.find('(',m.start()));args=_split_args(raw)
                    if len(args)==2 and args[0].strip('"\'')==name.rsplit('.',1)[-1] and args[1].strip()==expr.strip():
                        positions.append(block.start+code.find('(',m.start())+1+raw.rfind(args[1]))
                # Original explicit DTO/session field assignment.
                for m in ([] if header else re.finditer(r'\.\s*'+re.escape(name)+r'\s*=(?!=)\s*([^;]+);',code)):
                    raw=prefix[m.start(1):m.end(1)].strip()
                    if raw==expr.strip():positions.append(block.start+m.start(1))
                origin={'source_type':'unknown','is_fixed':0,'fixed_value':'','provenance_evidence':'[]','stop_boundary':'source_use_location_not_recovered'}
                if len(set(positions))==1:
                    pos=positions[0]
                    origin=classify_value(root,rel,_line_of(text,pos),expr,use_offset=pos)
                elif not positions and not header:
                    # Only an actual argument of this API can supply a direct
                    # field origin. Nearby constructor inputs cannot establish
                    # the value of a later serialized/mutated object.
                    sink_name=re.search(r'(?:^|\.)([A-Za-z_$][\w$]*)$',str(row.get('network_sink') or ''))
                    if sink_name:
                        for m in re.finditer(r'\.\s*'+re.escape(sink_name.group(1))+r'\s*\(',code):
                            opening=code.find('(',m.start());raw,_end=_call_content(prefix,opening)
                            args=_split_args(raw)
                            if _line_of(text,block.start+m.start())==line and expr.strip() in args and raw.count(expr)==1:
                                pos=block.start+opening+1+raw.find(expr)
                                origin=classify_value(root,rel,line,expr,use_offset=pos)
                origins.append({'field':name,'expression':expr,**origin})
        row['field_sources_json']=json.dumps(origins,ensure_ascii=False)
        payload_bindings=bindings
        payload_origins=origins
        if 'body_field_bindings_json' in row:
            payload_bindings=body_bindings or []
            payload_origins=origins[:len(payload_bindings)] if partition_valid else []
            row['body_field_sources_json']=json.dumps(payload_origins,ensure_ascii=False)
        known=[x for x in payload_origins if x['source_type']!='unknown']
        row['field_origin_scope']='request_body_fields' if 'body_field_bindings_json' in row else 'reported_payload_fields'
        row['field_origin_count']=len(payload_bindings)
        row['field_origin_resolved_count']=len(known)
        row['field_origins_complete']=int(bool(payload_bindings) and len(payload_origins)==len(payload_bindings) and len(known)==len(payload_bindings))
        row['nonconstant_field_origin_count']=sum(x['source_type']!='static_or_config' for x in known)
        row['local_schema_construction']=int(row.get('evidence_level')=='complete_chain' and bool(row.get('schema_fields')) and bool(row.get('serializer')))
        scalar_origin={'source_type':'unknown','is_fixed':0,'fixed_value':'','provenance_evidence':'[]','stop_boundary':'scalar_send_value_origin_not_recovered'}
        # A direct value at the actual use line is independent of named fields.
        # classify_value refuses absent/ambiguous expressions, so a row-wide
        # payload label or a neighbouring source cannot establish this origin.
        scalar=str(row.get('payload_use_expression') or row.get('payload_source') or '').strip()
        if not bindings and scalar and path.suffix in {'.java','.kt'} and path.is_file():
            offset=int(row.get('payload_use_offset',-1))
            scalar_rel=str(row.get('payload_use_relative_path') or row.get('relative_path',''))
            scalar_line=int(row.get('payload_use_line') or row.get('line') or 0)
            scalar_origin=classify_value(root,scalar_rel,scalar_line,scalar,
                                        **({'use_offset':offset} if offset>=0 else {}))
        row['payload_value_origin_json']=json.dumps(scalar_origin,ensure_ascii=False)
        row['payload_value_origin_resolved']=int(not bindings and scalar_origin['source_type']!='unknown')
        types=sorted({x['source_type'] for x in payload_origins if x['source_type']!='unknown'})
        if not bindings and scalar_origin['source_type']!='unknown':types=[scalar_origin['source_type']]
        row['source_type']=';'.join(types) if types else 'unknown'
        if row.get('recovery_depth')=='L5' and (not payload_bindings or len(payload_origins)!=len(payload_bindings) or any(x['source_type']=='unknown' for x in payload_origins)):
            row['recovery_depth']='L4'
            row['stop_boundary']=';'.join(dict.fromkeys(x for x in (row.get('stop_boundary',''),'source_not_recovered') if x))
    return rows
