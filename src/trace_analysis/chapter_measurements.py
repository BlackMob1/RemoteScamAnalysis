"""Reader-facing communication, session, project-ID and deployment measurements.

All rows are tied to recovered call sites or configuration evidence. Co-presence
is counted as co-presence; it is not promoted to failover or server forwarding.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit
from typing import Mapping, Sequence

from .scanner import _third_party_file

_SECRET_ROLES = {'token','password','authorization','credential','app_key','app_secret','app_certificate','secret','certificate'}
_CONFIG_SUFFIXES = {'.java','.kt','.smali','.dart','.js','.json','.properties','.xml','.yaml','.yml','.cfg','.conf','.ini'}
_MAX_CONFIG_BYTES = 4 * 1024 * 1024
_CONFIG_KEY = re.compile(r'''(?ix)(?P<key>sdk[_. -]*app[_. -]*id|app[_. -]*id|app[_. -]*key|app[_. -]*secret|app[_. -]*certificate|app[_. -]*cert)\s*["']?\s*[:=]\s*(?P<value>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[A-Za-z0-9_$./+=-]{3,160})''')
_SETTER = re.compile(r'''(?i)\b(?:setAppId|setAppID|setSDKAppId|setAppKey|setAppSecret|setAppCert|setAppCertificate)\s*\(\s*(?P<value>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\d{4,}|[A-Za-z_$][\w$]*)''')
_CONSTANT_ASSIGNMENT = re.compile(r'''(?<![.\w$])(?P<name>[A-Z][A-Z0-9_$]*)\s*=\s*(?P<value>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\d{4,}[Ll]?)''')
_UUID = re.compile(r'(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b')
_RTC_CONFIG_TYPE = re.compile(r'(?i)\b(?:TRTC\w*|RtcEngine\w*|RTC(?:Video|Engine|Room|Params|Config)\w*|Zego\w*|NERtc\w*|Agora\w*|RoomConfig|EngineConfig)\b')
_URL_LITERAL_IN_EXPR = re.compile(r'''(?i)\b(?:https?|wss?|ws|mqtts?|mqtt)://[^\s"'<>]+''')


def _qualified_imported_type(type_name: str, source_code: str) -> str:
    """Resolve imported and nested Java/Kotlin types without guessing packages.

    Decompiled code commonly imports an outer SDK class and refers to an
    inner configuration type as ``Outer.Inner``. Such a dotted spelling is
    not itself package-qualified. Keep unresolved dotted names unresolved
    unless an import or a recognizable package prefix proves their owner.
    """
    name=str(type_name or '').strip()
    name=re.sub(r'<.*>$','',name).replace('[]','').rstrip('?').strip()
    if not name:return ''
    imports=re.findall(r'(?m)^\s*import\s+(?:static\s+)?([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*(?:\.\*)?)\s*;?',source_code)
    resolved=set()
    for item in imports:
        if item.endswith('.*'):
            package=item[:-2]
            # Wildcard imports can resolve nested names as well as simple names.
            if re.search(r'(?i)(?:^|\.)(?:trtc|liteav|rtc\d*|krtc|nertc|zegoexpress)(?:\.|$)',package):
                resolved.add(package+'.'+name)
            continue
        imported_short=item.rsplit('.',1)[-1]
        if name==imported_short:
            resolved.add(item)
        elif name.startswith(imported_short+'.'):
            resolved.add(item+name[len(imported_short):])
        elif item.endswith('.'+name):
            resolved.add(item)
    if len(resolved)==1:return next(iter(resolved))
    if len(resolved)>1:return ''
    if re.match(r'(?i)^(?:com|org|io|net|android|java|javax|kotlin)\.',name):
        return name
    return ''


def _rtc_platform_from_type(type_name: str, source_code: str) -> str:
    """Return a provider only when an imported type's package identifies one.

    Whole-APK technology labels are intentionally not consulted here: an APK
    can bundle multiple RTC SDKs, while a local typed receiver may identify the
    specific SDK that owns this configuration value.
    """
    qualified=_qualified_imported_type(type_name,source_code)
    if not qualified:return 'unknown'
    evidence=qualified.lower()
    if re.search(r'(?:^|\.)com\.tencent\.(?:trtc|liteav|rtmp)(?:\.|$)',evidence):
        return 'TRTC/TXLiteAV'
    if re.search(r'(?:^|\.)(?:im\.zego|com\.zegocloud)(?:\.|$)',evidence):
        return 'Zego RTC'
    if re.search(r'(?:^|\.)com\.netease\.lava\.nertc(?:\.|$)',evidence):
        return 'NERtc'
    if re.search(r'(?:^|\.)(?:io\.agora|com\.agora)(?:\.|$)',evidence):
        return 'Agora'
    if re.search(r'(?:^|\.)(?:com\.bytedance|com\.volcengine|com\.ss\.bytertc)(?:\.|$)',evidence):
        return 'ByteRTC/Volcengine RTC'
    if re.search(r'(?:^|\.)(?:com\.ksyun|com\.kwai)(?:\.|$)',evidence):
        return 'Kuaishou KRTC'
    return 'unknown'


def _source_scope_index(source_code: str) -> tuple[list[dict], callable]:
    """Index Java/Kotlin brace scopes so declarations stay within their owner."""
    scopes=[];stack=[]
    def kind_for(header: str) -> tuple[str,str]:
        cleaned=re.sub(r'@(?:[\w$.]+)(?:\([^)]*\))?\s*',' ',header).strip()
        class_match=re.search(r'\b(?:class|interface|enum|record|object)\s+([A-Za-z_$][\w$]*)',cleaned)
        if class_match:return 'class',class_match.group(1)
        kotlin=re.search(r'\bfun\s+([A-Za-z_$][\w$]*)\s*\([^;{}]*\)\s*(?::[^{}=]+)?\s*$',cleaned)
        if kotlin:return 'method',kotlin.group(1)
        method=re.search(r'(?s)(?:(?:public|protected|private|static|final|abstract|synchronized|native|override|open|inline|suspend|external|default)\s+)*(?:<[^<>]+>\s*)?(?:[A-Za-z_$][\w$.<>?,\[\]]*\s+)+([A-Za-z_$][\w$]*)\s*\([^;{}]*\)\s*(?:throws\s+[\w$., ]+)?\s*$',cleaned)
        if method and method.group(1) not in {'if','for','while','switch','catch','synchronized','try'}:
            return 'method',method.group(1)
        return 'block',''
    for pos,char in enumerate(source_code):
        if char=='{':
            boundary=max(source_code.rfind('{',0,pos),source_code.rfind('}',0,pos),source_code.rfind(';',0,pos))
            header=source_code[boundary+1:pos]
            kind,name=kind_for(header)
            stack.append({'open':pos,'kind':kind,'name':name})
        elif char=='}' and stack:
            item=stack.pop();item['close']=pos;scopes.append(item)
    scopes.sort(key=lambda item:item['open'])
    def context_at(pos: int) -> dict:
        active=[scope for scope in scopes if scope['open']<pos<scope['close']]
        method=next((scope for scope in reversed(active) if scope['kind']=='method'),None)
        owner=next((scope for scope in reversed(active) if scope['kind']=='class'),None)
        return {'method':method['open'] if method else None,
                'class':owner['open'] if owner else None,
                'scopes':tuple(scope['open'] for scope in active)}
    return scopes,context_at


def _complete_rhs_expression(source: str, start: int) -> str:
    """Read the full simple-statement RHS; callers leave compound values unresolved."""
    paren=bracket=brace=0;quote='';escaped=False;end=len(source);pos=start
    while pos<len(source):
        char=source[pos]
        if quote:
            if escaped:escaped=False
            elif char=='\\':escaped=True
            elif char==quote:quote=''
            pos+=1;continue
        if char in {'"',"'"}:
            quote=char;pos+=1;continue
        if char=='/' and pos+1<len(source) and source[pos+1]=='/':
            newline=source.find('\n',pos)
            end=len(source) if newline<0 else newline
            break
        if char=='(' :paren+=1
        elif char=='[':bracket+=1
        elif char=='{':brace+=1
        elif char==')':
            if paren==bracket==brace==0:break
            paren=max(0,paren-1)
        elif char==']':bracket=max(0,bracket-1)
        elif char=='}':
            if paren==bracket==brace==0:break
            brace=max(0,brace-1)
        elif char in {';',','} and paren==bracket==brace==0:break
        elif char=='\n' and paren==bracket==brace==0:
            previous=source[start:pos].rstrip()
            following=source[pos+1:].lstrip()
            if previous.endswith(('=','+','-','*','/','%','&','|','^','?',':','.')) or following.startswith(('+','-','*','/','%','&','|','^','?',':','.')):
                pos+=1;continue
            break
        pos+=1
    return source[start:min(pos,end)].strip()


def _sample_key(row: Mapping) -> tuple[str,str,str]:
    return (str(row.get('set_name','')),str(row.get('category','')),str(row.get('sample_id','')))


def _call_key(row: Mapping) -> tuple[str,str,str,str]:
    return (str(row.get('sample_id','')),str(row.get('relative_path','')).replace('\\','/'),str(row.get('line','')),str(row.get('network_sink','')))


def _decode_literal(raw: str) -> tuple[str,bool]:
    value=str(raw or '').strip().rstrip(',;')
    if len(value)>=2 and value[0] in {'"', "'"} and value[-1]==value[0]:
        return value[1:-1],True
    if re.fullmatch(r'\d{4,}[Ll]?',value):
        return value.rstrip('Ll'),True
    return value,False


def _configuration_kind(key: str) -> str:
    norm=re.sub(r'[^a-z]','',str(key).lower())
    if 'sdk' in norm and 'appid' in norm:return 'sdk_app_id'
    if 'appid' in norm:return 'app_id'
    if 'appkey' in norm:return 'app_key'
    if 'appsecret' in norm:return 'app_secret'
    if 'appcertificate' in norm or 'appcert' in norm:return 'app_certificate'
    return ''


def _redact_config_excerpt(line: str) -> str:
    """Remove credential literals anywhere on a line, including adjacent IDs."""
    def redact_named(match):
        if _configuration_kind(match.group('key')) in {'app_key','app_secret','app_certificate'}:
            return f"{match.group('key')}=[REDACTED]"
        return match.group(0)
    safe=_CONFIG_KEY.sub(redact_named,line)
    def redact_setter(match):
        method=match.group(0).split('(')[0].split('.')[-1]
        if _configuration_kind(method) in {'app_key','app_secret','app_certificate'}:
            return f"{match.group(0).split('(')[0]}([REDACTED]"
        return match.group(0)
    safe=_SETTER.sub(redact_setter,safe)
    return ' '.join(safe.strip().split())[:320]


def _role_candidate(row: Mapping) -> tuple[str,str]:
    operation=str(row.get('communication_operation',''))
    transport=str(row.get('transport','')).lower()
    path=str(row.get('api_path') or row.get('endpoint_if_available') or '').lower()
    sink=str(row.get('network_sink','')).lower()
    if operation=='session_setup' and transport in {'rtc','livekit','webrtc'}:
        return 'hosted_rtc_session','SDK join/setup call observed; media routing is internal to the SDK'
    if transport=='mqtt':return 'message_broker_channel','MQTT connect/publish call observed; relay delivery is unverified'
    if transport in {'websocket','websocket/tls'}:return 'persistent_message_channel','WebSocket setup/send call observed; application role needs message evidence'
    if transport in {'socket','socket/tls','datagram','udp','tls'}:return 'direct_transport_channel','direct socket call observed; remote service role is unresolved'
    if transport=='http':
        if re.search(r'(?:token|auth|login|config|bootstrap|session)',path+' '+sink):
            return 'http_control_or_auth_candidate','API path or call name suggests setup/authentication; response effect is unverified'
        return 'http_service_request','HTTP request call observed; business purpose is unresolved'
    return 'communication_role_unresolved','transport or call role is unresolved'


def _endpoint_from_value(value: str) -> tuple[str,str,str]:
    raw=str(value or '').strip().strip('"\'')
    if not raw:return '','',''
    parsed=urlsplit(raw if '://' in raw else '//'+raw)
    host=(parsed.hostname or '').lower();scheme=parsed.scheme.lower()
    try:port=str(parsed.port or '')
    except ValueError:port=''
    return host,port,scheme


def _call_destination_url(destination: str, transport: str) -> tuple[str,str,str,str]:
    """Extract an endpoint only from a URL literal in this exact call's destination."""
    if str(transport or '').lower() not in {'http','https','websocket','websocket/tls','ws','wss','mqtt','mqtts'}:
        return '','','',''
    for match in _URL_LITERAL_IN_EXPR.finditer(str(destination or '')):
        literal=match.group(0).rstrip('.,);]}')
        host,port,scheme=_endpoint_from_value(literal)
        if host:return host,port,scheme,literal
    return '','','',''


def _targets_for_call(result: Mapping, call: Mapping) -> list[Mapping]:
    sample=str(call.get('sample_id','')); relative=str(call.get('relative_path',''))
    out=[]
    for target in result.get('network_targets',[]):
        if str(target.get('sample_id',''))!=sample:continue
        if relative and str(target.get('relative_path','')) and str(target.get('relative_path',''))!=relative:continue
        if target.get('target_kind')=='auxiliary_resource_configuration':continue
        out.append(target)
    return out


def communication_channel_rows(results: Sequence[dict]) -> list[dict]:
    """Collapse repeated call sites into per-app transport/service components."""
    output=[]
    for result in results:
        m=result.get('manifest',{}); parameters=result.get('connection_parameters',[])
        pmap=defaultdict(list)
        for p in parameters:pmap[_call_key(p)].append(p)
        groups=defaultdict(list)
        for relation in result.get('communication_relations',[]):
            callkey=_call_key(relation); params=pmap.get(callkey,[])
            target_value=''; target_literal=''; target_role=''; evidence=[]
            for p in params:
                role=str(p.get('parameter_role',''))
                if role in {'server','host','url','endpoint','broker'}:
                    target_role=role
                    target_value=str(p.get('fixed_value') or p.get('parameter_expression') or '')
                    target_literal=str(p.get('fixed_value') or '')
                    if target_value:evidence.append({'path':p.get('relative_path',''),'line':p.get('line',''),'role':role,'source_type':p.get('source_type',''),'stop_boundary':p.get('stop_boundary','')})
                    if p.get('fixed_value'):break
            # Symbolic expressions such as ``config.baseUrl`` are preserved in
            # the table but are never parsed as if they were literal hosts.
            host,port,scheme=_endpoint_from_value(target_literal)
            transport=str(relation.get('transport','') or 'unknown').lower()
            if not host:
                dest_host,dest_port,dest_scheme,dest_literal=_call_destination_url(relation.get('destination',''),transport)
                if dest_host:
                    host,port,scheme=dest_host,dest_port,dest_scheme
                    if not target_value:target_value=dest_literal
                    if not target_role:target_role=str(relation.get('destination_role') or 'server')
                    evidence.append({'path':relation.get('relative_path',''),'line':relation.get('line',''),'rule':'literal_url_in_call_destination'})
            exact_targets=_targets_for_call(result,relation)
            # A target string elsewhere in the same file is only co-location,
            # not evidence that this call uses that endpoint. Bind only when
            # the call's own recovered literal host matches the target.
            matching=[t for t in exact_targets if host and str(t.get('host','')).lower()==host]
            if len(matching)==1:
                t=matching[0]
                if not port:port=str(t.get('port','') or '')
                if not scheme:scheme=str(t.get('scheme','') or '')
                if not target_value:target_value=str(t.get('url_template') or '')
                evidence.append({'path':t.get('relative_path',''),'offset':t.get('offset',''),'rule':t.get('binding_evidence','')})
            elif len(matching)>1:
                candidate_ports={str(t.get('port','') or '') for t in matching}
                candidate_schemes={str(t.get('scheme','') or '') for t in matching}
                if len(candidate_ports)==1 and not port:port=next(iter(candidate_ports))
                if len(candidate_schemes)==1 and not scheme:scheme=next(iter(candidate_schemes))
                evidence.extend({'path':t.get('relative_path',''),'offset':t.get('offset',''),'rule':t.get('binding_evidence','')} for t in matching)
            param_port=next((p for p in params if p.get('parameter_role')=='port'),None)
            port_source='explicit_target' if port else 'unknown'
            if param_port:
                parameter_value=str(param_port.get('fixed_value') or '')
                if parameter_value and port and parameter_value!=port:
                    port='conflict';port_source='target_and_parameter_disagree'
                elif parameter_value:
                    port=parameter_value;port_source='explicit_connection_parameter'
                elif param_port.get('parameter_expression'):
                    port='dynamic';port_source='connection_parameter_origin_unresolved'
            if not port:
                default={'http':'80','https':'443','ws':'80','wss':'443','mqtt':'1883','mqtts':'8883'}
                if scheme in default:
                    port=default[scheme];port_source='scheme_default_inferred'
            role,role_evidence=_role_candidate(relation)
            connection=str(relation.get('connection_instance_expression') or next((p.get('connection_instance_expression') for p in params if p.get('connection_instance_expression')), ''))
            # If no service or connection object is visible, preserve the call site
            # as its own component; do not merge unrelated unknown destinations.
            endpoint_key=host or target_value or (connection if connection else f"{relation.get('relative_path','')}:{relation.get('line','')}:{relation.get('network_sink','')}")
            logical_role=str(relation.get('destination_role','') or '')
            logical_value=str(relation.get('destination','') or '')
            group_key=(_sample_key(m),transport,endpoint_key,connection if connection else (logical_role+':'+logical_value if logical_value else ''))
            groups[group_key].append({'relation':relation,'params':params,'host':host,'port':port,'scheme':scheme,'port_source':port_source,'target_value':target_value,'target_role':target_role,'evidence':evidence,'role':role,'role_evidence':role_evidence})
        for gkey,members in sorted(groups.items(),key=lambda item:str(item[0])):
            sid=m.get('sample_id','');transport=gkey[1];endpoint=gkey[2]
            cid=hashlib.sha256('\0'.join(map(str,gkey)).encode()).hexdigest()[:20]
            relations=[x['relation'] for x in members]
            params=[p for x in members for p in x['params']]
            hosts=sorted({x['host'] for x in members if x['host']})
            ports=sorted({x['port'] for x in members if x['port']})
            schemes=sorted({x['scheme'] for x in members if x['scheme']})
            selectors=sorted({str(x.get('destination_role',''))+':'+str(x.get('destination','')) for x in relations if x.get('destination') not in {'',None,'unresolved'}})
            fields=sorted({field.strip() for x in relations for field in re.split(r'[,;|]',str(x.get('payload_fields') or x.get('visible_data_fields') or '')) if field.strip()})
            role=members[0]['role']; role_evidence=members[0]['role_evidence']
            files=sorted({str(x.get('relative_path','')) for x in relations if x.get('relative_path')})
            calls=sorted({f"{x.get('relative_path','')}:{x.get('line','')}:{x.get('network_sink','')}" for x in relations})
            explicit_ports=sorted({x['port'] for x in members if re.fullmatch(r'\d{1,5}',x['port']) and x['port_source']!='scheme_default_inferred'})
            inferred_ports=sorted({x['port'] for x in members if x['port'] and x['port_source']=='scheme_default_inferred'})
            output.append({'sample_id':sid,'set_name':m.get('set_name',''),'category':m.get('category',''),'tech_core':m.get('named_tech_core') or m.get('tech_core',''),
                'communication_component_id':cid,'transport':transport,'component_role_candidate':role,'role_evidence':role_evidence,
                'operation_types':';'.join(sorted({str(x.get('communication_operation','')) for x in relations})),
                'network_target':';'.join(hosts),'network_target_role':';'.join(sorted({x['target_role'] for x in members if x['target_role']})),
                'url_or_target_template':';'.join(sorted({x['target_value'] for x in members if x['target_value']})),
                'schemes':';'.join(schemes),'explicit_ports':';'.join(explicit_ports),'scheme_default_ports':';'.join(inferred_ports),
                'unresolved_port_states':';'.join(sorted({x['port_source'] for x in members if x['port_source'] in {'connection_parameter_origin_unresolved','target_and_parameter_disagree'}})),
                'port_evidence':';'.join(sorted({x['port_source'] for x in members})),
                'logical_selectors':';'.join(selectors),'visible_message_fields':';'.join(fields),
                'callsite_count':len(calls),'callsites_json':json.dumps(calls,ensure_ascii=False),
                'source_value_evidence_json':json.dumps([e for x in members for e in x['evidence']],ensure_ascii=False),
                'code_ownership':'application_owned' if all(str(x.get('code_ownership_status',''))=='application_owned' for x in relations) else 'mixed_or_not_confirmed',
                'coexisting_components_in_app':len(groups),'failover_or_backup':'not_inferred_from_coexistence',
                'claim_boundary':'client-side call-site component; same host does not prove same server instance, remote forwarding or successful contact'})
    return output


def channel_summary_rows(channels: Sequence[dict]) -> list[dict]:
    grouped=defaultdict(list)
    for r in channels:grouped[_sample_key(r)].append(r)
    out=[]
    for (set_name,category,sample_id),rows in sorted(grouped.items()):
        out.append({'sample_id':sample_id,'set_name':set_name,'category':category,'communication_component_count':len(rows),
            'transports':';'.join(f'{k}:{v}' for k,v in Counter(r['transport'] for r in rows).most_common()),
            'component_roles':';'.join(f'{k}:{v}' for k,v in Counter(r['component_role_candidate'] for r in rows).most_common()),
            'components_with_target_count':sum(bool(r.get('network_target')) for r in rows),
            'components_with_explicit_port_count':sum(bool(r.get('explicit_ports')) for r in rows),
            'components_with_inferred_default_port_count':sum(bool(r.get('scheme_default_ports')) for r in rows),
            'multi_transport_co_presence':int(len({r['transport'] for r in rows if r['transport']})>1),
            'co_presence_does_not_prove_failover':1,
            'claim_boundary':'counts recovered client-side communication components; combination does not establish backup/failover'})
    return out


def session_data_rows(results: Sequence[dict]) -> list[dict]:
    out=[]
    for result in results:
        m=result.get('manifest',{});sid=m.get('sample_id','')
        for p in result.get('connection_parameters',[]):
            role=str(p.get('parameter_role','')).lower();raw=str(p.get('fixed_value') or '')
            secret=role in _SECRET_ROLES
            out.append({'sample_id':sid,'set_name':m.get('set_name',''),'category':m.get('category',''),'tech_core':m.get('named_tech_core') or m.get('tech_core',''),
                'observation_type':'connection_parameter','field_role':role,'field_name':p.get('parameter_name',''),
                'literal_value':'' if secret else raw,'value_sha256':hashlib.sha256(raw.encode()).hexdigest() if raw else '',
                'value_redacted':int(secret and bool(raw)),'source_type':p.get('source_type','unknown'),'is_fixed':p.get('is_fixed',0),
                'expression':'' if secret else p.get('parameter_expression',''),'transport':p.get('transport',''),'api':p.get('network_sink',''),
                'file':p.get('relative_path',''),'line':p.get('line',''),'evidence_level':p.get('evidence_level',''),'stop_boundary':p.get('stop_boundary',''),
                'claim_boundary':'source-side parameter evidence; a session parameter does not prove a successful session'})
        for r in result.get('communication_relations',[]):
            payload_fields=str(r.get('visible_data_fields') or r.get('payload_fields') or '').strip()
            if not payload_fields:continue
            for field in sorted({x.strip() for x in re.split(r'[,;|]',payload_fields) if x.strip()}):
                out.append({'sample_id':sid,'set_name':m.get('set_name',''),'category':m.get('category',''),'tech_core':m.get('named_tech_core') or m.get('tech_core',''),
                    'observation_type':'field_bound_to_client_operation','field_role':_field_role(field,m.get('category','')),'field_name':field,
                    'literal_value':'','value_sha256':'','value_redacted':0,'source_type':r.get('source_type','unknown'),
                    'is_fixed':'','expression':r.get('payload_source',''),'transport':r.get('transport',''),'api':r.get('network_sink',''),
                    'file':r.get('relative_path',''),'line':r.get('line',''),'evidence_level':r.get('evidence_level',''),'stop_boundary':r.get('stop_boundary',''),
                    'claim_boundary':'field is reported in a client operation; upstream field origin is only stated when separately traced'})
        for f in result.get('message_fields',[]):
            name=str(f.get('field_name',''))
            if not name:continue
            out.append({'sample_id':sid,'set_name':m.get('set_name',''),'category':m.get('category',''),'tech_core':m.get('named_tech_core') or m.get('tech_core',''),
                'observation_type':'declared_message_schema_field','field_role':f.get('field_role') or _field_role(name,m.get('category','')),'field_name':name,
                'literal_value':'','value_sha256':'','value_redacted':0,'source_type':'schema_declaration_only','is_fixed':'','expression':'',
                'transport':'','api':f.get('api_path',''),'file':f.get('relative_path',''),'line':f.get('line',''),
                'evidence_level':f.get('evidence_level',''),'stop_boundary':'not_bound_to_transmitted_value',
                'claim_boundary':'schema field declaration alone does not prove that a value is sent'})
    return out


def _field_role(name: str, category: str = '') -> str:
    s=re.sub(r'[^a-z0-9]','',str(name).lower())
    if category=='nfc' and any(x in s for x in ('apdu','card','reader','hce','uid')):return 'nfc_or_card_data_candidate'
    if any(x in s for x in ('room','channel','topic','session')):return 'session_selector_candidate'
    if any(x in s for x in ('token','usersig','authorization','credential')):return 'authentication_candidate'
    if any(x in s for x in ('appid','sdkappid','appkey','certificate')):return 'platform_project_configuration_candidate'
    if any(x in s for x in ('uid','userid','deviceid','clientid','peerid')):return 'client_or_peer_identity_candidate'
    if any(x in s for x in ('apdu','card','reader','hce')):return 'nfc_or_card_data_candidate'
    if any(x in s for x in ('action','command','control','gesture','click','input')):return 'control_message_candidate'
    if any(x in s for x in ('status','online','state','lifecycle')):return 'state_message_candidate'
    return 'application_field_unclassified'


def platform_configuration_rows(results: Sequence[dict]) -> list[dict]:
    """Extract explicit platform project IDs; fingerprint credential-like values.

    This is a static declaration/use candidate inventory. A value is not called
    active, valid or currently capable of stopping a project.
    """
    out=[]
    for result in results:
        m=result.get('manifest',{});sid=m.get('sample_id','');root=Path(str(m.get('decompiled_root') or ''))
        sdk=str(m.get('named_tech_core') or m.get('tech_core',''))
        if not root.is_dir():continue
        for path in root.rglob('*'):
            if not path.is_file() or path.suffix.lower() not in _CONFIG_SUFFIXES or _third_party_file(path.as_posix()):continue
            try:
                if path.stat().st_size>_MAX_CONFIG_BYTES:continue
                source_text=path.read_text(encoding='utf-8',errors='ignore')
                lines=source_text.splitlines()
            except OSError:continue
            rel=path.relative_to(root).as_posix()
            from .ch5_backward import _code_mask
            source_code=_code_mask(source_text)
            scopes,context_at=_source_scope_index(source_code)
            line_offsets=[];offset=0
            for source_line in source_text.splitlines(keepends=True):
                line_offsets.append(offset);offset+=len(source_line)
            local_types=set(re.findall(r'\b(?:class|interface|enum|record|object)\s+([A-Za-z_$][\w$]*)',source_code))
            variable_pattern=re.compile(r'(?:(?:final|volatile|transient|static|public|private|protected)\s+)*(?P<typ>[A-Za-z_$][\w$.<>?,\[\]]*)\s+(?P<name>[A-Za-z_$][\w$]*)\s*(?=[=;,)])')
            variable_declarations=[]
            for declaration in variable_pattern.finditer(source_code):
                variable_declarations.append({'type':declaration.group('typ'),'name':declaration.group('name'),
                    'pos':declaration.start(),'context':context_at(declaration.start())})

            def resolve_type(type_name: str) -> tuple[bool,str]:
                qualified=_qualified_imported_type(type_name,source_code)
                short=type_name.rsplit('.',1)[-1]
                package_match=re.search(r'(?m)^\s*package\s+([A-Za-z_$][\w$.]*)\s*;?',source_code)
                app_package=package_match.group(1) if package_match else ''
                first_symbol=type_name.split('.',1)[0]
                if (short in local_types or ('.' in type_name and first_symbol in local_types)
                        or (app_package and qualified.startswith(app_package+'.'))):
                    return False,'unknown'
                if not qualified or not _RTC_CONFIG_TYPE.search(type_name):
                    return False,'unknown'
                package_evidence=qualified.rsplit('.',1)[0].lower()
                if not re.search(r'(?:^|\.)(?:rtc\w*|trtc|liteav|krtc|nertc|zegoexpress)(?:\.|$)',package_evidence):
                    return False,'unknown'
                return True,_rtc_platform_from_type(type_name,source_code)

            def rtc_receiver_bound(code_line: str, start: int, setter: bool=False) -> tuple[bool,str]:
                """Require a typed RTC receiver and infer only its direct owner.

                A nearby SDK/key name is not binding evidence: generated R.java
                resource fields and app-owned holders often contain names such
                as ``agora_app_id`` or ``agoraAppId`` without reaching an SDK.
                """
                prefix=code_line[:start]
                recv_match=(re.search(r'(?P<recv>(?:this\.)?[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*\.\s*$',prefix)
                            if setter else re.search(r'(?P<recv>(?:this\.)?[A-Za-z_$][\w$]*)\s*\.\s*(?:[A-Za-z_$][\w$]*)?$',prefix))
                if recv_match:
                    receiver=recv_match.group('recv').removeprefix('this.')
                    variable=receiver.rsplit('.',1)[-1]
                    use_pos=current_line_offset+start
                    target=context_at(use_pos);target_scopes=set(target['scopes'])
                    visible=[]
                    for declaration in variable_declarations:
                        if declaration['name']!=variable:continue
                        context=declaration['context'];decl_scopes=set(context['scopes'])
                        if not decl_scopes.issubset(target_scopes):continue
                        if context['method'] is not None:
                            if context['method']!=target['method'] or declaration['pos']>=use_pos:continue
                            priority=1
                        else:
                            if context['class']!=target['class']:continue
                            priority=0
                        visible.append((priority,len(context['scopes']),declaration['pos'],declaration['type']))
                    if visible:
                        priority=max(item[0] for item in visible)
                        visible=[item for item in visible if item[0]==priority]
                        max_depth=max(item[1] for item in visible)
                        visible=[item for item in visible if item[1]==max_depth]
                        latest=max(item[2] for item in visible)
                        types={item[3] for item in visible if item[2]==latest}
                        if len(types)==1:
                            return resolve_type(next(iter(types)))
                return False,'unknown'

            # Keep constant values in their enclosing method/class scope; a
            # same-named local in another method cannot overwrite this value.
            constants=[]
            for assignment in _CONSTANT_ASSIGNMENT.finditer(source_code):
                name=assignment.group('name')
                expression=_complete_rhs_expression(source_text,assignment.start('value'))
                value,is_literal=_decode_literal(expression)
                if not is_literal:continue
                constants.append({'name':name,'value':value,'pos':assignment.start(),
                    'context':context_at(assignment.start())})

            def resolve_constant(name: str, use_pos: int) -> str:
                target=context_at(use_pos);target_scopes=set(target['scopes']);visible=[]
                for constant in constants:
                    if constant['name']!=name:continue
                    context=constant['context'];decl_scopes=set(context['scopes'])
                    if not decl_scopes.issubset(target_scopes):continue
                    if context['method'] is not None:
                        if context['method']!=target['method'] or constant['pos']>=use_pos:continue
                        priority=1
                    else:
                        if context['class']!=target['class']:continue
                        priority=0
                    visible.append((priority,len(context['scopes']),constant['pos'],constant['value']))
                if not visible:return ''
                priority=max(item[0] for item in visible)
                visible=[item for item in visible if item[0]==priority]
                depth=max(item[1] for item in visible)
                visible=[item for item in visible if item[1]==depth]
                latest=max(item[2] for item in visible)
                values={item[3] for item in visible if item[2]==latest}
                return next(iter(values)) if len(values)==1 else ''

            for line_no,line in enumerate(lines,1):
                hits=[]
                code_line=_code_mask(line)
                current_line_offset=line_offsets[line_no-1] if line_no-1<len(line_offsets) else 0
                for match in _CONFIG_KEY.finditer(line):
                    if code_line[match.start('key'):match.end('key')].strip()!=match.group('key'):
                        continue
                    bound,provider=rtc_receiver_bound(code_line,match.start('key'))
                    if bound:
                        expression=_complete_rhs_expression(source_text,current_line_offset+match.start('value'))
                        hits.append((match.group('key'),expression,'named_configuration_key','rtc_sdk_object_bound',provider,
                                     current_line_offset+match.start('value')))
                for match in _SETTER.finditer(line):
                    method=match.group(0).split('(')[0].split('.')[-1]
                    if method not in code_line[max(0,match.start()):match.end()]:continue
                    bound,provider=rtc_receiver_bound(code_line,match.start(),setter=True)
                    if bound:
                        expression=_complete_rhs_expression(source_text,current_line_offset+match.start('value'))
                        hits.append((method,expression,'sdk_configuration_setter','rtc_sdk_setter_bound',provider,
                                     current_line_offset+match.start('value')))
                for key,raw,source,binding,provider,value_pos in hits:
                    kind=_configuration_kind(key)
                    if not kind:continue
                    value,is_literal=_decode_literal(raw)
                    resolved_local_constant=False
                    if not is_literal and re.fullmatch(r'[A-Z][A-Z0-9_$]*',value):
                        resolved=resolve_constant(value,value_pos)
                        if resolved:value=resolved;is_literal=True;resolved_local_constant=True
                    if not value or value in {'null','None','undefined'}:continue
                    # Exclude secrets and certificates from exported measurement tables.
                    sensitive=kind in {'app_key','app_secret','app_certificate'}
                    placeholder=bool(re.search(r'(?i)(?:your|replace|placeholder|example|sample|dummy|test[_ -]?app|xxxx|\*{3,})',value) or re.fullmatch(r'0{5,}|x{5,}',value,re.I))
                    digest=hashlib.sha256(value.encode()).hexdigest() if is_literal and not placeholder else ''
                    value_out='' if sensitive or placeholder else (value if is_literal else '')
                    evidence=_redact_config_excerpt(line)
                    out.append({'sample_id':sid,'set_name':m.get('set_name',''),'category':m.get('category',''),'tech_core':sdk,
                        'platform_sdk':provider,'configuration_type':kind,'value':value_out,'value_sha256':digest,
                        'literal_or_resolved':int(is_literal),'sensitive_value_redacted':int(sensitive),'placeholder_value':int(placeholder),
                        'evidence_kind':source,'binding_status':binding,
                        'platform_binding_confirmed':1,
                        'relative_path':rel,'line':line_no,'file_type':path.suffix.lower(),'evidence_excerpt':evidence,
                        'claim_boundary':'a client configuration candidate; SDK use, project validity and provider-side enforcement require independent confirmation'})
    # One source expression can match both a keyed assignment and setter. Keep
    # each exact source location and key only once.
    unique={}
    for row in out:
        key=(row['sample_id'],row['configuration_type'],row['relative_path'],row['line'],row['value_sha256'])
        unique.setdefault(key,row)
    return list(unique.values())


def platform_reuse_rows(rows: Sequence[dict]) -> list[dict]:
    groups=defaultdict(lambda:{'samples':set(),'cores':set(),'locations':[]})
    for r in rows:
        if str(r.get('platform_binding_confirmed','0')) not in {'1','true','True'}:
            continue
        provider=str(r.get('platform_sdk','')).strip()
        if not provider or provider.lower()=='unknown':
            continue
        value=str(r.get('value_sha256',''))
        if not value:continue
        key=(r.get('set_name',''),r.get('category',''),provider,r.get('configuration_type',''),value)
        g=groups[key];g['samples'].add(r.get('sample_id',''));g['cores'].add(r.get('tech_core',''));g['locations'].append(f"{r.get('sample_id','')}:{r.get('relative_path','')}:{r.get('line','')}")
    out=[]
    for key,g in sorted(groups.items()):
        if len(g['samples'])<2:continue
        out.append({'set_name':key[0],'category':key[1],'platform_sdk':key[2],'configuration_type':key[3],
            'value_sha256':key[4],'sample_count':len(g['samples']),'sample_ids':';'.join(sorted(g['samples'])),
            'tech_cores':';'.join(sorted(filter(None,g['cores']))),'locations':';'.join(sorted(g['locations'])),
            'claim_boundary':'identical recovered client-side configuration bytes; project ownership, active use and human identity are not inferred'})
    return out


def _hostname_template(host: str) -> str:
    value=str(host or '').lower().rstrip('.')
    try:ipaddress.ip_address(value);return ''
    except ValueError:pass
    labels=value.split('.')
    if not labels:return ''
    first=labels[0]
    first=re.sub(r'(?i)^(cd\d+)[-_][a-z0-9-]+$',r'\1-{id}',first)
    first=re.sub(r'(?i)^(tjylogin)(?:\d+[-_]?[a-z0-9-]+|[-_][a-z0-9-]+)$',r'\1-{id}',first)
    first=re.sub(r'(?i)(?:[0-9a-f]{8,}|\d{5,})','{id}',first)
    labels[0]=first
    return '.'.join(labels)


def _path_template(path: str) -> str:
    value=str(path or '').split('?',1)[0]
    value=_UUID.sub('{uuid}',value)
    return re.sub(r'(?<!\d)\d{4,}(?!\d)','{number}',value)


def _network_entrance_template(target: Mapping) -> tuple[str,str]:
    host=str(target.get('host','')).lower().rstrip('.')
    if not host:return '',''
    host_template=_hostname_template(host)
    if not host_template:
        try:host_template='IPv%d_literal'%ipaddress.ip_address(host).version
        except ValueError:return '',''
    path=_path_template(str(target.get('api_path') or ''))
    if path and not path.startswith('/'):path='/'+path
    port=str(target.get('port') or '')
    suffix=(':'+port if port else '')+path
    return host_template+suffix,host+suffix


def deployment_template_rows(results: Sequence[dict], cluster_rows: Sequence[dict], platform_rows: Sequence[dict]) -> tuple[list[dict],list[dict]]:
    assignment={_sample_key(r):r for r in cluster_rows}
    platform_by=defaultdict(list)
    for r in platform_rows:platform_by[_sample_key(r)].append(r)
    member_rows=[];cluster_members=defaultdict(list)
    for result in results:
        m=result.get('manifest',{});key=_sample_key(m);sid=m.get('sample_id','');cluster=assignment.get(key,{})
        if m.get('set_name')!='malicious':continue
        gid=str(cluster.get('technical_sublineage_candidate') or f"{m.get('category','')}:{m.get('tech_core','')}:singleton:{sid}")
        targets=[t for t in result.get('network_targets',[]) if t.get('target_kind')!='auxiliary_resource_configuration']
        # Include only use-bound/connection-linked target rows. Raw URL strings
        # remain in the existing audit tables and do not inflate templates.
        connected=[t for t in targets if t.get('binding_evidence') or int(t.get('connection_linked') or 0)]
        hosts=sorted({str(t.get('host','')).lower() for t in connected if t.get('host')})
        host_templates=sorted({t for h in hosts if h for t in [_hostname_template(h)] if t})
        ips=[]
        for h in hosts:
            try:
                if ipaddress.ip_address(h).version==4:ips.append(h)
            except ValueError:pass
        paths=sorted({_path_template(str(t.get('api_path') or '')) for t in connected if t.get('api_path')})
        ports=sorted({str(t.get('port')) for t in connected if t.get('port')})
        layers=Counter(str(t.get('file_type') or Path(str(t.get('relative_path',''))).suffix or 'unknown').lower() for t in connected)
        ids=platform_by.get(key,[])
        deployment_templates=sorted({template for t in connected for template,_ in [_network_entrance_template(t)] if template})
        network_entrances=sorted({entrance for t in connected for _,entrance in [_network_entrance_template(t)] if entrance})
        row={'sample_id':sid,'set_name':m.get('set_name',''),'category':m.get('category',''),'analysis_status':m.get('analysis_status','unknown'),
            'eligible_for_deployment_prevalence':int(m.get('analysis_status')=='complete'),
            'tech_core':m.get('named_tech_core') or m.get('tech_core',''),
            'technical_sublineage_candidate':gid,'cluster_confirmed':cluster.get('group_confirmed',0),
            'application_label':m.get('application_label',''),'package_name':m.get('manifest_package') or m.get('packageName',''),
            'sdk_version_evidence':m.get('technical_version_evidence',''),
            'use_bound_host_count':len(hosts),'hosts_json':json.dumps(hosts,ensure_ascii=False),
            'hostname_templates_json':json.dumps(host_templates,ensure_ascii=False),'use_bound_ipv4_count':len(set(ips)),
            'ipv4_json':json.dumps(sorted(set(ips))),'path_template_count':len(paths),'path_templates_json':json.dumps(paths,ensure_ascii=False),
            'deployment_template_count':len(deployment_templates),'deployment_templates_json':json.dumps(deployment_templates,ensure_ascii=False),
            'network_entrance_count':len(network_entrances),'network_entrances_json':json.dumps(network_entrances,ensure_ascii=False),
            'explicit_port_values':';'.join(ports),'endpoint_declaration_layers':';'.join(f'{k}:{v}' for k,v in layers.most_common()),
            'platform_configuration_rows':len(ids),'app_id_sha256_values':';'.join(sorted({x['value_sha256'] for x in ids if x['configuration_type'] in {'app_id','sdk_app_id'}})),
            'claim_boundary':'cross-sample static configuration comparison; variation is not chronology or actor attribution; target rows require client-side use binding'}
        member_rows.append(row);cluster_members[gid].append((m,connected,row))
    summary=[]
    for gid,members in sorted(cluster_members.items()):
        manifests=[x[0] for x in members];targets=[t for _,ts,_ in members for t in ts]
        hosts={str(t.get('host','')).lower() for t in targets if t.get('host')}
        templates={t for h in hosts if h for t in [_hostname_template(h)] if t}
        ips=set()
        for h in hosts:
            try:
                parsed=ipaddress.ip_address(h)
                if parsed.version==4:ips.add(str(parsed))
            except ValueError:pass
        paths={_path_template(str(t.get('api_path') or '')) for t in targets if t.get('api_path')}
        deployment_templates={template for t in targets for template,_ in [_network_entrance_template(t)] if template}
        network_entrances={entrance for t in targets for _,entrance in [_network_entrance_template(t)] if entrance}
        sources=Counter(str(t.get('file_type') or Path(str(t.get('relative_path',''))).suffix or 'unknown').lower() for t in targets)
        configs={v for _,_,r in members for v in r.get('app_id_sha256_values','').split(';') if v}
        summary.append({'technical_sublineage_candidate':gid,'category':manifests[0].get('category',''),'tech_core':manifests[0].get('named_tech_core') or manifests[0].get('tech_core',''),
            'sample_count':len(manifests),'confirmed_cluster':int(all(int(assignment.get(_sample_key(m),{}).get('group_confirmed') or 0) for m in manifests)),
            'use_bound_host_count':len(hosts),'host_template_count':len(templates),'use_bound_ipv4_count':len(ips),'path_template_count':len(paths),
            'deployment_template_count':len(deployment_templates),'network_entrance_count':len(network_entrances),
            'explicit_port_count':len({str(t.get('port')) for t in targets if t.get('port')}),
            'app_id_configuration_fingerprint_count':len(configs),'endpoint_source_layers':';'.join(f'{k}:{v}' for k,v in sources.most_common()),
            'sample_ids':';'.join(sorted(str(m.get('sample_id','')) for m in manifests)),
            'claim_boundary':'cluster summarizes client-visible configuration; shared host templates are candidates, not proof of common infrastructure'})
    return member_rows,summary


_DEPLOYMENT_HEATMAP_FEATURES=(
    ('use_bound_target','Use-bound target'),
    ('domain_target','Domain target'),
    ('ipv4_target','IPv4 literal'),
    ('path_template','API path template'),
    ('port_value','Port value recovered'),
    ('multiple_entrances','Multiple network entrances'),
    ('multiple_declaration_layers','Multiple declaration layers'),
    ('native_declaration','Native library declaration'),
    ('platform_app_id','Platform AppID config candidate'),
    ('shared_hostname_template','Hostname pattern shared within cluster'),
)


def deployment_heatmap_rows(member_rows: Sequence[Mapping], group_by: str='route') -> list[dict]:
    """Aggregate sample prevalence for route/cluster heatmaps.

    Only completed analyses enter the denominator. Partial/failed samples remain
    visible in the member table but cannot turn an unobserved feature into an
    apparent absence. A shared hostname *template* means a naming pattern is
    repeated; it does not establish a shared live backend.
    """
    if group_by not in {'route','cluster'}:raise ValueError("group_by must be 'route' or 'cluster'")
    eligible=[r for r in member_rows if int(r.get('eligible_for_deployment_prevalence') or 0)==1]
    def group_id_for(row):
        if group_by=='route':
            return f"{row.get('category') or 'unknown'}: {row.get('tech_core') or 'unresolved'}"
        return str(row.get('technical_sublineage_candidate') or 'unclustered')
    group_template_samples=defaultdict(set)
    for row in eligible:
        gid=group_id_for(row)
        try:templates=json.loads(str(row.get('hostname_templates_json') or '[]'))
        except (TypeError,ValueError):templates=[]
        for template in templates:
            if template:group_template_samples[(gid,str(template))].add(str(row.get('sample_id','')))
    grouped=defaultdict(list)
    for row in eligible:
        if group_by=='route':
            category=str(row.get('category') or 'unknown')
            route=str(row.get('tech_core') or 'unresolved')
            group_id=f'{category}: {route}'
            group_fields={'category':category,'tech_core':route,'technical_sublineage_candidate':''}
        else:
            group_id=str(row.get('technical_sublineage_candidate') or 'unclustered')
            group_fields={'category':str(row.get('category') or ''),'tech_core':str(row.get('tech_core') or ''),'technical_sublineage_candidate':group_id}
        grouped[group_id].append((row,group_fields))
    output=[]
    for group_id,members in sorted(grouped.items()):
        denominator=len(members)
        for feature,label in _DEPLOYMENT_HEATMAP_FEATURES:
            count=0
            for row,_ in members:
                try:hosts=json.loads(str(row.get('hosts_json') or '[]'))
                except (TypeError,ValueError):hosts=[]
                hosts=[str(host).lower() for host in hosts if host]
                domain=any(_is_domain_host(host) for host in hosts)
                ipv4=any(_is_ipv4_host(host) for host in hosts)
                layers=[part.rsplit(':',1)[0].lower() for part in str(row.get('endpoint_declaration_layers') or '').split(';') if ':' in part]
                app_ids=[x for x in str(row.get('app_id_sha256_values') or '').split(';') if x]
                gid=group_id_for(row)
                shared=False
                try:templates=json.loads(str(row.get('hostname_templates_json') or '[]'))
                except (TypeError,ValueError):templates=[]
                if feature=='shared_hostname_template':
                    shared=any(len(group_template_samples[(gid,str(template))])>1 for template in templates if template)
                present={
                    'use_bound_target':int(row.get('use_bound_host_count') or 0)>0,
                    'domain_target':domain,
                    'ipv4_target':ipv4,
                    'path_template':int(row.get('path_template_count') or 0)>0,
                    'port_value':bool(str(row.get('explicit_port_values') or '').strip()),
                    'multiple_entrances':int(row.get('network_entrance_count') or 0)>1,
                    'multiple_declaration_layers':len(set(layers))>1,
                    'native_declaration':any(layer in {'.so','so','native','native_library'} for layer in layers),
                    'platform_app_id':bool(app_ids),
                    'shared_hostname_template':shared,
                }[feature]
                count+=int(present)
            first=members[0][1]
            if feature=='shared_hostname_template':
                label='Hostname shared within route' if group_by=='route' else 'Hostname shared within cluster'
            output.append({'group_type':'technical_route' if group_by=='route' else 'technical_cluster','group_id':group_id,
                **first,'feature':feature,'feature_label':label,'sample_count':denominator,'sample_count_with_feature':count,
                'prevalence_pct':round(100.0*count/denominator,1) if denominator else '',
                'claim_boundary':'endpoint features require use-bound static targets; AppID is a client configuration candidate, not proof of active/valid service; hostname-template repetition does not prove shared live infrastructure'})
    return output


def _is_ipv4_host(host: str) -> bool:
    try:return ipaddress.ip_address(str(host)).version==4
    except ValueError:return False


def _is_domain_host(host: str) -> bool:
    if not host or _is_ipv4_host(host):return False
    try:ipaddress.ip_address(host);return False
    except ValueError:return '.' in host and not host.startswith('IPv')


def validation_readiness(results: Sequence[dict], ground_truth_path=None) -> dict:
    attempted=len(results);complete=sum(r.get('manifest',{}).get('analysis_status')=='complete' for r in results)
    valid=bool(ground_truth_path and Path(ground_truth_path).is_file())
    truth_rows=[]
    if valid:
        from .util import read_csv
        truth_rows=read_csv(Path(ground_truth_path))
    labels=[]
    for row in truth_rows:
        value=str(row.get('ground_truth') or row.get('relation_correct') or '').strip()
        if value in {'0','1'}:labels.append(value)
    positives=labels.count('1');negatives=labels.count('0')
    return {'sample_count':attempted,'analysis_complete_sample_count':complete,
        'ground_truth_supplied':int(valid),'ground_truth_relation_count':len(truth_rows),
        'ground_truth_positive_relation_count':positives,'ground_truth_negative_relation_count':negatives,
        'ground_truth_unlabeled_or_invalid_count':len(truth_rows)-len(labels),
        'precision_evaluable':int(valid and bool(labels)),'recall_evaluable':int(valid and positives>0),
        'metrics_note':'Precision/Recall require independent relationship labels; no labels means descriptive coverage only',
        'metadata_incomplete_samples':sum(r.get('manifest',{}).get('manifest_status') in {'missing','unparseable'} for r in results),
        'claim_boundary':'analysis completion does not imply communication recovery; missing application metadata does not invalidate unrelated flow evidence'}
