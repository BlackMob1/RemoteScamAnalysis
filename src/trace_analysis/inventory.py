"""Project-level SDK and communication inventory; presence is not execution."""
from __future__ import annotations
import re, json
from pathlib import Path
from urllib.parse import urlsplit
from collections import Counter, defaultdict
from .artifacts import ArtifactPath, source_fields
from .project_signatures import project_signatures
from .constants import PROTOCOL_PATTERNS

# Only canonical namespaces/module names/coordinates. Generic RtcEngine,
# joinChannel, relay and rendezvous never attribute a vendor.
SDK_CATALOG = {
 'trtc': ('TRTC/TXLiteAV', ('com.tencent.trtc', 'com.tencent.liteav'), r'lib(?:txliteav|liteav)[\w.-]*\.so', ('com.tencent.liteav',)),
 'agora': ('Agora', ('io.agora.rtc', 'io.agora.rtc2'), r'libagora[\w.-]*\.so', ('io.agora.rtc',)),
 'nertc': ('NetEase NERtc', ('com.netease.lava.nertc',), r'libnertc[\w.-]*\.so', ('com.netease.yunxin:nertc',)),
 'nrtc': ('NetEase NRTC legacy', ('com.netease.nrtc',), r'libnrtc[\w.-]*\.so', ()),
 'zego': ('Zego RTC', ('im.zego.zegoexpress', 'com.zego.zegoavkit2'), r'libzego[\w.-]*\.so', ('im.zego',)),
 'byteplus': ('BytePlus RTC', ('com.byteplus.rtc',), r'libbyteplusrtc[\w.-]*\.so', ('com.byteplus:BytePlusRTC',)),
 'bytertc': ('ByteRTC/Volcengine RTC', ('com.ss.bytertc',), r'libvolcenginertc[\w.-]*\.so|libbytertc[\w.-]*\.so', ('com.volcengine:VolcEngineRTC',)),
 'jitsi': ('Jitsi Meet', ('org.jitsi.meet',), r'libjitsi[\w.-]*\.so', ('org.jitsi.react:jitsi-meet-sdk',)),
 'livekit': ('LiveKit', ('io.livekit',), r'(?!)', ('io.livekit:livekit-android',)),
 'aliyun_rts': ('Aliyun RTS/Cicada', ('com.aliyun.rts',), r'libRtsSDK\.so|libcicada_plugin_artcSource\.so', ()),
 'zoom': ('Zoom Meeting SDK', ('us.zoom.sdk',), r'lib(?:zoom|zoom_sdk|zoom_meeting_sdk)\.so', ()),
 'webex': ('Cisco Webex', ('com.ciscowebex.androidsdk', 'com.cisco.webex.meetings'), r'lib(?:wbxdriver|e2eemeeting)[\w.-]*\.so', ('com.ciscowebex:webexsdk', 'com.ciscowebex:webexsdk-meeting')),
 'webrtc': ('WebRTC substrate', ('org.webrtc',), r'lib(?:webrtc|jingle_peerconnection)[\w.-]*\.so', ('org.webrtc',)),
 'rustdesk': ('RustDesk-derived remote-control', ('com.carriez.flutter_hbb', 'com.rustdesk'), r'librustdesk\.so', ()),
 'mqtt': ('Eclipse Paho MQTT', ('org.eclipse.paho',), r'(?!)', ('org.eclipse.paho',)),
 'okhttp': ('OkHttp', ('okhttp3',), r'(?!)', ('com.squareup.okhttp3:okhttp',)),
 'retrofit': ('Retrofit', ('retrofit2',), r'(?!)', ('com.squareup.retrofit2:retrofit',)),
 'flutter': ('Flutter runtime', (), r'libflutter\.so', ()),
}
SDK_PROTOCOL_KEYS={k for k in SDK_CATALOG if k not in {'okhttp','retrofit','flutter','mqtt'}}

def sdk_inventory(sample_id, set_name, category, root):
    root=ArtifactPath(root); rows=[]; seen=set()
    def add(key, p, kind, value, version='', offset='', context=''):
        # BytePlus shares com.ss.bytertc and extension libraries. Namespace alone
        # identifies the shared SDK family, not the commercial distribution.
        rel=str(p.relative_to(root)).replace('\\','/')
        name=SDK_CATALOG[key][0];distribution='identified'
        if key=='bytertc' and kind=='namespace':
            name='ByteRTC/BytePlus shared SDK namespace';distribution='shared_namespace_distribution_unresolved'
        if key=='bytertc' and kind=='native_module' and value.lower().startswith('libbytertc'):
            name='ByteRTC/BytePlus shared native SDK';distribution='shared_namespace_distribution_unresolved'
        signature=(key,rel,kind,value,version)
        if signature in seen:return
        seen.add(signature)
        rows.append(source_fields({'sample_id':sample_id,'set_name':set_name,'category':category,
          'sdk':name,'sdk_key':key,'protocol_key':key if key in SDK_PROTOCOL_KEYS or key=='mqtt' else '',
          'evidence_kind':kind,'evidence':value,'version':version,'version_status':'explicit_dependency_coordinate' if version else 'not_recovered',
          'distribution_status':distribution,'file':rel,'provenance':'native_so' if p.suffix=='.so' else 'source',
          'offset':offset,'context':context or value,'claim_boundary':'artifact presence; does not prove SDK execution or service contact'}))
    for p in root.rglob('*'):
        if not p.is_file():continue
        rel=str(p.relative_to(root)).replace('\\','/');low=rel.lower()
        for key,offset,value,context in project_signatures(p):
            add(key,p,'canonical_project_signatures',value,offset=offset,context=context)
            # mmap signatures use original byte offsets, even in Unicode JS.
            rows[-1]['offset_unit']='byte'
        if p.suffix.lower()=='.so':
            for key, (_,ns,native,coords) in SDK_CATALOG.items():
                if re.fullmatch(native,p.name,re.I):add(key,p,'native_module',p.name)
        if p.suffix.lower() in {'.java','.kt','.smali','.dex'}:
            namespace_file=False
            for key, (_,ns,native,coords) in SDK_CATALOG.items():
                for namespace in ns:
                    if '/'+namespace.replace('.','/').lower()+'/' in '/'+low:
                        add(key,p,'namespace',namespace)
                        namespace_file=True
            if p.suffix.lower() in {'.java','.kt'} and not namespace_file:
                try:
                    with p.open(encoding='utf-8',errors='replace') as handle:text=handle.read(256*1024)
                    text=re.sub(r'/\*.*?\*/|//[^\n]*',lambda m:''.join('\n' if c=='\n' else ' ' for c in m.group()),text,flags=re.S)
                except OSError:continue
                for key,(_,ns,native,coords) in SDK_CATALOG.items():
                    for namespace in ns:
                        m=re.search(r'^[ \t]*(?P<decl>package|import)\s+'+re.escape(namespace)+r'(?=[.\s;])',text,re.M)
                        if m:add(key,p,'namespace',namespace,offset=m.start('decl'),context=m.group(0))
        if p.suffix.lower() in {'.gradle','.kts','.pom','.xml','.properties','.json'} and (p.name.lower() in {'pom.xml','build.gradle','build.gradle.kts','package.json'} or 'pom.properties' in low):
            try:text=p.read_text(encoding='utf-8',errors='replace')
            except OSError:continue
            for key, (_,ns,native,coords) in SDK_CATALOG.items():
                for coordinate in coords:
                    suffix=r':([0-9][\w.+-]*)' if ':' in coordinate else r':[\w.-]+:([0-9][\w.+-]*)'
                    for m in re.finditer(re.escape(coordinate)+suffix,text,re.I):
                        add(key,p,'dependency_coordinate',m.group(0),m.group(1),m.start(),text[max(0,m.start()-40):m.end()+40])
    # Collapse shared distribution evidence only when a branding-specific module
    # or dependency is actually present, while preserving its namespace provenance.
    branded={r['sdk_key'] for r in rows if r['distribution_status']=='identified' and r['sdk_key'] in {'byteplus','bytertc'}}
    if branded=={'byteplus'}:
        for r in rows:
            if r['distribution_status'].startswith('shared_namespace'):
                r.update(sdk='BytePlus RTC',sdk_key='byteplus',protocol_key='byteplus',distribution_status='shared_namespace+BytePlus_project_module')
    return rows

def _communication_endpoint_allowed(e):
    """Conservative endpoint gate for analyst-facing communication inventory.

    This intentionally sits between the raw endpoint audit and the strict
    use-bound target set.  Compiled/native endpoints can be operational even
    when source-level def-use cannot be reconstructed, but documentation,
    shared SDK services and numeric/build artefacts must not be promoted.
    """
    from .scanner import _third_party_file, _reference_file, _method_ranges
    rel=str(e.get('relative_path') or e.get('file') or '')
    if rel and (_third_party_file(rel) or _reference_file(rel)):
        return False
    kind=str(e.get('endpoint_kind') or '')
    if kind not in {'ip','domain','api_path'}:
        return False
    if str(e.get('endpoint_confidence') or '') not in {'high','medium'}:
        return False
    if kind=='api_path':
        path=str(e.get('endpoint_raw') or '')
        low=path.lower().split('?',1)[0]
        if not (low.startswith('/api/') or re.match(r'^/v\d{1,3}/',low) or re.search(r'\.(?:aspx?|php|jsp|jspx|ashx|do)$',low)):
            return False
        lowfile=str(e.get('relative_path') or e.get('file') or '').replace('\\','/').lower()
        if any(x in lowfile for x in ['sources/androidx/','sources/com/google/','resources/google/protobuf/','flutter_assets/packages/','meta-inf/']):
            return False
        if len(path)>260 or '{' in low or '}' in low or '**' in low or '/src/' in low:
            return False
    role=str(e.get('endpoint_role') or '')
    if role in {
        'unlinked_artifact','reference_or_example','third_party_sdk_service',
        'code_or_build_artifact','non_routable_artifact','binary_table_artifact',
        'version_or_numeric_artifact','static_remote_resource','connectivity_probe',
        'shared_public_infrastructure','defensive_parse_fallback'
    }:
        return False
    if (str(e.get('provenance') or '')=='resources'
            and str(e.get('endpoint_confidence') or '')=='medium'
            and not int(e.get('connection_linked') or 0)
            and role in {'network_endpoint','artifact'}):
        return False
    if kind!='api_path' and int(e.get('domain_noise_candidate') or 0) and not int(e.get('actionable_static_ioc') or 0):
        return False
    if (kind in {'ip','domain'} and not e.get('scheme') and not e.get('port')
            and not int(e.get('actionable_static_ioc') or 0)
            and not int(e.get('connection_linked') or 0)):
        return False
    return True


def _authority_key(row):
    return (str(row.get('host') or '').lower(), str(row.get('port') or ''), str(row.get('scheme') or '').lower())


def protocol_evidence_rows(result):
    """One row per protocol/implementation evidence level.

    ``present`` is project/config/native evidence. ``confirmed`` is the stricter
    client-side relation already used by Chapter 5.  The table does not collapse
    these two semantics, which avoids both the old under-reporting and the earlier
    tendency to overstate SDK presence as observed communication.
    """
    m=result['manifest']; base={k:m.get(k,'') for k in ('sample_id','set_name','category')}
    p=result.get('protocol') or {}; out=[]
    sdk_by_proto=defaultdict(list)
    for s in result.get('sdk_inventory',[]):
        key=str(s.get('protocol_key') or '')
        if key:
            sdk_by_proto[key].append(s)
    endpoint_schemes=defaultdict(list)
    scheme_map={'http':'http','https':'http','ws':'websocket','wss':'websocket','mqtt':'mqtt','mqtts':'mqtt','tcp':'socket','udp':'socket'}
    for e in result.get('endpoints',[]):
        if not _communication_endpoint_allowed(e):
            continue
        proto=scheme_map.get(str(e.get('scheme') or '').lower())
        if proto:
            endpoint_schemes[proto].append(e)
    core=str(m.get('tech_core') or '')
    core_map={
        'RustDesk-derived remote-control':'rustdesk','ByteRTC/Volcengine RTC':'bytertc','BytePlus RTC':'byteplus',
        'Zego RTC':'zego','Agora':'agora','TRTC/TXLiteAV':'trtc','NetEase NERtc':'nertc',
        'NetEase NRTC legacy':'nrtc','Jitsi':'jitsi','Zoom-derived conference':'zoom','Cisco Webex':'webex',
        'WebRTC substrate only':'webrtc'
    }
    core_proto=core_map.get(core,'')
    for proto in PROTOCOL_PATTERNS:
        if not int(p.get(proto) or 0) and not int(p.get(proto+'_confirmed') or 0):
            continue
        confirmed=int(p.get(proto+'_confirmed') or 0)
        evidence=[]; locations=[]
        if p.get(proto+'_evidence'):
            evidence.append(str(p.get(proto+'_evidence')))
        for s in sdk_by_proto.get(proto,[]):
            evidence.append(str(s.get('evidence_kind') or '')+':'+str(s.get('evidence') or ''))
            if s.get('relative_path'): locations.append(str(s['relative_path']))
        for e in endpoint_schemes.get(proto,[]):
            evidence.append('endpoint_scheme:'+str(e.get('scheme') or ''))
            if e.get('relative_path') or e.get('file'): locations.append(str(e.get('relative_path') or e.get('file')))
        if proto==core_proto:
            evidence.append('identified_technical_core:'+core)
        if confirmed:
            level='application_relation_confirmed'
        elif proto==core_proto:
            level='identified_core_presence'
        elif sdk_by_proto.get(proto):
            level='sdk_or_native_presence'
        elif endpoint_schemes.get(proto):
            level='static_endpoint_scheme'
        else:
            level='project_signature_presence'
        out.append({**base,'protocol':proto,'present':1,'confirmed':confirmed,'evidence_level':level,
                    'evidence':';'.join(dict.fromkeys(x for x in evidence if x)),
                    'files':';'.join(sorted(set(x for x in locations if x))),
                    'claim_boundary':'confirmed=client-side relation; other levels are static project/config/native evidence and do not prove runtime traffic'})
    return out


def communication_rows(result, audit=False):
    m=result['manifest'];base={k:m.get(k,'') for k in ('sample_id','set_name','category')};rows=[]
    use_bound='network_targets' in result and not audit
    strict_authorities=set()
    if use_bound:
        from .scanner import _third_party_file, _reference_file, _method_ranges
        for t in result['network_targets']:
            if t.get('target_kind')=='auxiliary_resource_configuration':continue
            rel=str(t.get('relative_path') or '')
            if rel and (_third_party_file(rel) or _reference_file(rel)):
                continue
            scheme=t['scheme'];host=t['host'];port=t['port']
            protocol={'http':'HTTP','https':'HTTPS','ws':'WebSocket','wss':'WebSocket/TLS','mqtt':'MQTT','mqtts':'MQTT/TLS','tcp':'TCP','udp':'UDP'}.get(scheme,scheme.upper())
            if 'mqtt' in t.get('binding_evidence','').lower():protocol='MQTT'+('/TLS' if scheme in {'ssl','mqtts'} else '')
            strict_authorities.add(_authority_key(t))
            rows.append({**t,'record_type':'use_bound_network_target','protocol':protocol,'url':t['url_template'],
                         'host_port':('['+host+']' if ':' in host else host)+(':'+port if port else ''),
                         'role':'sdk_service_configuration' if t.get('origin')=='recognized_sdk_code' else t['target_kind'],
                         'role_evidence':t['binding_evidence'],'confirmation':'static_use_bound_not_runtime_contact',
                         'evidence_scope':'use_bound','use_bound':1})

    # Retain the low-noise static-artifact layer alongside strict targets,
    # including operational native/Flutter endpoints in communication reporting.
    # Use the same canonical endpoint reconstruction as the ch6 low-noise layer
    # so AOT-adjacent diagnostics do not leak into analyst-facing URLs.
    from .scanner import _canonical_endpoint_value
    for e in result.get('endpoints',[]):
        if not _communication_endpoint_allowed(e):
            continue
        scheme=str(e.get('scheme','')).lower();host=e.get('host','');port=str(e.get('port',''))
        raw=e.get('endpoint_raw','') if e.get('endpoint_kind')=='api_path' else _canonical_endpoint_value(e)
        path=raw if e.get('endpoint_kind')=='api_path' else ''
        if scheme:
            try:path=urlsplit(raw).path
            except ValueError:pass
        ctx=str(e.get('context','')).lower();role='unresolved_endpoint_role'
        if e.get('endpoint_role') in {'configuration_source','local_gateway','remote_control_rendezvous','remote_control_relay','application_backend','configured_network_endpoint','api_path'}:
            role=str(e['endpoint_role'])
        elif e.get('service_role'):role=str(e['service_role'])
        elif 'rendezvous' in ctx or 'id_server' in ctx:role='rendezvous'
        elif 'relay_server' in ctx or 'hbbr' in ctx:role='relay'
        elif re.search(r'config|front_ips|backup_ips|/contents/',ctx):role='configuration'
        elif re.search(r'/auth|/login|token|credential',path.lower()):role='control_plane_candidate'
        elif scheme in {'mqtt','mqtts'}:role='MQTT'
        elif scheme in {'ws','wss'}:role='WebSocket'
        elif scheme in {'http','https'}:role='HTTP(S)'
        protocol={'ws':'WebSocket','wss':'WebSocket/TLS','mqtt':'MQTT','mqtts':'MQTT/TLS','http':'HTTP','https':'HTTPS','tcp':'TCP','udp':'UDP'}.get(scheme,scheme or ('unspecified_transport' if port else 'unresolved'))
        hp=('['+host+']' if ':' in host else host)+(':'+port if port else '')
        bound=_authority_key(e) in strict_authorities or int(e.get('connection_linked') or 0)
        rows.append({**base,**{k:e.get(k,'') for k in ('relative_path','file_type','in_assets','offset','offset_unit','encoding','line','context','endpoint_role','endpoint_confidence','actionable_static_ioc','network_blockable','quality_reason','connection_linked','linkage_level','linkage_evidence')},
          'record_type':'static_endpoint_artifact','protocol':protocol,'url':raw if scheme else '', 'host':host,'port':port,'host_port':hp,'api_path':path,
          'role':role,'role_evidence':'scanner_low_noise_static_artifact',
          'confirmation':'static_artifact+use_bound' if bound else 'static_artifact_not_use_bound',
          'claim_boundary':'low-noise static endpoint evidence; use_bound distinguishes reconstructed client use; no runtime packet or server-liveness claim',
          'evidence_scope':'static_artifact+use_bound' if bound else 'static_artifact','use_bound':int(bound)})

    for pe in protocol_evidence_rows(result):
        rows.append({**base,'record_type':'protocol_evidence','protocol':pe.get('protocol',''),'url':'','host':'','port':'','host_port':'','api_path':'',
                     'role':'communication_protocol_or_implementation','role_evidence':pe.get('evidence',''),
                     'confirmation':pe.get('evidence_level',''),'relative_path':pe.get('files',''),'file_type':'multiple_or_project_level',
                     'offset':'','offset_unit':'','context':pe.get('evidence',''),'evidence_scope':'protocol_evidence','use_bound':int(pe.get('confirmed') or 0),
                     'claim_boundary':pe.get('claim_boundary','')})

    for flow in result.get('strict_flows',[])+result.get('meeting',[])+result.get('nfc',[]):
        third=flow.get('evidence_origin')=='sdk_internal'
        if use_bound and (third or not int(flow.get('confirmed',1) or 0)):continue
        rows.append({**base,'record_type':'flow_relation','protocol':flow.get('protocol','RTC' if 'rtc' in flow.get('path_type','') else 'unresolved'),
          'role':flow.get('direction') or flow.get('path_type',''),'url':'','host':'','port':'','host_port':'','api_path':'',
          'relative_path':flow.get('file') or flow.get('source_file',''),'offset':flow.get('offset',''),'context':flow.get('path') or flow.get('sink',''),
          'confirmation':'sdk_internal_candidate' if third else ('client_relation_confirmed' if int(flow.get('confirmed',1) or 0) else 'candidate'),
          'evidence_scope':'strict_flow' if int(flow.get('confirmed',1) or 0) and not third else 'flow_candidate','use_bound':int(int(flow.get('confirmed',1) or 0) and not third),
          'claim_boundary':'flow sink/relation; a URL is populated only for a value-linked endpoint occurrence'})
    # Audit-only network URIs remain available only when explicitly requested.
    from .scanner import NETWORK_URI_SCHEMES
    seen={(e.get('endpoint_raw'),e.get('relative_path'),e.get('offset')) for e in result.get('endpoints',[])}
    for uri in ([] if use_bound else result.get('raw_urls',[])):
        if uri.get('scheme') not in NETWORK_URI_SCHEMES:continue
        if (uri.get('url_raw'),uri.get('relative_path'),uri.get('offset')) in seen:continue
        host=uri.get('host','');port=uri.get('port','');scheme=uri.get('scheme','')
        hp=('['+host+']' if ':' in host else host)+(':'+str(port) if port else '')
        rows.append({**base,**{k:uri.get(k,'') for k in ('relative_path','file_type','in_assets','offset','offset_unit','encoding','context','parse_status','reference_reason')},
          'record_type':'network_URI_audit','protocol':{'http':'HTTP','https':'HTTPS','ws':'WebSocket','wss':'WebSocket/TLS'}.get(scheme,scheme),
          'url':uri.get('url_raw',''),'host':host,'port':port,'host_port':hp,'api_path':uri.get('path',''),
          'role':uri.get('url_role',''),'role_evidence':'raw_URI_context_only','confirmation':'artifact_only',
          'actionable_static_ioc':0,'connection_linked':0,'network_blockable':0,'evidence_scope':'audit','use_bound':0,
          'claim_boundary':'audit URI, possibly SDK/reference; not an operational endpoint or confirmed contacted server'})
    return rows


def message_schema_rows(sample_id, set_name, category, root, audit=False):
    """Recover explicit application-level request/serialization field names.

    This is intentionally syntactic and conservative.  It reports fields only
    when the source contains an explicit serializer/HTTP annotation or a typed
    JSONObject write.  It does not infer encrypted/native payload layouts and it
    does not claim that a recovered field was transmitted at runtime.
    """
    root=ArtifactPath(root); out=[]; seen=set(); base={'sample_id':sample_id,'set_name':set_name,'category':category}
    from .scanner import _third_party_file, _reference_file, _method_ranges
    ann_patterns=[
        ('gson_serialized_name', re.compile(r'@(?:com\.google\.gson\.annotations\.)?SerializedName\s*\(\s*["\']([^"\']{1,160})["\']\s*\)')),
        ('jackson_json_property', re.compile(r'@(?:com\.fasterxml\.jackson\.annotation\.)?JsonProperty\s*\(\s*["\']([^"\']{1,160})["\']\s*\)')),
        ('kotlin_serial_name', re.compile(r'@(?:kotlinx\.serialization\.)?SerialName\s*\(\s*["\']([^"\']{1,160})["\']\s*\)')),
        ('moshi_json_name', re.compile(r'@(?:com\.squareup\.moshi\.)?Json\s*\(\s*name\s*=\s*["\']([^"\']{1,160})["\']\s*\)')),
    ]
    http=re.compile(r'@(?P<method>GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s*\(\s*["\'](?P<path>/[^"\']{0,500})["\']\s*\)',re.I)
    param=re.compile(r'@(?P<kind>Field|Query|Header|Path|Part)\s*\(\s*["\'](?P<name>[^"\']{1,160})["\']\s*\)',re.I)
    body=re.compile(r'@Body\b\s*(?P<type>[A-Za-z_$][\w.$<>?, \[\]]{0,220})\s+(?P<name>[A-Za-z_$][\w$]*)')
    json_decl=re.compile(r'\b(?:JSONObject|org\.json\.JSONObject)\s+(?P<var>[A-Za-z_$][\w$]*)\b')

    def json_http_body_bindings(text):
        """Method-local JSONObject -> serialization/transform -> HTTP body proof.

        The transform itself may be obfuscated; the claim is only that the JSON
        value flows through that returned value into a typed network-body sink.
        Transform names are recorded descriptively and are not classified as
        encryption unless the source name says so.
        """
        bindings=[];typed_okhttp=('okhttp3.RequestBody' in text)
        typed_urlconn=('java.net.HttpURLConnection' in text and ('java.io.OutputStream' in text or '.getOutputStream(' in text))
        assign=re.compile(r'(?m)(?:\b(?:final\s+)?[\w.$<>?,\[\]]+\s+)?(?P<lhs>[A-Za-z_$][\w$]*)\s*=\s*(?P<rhs>[^;\n]{1,1800});')
        call_expr=re.compile(r'^\s*(?P<fn>(?:[A-Za-z_$][\w$]*\.)*[A-Za-z_$][\w$]*)\s*\((?P<args>.*)\)\s*$',re.S)

        def state_before(method,prefix_end,var):
            aliases={}
            prefix=method[:prefix_end]
            for m in assign.finditer(prefix):
                lhs=m.group('lhs');rhs=m.group('rhs').strip();chain=None
                if re.search(r'\b'+re.escape(var)+r'\s*\.\s*toString\s*\(\s*\)',rhs):
                    chain=['JSONObject.toString']
                else:
                    cm=call_expr.match(rhs)
                    if cm:
                        args=cm.group('args');sources=[]
                        for src,ch in aliases.items():
                            if re.search(r'(?<![\w$])'+re.escape(src)+r'(?![\w$])',args):sources.append((src,ch))
                        if len(sources)==1:
                            chain=sources[0][1]+['call:'+cm.group('fn')]
                    if chain is None:
                        gm=re.match(r'(?P<src>[A-Za-z_$][\w$]*)\s*\.\s*getBytes\s*\([^)]*\)\s*$',rhs)
                        if gm and gm.group('src') in aliases:chain=aliases[gm.group('src')]+['getBytes']
                if chain is not None:aliases[lhs]=chain
                elif lhs in aliases:aliases.pop(lhs,None)
            return aliases

        for a,b,_method_name in _method_ranges(text):
            method=text[a:b]
            vars={m.group('var') for m in json_decl.finditer(method)}
            if not vars:continue
            sinks=[]
            if typed_okhttp:
                for sm in re.finditer(r'(?:okhttp3\.)?RequestBody(?:\.Companion)?\s*\.\s*create\s*\((?P<args>[^;]{1,1800})\)',method,re.S):
                    sinks.append((sm.start(),sm.end(),sm.group('args'),'RequestBody.create'))
                for sm in re.finditer(r'(?P<recv>[A-Za-z_$][\w$]*)\s*\.\s*toRequestBody\s*\([^;]{0,900}\)',method,re.S):
                    sinks.append((sm.start(),sm.end(),sm.group('recv'),'toRequestBody'))
            if typed_urlconn:
                conn={m.group('c') for m in re.finditer(r'\b(?:java\.net\.)?HttpURLConnection\s+(?P<c>[A-Za-z_$][\w$]*)\s*=\s*[^;]{0,1200}\.openConnection\s*\(\s*\)',method,re.S)}
                outs=set()
                for c in conn:
                    for om in re.finditer(r'\b(?:java\.io\.)?OutputStream\s+(?P<o>[A-Za-z_$][\w$]*)\s*=\s*'+re.escape(c)+r'\s*\.\s*getOutputStream\s*\(\s*\)',method):outs.add(om.group('o'))
                    for sm in re.finditer(re.escape(c)+r'\s*\.\s*getOutputStream\s*\(\s*\)\s*\.\s*write\s*\((?P<args>[^;]{1,1200})\)',method,re.S):sinks.append((sm.start(),sm.end(),sm.group('args'),'HttpURLConnection.write'))
                for o in outs:
                    for sm in re.finditer(r'\b'+re.escape(o)+r'\s*\.\s*write\s*\((?P<args>[^;]{1,1200})\)',method,re.S):sinks.append((sm.start(),sm.end(),sm.group('args'),'OutputStream.write'))
            for var in vars:
                for ss,se,sink_expr,sink_kind in sinks:
                    chain=None
                    if re.search(r'\b'+re.escape(var)+r'\s*\.\s*toString\s*\(\s*\)',sink_expr):
                        chain=['JSONObject.toString']
                    else:
                        aliases=state_before(method,ss,var)
                        for alias,ch in aliases.items():
                            if re.search(r'(?<![\w$])'+re.escape(alias)+r'(?![\w$])',sink_expr):
                                chain=ch;break
                    if chain is None:continue
                    bindings.append({'var':var,'method_start':a,'method_end':b,'sink_offset':a+ss,
                                     'transform_chain':' -> '.join(chain+[sink_kind]),'sink_kind':sink_kind})
                    break
        # One additional conservative inter-method case: a JSONObject built in
        # the caller is passed as a complete argument to a unique same-file
        # helper parameter, and that parameter is serialized into a typed HTTP
        # body.  No receiver dispatch, cross-file guessing, or mutation across
        # the call boundary is inferred.
        ranges=_method_ranges(text)

        def method_params(method,name):
            m=re.search(r'\b'+re.escape(name)+r'\s*\(',method)
            if not m:return []
            i=m.end();depth=1;j=i
            while j<len(method) and depth:
                if method[j]=='(':depth+=1
                elif method[j]==')':depth-=1
                j+=1
            if depth:return []
            raw=method[i:j-1];parts=[];last=0;d=0
            for k,ch in enumerate(raw):
                if ch in '([{<':d+=1
                elif ch in ')]}>':d=max(0,d-1)
                elif ch==',' and d==0:parts.append(raw[last:k]);last=k+1
            parts.append(raw[last:])
            out=[]
            for part in parts:
                part=re.sub(r'@[\w.$]+(?:\s*\([^)]*\))?\s*','',part).strip()
                ids=re.findall(r'[A-Za-z_$][\w$]*',part.replace('...',' '))
                if part and not ids:return []
                if ids:out.append(ids[-1])
            return out

        def body_sinks(method):
            sinks=[]
            if typed_okhttp:
                for sm in re.finditer(r'(?:okhttp3\.)?RequestBody(?:\.Companion)?\s*\.\s*create\s*\((?P<args>[^;]{1,1800})\)',method,re.S):
                    sinks.append((sm.start(),sm.end(),sm.group('args'),'RequestBody.create'))
                for sm in re.finditer(r'(?P<recv>[A-Za-z_$][\w$]*)\s*\.\s*toRequestBody\s*\([^;]{0,900}\)',method,re.S):
                    sinks.append((sm.start(),sm.end(),sm.group('recv'),'toRequestBody'))
            if typed_urlconn:
                conn={m.group('c') for m in re.finditer(r'\b(?:java\.net\.)?HttpURLConnection\s+(?P<c>[A-Za-z_$][\w$]*)\s*=\s*[^;]{0,1200}\.openConnection\s*\(\s*\)',method,re.S)}
                outs=set()
                for c in conn:
                    for om in re.finditer(r'\b(?:java\.io\.)?OutputStream\s+(?P<o>[A-Za-z_$][\w$]*)\s*=\s*'+re.escape(c)+r'\s*\.\s*getOutputStream\s*\(\s*\)',method):outs.add(om.group('o'))
                    for sm in re.finditer(re.escape(c)+r'\s*\.\s*getOutputStream\s*\(\s*\)\s*\.\s*write\s*\((?P<args>[^;]{1,1200})\)',method,re.S):sinks.append((sm.start(),sm.end(),sm.group('args'),'HttpURLConnection.write'))
                for o in outs:
                    for sm in re.finditer(r'\b'+re.escape(o)+r'\s*\.\s*write\s*\((?P<args>[^;]{1,1200})\)',method,re.S):sinks.append((sm.start(),sm.end(),sm.group('args'),'OutputStream.write'))
            return sinks

        def parameter_chain(method,var):
            for ss,_se,sink_expr,sink_kind in body_sinks(method):
                if re.search(r'(?<![\w$])'+re.escape(var)+r'\s*=(?!=)',method[:ss]):continue
                if re.search(r'\b'+re.escape(var)+r'\s*\.\s*toString\s*\(\s*\)',sink_expr):
                    return ['JSONObject.toString',sink_kind]
                aliases=state_before(method,ss,var)
                for alias,ch in aliases.items():
                    if re.search(r'(?<![\w$])'+re.escape(alias)+r'(?![\w$])',sink_expr):return ch+[sink_kind]
            return None

        summaries={}
        for ma,mb,mname in ranges:
            method=text[ma:mb];params=method_params(method,mname)
            for idx,pname in enumerate(params):
                ch=parameter_chain(method,pname)
                if ch:summaries.setdefault((mname,idx,len(params)),[]).append(ch)

        def calls(method):
            rx=re.compile(r'(?<![\w$.])(?P<name>[A-Za-z_$][\w$]*)\s*\(')
            for cm in rx.finditer(method):
                i=cm.end();depth=1;j=i
                while j<len(method) and depth:
                    if method[j]=='(':depth+=1
                    elif method[j]==')':depth-=1
                    j+=1
                if depth:continue
                raw=method[i:j-1];args=[];last=0;d=0
                for k,ch in enumerate(raw):
                    if ch in '([{':d+=1
                    elif ch in ')]}':d=max(0,d-1)
                    elif ch==',' and d==0:args.append(raw[last:k].strip());last=k+1
                args.append(raw[last:].strip())
                yield cm.group('name'),cm.start(),j,args

        for a,b,_caller_name in ranges:
            method=text[a:b]
            decls={m.group('var'):m for m in json_decl.finditer(method)}
            if not decls:continue
            for callee,cs,_ce,args in calls(method):
                for idx,arg in enumerate(args):
                    var=arg.strip()
                    if var not in decls:continue
                    key=(callee,idx,len(args));choices=summaries.get(key,[])
                    if len(choices)!=1:continue
                    dm=decls[var]
                    if dm.end()>cs:continue
                    if re.search(r'(?<![\w$])'+re.escape(var)+r'\s*=(?!=)',method[dm.end():cs]):continue
                    bindings.append({'var':var,'method_start':a,'method_end':b,'sink_offset':a+cs,
                                     'transform_chain':'call:'+callee+'(parameter) -> '+' -> '.join(choices[0]),
                                     'sink_kind':choices[0][-1],'evidence_level':'same_file_json_parameter_to_typed_http_body'})
        return bindings
    for p in root.rglob('*'):
        if not p.is_file() or p.suffix.lower() not in {'.java','.kt'}: continue
        rel=str(p.relative_to(root)).replace('\\','/')
        if _third_party_file(rel) or _reference_file(rel): continue
        try:
            if p.stat().st_size>4*1024*1024: continue
            text=p.read_text(encoding='utf-8',errors='replace')
        except OSError: continue
        def add(record_type, field_name, offset, **extra):
            field_name=str(field_name).strip()
            if not field_name or len(field_name)>160: return
            key=(rel,record_type,field_name,int(offset),extra.get('api_path',''),extra.get('field_role',''))
            if key in seen:return
            seen.add(key)
            line=text.count('\n',0,int(offset))+1
            ctx=text[max(0,int(offset)-120):min(len(text),int(offset)+260)].replace('\n',' ')
            out.append({**base,'record_type':record_type,'field_name':field_name,'field_role':extra.get('field_role','serialization_field'),
                        'http_method':extra.get('http_method',''),'api_path':extra.get('api_path',''),'local_symbol':extra.get('local_symbol',''),
                        'declared_type':extra.get('declared_type',''),'relative_path':rel,'file_type':p.suffix.lower().lstrip('.'),
                        'line':line,'offset':offset,'offset_unit':'unicode_character','context':ctx,
                        'transform_chain':extra.get('transform_chain',''),
                        'evidence_level':extra.get('evidence_level','explicit_source_syntax'),
                        'claim_boundary':extra.get('claim_boundary','explicit application source schema/HTTP annotation; not proof the field was transmitted at runtime')})
        for typ,rx in ann_patterns:
            for m in rx.finditer(text): add(typ,m.group(1),m.start(),field_role='serialization_field')
        # Retrofit-style endpoint annotation and its immediately following declaration.
        for m in http.finditer(text):
            tail=text[m.end():m.end()+2200]
            cut_candidates=[x for x in (tail.find(';'),tail.find('{')) if x>=0]
            cut=min(cut_candidates) if cut_candidates else min(len(tail),1600)
            sig=tail[:cut+1]
            for q in param.finditer(sig):
                add('http_parameter',q.group('name'),m.end()+q.start(),field_role=q.group('kind').lower(),http_method=m.group('method').upper(),api_path=m.group('path'))
            for q in body.finditer(sig):
                add('http_body_type',q.group('name'),m.end()+q.start(),field_role='body_parameter',http_method=m.group('method').upper(),api_path=m.group('path'),declared_type=q.group('type').strip(),local_symbol=q.group('name'))
        # Promote JSONObject fields only when the exact JSONObject value is
        # method-locally serialized (optionally through returned transforms) into
        # a typed HTTP request body.  Unbound writes remain audit-only.
        bindings=json_http_body_bindings(text)
        for bind in bindings:
            var=bind['var'];rx=re.compile(r'\b'+re.escape(var)+r'\s*\.\s*put\s*\(\s*["\']([^"\']{1,160})["\']\s*,')
            for m in rx.finditer(text,bind['method_start'],bind['method_end']):
                if m.start()>bind['sink_offset']:continue
                add('json_field_http_body_bound',m.group(1),m.start(),field_role='serialized_body_field',local_symbol=var,
                    transform_chain=bind['transform_chain'],evidence_level=bind.get('evidence_level','same_method_json_to_typed_http_body'),
                    claim_boundary=('explicit JSONObject field reaches a typed HTTP body through a bounded same-file parameter flow; transform semantics and runtime transmission are not independently verified' if bind.get('evidence_level')=='same_file_json_parameter_to_typed_http_body' else 'explicit JSONObject field reaches a typed HTTP body through same-method value flow; transform semantics and runtime transmission are not independently verified'))
        # Typed org.json writes are useful for manual recovery but are often SDK
        # telemetry/UI glue. Keep all remaining writes in the audit layer.
        if audit:
            typed={m.group('var') for m in json_decl.finditer(text)}
            for var in typed:
                rx=re.compile(r'\b'+re.escape(var)+r'\s*\.\s*put\s*\(\s*["\']([^"\']{1,160})["\']\s*,')
                for m in rx.finditer(text): add('json_object_write_candidate',m.group(1),m.start(),field_role='json_write_candidate')
    # Explicit application-owned protobuf schemas are valuable implementation
    # evidence even when a transport binding cannot be proven.  Standard Google
    # protobuf definitions and third-party/reference trees remain excluded.
    proto_field=re.compile(r'^\s*(?:(optional|required|repeated)\s+)?(?P<type>map\s*<[^>]{1,180}>|[A-Za-z_][\w.]*)\s+(?P<name>[A-Za-z_][\w]*)\s*=\s*(?P<num>\d+)\b')
    for p in root.rglob('*.proto'):
        if not p.is_file():continue
        rel=str(p.relative_to(root)).replace('\\','/')
        if _third_party_file(rel) or _reference_file(rel) or rel.lower().startswith('resources/google/protobuf/'):
            continue
        try:
            if p.stat().st_size>2*1024*1024:continue
            text=p.read_text(encoding='utf-8',errors='replace')
        except OSError:continue
        # Parse message braces and only accept direct fields at message depth 1;
        # nested message/oneof contents are recovered under their own declaration
        # when possible rather than attributed to the parent.
        for mm in re.finditer(r'\bmessage\s+(?P<msg>[A-Za-z_][\w]*)\s*\{',text):
            msg=mm.group('msg');start=mm.end();depth=1;i=start
            while i<len(text) and depth:
                if text.startswith('//',i):
                    j=text.find('\n',i+2);i=len(text) if j<0 else j+1;continue
                if text.startswith('/*',i):
                    j=text.find('*/',i+2);i=len(text) if j<0 else j+2;continue
                ch=text[i]
                if ch=='{':depth+=1
                elif ch=='}':depth-=1
                i+=1
            if depth:continue
            end=i-1;pos=start;local_depth=1
            for lm in re.finditer(r'(?m)^.*$',text[start:end]):
                line_text=lm.group(0);abs_off=start+lm.start()
                # Remove line comments before matching fields.
                code=line_text.split('//',1)[0]
                if local_depth==1:
                    fm=proto_field.match(code)
                    if fm:
                        name=fm.group('name');key=(rel,'protobuf_field',msg,name,int(fm.group('num')))
                        if key not in seen:
                            seen.add(key)
                            line=text.count('\n',0,abs_off)+1
                            out.append({**base,'record_type':'protobuf_field','field_name':name,
                                'field_role':'protobuf_message_field','http_method':'','api_path':'','local_symbol':msg,
                                'declared_type':fm.group('type').replace(' ',''),'relative_path':rel,'file_type':'proto',
                                'line':line,'offset':abs_off,'offset_unit':'unicode_character',
                                'context':line_text.strip()[:380],
                                'transform_chain':'protobuf_field_number='+fm.group('num'),
                                'evidence_level':'explicit_proto_schema',
                                'claim_boundary':'explicit application-owned protobuf schema field; this proves the static message definition only, not that this message or field is transmitted by the app at runtime'})
                local_depth+=code.count('{')-code.count('}')
                if local_depth<1:break
    return out

def source_statistics(results):
    counts=defaultdict(Counter)
    for r in results:
        m=r['manifest'];key=(m['set_name'],m['category'],m['sample_id'])
        for table in ('endpoints','raw_urls'):
            for row in r.get(table,[]):
                source_fields(row); counts[key][(table,row['file_type'])]+=1
                if row['in_assets']:counts[key][(table,'assets_all_extensions')]+=1
    return [{'set_name':key[0],'category':key[1],'sample_id':key[2],'inventory':tab,'file_type':typ,'occurrence_count':n,
             'count_basis':'occurrences; assets_all_extensions overlaps extension groups'}
            for key, vals in sorted(counts.items()) for (tab,typ),n in sorted(vals.items())]

def application_rows(results):
    rows=[]
    for r in results:
        m=r['manifest'];native=r.get('native_libraries',[]);sdks=r.get('sdk_inventory',[])
        fields=('sample_id','set_name','category','analysis_status','app_name','app_label_status','application_label_reference','packageName','versionName','versionCode',
                'minSdk','targetSdk','permissions','components_json','application_enabled','manifest_path','manifest_status','manifest_parse_error','metadata_evidence_level','manifest_field_evidence_json')
        rows.append({**{k:m.get(k,'') for k in fields},'abi':';'.join(sorted({n.get('abi','') for n in native if n.get('abi')})),
          'native_libs':';'.join(sorted({n['so_filename'] for n in native})),
          'sdk_dependencies':';'.join(sorted({s['sdk'] for s in sdks})),
          'namespace_evidence':json.dumps(sorted({(s['evidence'],s['relative_path']) for s in sdks if s['evidence_kind']=='namespace'}),ensure_ascii=False),
          'claim_boundary':'missing/corrupt manifest fields remain blank; no package/SDK version inferred from directory name'})
    return rows


def _manifest_bool(value, default=True):
    """Parse Android manifest booleans without inventing a runtime state."""
    s=str(value or '').strip().lower()
    if not s:return bool(default)
    if s in {'false','0','no'}:return False
    if s in {'true','1','yes'}:return True
    return bool(default)


def component_inventory(results):
    """One row per declared Android component with effective manifest enabled state.

    This recovers what the Manifest declares, including an explicitly disabled
    service/component. It does *not* claim that a component is currently enabled
    on a device, because PackageManager overrides, device policy and runtime state
    are outside a static reverse-analysis tree.
    """
    rows=[]
    for r in results:
        m=r.get('manifest',{})
        try: details=json.loads(m.get('components_json') or '[]')
        except Exception: details=[]
        app_raw=str(m.get('application_enabled') or '')
        app_enabled=_manifest_bool(app_raw,True)
        for d in details if isinstance(details,list) else []:
            if not isinstance(d,dict):continue
            typ=str(d.get('type') or '')
            name=str(d.get('name') or '')
            if not typ or not name:continue
            comp_raw=str(d.get('enabled') or '')
            comp_enabled=_manifest_bool(comp_raw,True)
            effective=int(app_enabled and comp_enabled)
            if not app_enabled:
                state='disabled_by_application_manifest'
            elif not comp_enabled:
                state='disabled_by_component_manifest'
            elif comp_raw.strip():
                state='enabled_explicit_manifest'
            else:
                state='enabled_default_manifest'
            pkg=str(m.get('manifest_package') or m.get('packageName') or '')
            origin='application_package' if pkg and (name==pkg or name.startswith(pkg+'.')) else 'external_namespace'
            impl_present=d.get('implementation_present','')
            impl_status=str(d.get('implementation_recovery_status') or '')
            if effective==0:
                static_state='manifest_disabled'
            elif str(impl_present)=='1' or impl_present==1:
                static_state='manifest_enabled_implementation_found'
            elif str(impl_present)=='0' or impl_present==0:
                static_state='manifest_enabled_implementation_not_found'
            else:
                static_state='manifest_enabled_implementation_unknown'
            rows.append({
                'sample_id':m.get('sample_id',''),'set_name':m.get('set_name',''),'category':m.get('category',''),'tech_core':m.get('tech_core',''),
                'manifest_package':pkg,'component_type':typ,'component_name':name,'component_origin':origin,
                'declared_enabled':comp_raw,'application_declared_enabled':app_raw,
                'effective_manifest_enabled':effective,'manifest_enabled_state':state,
                'exported':d.get('exported',''),'permission':d.get('permission',''),'authorities':d.get('authorities',''),
                'process':d.get('process',''),'direct_boot_aware':d.get('directBootAware',''),
                'isolated_process':d.get('isolatedProcess',''),'foreground_service_type':d.get('foregroundServiceType',''),
                'stop_with_task':d.get('stopWithTask',''),'external_service':d.get('externalService',''),
                'manifest_path':m.get('manifest_path',''),'manifest_status':m.get('manifest_status',''),
                'declaration_line':d.get('declaration_line',''),
                'declaration_offset':d.get('declaration_offset',d.get('byte_offset','')),
                'offset_unit':d.get('offset_unit','byte' if d.get('byte_offset','')!='' else ''),
                'implementation_present':impl_present,
                'implementation_relative_path':d.get('implementation_relative_path',''),
                'implementation_language':d.get('implementation_language',''),
                'implementation_recovery_status':impl_status,
                'static_component_recovery_state':static_state,
                'recovery_status':'manifest_component_declaration_recovered',
                'claim_boundary':'effective_manifest_enabled is derived only from application/component android:enabled declarations and Android defaults; implementation_present means a matching source/smali file was recovered in the reverse-analysis tree, not that the component is reachable or alive at runtime; not_found is not proof of runtime absence; server availability is unrelated',
            })
    return rows


def network_declaration_statistics(endpoint_rows):
    """Aggregate low-noise URL/IP/domain occurrences with reproducible locations."""
    groups=defaultdict(list); host_groups=defaultdict(list); host_values=defaultdict(set)
    for r in endpoint_rows:
        if str(r.get('endpoint_kind') or '') not in {'ip','domain'}:continue
        canonical=str(r.get('canonical_value') or r.get('endpoint_raw') or '').strip()
        if not canonical:continue
        base=(str(r.get('set_name','')),str(r.get('category','')),str(r.get('sample_id','')),str(r.get('endpoint_kind','')))
        key=base+(canonical,)
        groups[key].append(r)
        host=str(r.get('host') or '').strip().lower()
        if host:
            hkey=base+(host,);host_groups[hkey].append(r);host_values[hkey].add(canonical)
    out=[]
    conf_rank={'low':0,'medium':1,'high':2,'use_bound_static_evidence':3}
    role_rank={'configuration_source':7,'remote_control_rendezvous':6,'remote_control_relay':6,
               'application_backend':5,'configured_network_endpoint':5,'local_gateway':5,
               'network_endpoint':4,'artifact':1}
    from .scanner import _third_party_file, _reference_file
    for k,vals in sorted(groups.items()):
        files=[];provs=[];types=[];locs=[];roles=[];confs=[];scopes=[]
        seenloc=set()
        for r in vals:
            rel=str(r.get('relative_path') or r.get('file') or '')
            if rel:files.append(rel)
            if r.get('provenance'):provs.append(str(r.get('provenance')))
            if r.get('file_type'):types.append(str(r.get('file_type')))
            if r.get('endpoint_role'):roles.append(str(r.get('endpoint_role')))
            if r.get('endpoint_confidence'):confs.append(str(r.get('endpoint_confidence')))
            if _reference_file(rel) or str(r.get('endpoint_role') or '') in {'reference_or_example','reference_or_documentation_url'}:
                scopes.append('reference_or_documentation')
            elif _third_party_file(rel):
                scopes.append('third_party_or_framework')
            elif str(r.get('provenance') or '') in {'native_so','binary','decompiled_binary'} or str(r.get('file_type') or '') in {'so','dex','dart'}:
                scopes.append('application_native_or_aot')
            else:
                scopes.append('application_controlled_text_or_resource')
            loc=(rel,str(r.get('line','')),str(r.get('offset','')),str(r.get('offset_unit','')))
            if loc not in seenloc:
                seenloc.add(loc)
                locs.append({'relative_path':rel,'file_type':r.get('file_type',''),'provenance':r.get('provenance',''),
                             'line':r.get('line',''),'offset':r.get('offset',''),'offset_unit':r.get('offset_unit',''),
                             'encoding':r.get('encoding',''),'context':' '.join(str(r.get('context') or '').split())[:240]})
        best_role=max(set(roles),key=lambda x:(role_rank.get(x,0),x)) if roles else ''
        best_conf=max(set(confs),key=lambda x:(conf_rank.get(x,0),x)) if confs else ''
        host=next((str(x.get('host') or '').strip().lower() for x in vals if x.get('host')),'')
        hkey=(k[0],k[1],k[2],k[3],host)
        scope_counts=Counter(scopes)
        dominant_scope=scope_counts.most_common(1)[0][0] if scope_counts else ''
        evidence_tier=('use_bound_static' if any(int(x.get('use_bound') or 0) for x in vals) else
                       'actionable_static' if any(int(x.get('actionable_static_ioc') or 0) for x in vals) else
                       'low_noise_static')
        out.append({
            'set_name':k[0],'category':k[1],'sample_id':k[2],'endpoint_kind':k[3],'canonical_value':k[4],
            'host':host,
            'port':next((str(x.get('port') or '') for x in vals if x.get('port')),''),
            'scheme':next((str(x.get('scheme') or '') for x in vals if x.get('scheme')),''),
            'best_role':best_role,'best_confidence':best_conf,
            'occurrence_count':len(vals),'distinct_file_count':len(set(files)),
            'host_total_occurrence_count':len(host_groups.get(hkey,[])) if host else '',
            'host_distinct_canonical_value_count':len(host_values.get(hkey,set())) if host else '',
            'use_bound_occurrence_count':sum(int(x.get('use_bound') or 0) for x in vals),
            'actionable_occurrence_count':sum(int(x.get('actionable_static_ioc') or 0) for x in vals),
            'network_blockable_occurrence_count':sum(int(x.get('network_blockable') or 0) for x in vals),
            'evidence_tier':evidence_tier,
            'dominant_declaration_scope':dominant_scope,
            'declaration_scope_distribution':';'.join(f'{a}:{n}' for a,n in scope_counts.most_common()),
            'location_with_line_count':sum(1 for x in locs if str(x.get('line','')) not in {'','None'}),
            'location_with_offset_count':sum(1 for x in locs if str(x.get('offset','')) not in {'','None'}),
            'provenance_distribution':';'.join(f'{a}:{n}' for a,n in Counter(provs).most_common()),
            'file_type_distribution':';'.join(f'{a}:{n}' for a,n in Counter(types).most_common()),
            'source_files':';'.join(sorted(set(files))),
            'locations_json':json.dumps(locs,ensure_ascii=False,separators=(',',':')),
            'claim_boundary':'counts are low-noise static evidence occurrences/locations; evidence_tier distinguishes use-bound from actionable/static-only declarations; declaration scope is a source-location classification, not runtime request frequency, endpoint liveness, maliciousness, or historical server availability',
        })
    return out
