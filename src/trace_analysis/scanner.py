from __future__ import annotations
import ipaddress, re, json, os
from pathlib import Path
from urllib.parse import urlsplit
from collections import defaultdict
from .util import printable_strings_file, safe_rel
from .constants import NETWORK_SINK_PATTERNS, ENDPOINT_USE_PATTERNS, PROTOCOL_PATTERNS, STOP_MARKERS
from .source_lex import string_spans, lexical_spans, bounded_evidence

URL_RE=re.compile(r'(?:https?|wss?|mqtts?)://[^\s"\'`<>\\]{3,1200}?(?=(?:https?|wss?|mqtts?)://|[\x00-\x20"\'`<>\\]|$)',re.I)
RAW_URI_RE=re.compile(r'(?P<url>[A-Za-z][A-Za-z0-9+.-]{1,24}://[^\s\x00"\'<>\\]{1,600})',re.I)
NETWORK_URI_SCHEMES={'http','https','ws','wss','mqtt','mqtts','rtsp','rtsps','tcp','udp','ftp','ftps'}
LOCAL_URI_SCHEMES={'file','content','asset','android.resource'}
IP_RE=re.compile(r'(?<![\w.])(?P<ip>(?:\d{1,3}\.){3}\d{1,3})(?::(?P<port>\d{1,5}))?(?![\w.])')
DOMAIN_RE=re.compile(r'(?<![\w@.-])(?P<host>(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})\.)+[A-Za-z][A-Za-z0-9-]{1,62})(?:\:(?P<port>\d{1,5}))?(?![\w.-])',re.I)
IPV6_BRACKET_RE=re.compile(r'\[(?P<ip>[0-9A-Fa-f:]{2,})\](?::(?P<port>\d{1,5}))?')
IPV6_TOKEN_RE=re.compile(r'(?<![\w$:])(?P<ip>(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?![\w$:])')
HOST_PORT_PAIR_RE=re.compile(r'[\"\'](?P<host>(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})\.)+[A-Za-z][A-Za-z0-9-]{1,62}|(?:\d{1,3}\.){3}\d{1,3})[\"\']\s*,\s*(?P<port>\d{2,5})(?!\d)',re.I)
PORT_ASSIGN_RE=re.compile(r'(?i)(?:port|serverPort|relayPort|mqttPort|wsPort)\s*[=:]\s*["\']?(?P<port>\d{2,5})')
METHOD_RE=re.compile(r'^\s*(?:(?:public|private|protected|static|final|synchronized|native|abstract|override|open|suspend)\s+)*(?:[\w.$<>\[\]?]+\s+)?(?P<name>(?!(?:if|for|while|switch|catch|try|else|do)\b)[A-Za-z_$][\w$<>]*)\s*\([^;{}]*\)\s*(?:throws[^\{]+)?\{')
CLASS_RE=re.compile(r'\b(?:class|interface|enum|object)\s+([A-Za-z_$][\w$]*)')
SMALI_METHOD_RE=re.compile(r'^\s*\.method\b.*?([A-Za-z_$<>][\w$<>]*)\([^)]*\)')
SMALI_END_METHOD_RE=re.compile(r'^\s*\.end\s+method\b')
ASSIGN_RE=re.compile(r'(?P<var>(?:this\.)?[A-Za-z_$][\w$]*)\s*=\s*(?P<rhs>[^;]+)')
VAR_RE=re.compile(r'\b[A-Za-z_$][\w$]*\b')

TEXT_EXT={'.java','.kt','.xml','.json','.txt','.properties','.yaml','.yml','.js','.dart','.html','.css','.smali','.cfg','.conf','.ini','.gradle'}
CONFIG_NAMES={'AndroidManifest.xml','network_security_config.xml','strings.xml','pubspec.yaml','config.json','manifest.json','assets.json'}
NATIVE_NETWORK_SYMBOLS=['connect','socket','send','recv','curl','http','https','websocket','mqtt','getaddrinfo','inet_pton','SSL_connect','BIO_connect']
COMMON_NON_DOMAIN_SUFFIXES={'java','class','json','xml','yaml','yml','properties','gradle','dart','kt','smali','png','jpg','jpeg','webp','so','dex','apk','txt','html','css','js','rs','c','cc','cpp','h','hpp'}

# URI paths are useful even when a host is hidden in native/Flutter code.  Restrict
# extraction to API/version-style paths to avoid turning arbitrary filesystem paths
# into network evidence.
API_PATH_RE=re.compile(r'(?<![A-Za-z0-9_./-])(?P<path>/?(?:api(?:/v?\d{1,3})?|v\d{1,3})(?:/[A-Za-z0-9._~!$&()*+,;=:@%{}\-]+){1,16})',re.I)
SCRIPT_PATH_RE=re.compile(r'(?<![A-Za-z0-9_])(?P<path>/(?:[A-Za-z0-9._~!$&()*+,;=:@%{}\-]+/){0,12}[A-Za-z0-9._~-]+\.(?:aspx?|php|jsp|jspx|ashx|do)(?:\?[A-Za-z0-9._~!$&()*+,;=:@%/?\-]{1,220})?)',re.I)

FRAMEWORK_NATIVE_NAMES={
    'libflutter.so','libc++_shared.so','libstdc++.so','libssl.so','libcrypto.so',
    'libwebviewchromium.so','libmonochrome.so','libandroid_runtime.so'
}
BINARY_SKIP_EXT={'.png','.jpg','.jpeg','.webp','.gif','.bmp','.ico','.ttf','.otf','.woff','.woff2','.mp3','.aac','.wav','.ogg','.mp4','.m4a','.webm','.avi','.mov','.pdf','.zip','.jar','.apk','.7z','.rar','.gz','.xz','.bz2','.rsa','.dsa','.ec','.cer','.crt','.pem'}
STRONG_NETWORK_HINTS=(
    'custom-rendezvous-server','rendezvous-servers','rendezvous server','api_server','api server',
    'baseurl','base_url','server_url','server url','endpoint','upstream','server list','server_list',
    'clientconfig','get_api_server','setserver','server address','front_ips','backup_ips','urlconfig','bootstrap','fallback_servers','servernode','servers_json',
    'localgateway','local gateway','gshield','rebasetolocalgateway'
)
KNOWN_SHARED_REFERENCE_SUFFIXES=(
    'rustdesk.com','github.com','web.archive.org','aomedia.org','publicsuffix.org','mozilla.org',
    'telegram.org','google.com','googleapis.com','gstatic.com','duckduckgo.com','bing.com','yahoo.com',
    'yahoo.net','microsoft.com','ietf.org','w3.org','joda.org','jetbrains.com','journeyapps.com',
    'flutter.dev','dart.dev','docs.rs','rust-lang.org','golang.org','protobuf.dev','pkg.go.dev','gitee.com',
    'volcvideo.com','volcvideos.com','bytedance.com','volces.com','byteplus.com','byteplusapi.com',
    'adobe.com','webrtc.org','winimage.com','zego.im','zegocloud.com','developer.android.com','developer.apple.com','dashif.org','xml.org','xmlpull.org'
)

THIRD_PARTY_NATIVE_HINTS=(
    'libvolcenginertc','libbytertc','libbyteplusrtc','libwebrtc','libjingle_peerconnection',
    'libzego','libagora','libnertc','libnrtc','libtxliteav','libliteav','libflutter.so'
)
THIRD_PARTY_SOURCE_HINTS=(
    'sources/com/apm/','sources/com/bytedance/','sources/com/ss/bytertc/','sources/org/webrtc/',
    'sources/com/bumptech/glide/',
    'sources/io/agora/','sources/im/zego/','sources/com/zego/','sources/com/google/',
    'sources/androidx/','sources/org/jetbrains/',
    'flutter_assets/packages/zego_express_engine/'
)
PUBLIC_INFRA_IPS={
    '8.8.8.8','8.8.4.4','1.1.1.1','1.0.0.1','2001:4860:4860::8888','2001:4860:4860::8844',
    '2606:4700:4700::1111','2606:4700:4700::1001'
}
CONNECTIVITY_PROBE_HOSTS={'www.baidu.com','www.qq.com','www.taobao.com','www.jd.com','www.163.com'}
REFERENCE_URL_PATH_HINTS=(
    '/docs','/manual','/wiki','/faq','/privacy','/terms','/policy','/issues','/search','/suggest',
    '/translations','/emoji','/version/latest','/releases/','public_suffix','/fonts/'
)

NETWORK_CONTEXT_HINTS=(
    'server','endpoint','baseurl','base_url','host','port','connect','socket','rendezvous',
    'relay','api server','api_server','http','https','websocket','mqtt','upstream','proxy',
    'clientconfig','server list','server_list','get_api_server','setserver'
)
REFERENCE_CONTEXT_HINTS=(
    '/docs/','/manual/','/wiki/','/faq','documentation','read the docs','api.flutter.dev',
    'flutter.dev/docs','github.com/dart-lang','github.com/flutter/flutter/issues','docs.rs/',
    'rust-lang.org','/examples/','for example',' e.g. ','help page','x11-required'
)
NETWORK_TLDS={
    'com','net','org','io','cn','top','shop','xyz','app','dev','cloud','online','site','vip','live','me','co','info','biz','cc','tv','im','ai','one','pro','tech','link','world','club','store','website','space','fun','work','icu','ink','mobi','name','asia','pw','ru','de','uk','us','ca','au','jp','kr','sg','hk','tw','in','fr','nl','ch','se','no','fi','es','it','pl','br','mx','za','id','my','ph','vn','th'
}
REFERENCE_FILE_HINTS=(
    'resources/google/protobuf/','resources/kotlin/','flutter_assets/packages/',
    'sources/com/google/','sources/androidx/','sources/org/jetbrains/','meta-inf/'
)
REFERENCE_HOST_HINTS=(
    'docs.python.org','developers.google.com','cloud.google.com','www.w3.org','ietf.org',
    'semver.org','youtrack.jetbrains.com','journeyapps.com','api.flutter.dev','docs.rs','protobuf.dev','pkg.go.dev',
    'rust-lang.org','dart.dev','flutter.dev','journeyapps/zxing-android-embedded','web.archive.org'
)

SOURCE_PATH_HINTS=(
    '/root/.cargo/registry/','/.cargo/registry/','/rustc/','/src/','.rs:', '.java:', '.kt:',
    '/home/runner/work/','/_work/'
)

def _repair_concatenated_domain(host):
    """Repair a narrow AOT string-pool artifact such as
    admin.example.comexample.com -> admin.example.com.

    The repair is deliberately conservative: it only fires when a label is a TLD
    immediately followed by an exact repetition of the preceding label and the
    host ends in the same TLD.  This avoids rewriting legitimate labels such as
    company.com.
    """
    h=str(host or '').strip('.').lower();labels=h.split('.')
    if len(labels)<4:return ''
    for i,label in enumerate(labels[:-1]):
        prev=labels[i-1] if i>0 else ''
        for tld in sorted(NETWORK_TLDS,key=len,reverse=True):
            if label.startswith(tld) and label[len(tld):]==prev and labels[-1]==tld:
                cand='.'.join(labels[:i]+[tld])
                return cand if cand!=h else ''
    return ''


def _plausible_domain(host, *, bare=False):
    host=str(host or '').strip('.').lower()
    if not host or len(host)>253 or '.' not in host:return False
    labels=host.split('.')
    if any((not x) or len(x)>63 or x.startswith('-') or x.endswith('-') or not re.fullmatch(r'[a-z0-9-]+',x) for x in labels):return False
    tld=labels[-1]
    if tld not in NETWORK_TLDS:return False
    if bare and len(labels[0])<2:return False
    return True


def _reference_file(file):
    low=str(file or '').replace('\\','/').lower()
    return any(x in low for x in REFERENCE_FILE_HINTS)


def _strong_config_binding(host,context=''):
    """True when a host is locally bound to a network/configuration field.

    Native/AOT string pools often concatenate source paths and config literals into
    one printable run.  Source-path text elsewhere in that run must not suppress a
    host immediately following a field such as custom-rendezvous-server.
    """
    h=str(host or '').lower();c=str(context or '');low=c.lower()
    if not h or h not in low:return False
    i=low.find(h);pre=low[max(0,i-180):i]
    return any(x in pre for x in STRONG_NETWORK_HINTS)


def _third_party_file(file):
    low=str(file or '').replace('\\','/').lower();name=Path(low).name
    from .inventory import SDK_CATALOG
    return any(x in name for x in THIRD_PARTY_NATIVE_HINTS) or any(x in low for x in THIRD_PARTY_SOURCE_HINTS) or any('/'+ns.replace('.','/').lower()+'/' in '/'+low for spec in SDK_CATALOG.values() for ns in spec[1])


def _raw_configuration_source(raw):
    raw_low=str(raw or '').lower()
    raw_positive=('clientconfig','backend_ip','backend-ip','server_list','server-list','servers.json','server.json',
                  '/api/v3/conf','/api/config/','/contents/','front_ips','backup_ips')
    negative=('/releases/','/docs/','/manual/','/wiki/','/issues/','/faq','license','tob_license','monitor/collect','log-report')
    if any(x in raw_low for x in negative):return False
    return any(x in raw_low for x in raw_positive)

def _configuration_source(raw,context=''):
    raw_low=str(raw or '').lower();ctx_low=str(context or '').lower()
    if _raw_configuration_source(raw):return True
    negative=('/releases/','/docs/','/manual/','/wiki/','/issues/','/faq','license','tob_license','monitor/collect','log-report')
    if any(x in raw_low for x in negative):return False
    # Context-only attribution is intentionally narrower than generic network
    # configuration: rendezvous/relay/base URLs are endpoints, while the terms
    # below specifically describe a control/configuration source that can return
    # another server list.
    update_markers=('clientconfig','server list','server_list','front_ips','backup_ips','bootstrap',
                    'fallback_servers','servers_json','backend_ip','urlconfig','get server list')
    return any(x in ctx_low for x in update_markers)


def _trim_query_value(v):
    """Trim a domain-valued query parameter when AOT adjacent literals are fused."""
    val=str(v or '')
    tlds='|'.join(sorted(NETWORK_TLDS,key=len,reverse=True))
    m=re.match(r'^((?:[A-Za-z0-9-]+\.)+(?:'+tlds+r'))',val,re.I)
    if m:return m.group(1)
    return val[:160]


def _normalize_service_path(raw):
    """Normalize an API/service path recovered from source or AOT string pools.

    AOT binaries can concatenate adjacent string constants.  We trim only boundaries
    that are structurally distinctive enough to avoid deleting legitimate lower-case
    API route segments such as ``/api/host/login`` or ``/api/authorization/token``.
    """
    p=str(raw or '').strip()
    if not p:return ''

    # Runtime/source diagnostics are not plausible API suffixes.  These markers are
    # safe to match case-insensitively because they include punctuation/path shape or
    # multi-word diagnostics rather than ordinary route words.
    runtime_boundary=(
        r'(?:src/|libs/|/dev/|/proc/|/sys/|/home/|/root/|/data/|/system/|/vendor/|'
        r'HTTP/[12](?:\.[01])?|Handshake failed|Failed to|Wrong(?:\s|$)|method ABI|'
        r'operation not possible|reflect\.|runtime:|tls: )'
    )
    p=re.split(r'(?='+runtime_boundary+r')',p,maxsplit=1,flags=re.I)[0]

    # Header constants often follow the path with no separator in Flutter/Rust/Go
    # string pools, e.g. /api/audit/Content-TypeWrong.  Require canonical header
    # capitalization here.  Lower-case route components are therefore preserved.
    canonical_headers=(
        r'(?:Content-Type|Content-Length|Authorization|User-Agent|Accept-Encoding|'
        r'Accept-Language|Cache-Control|Connection|Cookie|Set-Cookie|'
        r'X-[A-Za-z0-9-]{2,40})'
    )
    p=re.split(r'(?='+canonical_headers+r')',p,maxsplit=1)[0]
    # Headers whose names are common route words are trimmed only in actual header
    # syntax with a colon.
    p=re.split(r'(?=(?:Host|Origin|Referer)\s*:)',p,maxsplit=1,flags=re.I)[0]

    if '?' not in p:
        p=p.rstrip('.,;:)]}')
        if len(p)>1:p=p.rstrip('/')
        return p[:220]
    base,q=p.split('?',1);base=base.rstrip('/') if len(base)>1 else base;parts=[]
    for piece in q.split('&')[:8]:
        piece=re.split(r'(?='+runtime_boundary+r')',piece,maxsplit=1,flags=re.I)[0]
        piece=re.split(r'(?='+canonical_headers+r')',piece,maxsplit=1)[0]
        piece=re.split(r'(?=(?:Host|Origin|Referer)\s*:)',piece,maxsplit=1,flags=re.I)[0]
        if '=' in piece:
            k,v=piece.split('=',1);parts.append(k+'='+_trim_query_value(v))
        elif piece:
            parts.append(piece[:100])
    qnorm='&'.join(x for x in parts if x)
    return (base+('?' + qnorm if qnorm else '')).rstrip('.,;:)]}')[:260]


def _candidate_script_paths(text):
    out=[];seen=set()
    for m in SCRIPT_PATH_RE.finditer(text):
        raw=_normalize_service_path(m.group('path'))
        first=raw.lstrip('/').split('/',1)[0].lower() if raw else ''
        # Avoid re-parsing the authority of a full URL as a service path, e.g.
        # https://api.vendor.com/x.aspx -> /api.vendor.com/x.aspx and
        # https://api.vendor.com:8443/x.aspx -> /api.vendor.com:8443/x.aspx.
        first_host=first.rsplit(':',1)[0] if first.rsplit(':',1)[-1].isdigit() and ':' in first else first
        if first_host and '.' in first_host and _plausible_domain(first_host,bare=True):
            continue
        key=(m.start(),raw)
        if raw and key not in seen:seen.add(key);out.append(key)
    return out


def _canonical_endpoint_value(r):
    host=str(r.get('host') or '');port=str(r.get('port') or '');scheme=str(r.get('scheme') or '')
    raw=str(r.get('endpoint_raw') or '')
    # Flutter/Go AOT string pools can concatenate an endpoint with the first token
    # of a runtime diagnostic before the first whitespace.  Only trim when the
    # surrounding recovered string proves that diagnostic boundary.
    ctx=str(r.get('context') or '')
    for suffix,next_token in (('method',' ABI'),('runtime',':'),('reflect','.'),('operation',' not possible')):
        if raw.lower().endswith(suffix) and (raw+next_token).lower() in ctx.lower():
            raw=raw[:-len(suffix)]
            break
    if scheme and host:
        base=f'{scheme}://{host}'+(f':{port}' if port else '')
        if port:
            m_auth=re.match(r'(?i)^(?:https?|wss?|mqtts?)://(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}',raw)
            if m_auth and m_auth.end()<len(raw) and raw[m_auth.end()] not in '/?':
                return base
        repaired_authority=False
        try:
            u=urlsplit(raw)
            parsed_host=(u.hostname or '').lower()
            repaired_authority=bool(parsed_host and parsed_host!=host and _repair_concatenated_domain(parsed_host)==host)
            tail=(u.path or '')+(('?'+u.query) if u.query else '')
        except Exception:
            tail=''
        if repaired_authority:return base
        if _configuration_source(raw,r.get('context','')) and tail:
            return base+_normalize_service_path(tail)
        candidates=[]
        for pos,path in _candidate_api_paths(tail):candidates.append((pos,path))
        for pos,path in _candidate_script_paths(tail):candidates.append((pos,path))
        if candidates:
            return base+sorted(candidates,key=lambda x:x[0])[0][1]
        if tail=='/':return base+'/'
        return base
    if host and port:return f'{host}:{port}'
    return host or raw


def _domain_noise_reason(host,context=''):
    if not host or _valid_ip(host)[0]:return ''
    labels=host.split('.')
    tld=labels[-1].lower() if labels else ''
    low=context.lower()
    if tld in COMMON_NON_DOMAIN_SUFFIXES:return 'file_or_code_suffix'
    if labels and re.match(r'^\d{2,5}[a-z][a-z0-9-]*$',labels[0],re.I):return 'concatenated_port_and_domain'
    if labels and any(labels[0].lower().startswith(x.replace('_','-').replace(' ','-')) for x in ['rendezvous-servers','custom-rendezvous-server','api-server','server-list']):return 'concatenated_config_marker_and_domain'
    if any(x and x[0].isupper() for x in host.split('.')):return 'package_or_class_like_case'
    if re.search(r'\b(?:package|import|class|interface|enum)\s+',low):return 'code_namespace_context'
    if re.search(r'(?:android:name|android:authorities|android:permission|android:targetactivity|package)\s*=\s*["\'][^"\']{0,180}',low):
        return 'android_manifest_namespace_context'
    if host.lower().startswith(('android.','androidx.','java.','javax.','kotlin.','kotlinx.','libcore.','com.android.','org.w3.','org.jetbrains.')):
        return 'framework_namespace_candidate'
    if any(x in low for x in SOURCE_PATH_HINTS) and not _strong_config_binding(host,context):return 'source_or_build_path_context'
    if re.search(r'(?:^|\.)([a-z0-9-]{4,})\.(com|net|org|io|cn|top|shop|xyz|app|dev)\1\.\2$',host,re.I):return 'concatenated_duplicate_domain'
    # Rust/Java file references embedded in native debug strings frequently look
    # like domains (client.rs, mod.rs, foo.java).  They are code provenance, not hosts.
    if re.search(r'(?:^|[/\\])(?:[A-Za-z0-9_\-]+\.)+(?:rs|java|kt|cpp|cc|c|h|hpp)(?::\d+)?',context,re.I):
        if tld in COMMON_NON_DOMAIN_SUFFIXES:return 'source_file_reference'
    return ''


def _reference_reason(raw,context=''):
    raw_low=str(raw or '').lower();ctx_low=str(context or '').lower();joined=raw_low+' '+ctx_low
    if any(x in joined for x in REFERENCE_CONTEXT_HINTS):return 'documentation_or_reference'
    if any(h in joined for h in REFERENCE_HOST_HINTS):return 'well_known_documentation_host'
    # com.example is an application namespace, not documentation evidence.
    prose=re.sub(r'\b(?:[a-z_$][\w$]*\.)+(?:example|sample|demo)(?:\.[\w$]+)*\b','',ctx_low)
    if re.search(r'\b(?:example|sample|demo)\b',prose) and ('http' in prose or 'server' in prose):return 'example_context'
    # Common remote-control help example repeated across translations.
    if re.search(r'\b\d{6,}@(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)[^\s]{0,120}\?key=',ctx_low):
        return 'embedded_help_example'
    return ''


def _binary_table_noise(context):
    s=str(context or '')
    if len(s)<48:return False
    low=s.lower()
    if any(x in low for x in NETWORK_CONTEXT_HINTS):return False
    alnum=sum(ch.isalnum() for ch in s)
    punct=sum((not ch.isalnum()) and (not ch.isspace()) for ch in s)
    # Font/codec/numeric lookup tables often form long punctuation-dense strings
    # that accidentally contain parseable IPv6-like fragments.
    return punct/max(1,len(s))>0.38 and alnum/max(1,len(s))<0.45


def _candidate_api_paths(text):
    out=[];seen=set()
    for m in API_PATH_RE.finditer(text):
        if re.search(r'(?i)(?:SHA[\w-]*-Digest|[A-Za-z0-9]+-Digest)\s*:',text[max(0,m.start()-90):m.start()]):continue
        raw=m.group('path').rstrip('.,;:)]}')
        if not raw.startswith('/'):raw='/'+raw
        tail=text[m.end():m.end()+8].lower()
        if raw.lower().endswith('can') and tail.startswith("'t"):raw=raw[:-3]
        raw=_normalize_service_path(raw)
        if len(raw)>220:raw=raw[:220]
        if re.search(r'\.(?:rs|java|kt|cpp|c|h)(?:/|$)',raw,re.I):continue
        key=(m.start(),raw)
        if key not in seen:seen.add(key);out.append(key)
    return out


def _is_framework_native(p:Path):
    return p.name.lower() in FRAMEWORK_NATIVE_NAMES


def _should_scan_binary(p:Path):
    suf=p.suffix.lower()
    if suf=='.so':return True
    if suf in BINARY_SKIP_EXT:return False
    if _is_text_file(p):return False
    try:size=p.stat().st_size
    except OSError:return False
    if size<=0:return False
    # Unknown/config blobs are useful for packers, Flutter AOT and hidden server
    # lists. mmap keeps memory bounded, while this cap avoids scanning huge media.
    return size<=64*1024*1024


def _skip_deep_endpoint_binary(p:Path):
    """Skip known framework/vendor SDK binaries in the operational endpoint pass.

    Technical-core/protocol detection scans these libraries separately.  Their baked-in
    telemetry, documentation and shared service endpoints are high-volume IOC noise and
    are not deployment-specific infrastructure.  Application/native cores with unknown
    or renamed filenames are still scanned in full.
    """
    if p.suffix.lower()!='.so':return False
    return _is_framework_native(p) or _third_party_file(str(p))


def _is_text_file(p:Path): return p.suffix.lower() in TEXT_EXT or p.name in CONFIG_NAMES

def _brace_delta(line):
    # Decompiled code can contain braces in string literals/comments. Do not let
    # those braces terminate a method range and accidentally connect adjacent code.
    line=re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', '', line)
    line=line.split('//',1)[0]
    return line.count('{')-line.count('}')

def _method_ranges(text):
    """Return conservative (start,end,name) method ranges for Java/Kotlin/Smali."""
    lines=text.splitlines(keepends=True); ranges=[]; off=0
    active=None; depth=0; smali=False
    for line in lines:
        line_start=off; line_end=off+len(line)
        if active is None:
            sm=SMALI_METHOD_RE.match(line)
            if sm:
                active=(line_start,sm.group(1)); smali=True; depth=0
            else:
                mm=METHOD_RE.match(line.rstrip('\r\n'))
                if mm:
                    active=(line_start,mm.group('name')); smali=False; depth=_brace_delta(line)
                    if depth<=0:
                        # A signature without a stable body boundary is not a safe
                        # propagation scope; end it on this line.
                        ranges.append((active[0],line_end,active[1]));active=None
        else:
            if smali:
                if SMALI_END_METHOD_RE.match(line):
                    ranges.append((active[0],line_end,active[1]));active=None;smali=False
            else:
                depth += _brace_delta(line)
                if depth<=0:
                    ranges.append((active[0],line_end,active[1]));active=None
        off=line_end
    # Do not extend malformed, unterminated methods to EOF: that would recreate
    # the false cross-method linkage we are explicitly avoiding.
    return ranges

def _method_context(lines, idx):
    # Compatibility helper used by tests/callers. Exact range membership replaces
    # the old "nearest previous method within 250 lines" heuristic.
    text='\n'.join(lines)
    pos=sum(len(x)+1 for x in lines[:max(0,idx)])
    method=''
    for a,b,name in _method_ranges(text):
        if a<=pos<b:
            method=name;break
    cls=''
    upto=text[:pos]
    for cm in CLASS_RE.finditer(upto):cls=cm.group(1)
    return cls,method

def _method_and_class_at(text,pos,ranges=None):
    method=''
    for a,b,name in (ranges if ranges is not None else _method_ranges(text)):
        if a<=pos<b:
            method=name;break
    cls=''
    for cm in CLASS_RE.finditer(text,0,max(0,pos)):
        cls=cm.group(1)
    return cls,method

def _valid_ip(s):
    try:
        ip=ipaddress.ip_address(s)
        return str(ip), ip
    except: return None,None

def _ip_scope(host):
    valid,ip=_valid_ip(host)
    if not valid:return '',0
    docs=[ipaddress.ip_network('192.0.2.0/24'),ipaddress.ip_network('198.51.100.0/24'),ipaddress.ip_network('203.0.113.0/24'),ipaddress.ip_network('2001:db8::/32')]
    if any(ip in n for n in docs):return 'documentation',0
    if ip.is_loopback:return 'loopback',0
    if ip.is_link_local:return 'link_local',0
    if ip.is_multicast:return 'multicast',0
    if ip.is_unspecified:return 'unspecified',0
    if ip.is_private:return 'private_or_non_global',0
    if ip.is_reserved:return 'reserved',0
    return ('global',1) if ip.is_global else ('non_global',0)

def _normalize_endpoint(raw):
    raw=raw.rstrip('.,;)]}')
    scheme=host=port=''
    kind='domain'
    if '://' in raw:
        # Native/AOT string pools sometimes concatenate the next string directly
        # after an IPv4:port authority. Recover the authority before urlsplit.
        m_ipurl=re.match(r'(?i)^(?P<scheme>https?|wss?|mqtts?)://(?P<host>(?:\d{1,3}\.){3}\d{1,3})(?::(?P<port>\d{1,5}))?',raw)
        if m_ipurl:
            h=m_ipurl.group('host');valid,_=_valid_ip(h);prt=m_ipurl.group('port') or ''
            if valid and (not prt or 1<=int(prt)<=65535):
                return raw,'ip',m_ipurl.group('scheme').lower(),valid,prt
        try:
            u=urlsplit(raw); scheme=u.scheme.lower(); host=(u.hostname or '').lower(); port=str(u.port or '')
            repaired=_repair_concatenated_domain(host)
            if repaired:host=repaired
            kind='ip' if _valid_ip(host)[0] else 'domain'
            if kind=='domain' and not _plausible_domain(host, bare=False):return None
            if port and not (1<=int(port)<=65535):return None
            return raw,kind,scheme,host,port
        except: pass
    m=IPV6_BRACKET_RE.fullmatch(raw)
    if m:
        valid,_=_valid_ip(m.group('ip'))
        if not valid:return None
        host=valid;port=m.group('port') or '';kind='ip'
        return raw,kind,'',host,port
    # Bare IPv6 literal (without port; colon would be ambiguous).
    valid,_=_valid_ip(raw)
    if valid and ':' in valid:
        return raw,'ip','',valid,''
    m=IP_RE.fullmatch(raw)
    if m:
        valid,_=_valid_ip(m.group('ip'))
        if not valid:return None
        host=valid;port=m.group('port') or '';kind='ip'
        return raw,kind,'',host,port
    m=DOMAIN_RE.fullmatch(raw)
    if m:
        host=m.group('host').lower();port=m.group('port') or ''
        if not _plausible_domain(host,bare=True):return None
        if port and not (1<=int(port)<=65535):return None
        return raw,'domain','',host,port
    return None

def _candidate_literals(text, allow_bare_domains=True, javascript=False):
    hits=[]
    for m in URL_RE.finditer(text):
        raw=m.group(0)
        if raw.endswith('++') and re.match(r'(?:https?|wss?)://',text[m.end():],re.I):
            try:
                if not urlsplit(raw).path:raw=raw[:-2]
            except ValueError:pass
        hits.append((m.start(),raw))
    for m in IP_RE.finditer(text):
        valid,_=_valid_ip(m.group('ip'))
        if valid: hits.append((m.start(),m.group(0)))
    for m in IPV6_BRACKET_RE.finditer(text):
        valid,_=_valid_ip(m.group('ip'))
        if valid:hits.append((m.start(),m.group(0)))
    for m in IPV6_TOKEN_RE.finditer(text):
        valid,_=_valid_ip(m.group('ip'))
        if not valid or ':' not in valid:continue
        raw=m.group('ip')
        # Scope operators (::), C++ symbols and truncated Kotlin T::class are
        # not IP literals. Short ambiguous IPv6 needs a quoted/config binding;
        # full unbracketed global IPv6 with >=2 nonempty groups remains accepted.
        groups=[x for x in raw.split(':') if x]
        if len(groups)<2:
            before=text[max(0,m.start()-80):m.start()]
            after=text[m.end():m.end()+1]
            quoted=before[-1:] in {'"',"'",'`'} and after in {'"',"'",'`'}
            configured=bool(re.search(r'(?i)\b(?:ip|host|address|server|listen|bind)\s*[:=]\s*$',before))
            if not (quoted or configured):continue
        hits.append((m.start(),raw))
    if allow_bare_domains:
        for m in DOMAIN_RE.finditer(text): hits.append((m.start(),m.group(0)))
    else:
        # In source code, bare Java/Kotlin identifiers such as jsonObject.co or android.in
        # look like domains. Only accept a bare domain if it occurs in a quoted literal.
        for a,b in string_spans(text, javascript=javascript):
            val=text[a:b]
            for m in DOMAIN_RE.finditer(val): hits.append((a+m.start(),m.group(0)))
    seen=set();out=[]
    for pos,raw in sorted(hits):
        key=(pos,raw)
        if key in seen:continue
        # suppress substrings already covered by a full URL at the same location window
        if any(raw in x[1] and pos>=x[0] and pos<=x[0]+len(x[1]) for x in out): continue
        seen.add(key);out.append((pos,raw))
    return out

def _line_no(text,pos): return text.count('\n',0,pos)+1

def _context(text,pos,n=220): return re.sub(r'\s+',' ',text[max(0,pos-n):pos+n]).strip()

def _version_like(host,context):
    """Flag plausible dotted-version noise without treating every small IP as a version.

    The earlier ``all octets <= 20`` heuristic incorrectly marked legitimate public
    addresses such as 8.8.8.8.  A candidate now needs explicit version/build context
    or a much narrower low-major, non-repeated dotted-version shape such as 1.2.3.4.
    This flag never deletes an endpoint; its surrounding context remains available.
    """
    valid,ip=_valid_ip(host)
    if not valid or not isinstance(ip,ipaddress.IPv4Address): return 0
    octets=[int(x) for x in host.split('.')]
    escaped=re.escape(host)
    near=bool(re.search(r'(?i)\b(version|ver|sdk|build|release|semver|section|clause|ECMAScript)\b[^\n]{0,40}'+escaped, context))
    dotted_shape=(octets[0] <= 3 and max(octets[1:]) <= 20 and len(set(octets)) >= 3)
    return int(near or dotted_shape)

FIELD_ASSIGN_RE=re.compile(r'(?:(?:this\.)|(?:(?:public|private|protected|static|final|volatile|transient)\s+)+[\w.$<>\[\]?]+\s+)(?P<var>[A-Za-z_$][\w$]*)\s*=\s*(?P<rhs>[^;]+)')
DECL_FIELD_RE=re.compile(r'(?:[A-Za-z_$][\w$<>,.\[\]?]*\s+)(?P<var>[A-Za-z_$][\w$]*)\s*=\s*(?P<rhs>[^;]+)')

def _enclosing_method_text(text,pos,ranges=None):
    """Return only the method that actually contains *pos*.

    The previous implementation extended a method until the next method signature,
    so class fields/configuration placed after a closing brace could be incorrectly
    linked to the preceding method's network call.
    """
    for a,b,_name in (_method_ranges(text) if ranges is None else ranges):
        if a<=pos<b:
            if b-a>120_000:b=min(b,a+120_000)
            return text[a:b]
    return ''

def _call_expressions(line, pattern):
    """Yield (start,end,expression) for calls/config expressions matching pattern."""
    # API names are case-sensitive. URL( must not match loadUrl, parseURL or
    # CSS url(. Nor may an apparent call inside an embedded HTML/JS string count.
    pat=pattern;start=0;excluded=None
    while True:
        i=line.find(pat,start)
        if i<0:return
        if not pat.startswith('.') and i and (line[i-1].isalnum() or line[i-1] in '_$'):
            start=i+len(pat);continue
        if excluded is None:excluded=list(lexical_spans(line,javascript=True))
        if any(a<=i<b for a,b,_ in excluded):
            start=i+len(pat);continue
        open_i=line.find('(',i)
        if open_i<0:return
        depth=0;quote=None;esc=False;closed=False
        for j in range(open_i,len(line)):
            ch=line[j]
            if quote:
                if esc:esc=False
                elif ch=='\\':esc=True
                elif ch==quote:quote=None
                continue
            if ch in {'"',"'"}:quote=ch;continue
            if ch=='(':depth+=1
            elif ch==')':
                depth-=1
                if depth==0:
                    yield i,j+1,line[i:j+1].strip();start=j+1;closed=True;break
        if not closed:start=i+max(1,len(pattern))


def _call_contains_literal(line, pattern, raw):
    for _a,_b,expr in _call_expressions(line,pattern):
        if raw in expr:return expr
    return ''


def _network_linkage(text,pos,raw,ranges=None, javascript=False):
    # Conservative value linkage. Strong evidence is method-local; cross-method
    # propagation is allowed only for an explicit field/config assignment.
    line_start=max(text.rfind('\n',0,pos)+1,pos-4096); line_end=text.find('\n',pos)
    if line_end<0:line_end=len(text)
    line_end=min(line_end,pos+len(raw)+4096)
    line=text[line_start:line_end]
    sink_hits=[]
    for proto,pats in ENDPOINT_USE_PATTERNS.items():
        for pat in pats:
            for a,b,expr in _call_expressions(line,pat):
                # The occurrence itself must lie inside this connection call;
                # an identical value elsewhere on a minified line is not linkage.
                if a <= pos-line_start and pos-line_start+len(raw) <= b and raw in expr:
                    sink_hits.append((proto,pat,bounded_evidence(expr)))
    if sink_hits:
        return 1,'direct_literal_to_connection',sink_hits[0][2]

    win=_enclosing_method_text(text,pos,ranges)
    defs=[]
    for m in ASSIGN_RE.finditer(win):
        if raw in m.group('rhs'):
            defs.append((m.group('var').replace('this.',''),m.start(),m.end()))
    # Reaching-definition check inside the enclosing method. A later overwrite kills
    # the endpoint definition, preventing stale URL/IP assignments from being linked
    # to a subsequent connection call.
    line_off=0
    for ln in win.splitlines(keepends=True):
        for pats in ENDPOINT_USE_PATTERNS.values():
            for pat in pats:
                for ua,ub,expr in _call_expressions(ln,pat):
                    use_pos=line_off+ua
                    for v,ds,de in defs:
                        code_expr=re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', ' ',expr)
                        if use_pos < ds or not re.search(r'\b'+re.escape(v)+r'\b',code_expr):continue
                        between=win[de:use_pos]
                        if re.search(r'(?<![\w$])(?:this\.)?'+re.escape(v)+r'\s*=([^=]|$)',between):continue
                        return 1,'assigned_value_to_connection',bounded_evidence(expr)
        line_off+=len(ln)

    # Cross-method field assignment only: do not connect a common local variable
    # name such as `url` to an unrelated method elsewhere in the file.
    # JavaScript closures/global minified variables are not Java class fields.
    # Without lexical function def-use, do not connect an equal variable name
    # in unrelated scopes across the whole file.
    if javascript:return 0,'artifact_only','JS endpoint literal; cross-function value binding not established'
    around=text[max(0,pos-500):min(len(text),pos+500)]
    fields=[]
    for m in FIELD_ASSIGN_RE.finditer(around):
        if raw in m.group('rhs'):fields.append(m.group('var'))
    # If the literal occurs outside any recognized method, a plain typed declaration
    # is a class field rather than a method-local variable.
    if not win:
        for m in DECL_FIELD_RE.finditer(line):
            if raw in m.group('rhs'):fields.append(m.group('var'))
    if fields:
        for proto,pats in ENDPOINT_USE_PATTERNS.items():
            for ln in text.splitlines():
                # Field use must be inside the connection expression, not just
                # elsewhere on the same (possibly megabyte-long) source line.
                for pat in pats:
                    for _a,_b,expr in _call_expressions(ln,pat):
                        code_expr=re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', ' ',expr)
                        if any(re.search(r'\b'+re.escape(v)+r'\b',code_expr) for v in fields):
                            return 1,'field_value_to_connection',bounded_evidence(expr)
    if any(pat.lower() in win.lower() for pats in ENDPOINT_USE_PATTERNS.values() for pat in pats):
        return 0,'connection_api_nearby_not_linked','connection/configuration API exists in enclosing method; endpoint value linkage not established'
    return 0,'artifact_only','endpoint string only'

def _networkish_context(context):
    low=str(context or '').lower()
    return any(x in low for x in NETWORK_CONTEXT_HINTS)

def _strong_network_context(context):
    low=str(context or '').lower()
    return any(x in low for x in STRONG_NETWORK_HINTS)

def _shared_reference_host(host):
    h=str(host or '').lower().strip('.')
    return any(h==x or h.endswith('.'+x) for x in KNOWN_SHARED_REFERENCE_SUFFIXES)

def _reference_url_path(raw):
    low=str(raw or '').lower()
    return any(x in low for x in REFERENCE_URL_PATH_HINTS)


def _explicit_endpoint_row(r):
    raw=str(r.get('endpoint_raw',''))
    return bool(r.get('scheme') or (r.get('host') and r.get('port')) or '://' in raw or str(r.get('linkage_level') or '')=='named_endpoint_config_literal')

def _constant_uri_parse_fallback(host, context):
    """Recognize a defensive fallback after parsing a valid constant HTTP(S) URI.

    The fallback is preserved in the raw audit inventory but is not promoted to
    the low-noise IOC table. Dynamic/non-constant fallback logic is untouched.
    """
    h=str(host or '').strip().lower();ctx=str(context or '')
    if not h:return False
    q=re.escape(h)
    fallback=re.search(r"return\s+[A-Za-z_$][\w$]*\s*==\s*null\s*\?\s*[\"']"+q+r"[\"']\s*:\s*[A-Za-z_$][\w$]*",ctx,re.I)
    const_uri=re.search(r"new\s+URI\s*\(\s*[\"']https?://[^\"']+[\"']\s*\)",ctx,re.I)
    return bool(fallback and const_uri)


def _annotate_endpoint_quality(rows):
    """Attach a conservative confidence/role layer without deleting raw evidence.

    ``ch6_endpoint_inventory.csv`` remains an audit inventory.  Downstream users
    should use the filtered static-IOC output built from ``actionable_static_ioc``.
    This separation preserves reproducibility while keeping code/package/debug
    strings out of operational IOC lists.
    """
    by_host=defaultdict(lambda:{'count':0,'files':set(),'ports':set(),'explicit':0,'clean_full_url':0})
    for r in rows:
        host=str(r.get('host') or '')
        if not host:continue
        x=by_host[host];x['count']+=1;x['files'].add(str(r.get('file') or ''))
        if r.get('port'):x['ports'].add(str(r.get('port')))
        if _explicit_endpoint_row(r):x['explicit']+=1
        if r.get('scheme') and not _reference_reason(r.get('endpoint_raw',''),r.get('context','')):x['clean_full_url']+=1

    for r in rows:
        raw=str(r.get('endpoint_raw') or '');kind=str(r.get('endpoint_kind') or '')
        host=str(r.get('host') or '');ctx=str(r.get('context') or '');file=str(r.get('file') or '')
        r['endpoint_confidence']='low';r['endpoint_role']='artifact';r['actionable_static_ioc']=0;r['network_blockable']=0;r['quality_reason']=''
        if kind=='api_path':
            score=2
            if r.get('provenance') in {'source','assets_config','resources'}:score+=2
            if r.get('provenance')=='native_so' and Path(file).name.lower() not in FRAMEWORK_NATIVE_NAMES:score+=1
            if _networkish_context(ctx):score+=1
            r['endpoint_role']='api_path'
            r['endpoint_confidence']='high' if score>=4 else 'medium'
            r['quality_reason']='API-style path literal retained separately from host attribution'
            continue
        if kind=='port':
            r['endpoint_role']='named_port_artifact';r['endpoint_confidence']='low';r['quality_reason']='port is not bound to a host'
            continue
        if not host:continue
        suffix=Path(file).suffix.lower()
        if suffix=='.css' or re.search(r'(?i)\.(?:png|jpe?g|gif|webp|svg|woff2?|ttf|otf)(?:[?#]|$)',raw):
            r['endpoint_role']='static_remote_resource';r['quality_reason']='font/image/style resource, not application backend';continue
        if '${' in raw:
            r['endpoint_role']='dynamic_url_template';r['quality_reason']='runtime interpolation unresolved; template not a concrete endpoint';continue
        if r.get('derived_constant'):
            r['endpoint_role']='derived_static_candidate';r['endpoint_confidence']='medium'
            r['quality_reason']='verified constant recovery; no use or host/port binding established';continue
        hard=str(r.get('domain_noise_reason') or '')
        named_cfg=str(r.get('linkage_level') or '')=='named_endpoint_config_literal'
        if _constant_uri_parse_fallback(host,ctx):
            r['endpoint_role']='defensive_parse_fallback';r['quality_reason']='fallback after parsing a syntactically valid constant URI';continue
        if hard in {'source_or_build_path_context','source_file_reference'} and (_explicit_endpoint_row(r) or _strong_network_context(ctx)):hard=''
        if named_cfg and hard in {'code_namespace_context','source_or_build_path_context','source_file_reference'}:hard=''
        if hard:
            r['endpoint_role']='code_or_build_artifact';r['quality_reason']=hard;continue
        if int(r.get('version_like_noise_candidate') or 0):
            r['endpoint_role']='version_or_numeric_artifact';r['quality_reason']='version-like numeric literal';continue
        ref=_reference_reason(raw,ctx)
        config_source=_configuration_source(raw,ctx)
        # A shared code-hosting provider can intentionally carry a remote server
        # list (for example a backend_ip.json).  Keep that as a monitorable config
        # source, but do not mark the shared provider itself network-blockable.
        # Documentation/reference URLs still win when configuration semantics come
        # only from unrelated nearby AOT strings.
        explicit_shared_config=bool(_shared_reference_host(host) and _raw_configuration_source(raw) and not _reference_url_path(raw))
        if ref and not explicit_shared_config:
            r['endpoint_role']='reference_or_example';r['quality_reason']=ref;continue
        if any(x in ctx.lower() for x in ['rendezvous server','rendezvous-server','relay server','relay-server']):config_source=False
        if config_source and _explicit_endpoint_row(r):
            r['endpoint_confidence']='high';r['endpoint_role']='configuration_source';r['actionable_static_ioc']=1
            r['network_blockable']=int(not _shared_reference_host(host))
            r['quality_reason']='explicit configuration/server-list source'
            continue
        if host in PUBLIC_INFRA_IPS and not int(r.get('connection_linked') or 0):
            r['endpoint_role']='shared_public_infrastructure';r['quality_reason']='well-known public resolver/infrastructure address';continue
        if host.lower() in CONNECTIVITY_PROBE_HOSTS and not int(r.get('connection_linked') or 0):
            r['endpoint_role']='connectivity_probe';r['quality_reason']='well-known public site used as a reachability/connectivity target';continue
        if _third_party_file(file) and not int(r.get('connection_linked') or 0) and not _strong_config_binding(host,ctx):
            r['endpoint_role']='third_party_sdk_service';r['quality_reason']='endpoint occurs only in a recognized third-party SDK/library';continue
        if ((_shared_reference_host(host) or _reference_url_path(raw) or _reference_file(file)) and not int(r.get('connection_linked') or 0)):
            why=('known_shared_or_vendor_reference' if _shared_reference_host(host) else ('reference_style_url_path' if _reference_url_path(raw) else 'bundled_dependency_or_reference_file'))
            r['endpoint_role']='reference_or_example';r['quality_reason']=why;continue
        if kind=='ip' and ':' in host and _binary_table_noise(ctx):
            r['endpoint_role']='binary_table_artifact';r['quality_reason']='punctuation-dense binary table produced IPv6-like token';continue
        scope=str(r.get('ip_scope') or '')
        if kind=='ip' and scope in {'documentation','unspecified','multicast','link_local','reserved'}:
            r['endpoint_role']='non_routable_artifact';r['quality_reason']='non-routable/documentation address';continue
        if kind=='ip' and scope=='private_or_non_global':
            if _explicit_endpoint_row(r) and _networkish_context(ctx):
                r['endpoint_confidence']='medium';r['endpoint_role']='private_network_endpoint';r['quality_reason']='explicit private endpoint with network context'
            else:
                r['endpoint_role']='private_address_artifact';r['quality_reason']='private address without sufficient connection context'
            continue
        if kind=='ip' and scope=='loopback':
            if _explicit_endpoint_row(r) and str(r.get('port') or '')!='53' and _strong_network_context(ctx):
                r['endpoint_confidence']='high';r['endpoint_role']='local_gateway';r['actionable_static_ioc']=1;r['quality_reason']='explicit application local-gateway endpoint'
            elif _explicit_endpoint_row(r):
                r['endpoint_confidence']='medium';r['endpoint_role']='local_endpoint_candidate';r['quality_reason']='explicit loopback endpoint without application-gateway binding'
            else:
                r['endpoint_role']='loopback_artifact';r['quality_reason']='bare loopback literal'
            continue
        st=by_host.get(host,{});score=0;reasons=[]
        if r.get('scheme'):
            score+=4;reasons.append('full_url')
        elif r.get('port'):
            score+=4;reasons.append('explicit_host_port')
        else:
            score+=2;reasons.append('bare_host')
        if int(r.get('connection_linked') or 0):score+=4;reasons.append('value_linked_to_connection')
        if str(r.get('linkage_level') or '')=='named_endpoint_config_literal':score+=3;reasons.append('named_endpoint_config_literal')
        if str(r.get('linkage_level') or '') in {'structured_endpoint_list_literal','structured_named_host_port_literal'}:
            score+=2;reasons.append(str(r.get('linkage_level')))
        if r.get('provenance')=='native_so':
            if Path(file).name.lower() in FRAMEWORK_NATIVE_NAMES:
                score-=2;reasons.append('framework_native_penalty')
            else:
                score+=1;reasons.append('application_native')
        if _networkish_context(ctx):score+=2;reasons.append('network_context')
        if _strong_network_context(ctx):score+=2;reasons.append('strong_network_config_context')
        if r.get('provenance')=='resources' and not int(r.get('connection_linked') or 0):score-=2;reasons.append('generic_resource_penalty')
        if len(st.get('files',set()))>=2:score+=2;reasons.append('multi_file_repeat')
        if len(st.get('ports',set()))>=2:score+=2;reasons.append('multi_port_same_host')
        elif st.get('count',0)>=2:score+=1;reasons.append('repeated_host')
        # A bare IP/version-like token in a generic framework library is not an IOC.
        if kind=='ip' and not _explicit_endpoint_row(r) and Path(file).name.lower() in FRAMEWORK_NATIVE_NAMES and not _networkish_context(ctx):
            score=min(score,1);reasons.append('bare_framework_ip')
        # Bare domain tokens in AOT/native binaries are especially noisy.  They
        # reach high confidence only with value linkage or clear network context
        # plus repetition; an explicit URL/host:port remains strong on its own.
        if kind=='domain' and not _explicit_endpoint_row(r):
            if int(r.get('connection_linked') or 0):pass
            elif _strong_network_context(ctx):
                if r.get('provenance')=='source':score=max(score,6)
            else:score=min(score,4)
        if score>=6:
            conf='high'
        elif score>=4:
            conf='medium'
        else:
            conf='low'
        r['endpoint_confidence']=conf
        if conf in {'high','medium'}:
            lowctx=ctx.lower();lowraw=raw.lower()
            if r.get('scheme') and (('/api/' in lowraw) or re.search(r'\.(?:aspx?|php|jsp|jspx|ashx|do)(?:\?|$)',lowraw)):
                r['endpoint_role']='application_backend'
            elif 'rendezvous' in lowctx:r['endpoint_role']='remote_control_rendezvous'
            elif 'relay' in lowctx:r['endpoint_role']='remote_control_relay'
            elif str(r.get('linkage_level') or '') in {'named_endpoint_config_literal','structured_endpoint_list_literal','structured_named_host_port_literal'}:r['endpoint_role']='configured_network_endpoint'
            elif _strong_network_context(ctx):r['endpoint_role']='application_backend'
            else:r['endpoint_role']='network_endpoint'
        else:r['endpoint_role']='unlinked_artifact'
        r['actionable_static_ioc']=int(conf=='high')
        r['network_blockable']=int(conf=='high' and (kind=='domain' or (kind=='ip' and scope=='global')))
        r['quality_reason']=';'.join(reasons)
    return rows


def _trim_raw_uri(raw):
    raw=str(raw or '').strip()
    # Keep query/fragment data, but strip punctuation that normally terminates a
    # source-code/string literal.  The raw inventory is audit-oriented and is not
    # used directly as a blocking list.
    return raw.rstrip('.,;)]}\'"')[:1200]


def _raw_uri_rows_from_text(sample_id,category,set_name,text,file,provenance,base_offset=0,offset_scale=1):
    rows=[];seen=set();rel=str(file or '')
    for m in RAW_URI_RE.finditer(text):
        raw=_trim_raw_uri(m.group('url'))
        if not raw:continue
        key=(base_offset+m.start('url'),raw)
        if key in seen:continue
        seen.add(key)
        scheme=raw.split('://',1)[0].lower()
        host='';port='';path='';query='';fragment='';status='parsed'
        try:
            u=urlsplit(raw)
            # Access to hostname/port can raise ValueError for malformed IPv6 or
            # AOT-concatenated authorities.  Audit rows must survive those cases.
            host=(u.hostname or '').lower()
            try: port=str(u.port or '')
            except ValueError: port='';status='malformed_port'
            path=u.path or '';query=u.query or '';fragment=u.fragment or ''
        except (ValueError,UnicodeError):
            status='malformed_url'
        ctx=re.sub(r'\s+',' ',text[max(0,m.start('url')-180):m.end('url')+180])
        rr=_reference_reason(raw,ctx)
        third=int(_third_party_file(rel))
        if scheme in LOCAL_URI_SCHEMES: role='local_or_resource_uri'
        elif scheme in NETWORK_URI_SCHEMES and rr: role='reference_or_documentation_url'
        elif scheme in NETWORK_URI_SCHEMES and third: role='third_party_network_url'
        elif scheme in NETWORK_URI_SCHEMES: role='application_network_url_candidate'
        else: role='custom_or_nonnetwork_uri_scheme'
        rows.append({'sample_id':sample_id,'set_name':set_name,'category':category,
                     'url_raw':raw,'scheme':scheme,'host':host,'port':port,'path':path,
                     'query':query,'fragment':fragment,'provenance':provenance,'file':rel,
                     'offset':base_offset+offset_scale*m.start('url'),'parse_status':status,
                     'third_party_file':third,'reference_reason':rr,'url_role':role,
                     'context':ctx})
    return rows


def _scan_text_urls_only(sample_id,category,set_name,p:Path,root:Path):
    try:text=p.read_text(encoding='utf-8',errors='ignore')
    except Exception:return []
    rel=safe_rel(p,root)
    prov='source' if p.suffix.lower() in {'.java','.kt','.smali'} else ('flutter_web' if p.suffix.lower() in {'.dart','.js','.html'} else ('resources' if '/res/' in str(p).replace('\\','/') else 'assets_config'))
    return _raw_uri_rows_from_text(sample_id,category,set_name,text,rel,prov,0)


def _scan_binary_urls_only(sample_id,category,set_name,p:Path,root:Path,provenance='binary'):
    rows=[];rel=safe_rel(p,root)
    for off,st,encoding in printable_strings_file(p,min_len=4,detailed=True):
        batch=_raw_uri_rows_from_text(sample_id,category,set_name,st,rel,provenance,off,2 if encoding.startswith('utf-16') else 1)
        for r in batch:r['encoding']=encoding
        rows.extend(batch)
    return rows


def scan_text_file(sample_id,category,set_name,p:Path,root:Path,url_rows=None,derived_rows=None):
    try:text=p.read_text(encoding='utf-8',errors='ignore')
    except:return [],[]
    prov='source' if p.suffix.lower() in {'.java','.kt','.smali'} else ('flutter_web' if p.suffix.lower() in {'.dart','.js','.html'} else ('resources' if '/res/' in str(p).replace('\\','/') else 'assets_config'))
    if url_rows is not None:url_rows.extend(_raw_uri_rows_from_text(sample_id,category,set_name,text,safe_rel(p,root),prov,0))
    derived_endpoints=[]
    if p.suffix.lower()=='.js' and '];}();if(function' in text and len(text)<=10*1024*1024:
        from .js_constants import recover
        constants,report=recover(text)
        common={'sample_id':sample_id,'set_name':set_name,'category':category,'relative_path':safe_rel(p,root)}
        if derived_rows is not None:derived_rows.append({**common,'record_type':'recovery_status',**report})
        source_sha=__import__('hashlib').sha256(text.encode('utf-8')).hexdigest()
        for item in constants:
            if derived_rows is not None:derived_rows.append({**common,'record_type':'derived_constant',**item,'offset_unit':'unicode_character',
                'decoded_constant':item['decoded_constant'][:16384],'value_truncated':int(len(item['decoded_constant'])>16384),
                'source_sha256':source_sha,'claim_boundary':'derived constant; original offset refers to encoded call, not plaintext'})
            value=item['decoded_constant']
            for within,raw in _candidate_literals(value)+_candidate_api_paths(value):
                norm=_normalize_endpoint(raw)
                if not norm and raw.startswith('/api/'):norm=(raw,'api_path','','','')
                if not norm:continue
                _,kind,scheme,host,port=norm
                derived_endpoints.append({**common,'file':safe_rel(p,root),'endpoint_raw':raw,'endpoint_kind':kind,'scheme':scheme,'host':host,'port':port,
                  'provenance':'source','offset':item['offset'],'derived_value_offset':within,'derived_constant':1,'encoded_call':item['encoded_call'],
                  'context':_context(value,within),'connection_linked':0,'linkage_level':'derived_constant_only','linkage_evidence':'verified static constant decoder; use/connection not established',
                  'version_like_noise_candidate':_version_like(host,value),'domain_noise_reason':_domain_noise_reason(host,value)})
    allow_bare=(p.suffix.lower() not in {'.java','.kt','.smali','.dart','.js'})
    literal_candidates=_candidate_literals(text,allow_bare_domains=allow_bare,javascript=p.suffix.lower()=='.js')
    host_port_candidates=list(HOST_PORT_PAIR_RE.finditer(text))
    api_candidates=_candidate_api_paths(text)
    script_candidates=_candidate_script_paths(text)
    port_candidates=list(PORT_ASSIGN_RE.finditer(text))
    # Most decompiled dependency/source files contain no network literal at all.
    # Avoid expensive method-range parsing for those files without changing the
    # extraction semantics for files that do contain endpoint/path evidence.
    if not (literal_candidates or host_port_candidates or api_candidates or script_candidates or port_candidates):
        return derived_endpoints,[]
    method_ranges=_method_ranges(text)
    endpoints=derived_endpoints
    for pos,raw in literal_candidates:
        norm=_normalize_endpoint(raw)
        if not norm:continue
        _,kind,scheme,host,port=norm
        if host in {'schemas.android.com','www.w3.org','schema.org'}: continue
        line=_line_no(text,pos); cls,method=_method_and_class_at(text,pos,method_ranges)
        ctx=_context(text,pos)
        linked,level,ev=_network_linkage(text,pos,raw,method_ranges,javascript=p.suffix.lower() in {'.js','.dart','.html','.css'})
        endpoints.append({'sample_id':sample_id,'set_name':set_name,'category':category,'endpoint_raw':raw,'endpoint_kind':kind,'scheme':scheme,'host':host,'port':port,'provenance':prov,'file':safe_rel(p,root),'class_name':cls,'method':method,'line':line,'offset':pos,'context':ctx,'version_like_noise_candidate':_version_like(host,ctx),'domain_noise_candidate':int(bool(_domain_noise_reason(host,ctx))),'domain_noise_reason':_domain_noise_reason(host,ctx),'connection_linked':linked,'linkage_level':level,'linkage_evidence':ev,'native_network_capable_file':0,'native_network_symbols':''})
    # Common decompiler pattern: constructor/config pair such as
    # new Endpoint("192.0.2.10", 80).  Recover the binding explicitly
    # instead of reporting a bare IP and an unrelated port.
    for m in host_port_candidates:
        host=m.group('host').lower();port=m.group('port')
        valid_ip,_=_valid_ip(host)
        kind='ip' if valid_ip else 'domain'
        if kind=='domain' and not _plausible_domain(host,bare=True):continue
        if not (1<=int(port)<=65535):continue
        raw=f'{host}:{port}';pos=m.start('host');cls,method=_method_and_class_at(text,pos,method_ranges);ctx=_context(text,pos)
        target_bound,_,_=_network_linkage(text,pos,host,method_ranges,javascript=p.suffix.lower() in {'.js','.dart','.html','.css'})
        # Adjacent arguments in a logger/package/version/numeric record are NOT
        # automatically a host:port pair.  Besides direct network use, accept a
        # structurally explicit endpoint/configuration initializer: either the
        # statement names a server/endpoint concept, or a List/array initializer
        # contains two or more host+port constructor pairs.  The latter recovers
        # obfuscated backup-server tables such as ``List x = f(new a("IP",80),
        # new a("IP",80))`` without treating an arbitrary single tuple as a
        # network endpoint.
        stmt_start=max(text.rfind(';',0,m.start())+1,text.rfind('\n',0,m.start())+1)
        semi=text.find(';',m.end()); nl=text.find('\n',m.end())
        ends=[x for x in (semi,nl) if x>=0]
        stmt_end=min(ends) if ends else min(len(text),m.end()+600)
        stmt=text[stmt_start:stmt_end+1]
        pair_count=len(list(HOST_PORT_PAIR_RE.finditer(stmt)))
        structured_list=bool(pair_count>=2 and re.search(r'(?i)\b(?:List|ArrayList|Arrays\.asList|listOf|arrayOf)\b',stmt))
        named_config=bool(_strong_network_context(stmt) or re.search(r'(?i)\b(?:backup|fallback|server|endpoint|relay|rendezvous|upstream|gateway|front)[A-Za-z0-9_]*\b',stmt))
        if not (target_bound or structured_list or named_config):continue
        inferred_level='structured_endpoint_list_literal' if structured_list else ('structured_named_host_port_literal' if named_config and not target_bound else '')
        merged=False
        for e in endpoints:
            if e.get('host')==host and abs(int(e.get('offset') or 0)-pos)<=3 and not e.get('port'):
                e['endpoint_raw']=raw;e['port']=port;e['context']=ctx
                if int(e.get('connection_linked') or 0)!=1:
                    e['linkage_level']=inferred_level or 'structured_host_port_literal'
                    e['linkage_evidence']='host/port constructor pair in a structured endpoint/configuration initializer; network API binding not proven'
                merged=True;break
        if not merged:
            endpoints.append({'sample_id':sample_id,'set_name':set_name,'category':category,'endpoint_raw':raw,'endpoint_kind':kind,'scheme':'','host':host,'port':port,'provenance':prov,'file':safe_rel(p,root),'class_name':cls,'method':method,'line':_line_no(text,pos),'offset':pos,'context':ctx,'version_like_noise_candidate':_version_like(host,ctx),'domain_noise_candidate':0,'domain_noise_reason':'','connection_linked':int(target_bound),'linkage_level':inferred_level or ('direct_literal_to_connection' if target_bound else 'structured_host_port_literal'),'linkage_evidence':'host/port constructor pair in a structured endpoint/configuration initializer; network API binding not proven' if not target_bound else 'host/port literal bound to network use','native_network_capable_file':0,'native_network_symbols':''})
    # API-style paths are valuable when a base host is hidden or supplied at runtime.
    # They remain a separate endpoint_kind so they are never mistaken for a host.
    for pos,raw in api_candidates:
        cls,method=_method_and_class_at(text,pos,method_ranges);ctx=_context(text,pos)
        endpoints.append({'sample_id':sample_id,'set_name':set_name,'category':category,'endpoint_raw':raw,'endpoint_kind':'api_path','scheme':'','host':'','port':'','provenance':prov,'file':safe_rel(p,root),'class_name':cls,'method':method,'line':_line_no(text,pos),'offset':pos,'context':ctx,'version_like_noise_candidate':0,'domain_noise_candidate':0,'domain_noise_reason':'','connection_linked':0,'linkage_level':'api_path_artifact','linkage_evidence':'API-style path literal; host binding is reported separately','native_network_capable_file':0,'native_network_symbols':''})
    for pos,raw in script_candidates:
        cls,method=_method_and_class_at(text,pos,method_ranges);ctx=_context(text,pos)
        endpoints.append({'sample_id':sample_id,'set_name':set_name,'category':category,'endpoint_raw':raw,'endpoint_kind':'api_path','scheme':'','host':'','port':'','provenance':prov,'file':safe_rel(p,root),'class_name':cls,'method':method,'line':_line_no(text,pos),'offset':pos,'context':ctx,'version_like_noise_candidate':0,'domain_noise_candidate':0,'domain_noise_reason':'','connection_linked':0,'linkage_level':'service_path_artifact','linkage_evidence':'HTTP service-script path literal; host binding is reported separately','native_network_capable_file':0,'native_network_symbols':''})
    # independent ports only when semantically named; artifact only.
    ports=[]
    for m in port_candidates:
        port=int(m.group('port'))
        if 1<=port<=65535:
            ports.append({'sample_id':sample_id,'set_name':set_name,'category':category,'endpoint_raw':str(port),'endpoint_kind':'port','scheme':'','host':'','port':str(port),'provenance':prov,'file':safe_rel(p,root),'class_name':'','method':'','line':_line_no(text,m.start()),'offset':m.start(),'context':_context(text,m.start()),'version_like_noise_candidate':0,'domain_noise_candidate':0,'domain_noise_reason':'','connection_linked':0,'linkage_level':'named_port_artifact','linkage_evidence':'named port configuration; no host binding proven','native_network_capable_file':0,'native_network_symbols':''})
    return endpoints,ports

def _binary_marker_domains(st):
    """Recover endpoint literals glued to known config markers in AOT strings."""
    out=[];seen=set();tlds='|'.join(sorted(NETWORK_TLDS,key=len,reverse=True))
    endpoint_re=re.compile(
        r'[^A-Za-z0-9]{0,16}(?P<endpoint>(?:(?:\d{1,3}\.){3}\d{1,3})(?::\d{2,5})?|'
        r'(?:(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})\.)+(?:'+tlds+r'))(?::\d{2,5})?)',
        re.I)
    for marker in STRONG_NETWORK_HINTS:
        start=0
        while True:
            i=st.lower().find(marker.lower(),start)
            if i<0:break
            a=i+len(marker);tail=st[a:a+300]
            m=endpoint_re.match(tail)
            if m:
                raw=m.group('endpoint');pos=a+m.start('endpoint')
                # AOT tables may glue the next literal directly after a numeric
                # port. endpoint_re naturally stops when the port digits end.
                norm=_normalize_endpoint(raw)
                if norm and (pos,raw.lower()) not in seen:
                    seen.add((pos,raw.lower()));out.append((pos,raw))
            start=a
    return out


def scan_binary_file(sample_id,category,set_name,p:Path,root:Path,provenance='binary',url_rows=None):
    # mmap-based printable string iteration avoids loading a large .so/.dex into
    # every worker's heap. We preserve exact byte offsets and scan ASCII plus
    # UTF-16LE/BE via printable_strings_file().
    symbols=set(); candidates=[]; path_candidates=[]; file_semantic_markers=set()
    for off,st,encoding in printable_strings_file(p,min_len=4,detailed=True):
        scale=2 if encoding.startswith('utf-16') else 1
        if url_rows is not None:
            raw=_raw_uri_rows_from_text(sample_id,category,set_name,st,safe_rel(p,root),provenance,off,scale)
            for r in raw:r['encoding']=encoding
            url_rows.extend(raw)
        low=st.lower()
        if p.suffix.lower()=='.so':
            for sym in NATIVE_NETWORK_SYMBOLS:
                if sym.lower() in low:symbols.add(sym)
        for marker in ('localgatewayuri','rebasetolocalgateway','gshieldservice','gshieldgateclient','local gateway'):
            if marker in low:file_semantic_markers.add(marker)
        literals=_candidate_literals(st)
        for pos,raw in literals:
            norm=_normalize_endpoint(raw)
            if not norm:continue
            _,kind,scheme,host,port=norm
            ctx=re.sub(r'\s+',' ',st[max(0,pos-180):pos+len(raw)+180])
            candidates.append((off+scale*pos,raw,kind,scheme,host,port,ctx,encoding))
        existing=set(literals)
        for pos,raw in _binary_marker_domains(st):
            if any(raw in x[1] and abs(pos-x[0])<8 for x in existing):continue
            norm=_normalize_endpoint(raw)
            if not norm:continue
            _,kind,scheme,host,port=norm
            ctx=re.sub(r'\s+',' ',st[max(0,pos-180):pos+len(raw)+180])
            candidates.append((off+scale*pos,raw,kind,scheme,host,port,ctx,encoding))
        for pos,raw in _candidate_api_paths(st):
            ctx=re.sub(r'\s+',' ',st[max(0,pos-180):pos+len(raw)+180])
            path_candidates.append((off+scale*pos,raw,ctx,encoding))
        for pos,raw in _candidate_script_paths(st):
            ctx=re.sub(r'\s+',' ',st[max(0,pos-180):pos+len(raw)+180])
            path_candidates.append((off+scale*pos,raw,ctx,encoding))
    sym_list=sorted(symbols); networkcap=bool(sym_list); rows=[]
    prov='native_so' if p.suffix.lower()=='.so' else provenance
    for off,raw,kind,scheme,host,port,ctx,encoding in candidates:
        if host in {'127.0.0.1','::1'} and file_semantic_markers:
            ctx=(ctx+' localGateway GShield '+ ' '.join(sorted(file_semantic_markers))).strip()
        # Shorter context is used for namespace/noise classification so an
        # unrelated package/debug marker elsewhere in a long native string does
        # not suppress a real endpoint.
        noise_ctx=ctx[max(0,len(ctx)//2-100):min(len(ctx),len(ctx)//2+100)] if len(ctx)>220 else ctx
        nr=_domain_noise_reason(host,noise_ctx)
        rows.append({'sample_id':sample_id,'set_name':set_name,'category':category,'endpoint_raw':raw,'endpoint_kind':kind,'scheme':scheme,'host':host,'port':port,'provenance':prov,'file':safe_rel(p,root),'class_name':'','method':'','line':'','offset':off,'context':ctx,'version_like_noise_candidate':_version_like(host,ctx),'domain_noise_candidate':int(bool(nr)),'domain_noise_reason':nr,'connection_linked':0,'linkage_level':'native_file_network_capable_not_value_linked' if networkcap else 'artifact_only','linkage_evidence':'endpoint and network-capable symbol coexist in native file; value-level native flow not proven' if networkcap else 'binary string artifact only','native_network_capable_file':int(networkcap),'native_network_symbols':';'.join(sym_list)})
        rows[-1]['encoding']=encoding
    for off,raw,ctx,encoding in path_candidates:
        rows.append({'sample_id':sample_id,'set_name':set_name,'category':category,'endpoint_raw':raw,'endpoint_kind':'api_path','scheme':'','host':'','port':'','provenance':prov,'file':safe_rel(p,root),'class_name':'','method':'','line':'','offset':off,'context':ctx,'version_like_noise_candidate':0,'domain_noise_candidate':0,'domain_noise_reason':'','connection_linked':0,'linkage_level':'api_path_artifact','linkage_evidence':'API-style path literal recovered from binary; host binding is reported separately','native_network_capable_file':int(networkcap),'native_network_symbols':';'.join(sym_list)})
        rows[-1]['encoding']=encoding
    return rows


def _source_named_endpoint_literals(sample_id,category,set_name,root:Path):
    """Recover bare hosts/IPs that are explicitly assigned to network/config fields.

    Source scanning normally suppresses arbitrary bare domains because decompiled
    dependency trees contain many package/documentation names.  This narrow pass
    restores only literals whose *field/variable name* gives endpoint semantics,
    e.g. ``API_HOST = "example.test"`` or ``backupIps = ["203.0.113.10"]``.
    It does not invent ports or join unrelated strings.
    """
    rows=[];seen=set()
    name_hint=re.compile(
        r'(?i)(?:^|_)(?:api|base|front|backup|fallback|bootstrap|config|control|'
        r'rendezvous|relay|server|host|domain|endpoint|gateway|upstream|remote|'
        r'broker|mqtt|websocket|ws)(?:_|$)|(?:Host|Server|Domain|Endpoint|Gateway|'
        r'Upstream|BaseUrl|BaseURL|ApiUrl|ApiURL|ServerUrl|ServerURL|FrontIps|BackupIps)$'
    )
    # Assignment RHS is intentionally bounded and stops at a statement/line.  It
    # supports scalar constants and short arrays/lists without parsing the language.
    assign=re.compile(
        r'(?m)(?P<name>[A-Za-z_$][A-Za-z0-9_$]{1,100})\s*=\s*'
        r'(?P<rhs>[^;\n]{1,3000})'
    )
    quoted=re.compile(r'["\'](?P<value>[^"\']{3,320})["\']')
    for p in root.rglob('*'):
        if not p.is_file() or p.suffix.lower() not in {'.java','.kt','.dart','.js','.smali'}:continue
        rel=safe_rel(p,root)
        if _third_party_file(rel) or _reference_file(rel):continue
        try:
            if p.stat().st_size>6*1024*1024:continue
            text=p.read_text(encoding='utf-8',errors='ignore')
        except OSError:continue
        ranges=_method_ranges(text) if p.suffix.lower() in {'.java','.kt','.smali'} else []
        for m in assign.finditer(text):
            name=m.group('name');rhs=m.group('rhs')
            if not name_hint.search(name):continue
            for q in quoted.finditer(rhs):
                raw=q.group('value').strip()
                norm=_normalize_endpoint(raw)
                if not norm:continue
                _raw,kind,scheme,host,port=norm
                if kind not in {'ip','domain'}:continue
                # Complete URLs and host:port literals are already recovered by the
                # normal scanner; this pass is for the important bare-host gap.
                if scheme or port:continue
                pos=m.start('rhs')+q.start('value')
                key=(str(p),pos,host.lower(),name.lower())
                if key in seen:continue
                seen.add(key)
                cls,method=_method_and_class_at(text,pos,ranges) if ranges else ('','')
                ctx=_context(text,pos)
                rows.append({
                    'sample_id':sample_id,'set_name':set_name,'category':category,
                    'endpoint_raw':host,'endpoint_kind':kind,'scheme':'','host':host.lower(),'port':'',
                    'provenance':'source','file':rel,'class_name':cls,'method':method,
                    'line':_line_no(text,pos),'offset':pos,'context':ctx,
                    'version_like_noise_candidate':_version_like(host,ctx),
                    'domain_noise_candidate':int(bool(_domain_noise_reason(host,ctx))),
                    'domain_noise_reason':_domain_noise_reason(host,ctx),'connection_linked':0,
                    'linkage_level':'named_endpoint_config_literal',
                    'linkage_evidence':f'bare endpoint literal assigned to network/config field {name}',
                    'native_network_capable_file':0,'native_network_symbols':''
                })
    return rows


def _source_composed_host_ports(sample_id,category,set_name,root:Path):
    """Recover endpoints assembled from a named host list and a fixed port list.

    This targets a common decompiler shape without using product-specific names:
    a static list of literal hosts is exposed through a getter, another method loops
    over that list, loops over literal ports, and constructs ``http(s)://host:port``.
    Every emitted combination is therefore supported by an explicit static data
    relationship rather than mere host/port co-occurrence.
    """
    files=[]
    for p in root.rglob('*'):
        if not p.is_file() or p.suffix.lower() not in {'.java','.kt'}:continue
        try:
            if p.stat().st_size>5*1024*1024:continue
            files.append((p,p.read_text(encoding='utf-8',errors='ignore')))
        except OSError:continue
    host_groups={};getter_groups={}
    assign_re=re.compile(r'(?P<var>[A-Za-z_$][\w$]*)\s*=\s*(?P<rhs>[^;]{1,5000});',re.S)
    quoted_re=re.compile(r'["\']([^"\']{3,300})["\']')
    for p,text in files:
        for m in assign_re.finditer(text):
            var=m.group('var');rhs=m.group('rhs')
            if not re.search(r'(?i)(host|server|front|backup|endpoint|\bip(?:s)?\b)',var+' '+rhs[:180]):continue
            hosts=[]
            for q in quoted_re.finditer(rhs):
                raw=q.group(1).strip();norm=_normalize_endpoint(raw)
                if norm and norm[1] in {'ip','domain'} and not norm[2] and not norm[4]:hosts.append(norm[3])
            if hosts:host_groups[var]=sorted(set(hosts))
        for gm in re.finditer(r'(?P<getter>get[A-Za-z0-9_$]+)\s*\([^)]*\)\s*\{(?P<body>[^{}]{0,1200})\}',text,re.S):
            rm=re.search(r'\breturn\s+([A-Za-z_$][\w$]*)\s*;',gm.group('body'))
            if rm and rm.group(1) in host_groups:getter_groups[gm.group('getter')]=host_groups[rm.group(1)]
    rows=[];seen=set()
    port_array_re=re.compile(r'new\s+Integer\s*\[\]\s*\{(?P<body>[^}]{1,600})\}',re.S)
    compose_re=re.compile(r'["\'](?P<scheme>https?)://["\']\s*\+\s*(?P<hvar>[A-Za-z_$][\w$]*)\s*\+\s*["\']:["\']',re.I)
    for p,text in files:
        for cm in compose_re.finditer(text):
            scheme=cm.group('scheme').lower();hvar=cm.group('hvar')
            a=max(0,cm.start()-3500);b=min(len(text),cm.end()+1800);win=text[a:b]
            hosts=[];basis=''
            # Getter-backed host lists are preferred because they are an explicit
            # cross-file relation in decompiled Kotlin/Java.
            for getter,vals in getter_groups.items():
                if re.search(r'\b'+re.escape(getter)+r'\s*\(',win):hosts.extend(vals);basis='getter:'+getter
            for var,vals in host_groups.items():
                if re.search(r'\b'+re.escape(var)+r'\b',win):hosts.extend(vals);basis=basis or ('host_group:'+var)
            if not hosts:continue
            ports=[]
            for pm in port_array_re.finditer(win):
                for x in re.findall(r'(?<!\d)(\d{2,5})(?!\d)',pm.group('body')):
                    n=int(x)
                    if 1<=n<=65535:ports.append(str(n))
            if not ports:continue
            ctx=re.sub(r'\s+',' ',win[max(0,cm.start()-a-600):min(len(win),cm.end()-a+600)]).strip()
            for host in sorted(set(hosts)):
                kind='ip' if _valid_ip(host)[0] else 'domain'
                for port in sorted(set(ports),key=int):
                    key=(host,port,scheme,str(p))
                    if key in seen:continue
                    seen.add(key);raw=f'{scheme}://{host}:{port}'
                    rows.append({'sample_id':sample_id,'set_name':set_name,'category':category,'endpoint_raw':raw,'endpoint_kind':kind,'scheme':scheme,'host':host,'port':port,'provenance':'source','file':safe_rel(p,root),'class_name':'','method':'','line':_line_no(text,cm.start()),'offset':cm.start(),'context':ctx,'version_like_noise_candidate':0,'domain_noise_candidate':0,'domain_noise_reason':'','connection_linked':1,'linkage_level':'statically_composed_host_port','linkage_evidence':f'literal host list via {basis} combined with literal port list in http(s) URL construction','native_network_capable_file':0,'native_network_symbols':''})
    return rows


def scan_endpoints(sample_id,category,set_name,root:Path,apk_path:Path|None=None,url_rows=None,derived_rows=None):
    from .artifacts import ArtifactPath, source_fields
    root=ArtifactPath(root)
    rows=[]
    for p in root.rglob('*'):
        if not p.is_file():continue
        if _is_text_file(p):
            if _third_party_file(safe_rel(p,root)):
                if url_rows is not None:url_rows.extend(_scan_text_urls_only(sample_id,category,set_name,p,root))
                continue
            a,b=scan_text_file(sample_id,category,set_name,p,root,url_rows=url_rows,derived_rows=derived_rows); rows.extend(a);rows.extend(b)
        elif _should_scan_binary(p):
            prov='native_so' if p.suffix.lower()=='.so' else 'decompiled_binary'
            if _skip_deep_endpoint_binary(p):
                # Known framework/vendor native libraries are a major source of
                # documentation/telemetry URL noise.  Their filenames remain in
                # the exhaustive native-library inventory.  Deep URL extraction
                # can be enabled explicitly for forensic audit without slowing
                # the default corpus run.
                if url_rows is not None and os.environ.get('TRACE_EXHAUSTIVE_VENDOR_URLS','0')=='1':
                    url_rows.extend(_scan_binary_urls_only(sample_id,category,set_name,p,root,prov))
                continue
            rows.extend(scan_binary_file(sample_id,category,set_name,p,root,prov,url_rows=url_rows))
    rows.extend(_source_named_endpoint_literals(sample_id,category,set_name,root))
    rows.extend(_source_composed_host_ports(sample_id,category,set_name,root))
    # Production input is the existing reverse-analysis tree only.  Raw APKs are
    # not opened here.  Keep occurrence-level evidence, then add a conservative
    # quality layer for low-noise operational/static-IOC output.
    ded=[];index={}
    def evidence_rank(r):
        level=str(r.get('linkage_level') or '')
        if int(r.get('connection_linked') or 0):return 5
        if level=='statically_composed_host_port':return 5
        if level=='named_endpoint_config_literal':return 4
        if r.get('scheme') or r.get('port'):return 3
        return 1
    for r in rows:
        r.setdefault('domain_noise_candidate',0);r.setdefault('domain_noise_reason','')
        if r.get('endpoint_kind')=='ip' and r.get('host'):
            scope,glob=_ip_scope(r['host']);r['ip_scope']=scope;r['is_global_ip']=glob
        else:r['ip_scope']='';r['is_global_ip']=''
        k=(r['file'],r['offset'],r['endpoint_raw'],r['provenance'])
        if k not in index:
            index[k]=len(ded);ded.append(r)
        elif evidence_rank(r)>evidence_rank(ded[index[k]]):
            ded[index[k]]=r
    if url_rows is not None:
        for r in url_rows:source_fields(r)
    return [source_fields(r) for r in _annotate_endpoint_quality(ded)]


def detect_protocols(root:Path):
    """Detect protocol/SDK presence without building a giant per-sample text blob.

    Native libraries are scanned via mmap regardless of size.  This closes a real
    false-negative gap in the old implementation, which skipped every file >=10 MiB
    before it reached the `.so` branch.
    """
    from .artifacts import ArtifactPath
    from .inventory import sdk_inventory, SDK_PROTOCOL_KEYS
    root=ArtifactPath(root)
    out={k:0 for k in PROTOCOL_PATTERNS}
    source_http=resource_http=native_http=False
    relay=False
    for p in root.rglob('*'):
        if not p.is_file():continue
        suf=p.suffix.lower()
        try:
            if suf in {'.java','.kt','.smali','.js','.dart'}:
                if p.stat().st_size>=10*1024*1024:continue
                t=p.read_text(encoding='utf-8',errors='ignore'); low=t.lower()
                for k,pats in PROTOCOL_PATTERNS.items():
                    if k in SDK_PROTOCOL_KEYS:continue
                    if any(x.lower() in low for x in pats):out[k]=1
                if any(x in low for x in ['okhttpclient','retrofit','request.builder','httpurlconnection','http://','https://']):source_http=True
                if any(x in low for x in ['relay_server','hbbr','nfc relay','relayservice','relay_service']):relay=True
            elif suf in {'.json','.properties','.cfg','.conf','.ini','.xml'}:
                if p.stat().st_size>=10*1024*1024:continue
                t=p.read_text(encoding='utf-8',errors='ignore')
                t=t.replace('http://schemas.android.com/apk/res/android','').replace('http://www.w3.org/','')
                low=t.lower()
                for k,pats in PROTOCOL_PATTERNS.items():
                    if k in SDK_PROTOCOL_KEYS:continue
                    if any(x.lower() in low for x in pats):out[k]=1
                if re.search(r'https?://(?!schemas\.android\.com)',t,re.I):resource_http=True
                if any(x in low for x in ['relay_server','hbbr','nfc relay','relayservice','relay_service']):relay=True
            elif suf=='.so':
                if _skip_deep_endpoint_binary(p):continue
                for _off,st in printable_strings_file(p,4):
                    low=st.lower()
                    for k,pats in PROTOCOL_PATTERNS.items():
                        if k in SDK_PROTOCOL_KEYS:continue
                        if not out[k] and any(x.lower() in low for x in pats):out[k]=1
                    if 'curl' in low:native_http=True
                    if any(x in low for x in ['relay_server','hbbr','nfc relay','relayservice','relay_service']):relay=True
                    # Once all ordinary protocol flags and the two special flags are
                    # known, there is no need to keep decoding this library for this
                    # particular presence-only routine.
                    if all(out.values()) and native_http and relay:break
        except Exception:
            pass
    for evidence in sdk_inventory('', '', '', root):
        key=evidence.get('protocol_key')
        if key:out[key]=1
    out['http']=int(bool(out.get('http') or source_http or resource_http or native_http))
    out['relay']=int(bool(out.get('relay') or relay))
    return out

def detect_boundary_markers(root:Path):
    """Count potential static-analysis boundary markers.

    Presence of reflection/serialization/native/bridge syntax is *not* itself a stop
    reason.  Actual stop reasons come only from a failed path reconstruction.  These
    counts are emitted separately as descriptive boundary markers.
    """
    counts=defaultdict(int)
    for p in root.rglob('*'):
        if p.is_file() and _is_text_file(p) and p.stat().st_size<5*1024*1024:
            try:t=p.read_text(encoding='utf-8',errors='ignore')
            except:continue
            for reason,pats in STOP_MARKERS.items():
                if any(x in t for x in pats):counts[reason]+=1
    return dict(counts)

def detect_stop_reasons(root:Path):
    # Backward-compatible API name. New pipeline code treats these as markers only.
    return detect_boundary_markers(root)
