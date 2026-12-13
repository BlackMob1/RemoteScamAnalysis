from __future__ import annotations

"""Sink-driven Chapter-5 reconstruction.

This module intentionally reconstructs only client-side communication relations
that have local static evidence.  It starts at concrete network/RTC sinks and
walks backwards through a small, conservative set of def-use/serialization
constructs.  Route adapters only *name* semantics after a value has reached a
sink; route membership never creates a flow by itself.

The implementation is source-oriented (JADX Java/Kotlin plus a small amount of
artifact-boundary inventory) and is designed to degrade by recovery depth:
L1 transport -> L2 session/request -> L3 payload semantics -> L4 value/transform
flow -> L5 exact field/value-source relation.  Failure at L5 does not erase L1-L4.
"""

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from .artifacts import ArtifactPath as Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit
from .source_lex import lexical_spans

try:
    from .scanner import _third_party_file
except Exception:  # pragma: no cover - keeps isolated test harness usable
    def _third_party_file(_p):
        return False


URL_RE = re.compile(r"(?P<u>(?:https?|wss?|mqtts?)://[^\s\"'<>]{3,800})", re.I)
IDENT_RE = re.compile(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$")
LITERAL_RE = re.compile(r"^\s*(?:\"(?:\\.|[^\"])*\"|'(?:\\.|[^'])*'|[-+]?\d+(?:\.\d+)?[fFdDlL]?|true|false|null)\s*$", re.I | re.S)

HTTP_BODY_RE = re.compile(r"(?:okhttp3\.)?RequestBody(?:\.Companion)?\s*\.\s*create\s*\(", re.I)
TO_REQUEST_BODY_RE = re.compile(r"(?P<expr>[A-Za-z_$][\w$]*(?:\.toString\s*\(\s*\))?)\s*\.\s*toRequestBody\s*\(", re.I)
WEBSOCKET_SEND_RE = re.compile(r"(?P<recv>(?:this\.)?[A-Za-z_$][\w$\.]*)\s*\.\s*send\s*\(", re.I)
GENERIC_CALL_RE = re.compile(r"(?P<recv>(?:this\.)?[A-Za-z_$][\w$\.]*)\s*\.\s*(?P<name>[A-Za-z_$][\w$]*)\s*\(")

# API-signature based sinks.  Names are intentionally specific enough that a
# match in application code is meaningful; generic send()/publish() are handled
# separately with receiver/type evidence.
RTC_SINKS = {
    'enterRoom': ('RTC', 'join_room'),
    'joinRoom': ('RTC', 'join_room'),
    'joinChannel': ('RTC', 'join_channel'),
    'joinChannelWithUserAccount': ('RTC', 'join_channel'),
    'loginRoom': ('RTC', 'join_room'),
    'sendCustomCmdMsg': ('RTC', 'data_message'),
    'sendSEIMsg': ('RTC', 'data_message'),
    'sendStreamMessage': ('RTC', 'data_message'),
    'sendCustomCommand': ('RTC', 'data_message'),
    'sendBroadcastMessage': ('RTC', 'data_message'),
    'sendBarrageMessage': ('RTC', 'data_message'),
    'sendRoomMessage': ('RTC', 'data_message'),
    'sendUserMessage': ('RTC', 'data_message'),
    'createRTCRoom': ('RTC', 'create_room'),
    'publishData': ('LiveKit', 'data_message'),
}
WEBRTC_SINKS = {
    'createDataChannel': ('WebRTC', 'data_channel'),
    'setLocalDescription': ('WebRTC', 'sdp'),
    'setRemoteDescription': ('WebRTC', 'sdp'),
    'addIceCandidate': ('WebRTC', 'ice_candidate'),
}

TRANSFORM_HINTS = [
    ('Gson', re.compile(r'\b(?:new\s+Gson\s*\(\s*\)|(?:[A-Za-z_$][\w$]*\.)?Gson)\s*\.\s*toJson\s*\(', re.I)),
    ('Jackson', re.compile(r'\bwriteValueAsString\s*\(|\bwriteValueAsBytes\s*\(', re.I)),
    ('JSONObject.toString', re.compile(r'\b[A-Za-z_$][\w$]*\s*\.\s*toString\s*\(\s*\)')),
    ('protobuf.toByteArray', re.compile(r'\btoByteArray\s*\(\s*\)')),
    ('Base64', re.compile(r'\bBase64\s*\.\s*(?:encode|encodeToString)\s*\(', re.I)),
    ('hex', re.compile(r'\b(?:encodeHexStr|bytesToHex|toHex|Hex\.encode|Hex\.toHexString)\s*\(', re.I)),
    ('gzip', re.compile(r'\b(?:GZIPOutputStream|GZIPInputStream|gzip|ungzip)\b', re.I)),
    ('deflate', re.compile(r'\b(?:Deflater|Inflater|deflate|inflate)\b', re.I)),
    ('crypto', re.compile(r'\b(?:Cipher\s*\.\s*getInstance|\.doFinal\s*\(|AES|RSA|ChaCha|encrypt\s*\(|decrypt\s*\()\b', re.I)),
    ('getBytes', re.compile(r'\.getBytes\s*\(')),
    ('ByteBuffer', re.compile(r'\bByteBuffer\s*\.\s*(?:wrap|allocate)\s*\(', re.I)),
]

SOURCE_PATTERNS = [
    ('user_input', re.compile(r'\b(?:EditText|TextInputEditText)\b|\.getText\s*\(\s*\)|getEditableText\s*\(', re.I)),
    ('network_response', re.compile(r'\bResponse\b.*\.body\s*\(|\.body\s*\(\s*\)\s*\.\s*string\s*\(|new\s+JSONObject\s*\([^)]*(?:body|string|response)', re.I | re.S)),
    ('local_persisted', re.compile(r'\bSharedPreferences\b|getSharedPreferences\s*\(|getDefaultSharedPreferences\s*\(|PreferenceManager|RoomDatabase|SQLite|\bMMKV\b|\.decode(?:String|Int|Long|Bool|Float|Double|Bytes)\s*\(', re.I)),
    ('generated', re.compile(r'\bUUID\.randomUUID\s*\(|\bRandom\s*\(|SecureRandom|System\.currentTimeMillis\s*\(|nanoTime\s*\(', re.I)),
    ('system_or_device', re.compile(r'Settings\.Secure|getContentResolver\s*\(|ANDROID_ID|TelephonyManager|Build\.(?:MODEL|BRAND|DEVICE|SERIAL)|getDeviceId|getImei|getMeid', re.I)),
]

SEMANTIC_KEYWORDS = {
    'room': ('room', 'roomid', 'room_id', 'roomkey', 'roomnum'),
    'channel': ('channel', 'channelname', 'channel_id', 'topic'),
    'session': ('session', 'sessionid', 'session_id'),
    'token': ('token', 'authorization', 'auth', 'credential'),
    'device': ('device', 'deviceid', 'device_id', 'android_id', 'uuid', 'clientid', 'client_id'),
    'user': ('user', 'userid', 'user_id', 'uid', 'account', 'username', 'sender', 'peer'),
    'apdu': ('apdu', 'cardbytes', 'card_bytes', 'nfcdata', 'ndef'),
    'control': ('command', 'cmd', 'gesture', 'mouse', 'keyboard', 'input'),
    'media': ('screen', 'video', 'audio', 'track', 'frame', 'stream'),
}


@dataclass
class MethodBlock:
    path: Path
    rel: str
    class_name: str
    name: str
    params: List[str]
    start: int
    end: int
    text: str


@dataclass
class WrapperSummary:
    method_name: str
    class_name: str
    payload_param_index: int
    transport: str
    sink_name: str
    hops: int
    rel: str
    topic_param_index: int = -1
    topic_expression: str = ''


@dataclass
class RetrofitSpec:
    interface_name: str
    interface_fqcn: str
    method_name: str
    http_method: str
    path: str
    param_names: List[str]
    param_roles: List[str]
    arity: int
    rel: str


def _code_mask(text: str, literals: bool=True) -> str:
    chars=list(text)
    for a,b,kind in lexical_spans(text):
        if kind=='comment' or (literals and kind=='string'):
            for i in range(a,b):
                if chars[i] not in '\r\n':chars[i]=' '
    return ''.join(chars)


def _safe_text(p: Path, limit: int = 12_000_000) -> str:
    p=Path(p)
    try:
        if p.stat().st_size > limit:
            return ''
        return p.read_text(encoding='utf-8', errors='ignore')
    except OSError:
        return ''


def _split_args(raw: str) -> List[str]:
    out=[]; start=0; depth=0; quote=''; esc=False
    for i,ch in enumerate(raw):
        if quote:
            if esc: esc=False
            elif ch=='\\': esc=True
            elif ch==quote: quote=''
            continue
        if ch in {'\"', "'"}: quote=ch; continue
        if ch in '([{<': depth+=1
        elif ch in ')]}>': depth=max(0,depth-1)
        elif ch==',' and depth==0:
            out.append(raw[start:i].strip()); start=i+1
    out.append(raw[start:].strip())
    return [x for x in out if x!='']


def _call_content(text: str, open_paren: int, max_chars: int = 12000) -> Tuple[str,int]:
    depth=1; quote=''; esc=False; i=open_paren+1; end=min(len(text), open_paren+max_chars)
    while i<end:
        ch=text[i]
        if quote:
            if esc: esc=False
            elif ch=='\\': esc=True
            elif ch==quote: quote=''
        else:
            if ch in {'\"', "'"}: quote=ch
            elif ch=='(': depth+=1
            elif ch==')':
                depth-=1
                if depth==0:return text[open_paren+1:i],i+1
        i+=1
    return '',open_paren+1


def _line_of(text: str, pos: int) -> int:
    return text.count('\n',0,max(0,pos))+1


def _class_name(text: str) -> str:
    m=re.search(r'\b(?:class|interface|enum|object)\s+([A-Za-z_$][\w$]*)',text)
    return m.group(1) if m else ''


def _parse_params(raw: str) -> List[str]:
    out=[]
    for p in _split_args(raw):
        p=re.sub(r'@(?:[\w$.]+)(?:\([^)]*\))?\s*','',p)
        p=re.sub(r'\b(?:final|vararg|crossinline|noinline)\b\s*','',p).strip()
        ids=re.findall(r'[A-Za-z_$][\w$]*',p)
        if ids: out.append(ids[-1])
    return out


def _method_blocks(path: Path, root: Path) -> List[MethodBlock]:
    text=_safe_text(path)
    if not text:return []
    rel=str(path.relative_to(root)).replace('\\','/')
    cls=_class_name(_code_mask(text))
    # Signature matcher intentionally accepts JADX modifiers/comments and
    # obfuscated one-letter identifiers.  It excludes control constructs.
    sig=re.compile(
        r'(?m)^[ \t]*(?:(?:public|private|protected|static|final|synchronized|native|abstract|transient|volatile|strictfp|default|override|open|suspend|inline|operator|external)\s+|/\*[^\n]*\*/\s*)*'
        r'(?:[A-Za-z_$][\w$.,<>?\[\] ]*\s+)?'
        r'(?P<name>(?!(?:if|for|while|switch|catch|try|else|do|return|new)\b)[A-Za-z_$][\w$<>]*)\s*'
        r'\((?P<params>[^;{}\n]{0,3000})\)\s*(?:throws\s+[^\{\n]+)?\{'
    )
    out=[];code=_code_mask(text)
    for m in sig.finditer(code):
        start=m.start(); i=m.end(); depth=1; quote=''; esc=False
        while i<len(text):
            ch=code[i]
            if quote:
                if esc:esc=False
                elif ch=='\\':esc=True
                elif ch==quote:quote=''
            else:
                if ch in {'\"',"'"}:quote=ch
                elif ch=='{':depth+=1
                elif ch=='}':
                    depth-=1
                    if depth==0:
                        out.append(MethodBlock(path,rel,cls,m.group('name'),_parse_params(m.group('params')),start,i+1,text[start:i+1]));break
            i+=1
    if not out:
        # A malformed/decompiler-damaged file can still contain a concrete sink.
        # Treat the file as a recovery boundary, not as a method, so L1/L2 are
        # retained without fabricating interprocedural claims.
        out=[MethodBlock(path,rel,cls,'<file_scope>',[],0,len(text),text)]
    return out


def _obvious_third_party_source(rel: str) -> bool:
    low=('/'+str(rel).replace('\\','/').lower()).replace('//','/')
    prefixes=(
        '/sources/androidx/','/sources/android/support/','/sources/kotlin/','/sources/kotlinx/',
        '/sources/okhttp3/','/sources/okio/','/sources/com/google/','/sources/com/facebook/',
        '/sources/org/apache/','/sources/org/bouncycastle/','/sources/com/squareup/',
        '/sources/com/baidu/','/sources/com/mob/','/sources/cn/smssdk/'
    )
    return any(x in low for x in prefixes)


def _resolve_local(expr: str, prefix: str) -> Tuple[str,str,str]:
    """Resolve only unique, real local definitions of this actual value."""
    cur=(expr or '').strip();note='';seen=set()
    for _ in range(8):
        if not re.fullmatch(r'[A-Za-z_$][\w$]*',cur) or cur in seen:break
        seen.add(cur);rhs,amb=_last_local_assignment(cur,prefix)
        if not rhs or amb:break
        note='local_assignment:'+cur;cur=rhs
    return cur,_source_type(cur,prefix),note


def _last_local_assignment(var: str, prefix: str) -> Tuple[str,bool]:
    """Return the last lexical local assignment before a sink.

    Multiple assignments are reported as ambiguous so callers can retain the flow
    but avoid upgrading it to a complete chain solely from this local step.
    Field writes (``this.x =`` / ``obj.x =``) are excluded here.
    """
    if not re.fullmatch(r'[A-Za-z_$][\w$]*', var or ''):
        return '', False
    rx=re.compile(r'(?m)(?<![.\w$])(?:final\s+)?(?:[\w.$<>?\[\],]+\s+)?'+re.escape(var)+r'\s*=(?!=)\s*(?P<rhs>[^;]{1,12000});')
    ms=list(rx.finditer(_code_mask(prefix)))
    if not ms:return '',False
    chosen=ms[-1];rhs=prefix[chosen.start('rhs'):chosen.end('rhs')].strip()
    # Branch-dependent lexical assignments do not establish a reaching value.
    before=_code_mask(prefix[:chosen.start()])
    def stack_at(code):
        stack=[]
        for i,ch in enumerate(code):
            if ch=='{':stack.append(i)
            elif ch=='}' and stack:stack.pop()
        return stack
    definition_stack=stack_at(before);use_stack=stack_at(_code_mask(prefix))
    conditional=bool(re.search(r'\b(?:if|for|while|switch|catch)\s*\([^{};]*\)\s*$',before) or ('?' in _code_mask(rhs)) or use_stack[:len(definition_stack)]!=definition_stack)
    return rhs, len(ms)>1 or conditional


def _object_field_writes(var: str, prefix: str) -> List[Tuple[str,str]]:
    """Recover explicit ``obj.field = value`` bindings before a sink.

    The slice starts at the last construction/assignment of the object variable,
    preventing stale writes from an earlier object instance from being merged.
    """
    if not re.fullmatch(r'[A-Za-z_$][\w$]*', var or ''):return []
    start=0
    creates=list(re.finditer(r'(?m)(?<![.\w$])(?:[\w.$<>?\[\],]+\s+)?'+re.escape(var)+r'\s*=\s*new\s+[A-Za-z_$][\w.$<>?]*\s*\(',prefix))
    if creates:start=creates[-1].start()
    tail=prefix[start:]
    rx=re.compile(r'\b'+re.escape(var)+r'\s*\.\s*(?P<f>[A-Za-z_$][\w$]*)\s*=\s*(?P<v>[^;\n]{1,2200});')
    ded={}
    for m in rx.finditer(tail):ded[m.group('f')]=m.group('v').strip()[:800]
    return list(ded.items())


@lru_cache(maxsize=4096)
def _class_source(root_s: str, class_name: str) -> str:
    root=Path(root_s);src=root/'sources'
    if not src.is_dir() or not re.fullmatch(r'[A-Za-z_$][\w$]*',class_name or ''):return ''
    hits=list(src.rglob(class_name+'.java'))+list(src.rglob(class_name+'.kt'))
    return str(hits[0]) if len(hits)==1 else ''


@lru_cache(maxsize=64)
def _string_constants(root_s: str) -> Dict[str,str]:
    """Unique string constants used to resolve serializer field keys."""
    root=Path(root_s); vals={} ; amb=set()
    for f in _files(root):
        text=_safe_text(f,2_000_000)
        if not text:continue
        for m in re.finditer(r'\b(?:static\s+)?(?:final\s+)?String\s+([A-Za-z_$][\w$]*)\s*=\s*["\']([^"\']{1,160})["\']\s*;',text):
            k,v=m.group(1),m.group(2)
            if k in vals and vals[k]!=v:amb.add(k)
            else:vals[k]=v
    for k in amb:vals.pop(k,None)
    return vals


def _resolve_field_key(root: Path, raw: str) -> str:
    raw=(raw or '').strip()
    m=re.fullmatch(r'["\']([^"\']{1,160})["\']',raw)
    if m:return m.group(1)
    name=raw.rsplit('.',1)[-1]
    return _string_constants(str(root)).get(name,'')


@lru_cache(maxsize=4096)
def _serializer_method_summary(root_s: str, class_name: str, method_name: str):
    """Summarize a small application serializer method.

    Only methods that explicitly build a JSONObject and return that object's
    ``toString()`` are accepted.  Returned tuples are ``(wire_key, member)``.
    This deliberately does not treat an arbitrary ``toString`` method as a
    serializer.
    """
    src=_class_source(root_s,class_name)
    if not src:return ()
    path=Path(src);root=Path(root_s)
    for b in _method_blocks(path,root):
        if b.name!=method_name:continue
        t=b.text
        jm=re.search(r'\bJSONObject\s+([A-Za-z_$][\w$]*)\s*=\s*new\s+JSONObject\s*\(',t)
        if not jm:continue
        if not _canonical_type_in_block(b,'JSONObject','JSONObject'):continue
        jv=jm.group(1)
        # Require the same object to be returned as serialized JSON, directly or
        # through one local alias.
        if not (re.search(r'\breturn\s+'+re.escape(jv)+r'\s*\.\s*toString\s*\(\s*\)',t) or
                any(re.search(r'\breturn\s+'+re.escape(am.group(1))+r'\s*;',t[am.end():]) for am in re.finditer(r'\b([A-Za-z_$][\w$]*)\s*=\s*'+re.escape(jv)+r'\s*\.\s*toString\s*\(\s*\)\s*;',t))):
            continue
        out=[]
        for pm in re.finditer(r'\b'+re.escape(jv)+r'\s*\.\s*put\s*\(',t):
            op=t.find('(',pm.start());raw,_=_call_content(t,op,3200);aa=_split_args(raw)
            if len(aa)<2:continue
            key=_resolve_field_key(root,aa[0])
            if not key:continue
            vm=re.search(r'\bthis\.([A-Za-z_$][\w$]*)\b',aa[1])
            member=vm.group(1) if vm else aa[1].strip()[:500]
            out.append((key,member))
        if out:return tuple(out)
    return ()


def _local_declared_type(var: str, prefix: str) -> str:
    if not re.fullmatch(r'[A-Za-z_$][\w$]*',var or ''):return ''
    # Local/field declarations.
    ms=list(re.finditer(r'\b([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s+'+re.escape(var)+r'\s*(?:=|;)',prefix))
    if ms:return ms[-1].group(1).rsplit('.',1)[-1]
    # Method/constructor parameters are also stable type evidence and are often
    # the only way to distinguish overloaded RTC APIs after obfuscation/JADX.
    ps=list(re.finditer(r'(?:^|[(,])\s*(?:final\s+)?([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s+'+re.escape(var)+r'\s*(?=,|\))',prefix,re.M))
    return ps[-1].group(1).rsplit('.',1)[-1] if ps else ''


def _protobuf_builder_type(expr: str, root: Path) -> bool:
    m=re.search(r'\b([A-Za-z_$][\w$.]*)\s*\.\s*(?:newBuilder|builder)\s*\(',_code_mask(expr))
    if not m:return False
    parts=m.group(1).split('.')
    for outer in parts:
        src=_class_source(str(root),outer)
        if not src:continue
        text=_code_mask(_safe_text(Path(src)))
        if re.search(r'\bclass\s+'+re.escape(parts[-1])+r'\s+extends\s+(?:[\w.]+\.)?GeneratedMessage(?:Lite|V3)?\b',text):return True
    return False


def _outer_transform(expr: str, prefix: str, root: Path, source_path=None):
    """Return one outer operation and its actual input (backward order)."""
    def canonical(name, raw=''):
        if not source_path:return False
        from .ch5_types import canonical_type
        return canonical_type(root,source_path,name,raw,_NETWORK_TYPES.get(name,()))
    def receiver_canonical(name, recv):
        dm=re.search(r'\b([\w.$]+)\s+'+re.escape(recv)+r'\b',prefix)
        return canonical(name,dm.group(1) if dm else '')
    for m in re.finditer(r'(?:\.|\b)(toString|getBytes|toByteArray|encode|encodeToString|doFinal|toJson|writeValueAsString|writeValueAsBytes|wrap)\s*\(',_code_mask(expr)):
        op=expr.find('(',m.start());raw,end=_call_content(expr,op)
        if end!=len(expr.rstrip()):continue
        name=m.group(1);recv=expr[:m.start()].strip();args=_split_args(raw)
        if name=='toString' and not args:
            typ=_local_declared_type(recv,prefix)
            return ('JSONObject.toString','serializer',recv) if typ=='JSONObject' and receiver_canonical('JSONObject',recv) else (('', '',recv) if typ=='String' else ('','',''))
        if name=='getBytes':
            inner_label,inner_kind,_inner=_outer_transform(recv,prefix,root,source_path)
            if _local_declared_type(recv,prefix)=='String' or re.match(r'^"',recv) or (inner_kind=='serializer' and inner_label in {'JSONObject.toString','Gson','Jackson'}):return 'getBytes','encoding',recv
            return '','',''
        if name=='toByteArray' and not args:
            typ=_local_declared_type(recv,prefix);src=_class_source(str(root),typ) if typ else ''
            protobuf=(_protobuf_builder_type(recv,root) or typ=='ByteString' or bool(src and re.search(r'extends\s+(?:[\w.]+\.)?GeneratedMessage(?:Lite|V3)?\b',_safe_text(Path(src)))))
            return ('protobuf.toByteArray','serializer',recv) if protobuf else ('toByteArray','encoding',recv)
        if name in {'encode','encodeToString'} and recv.rsplit('.',1)[-1]=='Base64' and canonical('Base64',recv if '.' in recv else '') and args:return 'Base64','encoding',args[0]
        if name=='doFinal' and _local_declared_type(recv,prefix)=='Cipher' and receiver_canonical('Cipher',recv) and args:return 'Cipher.doFinal','crypto',args[0]
        if name=='toJson' and args and ((re.fullmatch(r'new\s+(?:com\.google\.gson\.)?Gson\s*\(\s*\)',recv) and canonical('Gson','com.google.gson.Gson' if 'com.google.gson.' in recv else '')) or (_local_declared_type(recv,prefix)=='Gson' and receiver_canonical('Gson',recv))):return 'Gson','serializer',args[0]
        if name in {'writeValueAsString','writeValueAsBytes'} and args and _local_declared_type(recv,prefix)=='ObjectMapper':return 'Jackson','serializer',args[0]
        if name=='wrap' and recv.rsplit('.',1)[-1]=='ByteBuffer' and canonical('ByteBuffer',recv if '.' in recv else '') and args:return 'ByteBuffer','encoding',args[0]
    dm=re.fullmatch(r'new\s+(?:org\.webrtc\.)?DataChannel\.Buffer\s*\((.*)\)',expr,re.S)
    if dm:
        args=_split_args(dm.group(1))
        if args:return 'DataChannel.Buffer','encoding',args[0]
    return '','',''


def _dto_member_value(receiver: str, member: str, initial: str, prefix: str, ignored_method: str = ''):
    """Preserve explicit field updates; unresolved mutation stops at the member."""
    code=_code_mask(prefix)
    field_rx=r'(?<![\w$.])'+re.escape(receiver)+r'\s*\.\s*'+re.escape(member)+r'\s*(?==(?!=))'
    if re.search(field_rx,code):
        # Reuse assignment dominance checks, without mistaking other receivers
        # or other members for writes to this value.
        # Equal-length substitution keeps lexical branch offsets valid.
        lhs=re.compile(field_rx)
        rewritten=lhs.sub('trace',prefix)
        rewritten_code=_code_mask(rewritten)
        matches=list(re.finditer(r'(?m)(?<![.\w$])(?:[\w.$<>?\[\],]+\s+)?trace\s*=(?!=)(?P<rhs>[^;]{1,12000});',rewritten_code))
        value='';amb=len(matches)>1
        if len(matches)==1:
            hit=matches[0];value=rewritten[hit.start('rhs'):hit.end('rhs')].strip()
            def braces(pos):
                stack=[]
                for index,char in enumerate(rewritten_code[:pos]):
                    if char=='{':stack.append(index)
                    elif char=='}' and stack:stack.pop()
                return stack
            before=rewritten_code[:hit.start()]
            if braces(hit.start())[:len(braces(len(rewritten_code)))]!=braces(len(rewritten_code)):
                amb=True
            if re.search(r'\b(?:if|for|while|switch|catch)\s*\([^{};]*\)\s*$',before):
                amb=True
        return (receiver+'.'+member,True) if amb or not value else (value,False)
    calls=[m.group(1) for m in re.finditer(r'\b'+re.escape(receiver)+r'\s*\.\s*([A-Za-z_$][\w$]*)\s*\(',code)]
    if any(name!=ignored_method for name in calls):
        return receiver+'.'+member,True
    return initial,False


def _payload_trace(root: Path, expr: str, prefix: str, source_path=None):
    """Backward-trace one sink payload through local aliases/transforms.

    Returns fields plus transform columns.  The traversal is intentionally local
    and lexical; if multiple assignments exist it marks an ambiguity boundary
    instead of silently claiming a unique reaching definition.
    """
    current=(expr or '').strip(); seen=set(); fields=[]; serializer=[];encoding=[];compression=[];crypto=[];chain=[];amb=False
    source_type='unknown'; provenance=[];dto_receiver=''
    for _ in range(10):
        if not current or current in seen:break
        seen.add(current);provenance.append(current[:500])
        if LITERAL_RE.fullmatch(current):
            source_type='static_or_config';break
        st=_source_type(current,prefix)
        if st=='unknown':st=_getter_source_type(root,current)
        if source_type=='unknown' and st!='unknown':source_type=st
        # Direct schema-bearing forms.
        var=_payload_var(current)
        if var:
            jf=_json_fields(var,prefix,root=root,source_path=source_path)
            if jf:
                fields.extend(x for x in jf if x not in fields)
        nf=_new_object_fields(root,current)
        if nf:
            for member,value in nf:
                if dto_receiver:
                    value,mutation=_dto_member_value(dto_receiver,member,value,prefix);amb=amb or mutation
                if (member,value) not in fields:fields.append((member,value))
                # A wire DTO may contain another serialized DTO as a string
                # field (common in NFC command envelopes). Preserve that nested
                # schema when each constructor/serializer edge is explicit.
                for child,child_value in _nested_object_fields(root,value,prefix,source_path):
                    nested=(member+'.'+child,child_value)
                    if nested not in fields:fields.append(nested)
        bf=_builder_fields(current,root)
        if bf:fields.extend(x for x in bf if x not in fields)
        # Walk the actual outer transform's input. Nested operations are
        # visited one at a time, so the final forward pipeline preserves order.
        transform,kind,transform_input=_outer_transform(current,prefix,root,source_path)
        if transform:
            column={'serializer':serializer,'encoding':encoding,'compression':compression,'crypto':crypto}[kind]
            if transform not in column:column.append(transform)
            chain.append(transform)
        # Application serializer method, e.g. obj.toRtsJson().
        mm=re.fullmatch(r'(?P<recv>[A-Za-z_$][\w$]*)\.(?P<m>[A-Za-z_$][\w$]*)\s*\(\s*\)',current)
        if mm:
            recv,meth=mm.group('recv'),mm.group('m'); typ=_local_declared_type(recv,prefix)
            summ=_serializer_method_summary(str(root),typ,meth) if typ else ()
            if summ:
                # Map serializer members back to a proven constructor of the receiver when possible.
                rhs,_a=_last_local_assignment(recv,prefix)
                ctor=dict(_new_object_fields(root,rhs)) if rhs else {}
                for wire,member in summ:
                    val,mutation=_dto_member_value(recv,member,ctor.get(member,recv+'.'+member),prefix,meth)
                    amb=amb or mutation or _a
                    if (wire,val) not in fields:fields.append((wire,val))
                if 'JSONObject.toString' not in serializer:serializer.append('JSONObject.toString')
                chain.append('JSONObject.toString')
                if meth not in chain:chain.append(meth)
                break
        # Follow a simple local assignment.
        if re.fullmatch(r'[A-Za-z_$][\w$]*',current):
            rhs,a=_last_local_assignment(current,prefix); amb=amb or a
            if rhs and rhs!=current:
                if re.match(r'new\s+[\w.$]+\s*\(',rhs):dto_receiver=current
                current=rhs;continue
        if transform_input and transform_input not in seen:
            current=transform_input;continue
        break
    # Last-write wins for field names.
    ded={}
    for k,v in fields:ded[k]=v
    return list(ded.items()),';'.join(serializer),';'.join(encoding),';'.join(compression),';'.join(crypto),list(reversed(list(dict.fromkeys(chain)))),source_type,amb,' -> '.join(provenance)

def _intent_extra_key(expr: str) -> str:
    m=re.search(r'get(?:String|Int|Long|Boolean)Extra\s*\(\s*[\"\']([^\"\']+)[\"\']',expr or '',re.I)
    return m.group(1) if m else ''


@lru_cache(maxsize=32)
def _files(root: Path) -> List[Path]:
    """Index immutable decompiled source trees once per sample process."""
    src=root/'sources'
    if not src.is_dir():return []
    out=[]
    for ext in ('*.java','*.kt'):
        out.extend(src.rglob(ext))
    return out


def _route_autodetect(root: Path, category: str, supplied: str='') -> str:
    if supplied:return supplied
    paths='\n'.join(str(p).lower() for p in _files(root)[:12000])
    if 'nfc/share/nfcshare' in paths:return 'NFU/NfcShare core'
    if 'de/tu_darmstadt/seemoo/nfcgate' in paths:return 'NFCGate core'
    if 'com/ss/bytertc' in paths:return 'ByteRTC/Volcengine RTC'
    if 'com/tencent/trtc' in paths or 'txliteav' in paths:return 'TRTC/TXLiteAV'
    if 'io/agora' in paths:return 'Agora'
    if 'io/livekit' in paths:return 'LiveKit'
    if 'im/zego' in paths or 'com/zego' in paths:return 'Zego RTC'
    if 'nertc' in paths:return 'NetEase NERtc'
    if 'jitsi' in paths:return 'Jitsi'
    # Native/Flutter fallback.
    for p in (root/'resources').rglob('*.so') if (root/'resources').is_dir() else []:
        if 'rustdesk' in p.name.lower():return 'RustDesk-derived remote-control'
    return 'NFC unresolved/low-signal' if category=='nfc' else 'unresolved'


def _endpoint_from_context(ctx: str) -> str:
    vals=[]
    for m in URL_RE.finditer(ctx):
        u=m.group('u').rstrip('.,;)]}')
        # Avoid docs/schema namespace URLs when a concrete app URL also exists.
        if any(x in u.lower() for x in ('w3.org/','schemas.android.com/','schemas.microsoft.com/')):continue
        vals.append(u)
    return vals[-1] if vals else ''


def _path_from_endpoint(url: str) -> str:
    if not url:return ''
    try:
        u=urlsplit(url); return (u.path or '') + (('?' + u.query) if u.query else '')
    except Exception:return ''


def _field_semantics(names: Sequence[str], context: str='') -> List[str]:
    hay=' '.join(names)+' '+context
    low=hay.lower();out=[]
    for sem,ks in SEMANTIC_KEYWORDS.items():
        if any(k in low for k in ks):out.append(sem)
    return out


def _source_type(expr: str, prefix: str='') -> str:
    # Context is used only to resolve the value's definitions/types. Nearby
    # source primitives must never label an unrelated value.
    probe=(expr or '').strip()
    seen=set()
    while re.fullmatch(r'[A-Za-z_$][\w$]*',probe) and probe not in seen:
        seen.add(probe)
        rhs,amb=_last_local_assignment(probe,prefix)
        if not rhs or amb:break
        probe=rhs
    if LITERAL_RE.fullmatch(probe):return 'static_or_config'
    for typ,rx in SOURCE_PATTERNS:
        if not rx.search(probe):continue
        if typ=='user_input':
            m=re.search(r'\b([A-Za-z_$][\w$]*)\s*\.\s*(?:getText|getEditableText)\s*\(',probe)
            if not m or _local_declared_type(m.group(1),prefix) not in {'EditText','TextInputEditText'}:continue
        if typ=='local_persisted' and '.decode' in probe and 'MMKV' not in probe:
            m=re.search(r'\b([A-Za-z_$][\w$]*)\s*\.\s*decode\w+\s*\(',probe)
            if not m or _local_declared_type(m.group(1),prefix)!='MMKV':continue
        return typ
    return 'unknown'


def _getter_source_type(root: Path, expr: str) -> str:
    """Classify a zero-arg application getter only from its unique body.

    This is intentionally narrow: a call such as UserShareConfig.INSTANCE.getUid()
    is not labeled persisted merely because of its name.  The unique class source
    must contain that getter and the getter body must itself contain an allowed
    source primitive (MMKV/SharedPreferences/system API/literal config/etc.).
    """
    e=(expr or '').strip()
    m=re.search(r'\b(?P<c>[A-Za-z_$][\w$]*)\s*(?:\.INSTANCE)?\s*\.\s*(?P<m>[A-Za-z_$][\w$]*)\s*\(\s*\)',e)
    if not m:return 'unknown'
    src=_class_source(str(root),m.group('c'))
    if not src:return 'unknown'
    bodies=[]
    for b in _method_blocks(Path(src),root):
        if b.name==m.group('m') and not b.params:bodies.append(b.text)
    # Some JADX one-line methods are represented by the file-scope fallback.  A
    # zero-argument method with a flat body is still safe to summarize if unique.
    if not bodies:
        text=_safe_text(Path(src),2_000_000)
        rxm=re.compile(r'\b'+re.escape(m.group('m'))+r'\s*\(\s*\)\s*(?:throws\s+[^\{]+)?\{(?P<body>[^{}]{0,5000})\}')
        ms=list(rxm.finditer(text))
        if len(ms)==1:bodies=[ms[0].group('body')]
    if len(bodies)!=1:return 'unknown'
    body=bodies[0]
    # A getter whose returned value is an explicit literal/config constant can
    # be called static/config, but arbitrary field returns stay unknown.
    returns=list(re.finditer(r'\breturn\s+([^;\n]{1,1500})\s*;',body))
    if len(returns)==1:
        rm=returns[0]
        rv=rm.group(1).strip()
        # Field declarations provide primitive receiver types, never source
        # labels by their mere presence.
        return _source_type(rv,_safe_text(Path(src))[:_safe_text(Path(src)).find(body)]+body[:rm.start()])
    return 'unknown'


def _transforms(expr: str, prefix: str='') -> Tuple[str,str,str,str,List[str]]:
    probe=(prefix[-3500:]+'\n'+expr)
    serializer=[];encoding=[];compression=[];crypto=[];chain=[]
    for name,rx in TRANSFORM_HINTS:
        if not rx.search(probe):continue
        if name in {'Gson','Jackson','JSONObject.toString','protobuf.toByteArray'}:
            if name not in serializer:serializer.append(name)
        elif name in {'Base64','hex','getBytes','ByteBuffer'}:
            if name not in encoding:encoding.append(name)
        elif name in {'gzip','deflate'}:
            if name not in compression:compression.append(name)
        elif name=='crypto':
            if name not in crypto:crypto.append(name)
    chain=serializer+encoding+compression+crypto
    return ';'.join(serializer),';'.join(encoding),';'.join(compression),';'.join(crypto),chain


def _json_fields(var: str, prefix: str, _seen=frozenset(), root=None, source_path=None) -> List[Tuple[str,str]]:
    if not var:return []
    if var in _seen:return []
    if _local_declared_type(var,prefix)!='JSONObject':return []
    if source_path:
        from .ch5_types import canonical_type
        dm=re.search(r'\b([\w.$]+)\s+'+re.escape(var)+r'\b',prefix)
        if not canonical_type(root,source_path,'JSONObject',dm.group(1) if dm else '',_NETWORK_TYPES['JSONObject']):return []
    full_prefix=prefix;offset=0
    assignments=list(re.finditer(r'(?<![.\w$])'+re.escape(var)+r'\s*=\s*([^;]+);',_code_mask(prefix)))
    if assignments:
        # Follow the current instance only. Alias/mutation through another
        # object is an unresolved boundary, not an old object's schema.
        last=assignments[-1]
        if not re.match(r'new\s+(?:org\.json\.)?JSONObject\s*\(',prefix[last.start(1):last.end(1)].strip()):return []
        offset=last.start();prefix=prefix[offset:]
    rx=re.compile(r'\b'+re.escape(var)+r'\s*\.\s*put\s*\(\s*[\"\'](?P<k>[^\"\']{1,160})[\"\']\s*,',re.I)
    out=[];code=_code_mask(prefix)
    for m in rx.finditer(_code_mask(prefix,False)):
        if not code[m.start():m.start()+len(var)].strip():continue
        # parse second argument from the call for provenance
        op=prefix.find('(',m.start())
        args,end=_call_content(prefix,op,3500)
        aa=_split_args(args)
        val=aa[1] if len(aa)>=2 else ''
        child=val.strip()
        nested=_json_fields(child,full_prefix[:offset+m.start()],_seen|{var},root,source_path) if re.fullmatch(r'[A-Za-z_$][\w$]*',child) else []
        if nested:
            out.extend((m.group('k')+'.'+key,value) for key,value in nested)
        else:out.append((m.group('k'),val[:500]))
    # preserve last write per key
    ded={}
    for k,v in out:ded[k]=v
    return list(ded.items())


def _constructor_field_map(root: Path, class_name: str) -> List[str]:
    if not class_name:return []
    hits=list((root/'sources').rglob(class_name+'.java')) if (root/'sources').is_dir() else []
    if len(hits)!=1:return []
    text=_safe_text(hits[0]);
    if not text:return []
    # constructor params -> this.field = param; in declaration order
    m=re.search(r'\b'+re.escape(class_name)+r'\s*\((?P<p>[^)]{0,1500})\)\s*\{(?P<body>[^{}]{0,8000})\}',text,re.S)
    if not m:return []
    params=_parse_params(m.group('p')); fields=[]
    for p in params:
        fm=re.search(r'this\.([A-Za-z_$][\w$]*)\s*=\s*'+re.escape(p)+r'\s*;',m.group('body'))
        fields.append(fm.group(1) if fm else '')
    return fields if any(fields) else []


def _builder_fields(expr: str, root: Optional[Path]=None) -> List[Tuple[str,str]]:
    # Only interpret fluent methods as schema fields when a concrete builder
    # construction is present.  Arbitrary chains such as str.trim().replace()
    # are transforms, not message fields.
    if not re.match(r'^[A-Za-z_$][\w$.]*\.(?:newBuilder|builder)\s*\(',expr.strip()):return []
    if root is not None and not _protobuf_builder_type(expr,root):return []
    if not re.search(r'\.(?:builder|newBuilder)\s*\(',expr):
        return []
    out=[]
    for m in re.finditer(r'\.([A-Za-z_$][\w$]*)\s*\(',expr):
        name=m.group(1)
        if name in {'builder','newBuilder','build','toByteArray','copyFrom','toString','toJson','writeValueAsString','encodeToString','getBytes'}:continue
        args,end=_call_content(expr,expr.find('(',m.start()),1800)
        aa=_split_args(args)
        if aa:
            field=name
            sm=re.fullmatch(r'set([A-Z].*)',name)
            if sm:
                tail=sm.group(1); field=tail[:1].lower()+tail[1:]
            out.append((field,aa[0][:500]))
    return out


def _new_object_fields(root: Path, expr: str) -> List[Tuple[str,str]]:
    # The DTO constructor is often nested inside a serializer call, e.g.
    # new Gson().toJson(new Msg(room, text)).  Do not stop at the serializer
    # object's constructor; inspect each concrete `new X(...)` and accept only
    # a class whose unique source definition proves constructor-param -> field
    # assignments.
    m=re.match(r'new\s+([A-Za-z_$][\w$]*)\s*\(',expr.strip())
    if not m:return []
    expr=expr.strip();cls=m.group(1);op=expr.find('(',m.end()-1)
    raw,end=_call_content(expr,op,12000)
    if end!=len(expr):return []
    args=_split_args(raw);fields=_constructor_field_map(root,cls)
    if not fields or len(fields)!=len(args):return []
    return [(f,a[:500]) for f,a in zip(fields,args) if f]


def _nested_object_fields(root: Path, expr: str, prefix: str, source_path=None,
                          seen=frozenset(), depth: int = 0) -> List[Tuple[str,str]]:
    """Recover nested DTO/JSON members only through explicit local values."""
    current=(expr or '').strip()
    if not current or current in seen or depth>=5:return []
    seen=seen|{current}
    label,kind,inner=_outer_transform(current,prefix,root,source_path)
    if label and kind=='serializer' and inner and inner!=current:
        return _nested_object_fields(root,inner,prefix,source_path,seen,depth+1)
    if re.fullmatch(r'[A-Za-z_$][\w$]*',current):
        json_fields=_json_fields(current,prefix,root=root,source_path=source_path)
        if json_fields:return json_fields
        rhs,amb=_last_local_assignment(current,prefix)
        if rhs and not amb and rhs.strip()!=current:
            return _nested_object_fields(root,rhs,prefix,source_path,seen,depth+1)
        return []
    members=_new_object_fields(root,current) or _builder_fields(current,root)
    if not members:return []
    out=[]
    for name,value in members:
        nested=_nested_object_fields(root,value,prefix,source_path,seen,depth+1)
        if nested:
            out.extend((name+'.'+child,child_value) for child,child_value in nested)
        else:
            out.append((name,value))
    return out


def _payload_var(expr: str) -> str:
    # JSONObject variable serialized directly.
    m=re.fullmatch(r'([A-Za-z_$][\w$]*)\s*\.\s*toString\s*\(\s*\)',expr.strip())
    if m:return m.group(1)
    if IDENT_RE.match(expr.strip()):return expr.strip().split('.')[-1]
    return ''


def _payload_arg_from_requestbody(raw: str) -> str:
    args=_split_args(raw)
    if not args:return ''
    # Choose the argument that looks like payload rather than MediaType.
    scored=[]
    for i,a in enumerate(args):
        s=0;low=a.lower()
        if any(x in low for x in ('tostring(', 'tojson(', 'tobytearray(', 'getbytes(', 'base64', 'byte[]', 'jsonobject')):s+=5
        if re.search(r'\b(?:JSON|MEDIA_TYPE|MediaType|contentType)\b',a):s-=3
        if LITERAL_RE.match(a):s+=1
        scored.append((s,i,a))
    scored.sort(reverse=True)
    return scored[0][2]


def _headers_from_context(ctx: str) -> List[Tuple[str,str]]:
    out=[]
    for m in re.finditer(r'\.(?:addHeader|header)\s*\(\s*[\"\'](?P<k>[^\"\']{1,120})[\"\']\s*,',ctx,re.I):
        op=ctx.find('(',m.start());raw,end=_call_content(ctx,op,2200);aa=_split_args(raw)
        if len(aa)>=2:out.append((m.group('k'),aa[1][:500]))
    return out


def _query_fields(endpoint_ctx: str) -> List[str]:
    u=_endpoint_from_context(endpoint_ctx)
    if not u or '?' not in u:return []
    q=u.split('?',1)[1]
    return [x.split('=',1)[0] for x in q.split('&') if '=' in x and re.fullmatch(r'[A-Za-z0-9_.-]{1,120}',x.split('=',1)[0])]


def _row_base(sample_id,set_name,category,route,rel,line):
    return {
        'sample_id':sample_id,'set_name':set_name,'category':category,
        'technical_route':route,'transport':'','session_semantics':'','payload_semantics':'',
        'payload_source':'','source_type':'unknown','schema_fields':'','serializer':'','encoding':'',
        'compression':'','crypto':'','transform_chain':'','network_sink':'','endpoint_if_available':'',
        'evidence_level':'presence','interprocedural_hops':0,'stop_boundary':'','artifact_provenance':'decompiled_source',
        'relative_path':rel,'line':line,'recovery_depth':'L0','evidence':'','field_bindings_json':'[]',
        'sink_relative_path':'','sink_line':'','sink_location_status':'',
        'payload_use_relative_path':'','payload_use_line':'',
        'topic_expression':'','topic_argument_index':'',
        'connection_instance_expression':'','connection_instance_owner':'',
        'connection_instance_scope':'','connection_instance_method':'',
    }


def _interproc_sink_location(index, path):
    """Return an exact source location for a transitive path's terminal sink.

    Interprocedural message rows keep their primary location at the caller-side
    payload argument. The terminal API location is reported separately and only
    when the sink line identifies one unique source line in the callee.
    """
    method=index.methods.get(path.get('sink_mid',''))
    sink=str(path.get('sink','')).strip()
    if not method or not sink:
        return '', '', 'unresolved'
    matches=[]
    offset=0
    for line in method.text.splitlines(keepends=True):
        if line.strip()==sink:
            matches.append(offset)
        offset+=len(line)
    if len(matches)!=1:
        return method.rel, '', 'ambiguous' if matches else 'unresolved'
    source=_safe_text(Path(method.path))
    return method.rel, _line_of(source,method.start+matches[0]), 'unique_source_line'


def _mqtt_instance_metadata(block: MethodBlock, receiver: str) -> dict:
    """Describe the typed Paho receiver at this call without claiming runtime identity."""
    expression=(receiver or '').strip()
    variable=expression.removeprefix('this.')
    local_type=_local_declared_type(variable,block.text) if re.fullmatch(IDENT_RE,variable) else ''
    return {
        'connection_instance_expression':expression,
        'connection_instance_owner':block.class_name,
        'connection_instance_scope':'method_local' if local_type else 'field_candidate',
        'connection_instance_method':block.name,
    }


def _value_expression(expr: str, prefix: str, max_hops: int=8) -> Tuple[str,bool]:
    """Resolve only an actual argument's unique local definitions."""
    cur=(expr or '').strip();seen=set();amb=False
    for _ in range(max_hops):
        if cur in seen:break
        seen.add(cur)
        # Casts around a value do not change its request identity.
        cur=re.sub(r'^\([\w.$<>?\[\]]+\)\s*','',cur).strip()
        if not re.fullmatch(r'(?:this\.)?[A-Za-z_$][\w$]*',cur):break
        var=cur.rsplit('.',1)[-1]
        rhs,a=_last_local_assignment(var,prefix)
        if not rhs and cur.startswith('this.'):
            ms=list(re.finditer(r'\bthis\.'+re.escape(var)+r'\s*=(?!=)\s*([^;]{1,12000});',prefix))
            if ms:rhs=ms[-1].group(1).strip();a=len(ms)>1
        if not rhs:break
        amb=amb or a
        if a:break
        cur=rhs
    return cur,amb


def _request_binding(expr: str, prefix: str) -> dict:
    """Bind url/body/headers to the Request actually passed to the sink.

    Supports direct builder chains, unique Request aliases and local builder
    mutations. Unsupported identity/control flow stops without borrowing from
    another request or nearby URL.
    """
    resolved,amb=_value_expression(expr,prefix)
    builder=resolved
    bm=re.fullmatch(r'([A-Za-z_$][\w$]*)\s*\.\s*build\s*\(\s*\)',resolved)
    if bm:
        var=bm.group(1);rhs,a=_last_local_assignment(var,prefix);amb=amb or a
        if rhs and not a and re.search(r'new\s+(?:okhttp3\.)?Request\.Builder\s*\(',rhs):
            # Include only mutations of this builder instance.
            creates=list(re.finditer(r'(?<![.\w$])'+re.escape(var)+r'\s*=(?!=)',prefix))
            tail=prefix[creates[-1].start():] if creates else ''
            mutations=[]
            for m in re.finditer(r'\b'+re.escape(var)+r'\s*\.\s*(?:url|post|put|patch|delete|get|head|method|header|addHeader)\s*\(',tail):
                op=tail.find('(',m.start());raw,end=_call_content(tail,op)
                mutations.append(tail[m.start()+len(var):end])
            builder=rhs+''.join(mutations)
    if amb or not re.search(r'new\s+(?:okhttp3\.)?Request\.Builder\s*\(',builder):return {}
    # Only top-level calls on this builder count. JSONObject.put nested inside a
    # RequestBody argument is never an HTTP verb.
    calls=[];depth=0;quote='';esc=False;i=0
    while i<len(builder):
        ch=builder[i]
        if quote:
            if esc:esc=False
            elif ch=='\\':esc=True
            elif ch==quote:quote=''
            i+=1;continue
        if ch in {'"',"'"}:quote=ch;i+=1;continue
        if ch=='.' and depth==0:
            m=re.match(r'\.\s*([A-Za-z_$][\w$]*)\s*\(',builder[i:])
            if m:
                op=i+m.end()-1;raw,end=_call_content(builder,op)
                calls.append((m.group(1),_split_args(raw)));i=end;continue
        if ch=='(':depth+=1
        elif ch==')':depth=max(0,depth-1)
        i+=1
    result={'endpoint':'','url_expression':'','method':'GET','body':'','headers':[],'builder':builder}
    for name,args in calls:
        if name=='url' and args:
            url,a=_value_expression(args[0],prefix)
            result['url_expression']=url
            if not a and re.fullmatch(r'"(?:\\.|[^"\\])*"',url) and URL_RE.fullmatch(url[1:-1]):result['endpoint']=url[1:-1]
        elif name in {'post','put','patch','delete','get','head'}:
            result['method']=name.upper();result['body']=args[0] if args else ''
        elif name=='method' and args:
            if LITERAL_RE.fullmatch(args[0]):result['method']=args[0].strip('"').upper()
            result['body']=args[1] if len(args)>1 and args[1]!='null' else ''
        elif name in {'header','addHeader'} and len(args)>1 and re.fullmatch(r'"[^"\n]+"',args[0]):
            result['headers'].append((args[0][1:-1],args[1]))
    return result


def _http_rows(block: MethodBlock, root: Path, sample_id,set_name,category,route) -> List[dict]:
    t=block.text;out=[]
    for m in _receiver_call_matches(t,{'newCall'}):
        op=m.end()-1;raw,end=_call_content(t,op,18000);args=_split_args(raw)
        if len(args)!=1:continue
        # Framework ownership is required; newCall on arbitrary app objects is
        # not an OkHttp sink merely because its name matches.
        if not _receiver_typed(block,m.group('recv'),'OkHttpClient',at=m.call.start):continue
        prefix=t[:m.start()]
        request=_request_binding(args[0],prefix)
        if not request:
            row=_row_base(sample_id,set_name,category,route,block.rel,_line_of(_safe_text(block.path),block.start+m.start()))
            row.update(transport='HTTP',session_semantics='request_boundary',payload_source='request='+args[0],
                       network_sink='OkHttpClient.newCall',evidence_level='reachable_use',recovery_depth='L2',
                       stop_boundary='request_builder_or_payload_not_recovered',evidence=t[m.start():end][:1500])
            out.append(row);continue
        body=request['body'];headers=request['headers'];fields=[]
        serializer=encoding=compression=crypto=trace_stype='';chain=[];ambiguous=False
        payload=''
        if body:
            body_expr,ambiguous=_value_expression(body,prefix)
            bm=HTTP_BODY_RE.search(body_expr)
            if bm:
                br,_=_call_content(body_expr,body_expr.find('(',bm.start()),16000)
                payload=_payload_arg_from_requestbody(br)
            else:
                tm=TO_REQUEST_BODY_RE.search(body_expr)
                if tm:payload=tm.group('expr')
            if payload:
                fields,serializer,encoding,compression,crypto,chain,trace_stype,pa,_trace=_payload_trace(root,payload,prefix,block.path)
                ambiguous=ambiguous or pa
        endpoint=request['endpoint'];names=[k for k,_ in fields+headers]
        query_fields=_query_fields(endpoint);names+=query_fields
        sem=_field_semantics(names,endpoint)
        stypes=[_source_type(v,prefix) for _,v in fields+headers]
        exact=bool(fields or headers)
        # RequestBody.create is a boundary only when this body was bound to the
        # actual Request. Unknown bodies retain request semantics, not fake flow.
        complete=bool(fields and serializer and not ambiguous)
        depth='L5' if exact else ('L4' if payload else ('L3' if query_fields else 'L2'))
        stop='' if complete else ('multiple_reaching_definitions' if ambiguous else ('schema_not_visible' if payload else ('serializer_not_recovered' if body else 'bodyless_request_or_payload_not_visible')))
        tail=t[end:];execution=''
        em=re.match(r'\s*\.\s*(execute|enqueue)\s*\(',tail)
        if em:execution=em.group(1)
        else:
            am=re.search(r'([A-Za-z_$][\w$]*)\s*=(?!=)\s*[^;]*$',prefix)
            if am:
                use=re.search(r'\b'+re.escape(am.group(1))+r'\s*\.\s*(execute|enqueue)\s*\(',_code_mask(tail))
                if use:
                    rhs,amb=_last_local_assignment(am.group(1),t[:end+use.start()])
                    if not amb and re.sub(r'\s+','',rhs)==re.sub(r'\s+','',t[m.call.start:end]):
                        execution=use.group(1)
        if not execution:stop='network_execution_not_visible';complete=False
        sink=('OkHttp Request.Builder.'+request['method'].lower()+' -> OkHttpClient.newCall'+((' -> '+execution) if execution else ''))
        row=_row_base(sample_id,set_name,category,route,block.rel,_line_of(_safe_text(block.path),block.start+m.start()))
        row.update(field_bindings_json=json.dumps(fields+headers,ensure_ascii=False),
                   body_field_bindings_json=json.dumps(fields,ensure_ascii=False),
                   header_field_bindings_json=json.dumps(headers,ensure_ascii=False),
                   http_method=request['method'],request_body_status='present' if body else 'bodyless',
                   request_execution=execution or 'not_visible',
                   transport='HTTP',session_semantics=';'.join(dict.fromkeys((['request:'+_path_from_endpoint(endpoint)] if endpoint else [])+sem)),
                   payload_semantics=';'.join(_field_semantics([k for k,_ in fields],payload)),
                   payload_source='; '.join(f'{k}={v}' for k,v in fields+headers)[:5000] or payload[:1200],
                   source_type=trace_stype if trace_stype and trace_stype!='unknown' else next((x for x in stypes if x!='unknown'),'unknown'),
                   schema_fields=';'.join(dict.fromkeys(names)),serializer=serializer,encoding=encoding,compression=compression,crypto=crypto,
                   transform_chain=' -> '.join(chain+(['RequestBody.create'] if payload else [])+[f"HTTP {request['method']}"]),
                   network_sink=sink,endpoint_if_available=endpoint,evidence_level='complete_chain' if complete else ('bound_flow' if payload or exact else 'reachable_use'),
                   stop_boundary=stop,recovery_depth=depth,evidence=re.sub(r'\s+',' ',t[max(0,m.start()-1000):min(len(t),end+300)])[:3500])
        out.append(row)
    return out


@lru_cache(maxsize=4096)
def _class_field_declarations(path_s: str, root_s: str) -> str:
    path=Path(path_s);fields=_safe_text(path)
    for b in sorted(_method_blocks(path,Path(root_s)),key=lambda x:x.start,reverse=True):
        if b.name!='<file_scope>':fields=fields[:b.start]+(' '*(b.end-b.start))+fields[b.end:]
    return fields


_NETWORK_TYPES = {
    'WebSocket':('okhttp3.WebSocket','org.java_websocket.WebSocket'),
    'OkHttpClient':('okhttp3.OkHttpClient',), 'DataChannel':('org.webrtc.DataChannel',),
    'PeerConnection':('org.webrtc.PeerConnection',), 'DatagramSocket':('java.net.DatagramSocket',),
    'Socket':('java.net.Socket',), 'SSLSocket':('javax.net.ssl.SSLSocket',),
    'MqttClient':('org.eclipse.paho.client.mqttv3.MqttClient',),
    'MqttAsyncClient':('org.eclipse.paho.client.mqttv3.MqttAsyncClient',),
    'MqttAndroidClient':('org.eclipse.paho.android.service.MqttAndroidClient',),
    'TRTCCloud':('com.tencent.trtc.TRTCCloud',),
    'RtcEngine':('io.agora.rtc2.RtcEngine','io.agora.rtc.RtcEngine'),
    'RtcEngineEx':('io.agora.rtc2.RtcEngineEx','io.agora.rtc.RtcEngineEx'),
    'NERtc':('com.netease.lava.nertc.sdk.NERtc',), 'NERtcEx':('com.netease.lava.nertc.sdk.NERtcEx',),
    'RTCVideo':('com.ss.bytertc.engine.RTCVideo',), 'RTCEngine':('com.ss.bytertc.engine.RTCEngine',),
    'RTCRoom':('com.ss.bytertc.engine.RTCRoom',),
    'ZegoExpressEngine':('im.zego.zegoexpress.ZegoExpressEngine',),
    'LocalParticipant':('io.livekit.android.room.participant.LocalParticipant',),
    'Room':('io.livekit.android.room.Room',),
    'Cipher':('javax.crypto.Cipher',), 'Gson':('com.google.gson.Gson',),
    'JSONObject':('org.json.JSONObject',), 'ByteBuffer':('java.nio.ByteBuffer',),
    'Base64':('android.util.Base64','java.util.Base64'),
}


def _canonical_type_in_block(block: MethodBlock, name: str, qualified: str='') -> bool:
    allowed=_NETWORK_TYPES.get(name)
    if not allowed:return True
    from .ch5_types import canonical_type
    root=block.path.parents[len(Path(block.rel).parts)-1]
    return canonical_type(root,block.path,name,qualified,allowed)


def _receiver_typed(block: MethodBlock, recv: str, type_name: str, at: Optional[int]=None) -> bool:
    """Use declarations in this method or class fields, never another method."""
    var=(recv or '').split('.')[-1]
    if not re.fullmatch(r'[A-Za-z_$][\w$]*',var):
        from .ch5_receiver import receiver_typed
        return receiver_typed(block,recv,type_name,allowed=_NETWORK_TYPES.get(type_name,()),at=at)
    local=_local_declared_type(var,block.text)
    if local:
        if local!=type_name:return False
        raw=re.search(r'\b([\w.$]+)\s+'+re.escape(var)+r'\b',block.text)
        return _canonical_type_in_block(block,type_name,raw.group(1) if raw else '')
    root=block.path.parents[len(Path(block.rel).parts)-1]
    fields=_class_field_declarations(str(block.path),str(root))
    declared=_local_declared_type(var,fields)
    if declared!=type_name:return False
    raw=re.search(r'\b([\w.$]+)\s+'+re.escape(var)+r'\b',fields)
    return _canonical_type_in_block(block,type_name,raw.group(1) if raw else '')


class _ReceiverCallMatch:
    def __init__(self,call):self.call=call
    def group(self,key):
        return {'recv':self.call.receiver,'name':self.call.name,
                'full':self.call.receiver+'.'+self.call.name}[key]
    def start(self):return self.call.method_start
    def end(self):return self.call.open_paren+1
    def receiver_start(self):return self.call.start


def _receiver_call_matches(text,names=None):
    from .ch5_receiver import receiver_calls
    return [_ReceiverCallMatch(c) for c in receiver_calls(text) if names is None or c.name in names]


def _rtc_receiver_allowed(block: MethodBlock, recv: str, name: str, route: str, at: Optional[int]=None) -> bool:
    families={
        'enterRoom':('TRTCCloud',), 'sendCustomCmdMsg':('TRTCCloud',), 'sendSEIMsg':('TRTCCloud',),
        'joinChannel':('RtcEngine','RtcEngineEx','NERtc','NERtcEx'),
        'joinChannelWithUserAccount':('RtcEngine','RtcEngineEx'), 'sendStreamMessage':('RtcEngine','RtcEngineEx'),
        'createRTCRoom':('RTCVideo','RTCEngine'), 'joinRoom':('RTCRoom','NERtc','NERtcEx'),
        'sendRoomMessage':('RTCRoom',), 'sendUserMessage':('RTCRoom',),
        'loginRoom':('ZegoExpressEngine',), 'sendBroadcastMessage':('ZegoExpressEngine',),
        'sendBarrageMessage':('ZegoExpressEngine',), 'sendCustomCommand':('NERtc','NERtcEx','ZegoExpressEngine'),
        'publishData':('LocalParticipant',),
    }
    if not any(_receiver_typed(block,recv,x,at=at) for x in families.get(name,())):return False
    # Route labels help choose an adapter but never prove a receiver is network
    # capable. Imported/qualified SDK namespaces or established SDK types do.
    return _rtc_sink_allowed(name,route,_safe_text(block.path))


def _rtc_sink_allowed(name: str, route: str, text: str) -> bool:
    """Route adapters gate semantic interpretation of otherwise ambiguous names."""
    low=(route+'\n'+text[:5000]).lower()
    if name in {'createRTCRoom','sendRoomMessage','sendUserMessage'}:
        return 'bytertc' in low or 'com.ss.bytertc' in low or 'volcengine' in low
    if name in {'enterRoom','sendCustomCmdMsg','sendSEIMsg'}:
        return 'trtc' in low or 'txliteav' in low or 'tencent' in low
    if name in {'joinChannel','joinChannelWithUserAccount','sendStreamMessage'}:
        return any(x in low for x in ('agora','io.agora','nertc','netease'))
    if name in {'loginRoom','sendBroadcastMessage','sendBarrageMessage'}:
        return 'zego' in low
    if name=='sendCustomCommand':
        return any(x in low for x in ('nertc','netease','zego'))
    if name=='publishData':
        return 'livekit' in low
    if name=='joinRoom':
        return any(k in low for k in ('bytertc','volcengine','trtc','txliteav','zego','nertc','netease','nrtc','rtc sdk'))
    return False


def _direct_ws_rows(block: MethodBlock, root: Path, sample_id,set_name,category,route, wrapper_names: Dict[Tuple[str,int],WrapperSummary]) -> List[dict]:
    t=block.text;out=[]
    for cm in _receiver_call_matches(t):
        name=cm.group('name');recv=cm.group('recv');transport='';sink=name;hops=0
        # Generic send()/publish() names are accepted only with a concrete
        # receiver type.  This prevents NFC reader sendData()/Handler sends from
        # being mislabeled as network/RTC communication.
        if name=='send' and _receiver_typed(block,recv,'WebSocket',at=cm.receiver_start()):
            transport='WebSocket';sink='WebSocket.send'
        elif name=='send' and _receiver_typed(block,recv,'DataChannel',at=cm.receiver_start()):
            transport='WebRTC';sink='DataChannel.send'
        elif name=='send' and _receiver_typed(block,recv,'DatagramSocket',at=cm.receiver_start()):
            transport='Datagram';sink='DatagramSocket.send'
        elif name=='publish' and any(_receiver_typed(block,recv,x,at=cm.receiver_start()) for x in ('MqttClient','MqttAsyncClient','MqttAndroidClient')):
            transport='MQTT';sink='MQTT.publish'
        elif (name, len(_split_args(_call_content(t,cm.end()-1,9000)[0]))) in wrapper_names and ((recv=='this' and wrapper_names[(name,len(_split_args(_call_content(t,cm.end()-1,9000)[0])))].class_name==block.class_name) or _receiver_typed(block,recv,wrapper_names[(name,len(_split_args(_call_content(t,cm.end()-1,9000)[0])))].class_name,at=cm.receiver_start())):
            ws=wrapper_names[(name, len(_split_args(_call_content(t,cm.end()-1,9000)[0])))];transport=ws.transport;sink=ws.sink_name;hops=ws.hops
        elif name in RTC_SINKS and _rtc_receiver_allowed(block,recv,name,route,at=cm.receiver_start()):
            transport=RTC_SINKS[name][0];sink=name
        elif name in WEBRTC_SINKS and _receiver_typed(block,recv,'PeerConnection',at=cm.receiver_start()):
            transport=WEBRTC_SINKS[name][0];sink=name
        if not transport:continue
        op=cm.end()-1;raw,end=_call_content(t,op,9000);args=_split_args(raw)
        if not args and name not in WEBRTC_SINKS:continue
        # For wrapper/direct WebSocket use first payload. RTC adapters inspect all args.
        payload=args[ws.payload_param_index] if hops and ws.payload_param_index<len(args) else (args[0] if args else '')
        payload_pos={
            'sendCustomCmdMsg':1,   # TRTC (cmdId, byte[], reliable, ordered)
            'sendSEIMsg':0,         # TRTC (byte[], repeatCount)
            'sendStreamMessage':1,  # Agora (streamId, byte[])
            'sendRoomMessage':0,    # ByteRTC/Zego room message
            'sendUserMessage':1,    # ByteRTC (uid, message, config)
            'sendBroadcastMessage':1,'sendBarrageMessage':1,
            'sendCustomCommand':0,'publishData':0,
        }
        topic_expression=''
        topic_argument_index=''
        if transport=='MQTT' and hops and ws.topic_param_index >= 0 and ws.topic_param_index < len(args):
            topic_expression=args[ws.topic_param_index]
            topic_argument_index=ws.topic_param_index
        elif transport=='MQTT' and hops and ws.topic_expression:
            topic_expression=ws.topic_expression
        elif transport=='MQTT' and len(args)>1:
            # Paho publish(topic, message) separates the broker (connection
            # target) from the logical routing key and the transmitted body.
            topic_expression=args[0]
            topic_argument_index=0
            payload=args[1]
        if name=='sendCustomCommand' and _receiver_typed(block,recv,'ZegoExpressEngine',at=cm.receiver_start()):
            payload_pos['sendCustomCommand']=1
        if name in payload_pos and len(args)>payload_pos[name]:
            payload=args[payload_pos[name]]
        payload_use=payload
        payload_offset=block.start+op+1+raw.find(payload_use) if payload_use and raw.count(payload_use)==1 else -1
        prefix=t[max(0,cm.start()-14000):cm.start()]
        fields,serializer,encoding,compression,crypto,chain,trace_stype,ambiguous,_trace=_payload_trace(root,payload,prefix,block.path)
        var=_payload_var(payload)
        # Session semantics for RTC calls come only from real arguments/API position.
        session=[]
        if name in RTC_SINKS or name in WEBRTC_SINKS:
            session.append(RTC_SINKS.get(name,WEBRTC_SINKS.get(name,('',name)))[1])
            session.extend(_field_semantics([],raw))
            lowroute=(route+'\n'+_safe_text(block.path)).lower()
            # API-position semantics are used only for documented RTC call shapes.
            if name=='createRTCRoom' and args:
                rsrc,rstype,_=_resolve_local(args[0],prefix); session.append('room')
                fields.append(('room',rsrc))
            elif name=='joinRoom' and 'bytertc' in lowroute and args:
                # ByteRTC RTCRoom.joinRoom(token, UserInfo(uid,...), ...). The room
                # identifier is bound earlier by createRTCRoom(roomId), not guessed here.
                tok,tst,_=_resolve_local(args[0],prefix); fields.append(('token',tok)); session.append('token')
                if len(args)>1:
                    um=re.search(r'new\s+UserInfo\s*\((?P<u>[^,\)]+)',args[1])
                    if um:
                        uid,ust,_=_resolve_local(um.group('u').strip(),prefix);fields.append(('uid',uid));session.append('user')
            elif name in {'joinChannel','joinChannelWithUserAccount'} and 'agora' in lowroute and args:
                # Agora has multiple 4-argument joinChannel overloads.  The modern
                # Android form is joinChannel(token, channelId, uid,
                # ChannelMediaOptions), while older SDKs expose
                # joinChannel(token, channelId, optionalInfo, uid).  Discriminate
                # syntactically instead of assigning semantics from arity alone.
                if len(args)>=1: fields.append(('token',_resolve_local(args[0],prefix)[0]));session.append('token')
                if len(args)>=2: fields.append(('channel',_resolve_local(args[1],prefix)[0]));session.append('channel')
                if name=='joinChannelWithUserAccount' and len(args)>=3:
                    fields.append(('uid',_resolve_local(args[2],prefix)[0]));session.append('user')
                elif len(args)>=4:
                    a2,a3=args[2].strip(),args[3].strip()
                    a3_is_options=(
                        re.search(r'ChannelMediaOptions',a3) is not None
                        or (_local_declared_type(a3,prefix) or '').endswith('ChannelMediaOptions')
                    )
                    a2_is_optional_info=(
                        bool(re.match(r'^(?:null|\"|String\b)',a2))
                        or (_local_declared_type(a2,prefix) or '') in {'String','java.lang.String'}
                    )
                    uid_arg=a2 if a3_is_options else (a3 if a2_is_optional_info else '')
                    if uid_arg:
                        fields.append(('uid',_resolve_local(uid_arg,prefix)[0]));session.append('user')
            elif name=='enterRoom' and 'trtc' in lowroute and args:
                # TRTC enterRoom(TRTCParams, scene): exact session parameters are
                # explicit object-field writes in application code.
                pv=args[0].strip()
                if re.fullmatch(r'[A-Za-z_$][\w$]*',pv):
                    pf=_object_field_writes(pv,prefix)
                    fields.extend(x for x in pf if x not in fields)
                    session.extend(_field_semantics([k for k,_ in pf],raw))
            elif name=='joinChannel' and ('nertc' in lowroute or 'netease' in lowroute) and args:
                if len(args)>=1: fields.append(('token',_resolve_local(args[0],prefix)[0]));session.append('token')
                if len(args)>=2: fields.append(('channel',_resolve_local(args[1],prefix)[0]));session.append('channel')
                if len(args)>=3: fields.append(('uid',_resolve_local(args[2],prefix)[0]));session.append('user')
            elif name=='loginRoom' and 'zego' in lowroute and args:
                fields.append(('room',_resolve_local(args[0],prefix)[0]));session.append('room')
                if len(args)>1:
                    uv=args[1].strip()
                    uf=_object_field_writes(uv,prefix) if re.fullmatch(r'[A-Za-z_$][\w$]*',uv) else _new_object_fields(root,uv)
                    fields.extend(x for x in uf if x not in fields)
                    session.extend(_field_semantics([k for k,_ in uf],raw))
        else:
            session.extend(_field_semantics([k for k,_ in fields],raw))
        # For typed RTC/session objects, preserve exact field assignments even
        # when the SDK performs its own hidden serialization after this boundary.
        if name in RTC_SINKS and args:
            for av in args[:2]:
                av=av.strip()
                if re.fullmatch(r'[A-Za-z_$][\w$]*',av):
                    for fv in _object_field_writes(av,prefix):
                        if fv not in fields:fields.append(fv)
        endpoint=''  # No peer/endpoint binding is proven by nearby URL literals.
        # JSON/DTO values were read when put/assignment happened. Resolving a
        # variable again at send time would attach a later reassignment to an
        # already stored field. Preserve those original operands for provenance.
        stypes=[(_source_type(v,prefix) if _source_type(v,prefix)!='unknown' else _getter_source_type(root,v)) for _,v in fields]
        row=_row_base(sample_id,set_name,category,route,block.rel,_line_of(_safe_text(block.path),block.start+cm.start()))
        exact=bool(fields)
        has_transform=bool(serializer or encoding or compression or crypto)
        # L5 is exact field/value provenance and is independent of whether a
        # proprietary RTC SDK exposes its internal serializer. complete_chain is
        # stricter: an application-visible transform must reach the sink.
        depth='L5' if exact else ('L4' if has_transform or var or IDENT_RE.match(payload.strip()) else ('L2' if session else 'L1'))
        complete=bool(exact and has_transform and not ambiguous)
        level='complete_chain' if complete else ('bound_flow' if depth in {'L4','L5'} else 'reachable_use')
        payload_sem=_field_semantics([k for k,_ in fields],payload)
        if category=='nfc' and re.search(r'APDU|cardBytes|nfcInfo|NFCData|ByteString\.copyFrom',payload+' '+prefix[-2500:],re.I):
            payload_sem=list(dict.fromkeys(payload_sem+['NFC_APDU_or_card_data']))
        row.update(field_bindings_json=json.dumps(fields,ensure_ascii=False),
                   payload_use_expression=payload_use,payload_use_offset=payload_offset,
                   topic_expression=topic_expression,topic_argument_index=topic_argument_index,
                   transport=transport,session_semantics=';'.join(dict.fromkeys(session)),payload_semantics=';'.join(payload_sem),
                   payload_source='; '.join(f'{k}={v}' for k,v in fields)[:5000] or payload[:1200],
                   source_type=trace_stype if trace_stype!='unknown' else next((x for x in stypes if x!='unknown'),_source_type(payload,prefix)),schema_fields=';'.join(dict.fromkeys(k for k,_ in fields)),
                   serializer=serializer,encoding=encoding,compression=compression,crypto=crypto,
                   transform_chain=' -> '.join(chain+[sink]),network_sink=sink,endpoint_if_available=endpoint,evidence_level=level,
                   interprocedural_hops=hops,stop_boundary='' if complete else ('multiple_reaching_definitions' if ambiguous else ('sdk_internal_transform_not_visible' if depth=='L5' and transport in {'RTC','LiveKit','WebRTC'} else ('exact_fields_not_recovered' if depth in {'L4','L3'} else 'payload_not_recovered'))),
                   recovery_depth=depth,evidence=re.sub(r'\s+',' ',t[max(0,cm.start()-1500):min(len(t),end+1500)]))
        if transport=='MQTT' and not hops and name=='publish':
            row.update(_mqtt_instance_metadata(block,recv))
        out.append(row)
    return out


def _session_setup_rows(block: MethodBlock, root: Path, sample_id,set_name,category,route) -> List[dict]:
    """Recover explicit client-side connection/session establishment.

    These rows describe only concrete setup calls in application code.  They do
    not claim a payload flow and therefore stop at L2 unless another sink row
    independently reconstructs the transmitted value.
    """
    t=block.text;out=[]
    # OkHttp WebSocket handshake.  Request.Builder.url(...) may be several local
    # statements before newWebSocket(request,...), so inspect a bounded prefix.
    for m in _receiver_call_matches(t,{'newWebSocket'}):
        op=m.end()-1;raw,end=_call_content(t,op,6000);args=_split_args(raw)
        if not args or not _receiver_typed(block,m.group('recv'),'OkHttpClient',at=m.receiver_start()):continue
        prefix=t[max(0,m.start()-7000):m.start()]
        request=_request_binding(args[0],prefix)
        endpoint=request.get('endpoint','')
        row=_row_base(sample_id,set_name,category,route,block.rel,_line_of(_safe_text(block.path),block.start+m.start()))
        row.update(transport='WebSocket',session_semantics='connection_setup'+((';request:'+_path_from_endpoint(endpoint)) if endpoint else ''),
                   payload_semantics='',payload_source=('request='+args[0])[:1200],source_type=_source_type(args[0],prefix),
                   network_sink='OkHttpClient.newWebSocket',endpoint_if_available=endpoint,
                   evidence_level='bound_flow' if endpoint else 'reachable_use',recovery_depth='L2',
                   stop_boundary='' if endpoint else 'websocket_endpoint_not_recovered',
                   evidence=re.sub(r'\s+',' ',t[max(0,m.start()-1400):min(len(t),end+800)]))
        out.append(row)
    # Direct java.net.Socket(host,port) client construction.  Host/port provenance
    # is retained even when an exact literal endpoint cannot be normalized.
    for m in re.finditer(r'\bnew\s+(?P<typ>(?:java\.net\.)?Socket)\s*\(',_code_mask(t)):
        op=t.find('(',m.start());raw,end=_call_content(t,op,4000);args=_split_args(raw)
        if len(args)<2 or not _canonical_type_in_block(block,'Socket',m.group('typ')):continue
        prefix=t[max(0,m.start()-7000):m.start()]
        host,hst,_=_resolve_local(args[0],prefix);port,pst,_=_resolve_local(args[1],prefix)
        endpoint=''
        hm=re.fullmatch(r'["\']([^"\']+)["\']',host.strip())
        pm=re.fullmatch(r'\d{1,5}',port.strip())
        if hm and pm:endpoint=f'{hm.group(1)}:{pm.group(0)}'
        st=hst if hst!='unknown' else (pst if pst!='unknown' else _source_type(host,prefix))
        row=_row_base(sample_id,set_name,category,route,block.rel,_line_of(_safe_text(block.path),block.start+m.start()))
        row.update(field_bindings_json=json.dumps([('server',host),('port',port)],ensure_ascii=False),transport='Socket',session_semantics='connection_setup;server',payload_source=f'host={host}; port={port}',source_type=st,
                   schema_fields='server;port',network_sink='java.net.Socket.<init>',endpoint_if_available=endpoint,
                   evidence_level='bound_flow',recovery_depth='L5',stop_boundary='' if endpoint else 'server_value_not_literal_or_normalized',
                   evidence=re.sub(r'\s+',' ',t[max(0,m.start()-1200):min(len(t),end+800)]))
        out.append(row)
    for m in re.finditer(r'(?P<recv>(?:this\.)?[A-Za-z_$][\w$]*)\s*\.\s*connect\s*\(',_code_mask(t)):
        recv=m.group('recv');raw,end=_call_content(t,t.find('(',m.start()));args=_split_args(raw);prefix=t[:m.start()]
        fields=[];transport='';sink=''
        if any(_receiver_typed(block,recv,x) for x in ('Socket','SSLSocket')) and args:
            address,a=_value_expression(args[0],prefix)
            am=re.match(r'new\s+(?:java\.net\.)?InetSocketAddress\s*\(',address)
            if am and not a:
                ar,_=_call_content(address,address.find('(',am.start()));aa=_split_args(ar)
                if len(aa)==2:
                    fields=[('server',aa[0]),('port',aa[1])];transport='TLS' if _receiver_typed(block,recv,'SSLSocket') else 'Socket';sink='Socket.connect'
        elif _receiver_typed(block,recv,'Room') and len(args)>=2:
            fields=[('server',args[0]),('token',args[1])];transport='LiveKit';sink='LiveKit.connect'
        if not fields:continue
        resolved=[(k,_value_expression(v,prefix)[0]) for k,v in fields]
        values=dict(resolved);endpoint=''
        if re.fullmatch(r'"[^"\n]+"',values['server']):
            endpoint=values['server'][1:-1]
            if 'port' in values and re.fullmatch(r'\d+',values['port']):endpoint+=':'+values['port']
        row=_row_base(sample_id,set_name,category,route,block.rel,_line_of(_safe_text(block.path),block.start+m.start()))
        row.update(field_bindings_json=json.dumps(fields,ensure_ascii=False),transport=transport,session_semantics='connection_setup;server',
                   payload_source='; '.join(k+'='+v for k,v in resolved),schema_fields=';'.join(k for k,_ in fields),network_sink=sink,
                   endpoint_if_available=endpoint,evidence_level='bound_flow',recovery_depth='L5',stop_boundary='sdk_internal_transform_not_visible' if transport=='LiveKit' else '',
                   evidence=t[m.start():end][:2000])
        out.append(row)
    # MQTT session connect is accepted only for a concretely typed MQTT client.
    for m in re.finditer(r'(?P<recv>(?:this\.)?[A-Za-z_$][\w$\.]*)\s*\.\s*connect\s*\(',_code_mask(t)):
        recv=m.group('recv')
        if not any(_receiver_typed(block,recv,x) for x in ('MqttClient','MqttAsyncClient','MqttAndroidClient')):continue
        op=t.find('(',m.start());raw,end=_call_content(t,op,5000)
        prefix=t[max(0,m.start()-7000):m.start()]
        client,a=_value_expression(recv,prefix)
        ctor=re.search(r'new\s+(?:[\w.]+\.)?(?:MqttClient|MqttAsyncClient|MqttAndroidClient)\s*\(',client)
        endpoint=''
        if ctor and not a:
            cr,_=_call_content(client,client.find('(',ctor.start()));ca=_split_args(cr)
            constructor_type=ctor.group(0).split('(')[0].rsplit('.',1)[-1].split()[-1]
            first=1 if constructor_type=='MqttAndroidClient' else 0
            url=_value_expression(ca[first],prefix)[0] if len(ca)>first else ''
            bindings=[]
            if len(ca)>first:bindings.append(('server',ca[first]))
            if len(ca)>first+1:bindings.append(('client_id',ca[first+1]))
            if re.fullmatch(r'"[^"]+"',url):endpoint=url[1:-1]
        else:
            bindings=[]
        row=_row_base(sample_id,set_name,category,route,block.rel,_line_of(_safe_text(block.path),block.start+m.start()))
        row.update(transport='MQTT',session_semantics='broker_session;connection_setup',payload_source=raw[:1200],source_type=_source_type(raw,prefix),field_bindings_json=json.dumps(bindings,ensure_ascii=False),
                   network_sink='MQTT.connect',endpoint_if_available=endpoint,evidence_level='bound_flow' if raw else 'reachable_use',
                   recovery_depth='L2',stop_boundary='' if endpoint else 'broker_endpoint_not_recovered',
                   evidence=re.sub(r'\s+',' ',t[max(0,m.start()-1200):min(len(t),end+800)]))
        row.update(_mqtt_instance_metadata(block,recv))
        out.append(row)
    return out


def _rtc_media_publish_rows(block: MethodBlock, root: Path, sample_id,set_name,category,route) -> List[dict]:
    """Record a provider-typed media publish boundary without claiming a source link."""
    out=[]
    for call in _receiver_call_matches(block.text, {'startPublishingStream'}):
        if not _receiver_typed(block,call.group('recv'),'ZegoExpressEngine',at=call.receiver_start()):
            continue
        op=call.end()-1
        raw,end=_call_content(block.text,op,6000)
        args=_split_args(raw)
        if not args:continue
        row=_row_base(sample_id,set_name,category,route,block.rel,
                      _line_of(_safe_text(block.path),block.start+call.start()))
        row.update(transport='RTC',session_semantics='media_publish',payload_semantics='media_stream',
                   payload_source='media content is handled inside the RTC SDK',source_type='sdk_media',
                   schema_fields='',field_bindings_json='[]',serializer='',encoding='',compression='',crypto='',
                   transform_chain='ZegoExpressEngine.startPublishingStream',
                   network_sink='ZegoExpressEngine.startPublishingStream',endpoint_if_available='',
                   evidence_level='reachable_use',recovery_depth='L2',interprocedural_hops=0,
                   stop_boundary='media source linkage and runtime publication are unverified',
                   evidence=re.sub(r'\s+',' ',block.text[max(0,call.start()-900):min(len(block.text),end+700)]),
                   source_evidence_json=json.dumps([{'relative_path':block.rel,
                       'line':_line_of(_safe_text(block.path),block.start+call.start()),
                       'expression':block.text[call.start():end][:1200],
                       'rule':'canonical_zego_media_publish_api'}],ensure_ascii=False))
        out.append(row)
    return out


def _nfcgate_rows(block: MethodBlock, root: Path, sample_id,set_name,category,route) -> List[dict]:
    """Interpret byte-message wrappers only after proving their socket sink."""
    from .ch5_socket import socket_wrapper_binding
    out=[];t=block.text
    for m in GENERIC_CALL_RE.finditer(_code_mask(t)):
        if m.group('name')!='send':continue
        raw,end=_call_content(t,t.find('(',m.start()),16000);args=_split_args(raw)
        if len(args)!=2:continue
        recv=m.group('recv');var=recv.rsplit('.',1)[-1]
        typ=_local_declared_type(var,t[:m.start()]) or _local_declared_type(var,_class_field_declarations(str(block.path),str(root)))
        if not typ or not _receiver_typed(block,recv,typ):continue
        session,payload=args;prefix=t[:m.start()]
        fields,serializer,encoding,compression,crypto,chain,source_type,ambiguous,_trace=_payload_trace(root,payload,prefix,block.path)
        if not fields and 'toByteArray' not in payload:continue
        binding=socket_wrapper_binding(root,typ,'send',1)
        session_binding=socket_wrapper_binding(root,typ,'send',0)
        if not binding and typ!='ServerConnection':continue
        row=_row_base(sample_id,set_name,category,route,block.rel,_line_of(_safe_text(block.path),block.start+m.start()))
        sem=_field_semantics([k for k,_ in fields],payload)
        complete=bool(binding and fields and (serializer or encoding) and not ambiguous)
        steps=binding.get('steps',[]) if binding else [typ+'.send (network sink unresolved)']
        sink=(typ+'.send -> '+binding['network_sink']) if binding else 'application_wrapper_boundary:'+typ+'.send'
        wire_frame=[]
        if session_binding:
            wire_frame=[{'wrapper_argument_index':0,'record_member':session_binding.get('record_member',''),
                         'write_method':session_binding.get('write_method',''),'network_sink':session_binding.get('network_sink',''),
                         'transport':session_binding.get('transport',''),'steps':session_binding.get('steps',[]),
                         'frame_components':session_binding.get('frame_components',[]),
                         'evidence':session_binding.get('evidence','')}]
        row.update(field_bindings_json=json.dumps(fields,ensure_ascii=False),
                   transport=binding.get('transport','Socket/TLS') if binding else 'unresolved',
                   session_semantics='session_identifier' if session_binding else 'session_parameter_unresolved',
                   payload_semantics=';'.join(sem),payload_source=('wire_frame='+session_binding.get('record_member','unresolved')+'; ' if session_binding else '')+'; '.join(f'{k}={v}' for k,v in fields),
                   source_type=source_type,schema_fields=';'.join(k for k,_ in fields),serializer=serializer,encoding=encoding,compression=compression,crypto=crypto,
                   transform_chain=' -> '.join(chain+steps),network_sink=sink,
                   wire_frame_fields_json=json.dumps(wire_frame,ensure_ascii=False),
                   wire_session_binding='bound_to_socket_stream' if session_binding else 'unresolved',
                   evidence_level='complete_chain' if complete else ('bound_flow' if binding else 'reachable_use'),
                   interprocedural_hops=int(binding.get('hops',0))+1 if binding else 0,
                   stop_boundary='' if complete else ('schema_not_visible' if binding else 'algorithm_gap;wrapper_network_sink_not_recovered'),
                   recovery_depth=('L5' if fields else 'L4') if binding else 'L0',
                   artifact_provenance='decompiled_source+socket_wrapper_proof' if binding else 'decompiled_source',
                   evidence=(binding.get('evidence','')+'; '+re.sub(r'\s+',' ',t[max(0,m.start()-1000):end]))[:4000])
        out.append(row)
    return out


def _socket_rows(block: MethodBlock, root: Path, sample_id,set_name,category,route) -> List[dict]:
    from .ch5_socket import socket_write_rows
    return socket_write_rows(block,root,sample_id,set_name,category,route)


def _wrapper_summaries(blocks: Sequence[MethodBlock]) -> Dict[Tuple[str,int],WrapperSummary]:
    """Conservative fixed point for simple application wrappers.

    A summary is created only when a formal parameter is passed unchanged to a
    concrete typed WebSocket/DataChannel/MQTT/Datagram send, or to another already
    proven wrapper through an unambiguous method definition/receiver type.  This is
    intentionally narrower than general alias analysis but survives ordinary a/b/c
    name obfuscation because it depends on type/argument position rather than names.
    """
    defs={}
    for b in blocks:
        defs.setdefault((b.name,len(b.params)),[]).append(b)
    candidates: Dict[Tuple[str,int], List[WrapperSummary]]={}
    for b in blocks:
        if not b.params:continue
        for m in GENERIC_CALL_RE.finditer(_code_mask(b.text)):
            recv=m.group('recv');name=m.group('name')
            op=b.text.find('(',m.start());raw,end=_call_content(b.text,op,5000);args=_split_args(raw)
            transport='';sink='';payload_expr='';topic_index=-1;topic_expr=''
            if name=='send' and len(args)==1 and args[0].strip() in b.params and _receiver_typed(b,recv,'WebSocket'):
                transport,sink='WebSocket','WebSocket.send';payload_expr=args[0].strip()
            elif name=='send' and len(args)==1 and args[0].strip() in b.params and _receiver_typed(b,recv,'DataChannel'):
                transport,sink='WebRTC','DataChannel.send';payload_expr=args[0].strip()
            elif name=='send' and len(args)==1 and args[0].strip() in b.params and _receiver_typed(b,recv,'DatagramSocket'):
                transport,sink='Datagram','DatagramSocket.send';payload_expr=args[0].strip()
            elif name=='publish' and len(args)>=2 and any(_receiver_typed(b,recv,x) for x in ('MqttClient','MqttAsyncClient','MqttAndroidClient')):
                # MQTT's first argument is a routing topic; the second is the
                # message body.  A wrapper is summarized only when the body
                # parameter reaches publish unchanged.
                if args[1].strip() in b.params:
                    transport,sink='MQTT','MQTT.publish';payload_expr=args[1].strip()
                    topic=args[0].strip()
                    if topic in b.params:topic_index=b.params.index(topic)
                    elif LITERAL_RE.fullmatch(topic):topic_expr=topic
            if not transport or not payload_expr:continue
            ws=WrapperSummary(b.name,b.class_name,b.params.index(payload_expr),transport,sink,1,b.rel,topic_index,topic_expr)
            candidates.setdefault((b.name,len(b.params)),[]).append(ws)
    summary={}
    for key,vals in candidates.items():
        uniq={(v.class_name,v.payload_param_index,v.transport,v.sink_name,v.topic_param_index,v.topic_expression) for v in vals}
        if len(uniq)==1:summary[key]=vals[0]

    # Compose wrappers to a finite fixed point.  Only a unique method definition for
    # the callee key is accepted unless receiver typing proves the summarized class.
    changed=True;rounds=0
    while changed and rounds<12:
        changed=False;rounds+=1
        for b in blocks:
            if not b.params or (b.name,len(b.params)) in summary:continue
            inferred=[]
            for cm in GENERIC_CALL_RE.finditer(_code_mask(b.text)):
                name=cm.group('name');recv=cm.group('recv')
                op=b.text.find('(',cm.start());raw,end=_call_content(b.text,op,5000);args=_split_args(raw)
                key=(name,len(args));ws=summary.get(key)
                if not ws or ws.payload_param_index>=len(args):continue
                arg=args[ws.payload_param_index].strip()
                if arg not in b.params:continue
                receiver_ok=(recv=='this' and ws.class_name==b.class_name) or _receiver_typed(b,recv,ws.class_name)
                if not receiver_ok:continue
                topic_index=-1;topic_expression=ws.topic_expression
                if ws.topic_param_index >= 0 and ws.topic_param_index < len(args):
                    topic_arg=args[ws.topic_param_index].strip()
                    if topic_arg in b.params:topic_index=b.params.index(topic_arg)
                    elif LITERAL_RE.fullmatch(topic_arg):topic_expression=topic_arg
                    else:topic_expression=''
                inferred.append(WrapperSummary(b.name,b.class_name,b.params.index(arg),ws.transport,ws.sink_name,ws.hops+1,b.rel,topic_index,topic_expression))
            # Same-class unqualified calls (helper(x)) are common after JADX and are
            # not matched by GENERIC_CALL_RE, which expects a receiver.
            for (wname,warity),ws in list(summary.items()):
                if ws.class_name!=b.class_name or wname==b.name:continue
                for um in re.finditer(r'(?<![.\w$])'+re.escape(wname)+r'\s*\(',b.text):
                    op=b.text.find('(',um.start());uraw,uend=_call_content(b.text,op,5000);uargs=_split_args(uraw)
                    if len(uargs)!=warity or ws.payload_param_index>=len(uargs):continue
                    arg=uargs[ws.payload_param_index].strip()
                    if arg in b.params:
                        topic_index=-1;topic_expression=ws.topic_expression
                        if ws.topic_param_index >= 0 and ws.topic_param_index < len(uargs):
                            topic_arg=uargs[ws.topic_param_index].strip()
                            if topic_arg in b.params:topic_index=b.params.index(topic_arg)
                            elif LITERAL_RE.fullmatch(topic_arg):topic_expression=topic_arg
                            else:topic_expression=''
                        inferred.append(WrapperSummary(b.name,b.class_name,b.params.index(arg),ws.transport,ws.sink_name,ws.hops+1,b.rel,topic_index,topic_expression))
            uniq={(v.payload_param_index,v.transport,v.sink_name,v.topic_param_index,v.topic_expression) for v in inferred}
            if len(uniq)==1:
                summary[(b.name,len(b.params))]=inferred[0];changed=True
    return summary


def _retrofit_specs(root: Path) -> Dict[Tuple[str,int], RetrofitSpec]:
    """Recover unique Retrofit interface contracts from application source.

    The annotation itself is treated as the framework network boundary.  A flow is
    emitted only when a typed receiver invokes the annotated interface method; merely
    finding @POST/@GET text does not create a communication claim.
    """
    candidates: Dict[Tuple[str,int], List[RetrofitSpec]]={}
    ann_re=re.compile(r'@(?P<verb>GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|HTTP)\s*\(\s*(?:method\s*=\s*["\'](?P<hverb>[^"\']+)["\']\s*,\s*)?(?:value\s*=\s*)?["\'](?P<path>[^"\']*)["\']',re.I)
    meth_re=re.compile(r'(?P<ret>[A-Za-z_$][\w$.,<>?\[\] ]{0,400})\s+(?P<name>[A-Za-z_$][\w$]*)\s*\((?P<params>[^;{}]{0,5000})\)\s*;',re.S)
    for p in _files(root):
        rel=str(p.relative_to(root)).replace('\\','/')
        if _third_party_file(rel) or _obvious_third_party_source(rel):continue
        text=_safe_text(p)
        if not text or not re.search(r'@(GET|POST|PUT|DELETE|PATCH|HTTP)\b',text):continue
        iface=_class_name(text)
        if not iface:continue
        for am in ann_re.finditer(text):
            from .ch5_types import canonical_type
            annotation=am.group('verb').upper()
            if not canonical_type(root,p,annotation,'',('retrofit2.http.'+annotation,)):continue
            mm=meth_re.search(text,am.end(),min(len(text),am.end()+7000))
            if not mm:continue
            between=text[am.end():mm.start()]
            if '{' in between:continue
            params=_split_args(mm.group('params'))
            names=[];roles=[]
            for prm in params:
                role='';name=''
                for kind,rx in (
                    ('body',r'@Body\b'),('field',r'@Field\s*\(\s*["\']([^"\']+)["\']\s*\)'),
                    ('query',r'@Query\s*\(\s*["\']([^"\']+)["\']\s*\)'),('header',r'@Header\s*\(\s*["\']([^"\']+)["\']\s*\)'),
                    ('path',r'@Path\s*\(\s*["\']([^"\']+)["\']\s*\)'),('part',r'@Part\s*\(\s*["\']([^"\']+)["\']\s*\)')):
                    m=re.search(rx,prm,re.I)
                    if m:
                        role=kind;name=m.group(1) if m.lastindex else ('body' if kind=='body' else kind);break
                names.append(name);roles.append(role)
            verb=(am.group('hverb') or am.group('verb')).upper()
            from .ch5_types import _source_symbols
            package,_,_,_=_source_symbols(str(p.resolve()))
            fqcn='.'.join(x for x in (package,iface) if x)
            spec=RetrofitSpec(iface,fqcn,mm.group('name'),verb,am.group('path'),names,roles,len(params),rel)
            candidates.setdefault((spec.method_name,spec.arity),[]).append(spec)
    out={}
    for key,vals in candidates.items():
        uniq={(v.interface_fqcn,v.http_method,v.path,tuple(v.param_names),tuple(v.param_roles)) for v in vals}
        if len(uniq)==1:out[key]=vals[0]
    return out


def _resolve_source_fqcn(raw_type: str, path: Path, root: Path) -> str:
    """Resolve a source type using package/import declarations, not its short name."""
    raw=re.sub(r'<.*>', '', str(raw_type or '').strip()).replace('[]','').strip()
    if not raw:return ''
    from .ch5_types import _source_symbols, _package_symbols
    package,declared,_,imports=_source_symbols(str(path.resolve()))
    if '.' in raw:
        first=raw.split('.',1)[0]
        if first in declared:
            return '.'.join(x for x in (package,raw) if x)
        return raw
    if raw in declared:
        return '.'.join(x for x in (package,raw) if x)
    exact={imp for imp in imports if not imp.endswith('.*') and imp.rsplit('.',1)[-1]==raw}
    if len(exact)==1:return next(iter(exact))
    if len(exact)>1:return ''
    candidates=[]
    if package and raw in (_package_symbols(str(root.resolve()),package) or ()):
        candidates.append(package+'.'+raw)
    for imp in imports:
        if not imp.endswith('.*'):continue
        pkg=imp[:-2]
        if raw in (_package_symbols(str(root.resolve()),pkg) or ()):
            candidates.append(pkg+'.'+raw)
    candidates=list(dict.fromkeys(candidates))
    return candidates[0] if len(candidates)==1 else ''


def _receiver_source_type(block: MethodBlock, receiver: str) -> str:
    """Find a simple receiver's local/parameter/field declaration in its scope."""
    name=(receiver or '').removeprefix('this.')
    if not re.fullmatch(r'[A-Za-z_$][\w$]*',name):return ''
    pattern=re.compile(r'\b(?P<type>[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*(?:<[^;{}()]*>)?(?:\[\])?)\s+'
                       +re.escape(name)+r'\s*(?==|;|,|\))')
    code=_code_mask(block.text)
    matches=list(pattern.finditer(code))
    if matches:
        return matches[-1].group('type')
    root=block.path.parents[len(Path(block.rel).parts)-1]
    fields=_class_field_declarations(str(block.path),str(root))
    matches=list(pattern.finditer(_code_mask(fields)))
    types=list(dict.fromkeys(m.group('type') for m in matches))
    return types[0] if len(types)==1 else ''


def _retrofit_receiver_matches(block: MethodBlock, receiver: str, spec: RetrofitSpec, root: Path) -> bool:
    raw=_receiver_source_type(block,receiver)
    return bool(raw and _resolve_source_fqcn(raw,block.path,root)==spec.interface_fqcn)


def _retrofit_base_url(root: Path) -> str:
    vals=[]
    rx=re.compile(r'\.baseUrl\s*\(\s*["\'](https?://[^"\']+)["\']\s*\)',re.I)
    for p in _files(root):
        rel=str(p.relative_to(root)).replace('\\','/')
        if _third_party_file(rel) or _obvious_third_party_source(rel):continue
        text=_safe_text(p,2_000_000)
        for m in rx.finditer(text):vals.append(m.group(1))
    vals=list(dict.fromkeys(vals))
    return vals[0] if len(vals)==1 else ''


def _retrofit_converter(root: Path) -> str:
    found=set()
    for p in _files(root):
        rel=str(p.relative_to(root)).replace('\\','/')
        if _third_party_file(rel) or _obvious_third_party_source(rel):continue
        text=_safe_text(p,2_000_000)
        if 'GsonConverterFactory' in text:found.add('Gson/Retrofit converter')
        if 'MoshiConverterFactory' in text:found.add('Moshi/Retrofit converter')
        if 'JacksonConverterFactory' in text:found.add('Jackson/Retrofit converter')
        if 'ProtoConverterFactory' in text or 'ProtobufConverterFactory' in text:found.add('protobuf/Retrofit converter')
        if len(found)>1:return ''
    return next(iter(found),'')


def _retrofit_instance_binding(block: MethodBlock, receiver: str, before: int) -> Tuple[str,str]:
    """Recover configuration only through this interface's create() value."""
    full=_safe_text(block.path)[:block.start+before]
    value,amb=_value_expression(receiver,full)
    if amb:return '',''
    cm=re.search(r'(?P<r>[A-Za-z_$][\w$]*)\s*\.\s*create\s*\(',value)
    if cm:
        builder,a=_value_expression(cm.group('r'),full)
        if a:return '',''
    elif '.create(' in value and 'Retrofit.Builder' in value:builder=value
    else:return '',''
    if not re.search(r'new\s+(?:retrofit2\.)?Retrofit\.Builder\s*\(',builder):return '',''
    bm=re.search(r'\.baseUrl\s*\(\s*["\'](https?://[^"\']+)["\']\s*\)',builder)
    base=bm.group(1) if bm else ''
    converter=''
    for token,label in (('GsonConverterFactory','Gson/Retrofit converter'),('MoshiConverterFactory','Moshi/Retrofit converter'),('JacksonConverterFactory','Jackson/Retrofit converter'),('ProtoConverterFactory','protobuf/Retrofit converter'),('ProtobufConverterFactory','protobuf/Retrofit converter')):
        if re.search(r'\.addConverterFactory\s*\(\s*'+token+r'\.create\s*\(',builder):
            if converter and converter!=label:return base,''
            converter=label
    return base,converter


def _retrofit_rows(block: MethodBlock, root: Path, sample_id,set_name,category,route,
                   specs: Dict[Tuple[str,int],RetrofitSpec], base_url: str, converter: str) -> List[dict]:
    out=[];t=block.text
    if not specs:return out
    for cm in GENERIC_CALL_RE.finditer(_code_mask(t)):
        op=t.find('(',cm.start());raw,end=_call_content(t,op,12000);args=_split_args(raw)
        spec=specs.get((cm.group('name'),len(args)))
        if not spec:continue
        if not _retrofit_receiver_matches(block,cm.group('recv'),spec,root):continue
        prefix=t[:cm.start()]
        base_url,converter=_retrofit_instance_binding(block,cm.group('recv'),cm.start())
        fields=[];sources=[];body_expr=''
        for i,arg in enumerate(args):
            role=spec.param_roles[i] if i<len(spec.param_roles) else ''
            name=spec.param_names[i] if i<len(spec.param_names) else ''
            resolved,stype,_=_resolve_local(arg,prefix)
            if role=='body':
                body_expr=resolved
                var=_payload_var(resolved)
                if var:fields.extend(_json_fields(var,prefix,root=root,source_path=block.path))
                fields.extend([x for x in _new_object_fields(root,resolved) if x not in fields])
                fields.extend([x for x in _builder_fields(resolved,root) if x not in fields])
                if not fields: sources.append(('body',resolved,stype))
            elif role and name:
                fields.append((name,resolved));sources.append((name,resolved,stype))
        # Preserve last proven binding per field name.
        ded={}
        for k,v in fields:ded[k]=v
        fields=list(ded.items())
        endpoint=''
        if base_url:
            endpoint=base_url.rstrip('/')+'/'+spec.path.lstrip('/')
        elif spec.path.startswith(('http://','https://')):endpoint=spec.path
        names=[k for k,_ in fields]
        sem=_field_semantics(names,spec.path+' '+raw)
        stypes=[_source_type(v,prefix) for _,v in fields]+[x[2] for x in sources]
        serializer=converter if body_expr and converter else ''
        level='complete_chain' if body_expr and fields and serializer else 'bound_flow'
        depth='L5' if fields and (serializer or not body_expr) else 'L4'
        if level=='complete_chain':depth='L5'
        row=_row_base(sample_id,set_name,category,route,block.rel,_line_of(_safe_text(block.path),block.start+cm.start()))
        row.update(field_bindings_json=json.dumps(fields,ensure_ascii=False),transport='HTTP',session_semantics=';'.join(dict.fromkeys((['request:'+spec.path] if spec.path else [])+sem)),
                   payload_semantics=';'.join(_field_semantics(names,body_expr or raw)),
                   payload_source='; '.join(f'{k}={v}' for k,v in fields)[:5000] or body_expr[:1200],
                   source_type=next((x for x in stypes if x!='unknown'),'unknown'),schema_fields=';'.join(names),
                   serializer=serializer,transform_chain=' -> '.join(([serializer] if serializer else [])+[f'Retrofit {spec.http_method}']),
                   network_sink=f'Retrofit {spec.interface_name}.{spec.method_name}',endpoint_if_available=endpoint,
                   evidence_level=level,interprocedural_hops=0,
                   stop_boundary='' if level=='complete_chain' else ('converter_or_body_fields_not_recovered' if body_expr else 'request_parameter_value_bound'),
                   recovery_depth=depth,evidence=re.sub(r'\s+',' ',t[max(0,cm.start()-1500):min(len(t),end+1500)]))
        out.append(row)
    return out


def _retrofit_execution_rows(block: MethodBlock, interface_rows: Sequence[dict], sample_id,
                             set_name, category, route) -> List[dict]:
    """Bind Retrofit's typed service call to the later Call.execute/enqueue site."""
    if not interface_rows:
        return []
    from .ch5_receiver import receiver_calls
    code = _code_mask(block.text)
    assignments = re.compile(
        r'(?<![.\w$])(?:(?:final\s+)?[\w.$<>?,\[\]]+\s+)?'
        r'(?P<lhs>[A-Za-z_$][\w$]*)\s*=\s*(?P<rhs>[^;\n]+);')
    out = []
    source = _safe_text(block.path)
    for api_row in interface_rows:
        api_line = int(api_row.get('line') or 0)
        api_name = api_row.get('network_sink', '').rsplit('.', 1)[-1]
        # Kotlin/Java often enqueues the Retrofit Call inline:
        # service.lookup(args).enqueue(callback). The interface contract in
        # api_row proves the left-hand call returns Retrofit Call; retain only
        # an enclosing execute/enqueue whose receiver contains that exact call
        # on the same source line.
        api_calls = [c for c in receiver_calls(block.text)
                     if c.name == api_name and _line_of(source, block.start + c.start) == api_line]
        execution_calls = [c for c in receiver_calls(block.text) if c.name in {'execute', 'enqueue'}]
        for api_call in api_calls:
            for call in execution_calls:
                if call.start != api_call.start or api_call.method_start >= call.method_start:
                    continue
                if api_call.end > call.method_start or api_name + '(' not in call.receiver.replace(' ', ''):
                    continue
                call_start = call.start
                row = dict(api_row)
                row['line'] = _line_of(source, block.start + call.method_start)
                row['network_sink'] = 'Retrofit Call.' + call.name + ' -> ' + api_row['network_sink']
                row['request_execution'] = call.name
                row['communication_stage'] = 'request_execution'
                row['evidence_level'] = 'bound_flow'
                row['stop_boundary'] = 'typed Retrofit Call is enqueued/executed; server delivery is unknown'
                row['evidence'] = re.sub(r'\s+', ' ', block.text[call_start:call.end])[:2500]
                row['source_evidence_json'] = json.dumps([
                    {'relative_path': block.rel, 'line': api_line,
                     'expression': block.text[api_call.start:api_call.end][:1200],
                     'rule': 'typed_retrofit_service_call_returns_call'},
                    {'relative_path': block.rel, 'line': row['line'],
                     'expression': block.text[call_start:call.end][:1200],
                     'rule': 'same_expression_inline_call_execute_or_enqueue'}], ensure_ascii=False)
                out.append(row)
        for assignment in assignments.finditer(code):
            if _line_of(source, block.start + assignment.start()) != api_line:
                continue
            var = assignment.group('lhs')
            rhs = assignment.group('rhs')
            if not re.search(r'\b' + re.escape(api_row['network_sink'].rsplit('.', 1)[-1]) + r'\s*\(', rhs):
                continue
            for call in receiver_calls(block.text[assignment.end():]):
                if call.name not in {'execute', 'enqueue'} or call.receiver.strip() != var:
                    continue
                call_start = assignment.end() + call.start
                prior = [m for m in assignments.finditer(code[:call_start]) if m.group('lhs') == var]
                if len(prior) != 1 or prior[0].start() != assignment.start():
                    continue
                row = dict(api_row)
                row['line'] = _line_of(source, block.start + call_start)
                row['network_sink'] = 'Retrofit Call.' + call.name + ' -> ' + api_row['network_sink']
                row['request_execution'] = call.name
                row['communication_stage'] = 'request_execution'
                row['evidence_level'] = 'bound_flow'
                row['stop_boundary'] = 'typed Retrofit Call is enqueued/executed; server delivery is unknown'
                call_end = assignment.end() + call.end
                row['evidence'] = re.sub(r'\s+', ' ', rhs + '; ' + block.text[call_start:call_end])[:2500]
                row['source_evidence_json'] = json.dumps([
                    {'relative_path': block.rel, 'line': api_line, 'expression': rhs[:1200],
                     'rule': 'typed_retrofit_service_call_returns_call'},
                    {'relative_path': block.rel, 'line': row['line'],
                     'expression': block.text[call_start:call_end][:1200],
                     'rule': 'same_call_execute_or_enqueue'}], ensure_ascii=False)
                out.append(row)
    return out


def _interproc_sink_owned(index, path, root: Path) -> bool:
    """Revalidate the old flow index's final API against concrete ownership."""
    method=index.methods.get(path.get('sink_mid',''))
    if not method:return False
    block=MethodBlock(Path(method.path),method.rel,method.fqcn.rsplit('.',1)[-1],method.name,method.params,method.start,method.end,method.text)
    sink=path.get('sink','');code=_code_mask(sink);proto=path.get('protocol','')
    if proto=='http_request':
        for m in re.finditer(r'\.\s*newCall\s*\(',code):
            before=sink[max(0,m.start()-160):m.start()]
            cm=re.search(r'new\s+(?P<typ>(?:okhttp3\.)?OkHttpClient)\s*\(\s*\)\s*$',before)
            rm=re.search(r'([A-Za-z_$][\w$]*)\s*$',before)
            if (cm and _canonical_type_in_block(block,'OkHttpClient',cm.group('typ'))) or (rm and _receiver_typed(block,rm.group(1),'OkHttpClient')):return True
        return False
    if proto=='socket_send':
        return any(r['network_sink'] in sink for r in _socket_rows(block,root,'','','',''))
    for m in GENERIC_CALL_RE.finditer(code):
        name=m.group('name');recv=m.group('recv')
        if name=='send' and any(_receiver_typed(block,recv,x) for x in ('WebSocket','DataChannel','DatagramSocket')):return True
        if name=='publish' and any(_receiver_typed(block,recv,x) for x in ('MqttClient','MqttAsyncClient','MqttAndroidClient')):return True
        if name in RTC_SINKS and _rtc_receiver_allowed(block,recv,name,''):return True
        if name in WEBRTC_SINKS and _receiver_typed(block,recv,'PeerConnection'):return True
    return False


def _interproc_wrapper_rows(root: Path, sample_id,set_name,category,route) -> List[dict]:
    """Use the unique-dispatch fixed point as a sink-driven wrapper bridge.

    Only actual arguments proven by ProjectFlowIndex to reach a concrete network sink
    are emitted.  Pure wrapper parameters are skipped so intermediate helper methods do
    not inflate counts.  This extends the local sink parser without weakening the
    existing dispatch/constant-return negative controls.
    """
    try:
        from .interproc import project_flow_index
        idx=project_flow_index(root)
    except Exception:
        return []
    out=[]
    proto_map={'http_request':'HTTP','websocket_send':'WebSocket','mqtt_publish':'MQTT','socket_send':'Socket/TLS','rtc_join':'RTC','rtc_publish':'RTC/WebRTC'}
    for mi in idx.methods.values():
        text=mi.text
        for edge in mi.calls:
            if not edge.target:continue
            for j,arg,path in idx.method_summary_for_call(mi.mid,edge):
                # Incomplete class inventory cannot establish unique virtual
                # dispatch. Locally proven direct/static paths remain usable.
                if idx.truncated and any('virtual' in str(x) for x in path.get('dispatch',[])):continue
                if not _interproc_sink_owned(idx,path,Path(root)):continue
                if j>=len(edge.args):continue
                arg=edge.args[j].strip()
                prefix=text[:edge.pos]
                resolved,stype,_=_resolve_local(arg,prefix)
                # A formal parameter is another wrapper level, not an origin payload.
                if resolved in mi.params or arg in mi.params:continue
                fields,serializer,encoding,compression,crypto,local_chain,trace_stype,ambiguous,_trace=_payload_trace(Path(root),resolved,prefix,mi.path)
                pchain=list(path.get('transforms',[]))
                # Translate schema-first transform labels into the Chapter-5 columns.
                for x in pchain:
                    lx=x.lower()
                    val=x.split(':',1)[1] if ':' in x else x
                    if x.startswith('serializer:') and val not in serializer:serializer=';'.join(filter(None,[serializer,val]))
                    elif x.startswith(('encoding:','bytes:')) and val not in encoding:encoding=';'.join(filter(None,[encoding,val]))
                    elif x.startswith('compression:') and val not in compression:compression=';'.join(filter(None,[compression,val]))
                    elif x.startswith('crypto:') and val not in crypto:crypto=';'.join(filter(None,[crypto,val]))
                proto=path.get('protocol','');transport=proto_map.get(proto,proto or 'network')
                sink=path.get('sink','')
                names=[k for k,_ in fields]
                sem=_field_semantics(names,sink+' '+resolved)
                session=[]
                slow=(sink+' '+proto).lower()
                if 'join' in slow or proto=='rtc_join':session.extend(['session_or_join']+sem)
                else:session.extend(sem)
                has_transform=bool(serializer or encoding or compression or crypto)
                depth='L5' if fields else 'L4'
                level='complete_chain' if fields and has_transform and not ambiguous else 'bound_flow'
                sm=idx.methods.get(path.get('sink_mid',''))
                sink_rel,sink_line,sink_location_status=_interproc_sink_location(idx,path)
                caller_line=_line_of(_safe_text(Path(mi.path)),mi.start+edge.pos)
                row=_row_base(sample_id,set_name,category,route,mi.rel,caller_line)
                if sink_location_status=='unique_source_line':
                    row['relative_path']=sink_rel
                    row['line']=sink_line
                use_raw,_use_end=_call_content(text,text.find('(',edge.pos),12000)
                use_offset=mi.start+text.find('(',edge.pos)+1+use_raw.find(arg) if arg and use_raw.count(arg)==1 else -1
                row.update(field_bindings_json=json.dumps(fields,ensure_ascii=False),
                           payload_use_expression=arg,payload_use_offset=use_offset,
                           payload_use_relative_path=mi.rel,payload_use_line=caller_line,
                           transport=transport,session_semantics=';'.join(dict.fromkeys(session)),payload_semantics=';'.join(_field_semantics(names,resolved)),
                           payload_source='; '.join(f'{k}={v}' for k,v in fields)[:5000] or resolved[:1200],source_type=trace_stype if trace_stype!='unknown' else next((_source_type(v,prefix) for _,v in fields if _source_type(v,prefix)!='unknown'),stype),
                           schema_fields=';'.join(names),serializer=serializer,encoding=encoding,compression=compression,crypto=crypto,
                           transform_chain=' -> '.join(local_chain+pchain+[sink]),network_sink=sink,endpoint_if_available='',evidence_level=level,
                           sink_relative_path=sink_rel,sink_line=sink_line,sink_location_status=sink_location_status,
                           interprocedural_hops=int(path.get('hops',0))+1,
                           stop_boundary='' if level=='complete_chain' else ('exact_fields_not_recovered' if not fields else 'serializer_not_recovered'),
                           recovery_depth=depth,artifact_provenance='decompiled_source+unique_dispatch',
                           evidence=f'{mi.fqcn}.{mi.name} arg[{j}] -> {edge.dispatch_kind} -> '+((sm.fqcn+'.'+sm.name) if sm else sink))
                out.append(row)
    return out


def semantic_dedup_rows(rows: Sequence[dict]) -> List[dict]:
    """Auxiliary semantic view for aggregate measurement.

    Raw ``ch5_message_chains.csv`` remains occurrence-level audit evidence.  This
    view collapses repeated call sites only when their recovered transport,
    session/payload semantics, exact schema, transform stack, sink, endpoint,
    source class, evidence level, and stop boundary are identical.  It never
    upgrades evidence and reports the number of collapsed occurrences.
    """
    fields=('sample_id','set_name','category','technical_route','transport','session_semantics',
            'payload_semantics','source_type','schema_fields','serializer','encoding','compression','crypto',
            'transform_chain','network_sink','endpoint_if_available','evidence_level','stop_boundary','artifact_provenance','recovery_depth')
    groups={}
    for r in rows:
        k=tuple(str(r.get(x,'')) for x in fields)
        g=groups.get(k)
        if g is None:
            g=dict(r);g['occurrence_count']=1;groups[k]=g
        else:
            g['occurrence_count']=int(g.get('occurrence_count') or 1)+1
            # Keep compact, non-claiming provenance of alternate call sites.
            loc=f"{r.get('relative_path','')}:{r.get('line','')}"
            prev=str(g.get('dedup_other_locations',''))
            vals=[x for x in prev.split(';') if x]
            if loc and loc not in vals and len(vals)<20:vals.append(loc)
            g['dedup_other_locations']=';'.join(vals)
    return sorted(groups.values(),key=lambda r:(str(r.get('sample_id','')),str(r.get('transport','')),str(r.get('network_sink','')),str(r.get('endpoint_if_available','')),str(r.get('schema_fields',''))))


def recovery_depth_summary_rows(depth_rows: Sequence[dict]) -> List[dict]:
    """Aggregate recovery coverage without conflating coverage with accuracy."""
    groups={}
    scopes=[]
    for r in depth_rows:
        scopes.extend([
            ('category',str(r.get('category',''))),
            ('technical_route',str(r.get('technical_route','')) or 'unresolved'),
            ('packaging_class',str(r.get('packaging_class','')) or 'unknown'),
        ])
        for scope,value in scopes[-3:]:
            key=(str(r.get('set_name','')),scope,value)
            g=groups.setdefault(key,{'samples':0,**{f'L{i}':0 for i in range(6)},'complete':0,'bound':0,
                                     **{f'send_L{i}':0 for i in range(6)},'payload_send_bound':0,'payload_send_complete':0,
                                     'setup':0,'request_execution':0,'response_read':0,'request_preparation':0,
                                     'payload_send_sites':0})
            g['samples']+=1
            for i in range(6):g[f'L{i}']+=int(r.get(f'L{i}') or 0)
            for i in range(6):g[f'send_L{i}']+=int(r.get(f'payload_send_L{i}') or 0)
            g['complete']+=int(r.get('complete_chain_count') or 0)>0
            g['bound']+=int(r.get('bound_flow_count') or 0)>0 or int(r.get('complete_chain_count') or 0)>0
            g['payload_send_bound']+=int(r.get('payload_send_bound_flow_sample') or 0)>0
            g['payload_send_complete']+=int(r.get('payload_send_complete_chain_sample') or 0)>0
            g['setup']+=int(r.get('session_setup_count') or 0)>0
            g['request_execution']+=int(r.get('request_execution_sample') or 0)>0
            g['response_read']+=int(r.get('response_read_sample') or 0)>0
            g['request_preparation']+=int(r.get('request_preparation_count') or 0)>0
            g['payload_send_sites']+=int(r.get('payload_send_count') or 0)>0
    out=[]
    for (set_name,scope,value),g in sorted(groups.items()):
        n=g['samples']
        row={'set_name':set_name,'scope':scope,'scope_value':value,'sample_count':n}
        for i in range(6):
            row[f'L{i}_sample_count']=g[f'L{i}'];row[f'L{i}_sample_fraction']=g[f'L{i}']/n if n else 0
            row[f'payload_send_L{i}_sample_count']=g[f'send_L{i}']
            row[f'payload_send_L{i}_sample_fraction']=g[f'send_L{i}']/n if n else 0
        row.update(bound_flow_sample_count=g['bound'],complete_chain_sample_count=g['complete'],
                   payload_send_bound_sample_count=g['payload_send_bound'],
                   payload_send_complete_sample_count=g['payload_send_complete'],
                   session_setup_sample_count=g['setup'],request_execution_sample_count=g['request_execution'],
                   response_read_sample_count=g['response_read'],request_preparation_sample_count=g['request_preparation'],
                   payload_send_sample_count=g['payload_send_sites'],
                   claim_boundary='large-scale static recovery coverage; not algorithm precision/recall')
        out.append(row)
    return out


def _native_boundary_rows(sample_id,set_name,category,root:Path,route:str) -> List[dict]:
    out=[]
    libs=[]
    for base in (root/'resources',root):
        if not base.is_dir():continue
        for p in base.rglob('*.so'):
            low=p.name.lower()
            if any(x in low for x in ('rustdesk','flutter','rtc','zego','agora','nertc','webrtc','clink')):
                libs.append(str(p.relative_to(root)).replace('\\','/'))
    if not libs:return out
    # This is boundary evidence only. It must not be upgraded to bound_flow.
    if 'rustdesk' in route.lower() or ('flutter' in ' '.join(libs).lower() and any('rustdesk' in x.lower() for x in libs)):
        row=_row_base(sample_id,set_name,category,route,libs[0],0)
        row.update(transport='native/FFI transport boundary',session_semantics='',
                   payload_semantics='',payload_source='',source_type='unknown',network_sink='native_boundary',evidence_level='presence',
                   stop_boundary='native_boundary',artifact_provenance='native_library_inventory',recovery_depth='L0',
                   evidence=';'.join(sorted(set(libs))[:50]))
        out.append(row)
    return out


def message_chain_rows(sample_id: str, set_name: str, category: str, root, technical_route: str='') -> List[dict]:
    root=Path(root);route=_route_autodetect(root,category,technical_route)
    retrofit_specs=_retrofit_specs(root); retrofit_names={k[0] for k in retrofit_specs}
    blocks=[]
    candidate_tokens=(
        'RequestBody.create','toRequestBody(','.newCall(','newWebSocket(','WebSocket','sendMessage(',
        '.send(','publish(','joinChannel(','joinRoom(','enterRoom(','loginRoom(','createRTCRoom(','sendRoomMessage(','sendUserMessage(','sendCustom','sendStreamMessage(',
        'sendBroadcastMessage(','sendBarrageMessage(','publishData(','startPublishingStream(','createDataChannel(','addIceCandidate(',
        'setLocalDescription(','setRemoteDescription(','DataOutputStream','ServerConnection','mConnection.send(',
        'Socket','SSLSocket','DatagramSocket','MqttClient','MqttAsyncClient','MqttAndroidClient','.connect('
        ,'HttpURLConnection','HttpsURLConnection','getInputStream(','getErrorStream(','getResponseCode(','getOutputStream('
    )
    for p in _files(root):
        rel=str(p.relative_to(root)).replace('\\','/')
        # A small number of SDK-owned files implement real HTTP request/response
        # behavior (for example media upload/download). Keep those typed HTTP
        # boundaries visible while continuing to exclude their unrelated helper
        # and telemetry code from application-flow recovery.
        try:
            probe=p.read_text(encoding='utf-8',errors='ignore')
        except OSError:
            continue
        third_party = _third_party_file(rel) or _obvious_third_party_source(rel)
        sdk_http_boundary = third_party and bool(re.search(
            r'\b(?:HttpURLConnection|HttpsURLConnection)\b', probe) and
            re.search(r'\.(?:connect|getInputStream|getErrorStream|getResponseCode|getOutputStream)\s*\(', probe))
        # Application flow is the default. Third-party source may define the sink
        # API, but merely living in an SDK is not enough to create a chain. For
        # SDK files, only concrete, typed HttpURLConnection operations are kept.
        if third_party and not sdk_http_boundary:continue
        if p.stat().st_size>4_000_000:continue
        if not any(tok in probe for tok in candidate_tokens) and not any(re.search(r'\b'+re.escape(name)+r'\s*\(',probe) for name in retrofit_names):continue
        blocks.extend(_method_blocks(p,root))
    # Expand into callers of proven simple wrappers.  This keeps scanning sink-driven:
    # files unrelated to a concrete sink/wrapper are never pulled into the slice.
    known_paths={b.rel for b in blocks}
    wrappers=_wrapper_summaries(blocks)
    for _round in range(8):
        names={k[0] for k in wrappers}; added=[]
        if not names:break
        caller_pattern=re.compile(r'\b(?:'+ '|'.join(re.escape(name) for name in sorted(names,key=len,reverse=True)) + r')\s*\(')
        for p in _files(root):
            rel=str(p.relative_to(root)).replace('\\','/')
            if rel in known_paths or _third_party_file(rel) or _obvious_third_party_source(rel):continue
            try:probe=p.read_text(encoding='utf-8',errors='ignore')
            except OSError:continue
            if caller_pattern.search(probe):
                bs=_method_blocks(p,root)
                if bs:added.extend(bs);known_paths.add(rel)
        if not added:break
        blocks.extend(added);new_wrappers=_wrapper_summaries(blocks)
        if set(new_wrappers)==set(wrappers):
            wrappers=new_wrappers;break
        wrappers=new_wrappers
    retrofit_base=''; retrofit_converter=''
    from .ch5_http_urlconnection import http_urlconnection_rows
    rows=[]
    for b in blocks:
        if (_third_party_file(b.rel) or _obvious_third_party_source(b.rel)):
            rows.extend(http_urlconnection_rows(b,root,sample_id,set_name,category,route))
            continue
        rows.extend(_session_setup_rows(b,root,sample_id,set_name,category,route))
        rows.extend(_rtc_media_publish_rows(b,root,sample_id,set_name,category,route))
        rows.extend(_http_rows(b,root,sample_id,set_name,category,route))
        rows.extend(http_urlconnection_rows(b,root,sample_id,set_name,category,route))
        retrofit_rows=_retrofit_rows(b,root,sample_id,set_name,category,route,retrofit_specs,retrofit_base,retrofit_converter)
        rows.extend(retrofit_rows)
        rows.extend(_retrofit_execution_rows(b,retrofit_rows,sample_id,set_name,category,route))
        rows.extend(_direct_ws_rows(b,root,sample_id,set_name,category,route,wrappers))
        rows.extend(_socket_rows(b,root,sample_id,set_name,category,route))
        if 'nfcgate' in route.lower() or 'de/tu_darmstadt/seemoo/nfcgate' in b.text.lower() or 'ServerConnection' in b.text:
            rows.extend(_nfcgate_rows(b,root,sample_id,set_name,category,route))
    from .ch5_http_urlconnection import cross_method_output_rows, cross_method_parameter_output_rows
    rows.extend(cross_method_output_rows(blocks,root,sample_id,set_name,category,route))
    rows.extend(cross_method_parameter_output_rows(blocks,root,sample_id,set_name,category,route))
    rows.extend(_interproc_wrapper_rows(root,sample_id,set_name,category,route))
    rows.extend(_native_boundary_rows(sample_id,set_name,category,root,route))
    # De-duplicate exact sink/evidence rows and prefer deepest recovery.
    rank={'L0':0,'L1':1,'L2':2,'L3':3,'L4':4,'L5':5}
    best={}
    for r in rows:
        key=(r['relative_path'],r['line'],r['network_sink'],r['endpoint_if_available'],r['schema_fields'],r['payload_source'])
        if key not in best or rank.get(r['recovery_depth'],0)>rank.get(best[key]['recovery_depth'],0):best[key]=r
    from .ch5_provenance import qualify_field_sources
    return sorted(qualify_field_sources(list(best.values()),root),key=lambda r:(r['relative_path'],int(r.get('line') or 0),r['network_sink']))


def recovery_depth_row(sample_id: str,set_name: str,category: str,technical_route: str,rows: Sequence[dict],root=None) -> dict:
    levels={f'L{i}':0 for i in range(6)}
    levels['L0']=1
    maxd=0
    for r in rows:
        d=r.get('recovery_depth','L0')
        try:n=int(d[1:])
        except Exception:n=0
        maxd=max(maxd,n)
        for i in range(1,n+1):levels[f'L{i}']=1
    ev={k:0 for k in ('presence','reachable_use','bound_flow','complete_chain')}
    for r in rows:
        if r.get('evidence_level') in ev:ev[r['evidence_level']]+=1
    boundaries={r.get('stop_boundary','') for r in rows if r.get('stop_boundary')}
    setup_rows=[r for r in rows if r.get('communication_stage')=='session_setup']
    request_rows=[r for r in rows if r.get('communication_stage')=='request_execution']
    response_rows=[r for r in rows if r.get('communication_stage')=='response_read']
    preparation_rows=[r for r in rows if r.get('communication_stage') in {'request_preparation','request_api_invocation'}]
    send_rows=[r for r in rows if r.get('communication_stage')=='payload_send']
    send_bound=[r for r in send_rows if r.get('evidence_level') in {'bound_flow','complete_chain'}]
    send_complete=[r for r in send_rows if r.get('evidence_level')=='complete_chain']
    send_depth=max((int(str(r.get('recovery_depth','L0'))[1:]) for r in send_rows if str(r.get('recovery_depth','L0')).startswith('L')),default=0)
    route=technical_route or (_route_autodetect(Path(root),category,'') if root else '')
    packaging='ordinary_java'
    if root:
        root=Path(root)
        if list((root/'resources').rglob('libflutter.so')) if (root/'resources').is_dir() else []:packaging='Flutter'
        if any(r.get('stop_boundary')=='native_boundary' for r in rows):packaging='native_heavy' if packaging!='Flutter' else 'Flutter+native'
        if not _files(root):boundaries.add('decompilation_loss')
        elif not rows:boundaries.add('algorithm_gap')
        if any(p.stat().st_size>4_000_000 for p in _files(root) if p.is_file()):boundaries.add('resource_cap')
        # common packer/dynamic loader markers are descriptive only
        txt=' '.join(p.name.lower() for p in (root/'resources').rglob('*.so')) if (root/'resources').is_dir() else ''
        if any(x in txt for x in ('jiagu','shell','secneo','bangcle')):packaging='packed_or_protected'
    return {'sample_id':sample_id,'set_name':set_name,'category':category,'technical_route':route,'packaging_class':packaging,
            **levels,'max_recovery_depth':f'L{maxd}','message_chain_count':len(rows),
            'session_setup_count':len(setup_rows),'payload_send_count':len(send_rows),
            'request_execution_count':len(request_rows),'response_read_count':len(response_rows),
            'request_preparation_count':len(preparation_rows),
            'payload_send_bound_flow_count':len(send_bound),'payload_send_complete_chain_count':len(send_complete),
            'payload_send_max_recovery_depth':f'L{send_depth}',
            'payload_send_bound_flow_sample':int(bool(send_bound)),
            'payload_send_complete_chain_sample':int(bool(send_complete)),
            'request_execution_sample':int(bool(request_rows)),
            'response_read_sample':int(bool(response_rows)),
            **{f'payload_send_L{i}':int(bool(send_rows) and send_depth>=i) for i in range(6)},
            'presence_count':ev['presence'],'reachable_use_count':ev['reachable_use'],'bound_flow_count':ev['bound_flow'],'complete_chain_count':ev['complete_chain'],
            'stop_boundaries':';'.join(sorted(boundaries)),
            'claim_boundary':'depth is monotonic static recovery coverage; missing deeper levels do not prove runtime absence'}


def failure_taxonomy_rows(depth_rows: Sequence[dict]) -> List[dict]:
    counts={}
    for r in depth_rows:
        bs=[x for x in str(r.get('stop_boundaries','')).split(';') if x] or (['no_network_sink_recovered'] if not r.get('L1') else [])
        for b in bs:
            k=(r.get('set_name',''),r.get('category',''),r.get('technical_route',''),r.get('packaging_class',''),b)
            counts.setdefault(k,set()).add(r.get('sample_id',''))
    return [{'set_name':k[0],'category':k[1],'technical_route':k[2],'packaging_class':k[3],'failure_or_boundary':k[4],'sample_count':len(v),
             'claim_boundary':'descriptive static-analysis stop/boundary taxonomy; not proof of runtime behavior absence'} for k,v in sorted(counts.items())]
