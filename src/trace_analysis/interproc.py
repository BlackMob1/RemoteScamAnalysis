"""Conservative whole-project interprocedural value-flow summaries.

This module never executes analyzed code.  It builds a bounded application-source
method graph and propagates *formal-parameter* dependencies to convergence.  The
analysis is deliberately proof-oriented:

* direct/static calls are followed only when the target method is uniquely resolved;
* virtual/interface dispatch is followed only when class-hierarchy analysis leaves a
  single concrete application implementation for the observed arity;
* reflection is followed only for literal Class.forName/Foo.class + literal
  getMethod/getDeclaredMethod + the matching Method.invoke in one method;
* ambiguous reflection, proxies, dynamic class/method names and unresolved receivers
  are counted as boundaries rather than guessed;
* cycles are handled by a finite fixed point.  There is no semantic "N call hop"
  limit, but resource caps protect large corpora and are surfaced in the summary.

The summaries are reused by strict data-flow recovery and message-chain recovery so
large runs do not parse the application tree twice.
"""
from __future__ import annotations

import hashlib
import os
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from .artifacts import ArtifactPath
from .constants import NETWORK_SINK_PATTERNS
from .scanner import _method_ranges, _reference_file, _third_party_file
from .source_lex import lexical_spans
from .transport import network_sink_allowed, receiver_types, typed_sink
from .util import safe_rel

ID = r'[A-Za-z_$][\w$]*'
CALL_RE = re.compile(r'(?<![\w$])(?P<full>(?:(?:this|super|[A-Za-z_$][\w$]*)\.)*(?P<name>[A-Za-z_$][\w$]*))\s*\(')
NEW_CALL_RE = re.compile(r'\bnew\s+(?P<cls>[A-Za-z_$][\w.$]*)\s*\([^;{}]{0,1200}?\)\s*\.\s*(?P<name>[A-Za-z_$][\w$]*)\s*\(')
ASSIGN_RE = re.compile(r'(?m)(?:\b(?:final\s+)?[\w.$<>?,\[\]]+\s+)?(?P<lhs>[A-Za-z_$][\w$]*)\s*=\s*(?P<rhs>[^;\n]{1,4000});')
RETURN_RE = re.compile(r'\breturn\s+(?P<expr>[^;\n]{1,4000})\s*;')
JAVA_LOCAL_RE = re.compile(r'\b(?P<type>[A-Za-z_$][\w.$]*(?:<[^;=()\n]{0,500}>)?(?:\[\])?)\s+(?P<var>[A-Za-z_$][\w$]*)\s*(?=[=;,)])')
KOTLIN_LOCAL_RE = re.compile(r'\b(?:val|var)\s+(?P<var>[A-Za-z_$][\w$]*)\s*:\s*(?P<type>[A-Za-z_$][\w.$<>?]*)')
CLASS_RE = re.compile(r'\b(?P<kind>class|interface|object)\s+(?P<name>[A-Za-z_$][\w$]*)(?P<tail>[^\{\n]{0,500})\{')
PKG_RE = re.compile(r'(?m)^\s*package\s+([\w.]+)\s*;?')
IMPORT_RE = re.compile(r'(?m)^\s*import\s+(?:static\s+)?([\w.$]+)\s*;?')
SKIP_CALL_NAMES = {'if','for','while','switch','catch','try','else','do','synchronized','return','throw','new','super','this','when'}
APP_SCOPE_DENY_PREFIXES=('android.','androidx.','java.','javax.','kotlin.','kotlinx.','com.google.','io.flutter.','org.jetbrains.','org.intellij.')

MAX_FILES = int(os.environ.get('TRACE_INTERPROC_MAX_FILES','4500'))
MAX_METHODS = int(os.environ.get('TRACE_INTERPROC_MAX_METHODS','30000'))
MAX_CALLS = int(os.environ.get('TRACE_INTERPROC_MAX_CALLS','240000'))
MAX_FILE_BYTES = int(os.environ.get('TRACE_INTERPROC_MAX_FILE_BYTES',str(4*1024*1024)))
MAX_PATHS_PER_PARAM = int(os.environ.get('TRACE_INTERPROC_MAX_PATHS_PER_PARAM','8'))
MAX_ANALYSIS_SECONDS = float(os.environ.get('TRACE_INTERPROC_MAX_SECONDS','18'))


def _masked(text: str) -> str:
    """Blank comments and literals while preserving offsets/newlines."""
    chars=list(text)
    javascript=False
    for a,b,_kind in lexical_spans(text,javascript):
        for i in range(a,b):
            if chars[i] not in '\r\n': chars[i]=' '
    return ''.join(chars)


def _split_args(raw: str):
    out=[];cur=[];depth=0;quote=None;esc=False
    for ch in raw:
        if quote:
            cur.append(ch)
            if esc:esc=False
            elif ch=='\\':esc=True
            elif ch==quote:quote=None
        elif ch in {'"',"'",'`'}:quote=ch;cur.append(ch)
        elif ch in '([{<':depth+=1;cur.append(ch)
        elif ch in ')]}>':depth=max(0,depth-1);cur.append(ch)
        elif ch==',' and depth==0:out.append(''.join(cur).strip());cur=[]
        else:cur.append(ch)
    if cur or raw.strip():out.append(''.join(cur).strip())
    return out


def _matching_paren(code: str, opening: int, limit=24000):
    depth=0
    for i,ch in enumerate(code[opening:min(len(code),opening+limit)],opening):
        if ch=='(':depth+=1
        elif ch==')':
            depth-=1
            if depth==0:return i+1
    return None


def _matching_brace(code: str, opening: int, limit=2_000_000):
    depth=0
    for i,ch in enumerate(code[opening:min(len(code),opening+limit)],opening):
        if ch=='{':depth+=1
        elif ch=='}':
            depth-=1
            if depth==0:return i+1
    return None


def _simple_type(t: str) -> str:
    t=re.sub(r'<.*?>','',str(t or '')).replace('[]','').replace('?','').strip()
    return t.rsplit('.',1)[-1]


def _resolve_type(name: str, package: str, imports: dict[str,str], classes: dict[str,'ClassInfo']):
    raw=re.sub(r'<.*?>','',str(name or '')).replace('[]','').replace('?','').strip()
    if not raw:return ''
    if raw in classes:return raw
    simple=raw.rsplit('.',1)[-1]
    if simple in imports and imports[simple] in classes:return imports[simple]
    same=(package+'.'+simple) if package else simple
    if same in classes:return same
    matches=[x for x in classes if x.rsplit('.',1)[-1]==simple]
    return matches[0] if len(matches)==1 else ''


def _proto_top_level_fields(body: str):
    """Parse field names from top-level protobuf statements only.

    Works for both compact one-line and formatted .proto files while excluding nested
    message/oneof/map-entry blocks from the enclosing message.  This is intentionally
    a small schema parser, not a full protobuf compiler.
    """
    fld_re=re.compile(r'^\s*(?:optional\s+|required\s+|repeated\s+)?(?:map\s*<[^>]+>|[A-Za-z_$][\w.$<>]*)\s+([A-Za-z_$][\w$]*)\s*=\s*\d+\b')
    code=_masked(body);fields=set();depth=0;start=0
    for i,ch in enumerate(code):
        if ch=='{':depth+=1
        elif ch=='}':depth=max(0,depth-1)
        elif ch==';' and depth==0:
            stmt=body[start:i].strip();start=i+1
            m=fld_re.match(stmt)
            if m:fields.add(m.group(1))
    return fields


def _proto_schema_from_root(root):
    """Parse application-owned .proto schemas without assuming generated-code layout.

    Returns (exact_fqcn_fields, unique_simple_fields).  Simple-name fallback is emitted
    only when that message name occurs in exactly one application-owned schema.  This
    avoids binding unrelated generated classes that merely share a common message name.
    """
    exact=defaultdict(set); defs=defaultdict(list)
    msg_re=re.compile(r'\bmessage\s+([A-Za-z_$][\w$]*)\s*\{')
    for p in ArtifactPath(root).rglob('*.proto'):
        if not p.is_file():continue
        rel=safe_rel(p,root);low=rel.lower().replace('\\','/')
        if _third_party_file(rel) or _reference_file(rel) or '/google/protobuf/' in '/'+low:continue
        try:
            if p.stat().st_size>MAX_FILE_BYTES:continue
            text=p.read_text(encoding='utf-8',errors='replace')
        except OSError:continue
        code=_masked(text)
        pkgm=re.search(r'(?m)^\s*package\s+([A-Za-z_$][\w$.]*)\s*;',code)
        jpm=re.search(r'(?m)^\s*option\s+java_package\s*=\s*["\']([^"\']+)["\']\s*;',text)
        pkg=(jpm.group(1) if jpm else (pkgm.group(1) if pkgm else ''))
        for mm in msg_re.finditer(code):
            opening=code.find('{',mm.start());end=_matching_brace(code,opening)
            if not end:continue
            body=text[opening+1:end-1];fields=frozenset(_proto_top_level_fields(body))
            if not fields:continue
            name=mm.group(1);defs[name].append(fields)
            if pkg:exact[pkg+'.'+name].update(fields)
    unique={}
    for name,items in defs.items():
        # A simple name is safe only when it has one schema definition in the app.
        if len(items)==1:unique[name]=set(items[0])
    return dict(exact),unique


def _transform_label(full: str, recv_type='', proto_types=()):
    low=full.lower(); typ=_simple_type(recv_type).lower(); proto_simple={_simple_type(x) for x in proto_types}
    if any(x in low for x in ('tojson','writevalueasstring','encodetostring')) or (typ=='gson' and low.endswith('.tojson')):
        return 'serializer:'+full, 'serializer'
    if low.endswith('.tostring'):
        return 'serialize_like:'+full, 'serializer_like'
    # toByteArray is extremely common outside protobuf (ByteArrayOutputStream, buffers,
    # etc.).  Treat it as protobuf serialization only when the receiver type is tied to
    # an application-owned protobuf schema.
    if low.endswith('.tobytearray') and _simple_type(recv_type) in proto_simple:
        return 'serializer:protobuf.toByteArray', 'serializer'
    if low.endswith('.getbytes'):
        return 'bytes:'+full, 'encoding'
    if 'base64' in low or low.endswith('.encodebase64') or low.endswith('.decodebase64'):
        return 'encoding:'+full, 'encoding'
    if 'cipher.dofinal' in low or re.search(r'(^|\.)(?:encrypt|decrypt|aes|rsa|des|sm4|sm2|chacha\w*|crypt)\b',low):
        return 'crypto:'+full, 'crypto'
    if re.search(r'(^|\.)(?:gzip|deflate|compress)\b',low):
        return 'compression:'+full, 'compression'
    return 'call:'+full, 'unknown_call'


def _sink_kind(line, types=None):
    code=line;low=code.lower();types=types or {}
    for proto,pats in NETWORK_SINK_PATTERNS.items():
        for pat in pats:
            if pat.lower() in low and network_sink_allowed(code,proto,types):
                return proto,pat
    typed=typed_sink(line,types)
    if typed:return typed,'typed_transport_send'
    if network_sink_allowed(line,'socket_send',types) and re.search(r'\.(?:send|write)\s*\(',line):
        return 'socket_send','typed_transport_send'
    return None,None


def _sink_expr(line, pat):
    if pat=='typed_transport_send':
        m=re.search(r'\b(?:this\.)?[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\s*\.\s*(?:send|sendText|write|publish)\s*\((.*)\)',line,re.S)
        return m.group(1) if m else line
    i=line.lower().find(pat.lower())
    if i<0:return line
    opening=line.find('(',i)
    if opening<0:return line
    end=_matching_paren(line,opening)
    return line[opening+1:end-1] if end else line[opening+1:]


@dataclass
class ClassInfo:
    fqcn:str
    simple:str
    package:str
    kind:str
    bases:list[str]=field(default_factory=list)
    rel:str=''

@dataclass
class MethodInfo:
    mid:str
    rel:str
    path:object
    package:str
    imports:dict
    fqcn:str
    class_kind:str
    name:str
    arity:int
    params:list[str]
    param_types:list[str]
    start:int
    end:int
    text:str
    code:str
    local_types:dict=field(default_factory=dict)
    calls:list=field(default_factory=list)
    direct_sink_paths:dict=field(default_factory=dict)  # param idx -> list path dict
    return_paths:dict=field(default_factory=dict)       # param idx -> path descriptor

@dataclass
class CallEdge:
    caller:str
    pos:int
    full:str
    name:str
    args:list[str]
    target:str=''
    dispatch_kind:str='unresolved'
    candidate_count:int=0
    evidence:str=''


class ProjectFlowIndex:
    def __init__(self, root):
        self.root=ArtifactPath(root);self.classes={};self.methods={};self.by_class_name=defaultdict(list)
        self.class_children=defaultdict(set);self.simple_classes=defaultdict(list);self._desc_cache={};self._method_resolve_cache={}
        self.summary=defaultdict(list);self.return_summary=defaultdict(list)
        self.proto_exact_fields,self.proto_simple_fields=_proto_schema_from_root(self.root)
        self.proto_type_tokens=set(self.proto_exact_fields)|set(self.proto_simple_fields)
        self.stats=defaultdict(int);self.truncated=False;self.started=time.monotonic();self._build()

    def _time_ok(self):
        if time.monotonic()-self.started>MAX_ANALYSIS_SECONDS:
            self.truncated=True;self.stats['time_cap_hit']=1;return False
        return True

    def _application_package_seeds(self):
        """Derive application-controlled package roots without sample-specific names.

        Decoded manifests provide the strongest seeds.  A dotted directory name is a
        fallback for historical corpora whose AndroidManifest.xml is still binary.
        This scope is only an optimization for the advanced call graph; if no reliable
        seed is found the analyzer falls back to the full non-third-party source set.
        """
        seeds=set()
        mp=''
        manifest=self.root/'resources'/'AndroidManifest.xml'
        try:
            if manifest.is_file():
                raw=manifest.read_text(encoding='utf-8',errors='ignore')
                m=re.search(r'\bpackage\s*=\s*["\']([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){1,})["\']',raw)
                if m:mp=m.group(1);seeds.add(mp)
                for cm in re.finditer(r'android:name\s*=\s*["\']([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){1,})["\']',raw):
                    fq=cm.group(1)
                    if fq.startswith(APP_SCOPE_DENY_PREFIXES):continue
                    last=fq.rsplit('.',1)[-1]
                    # Permissions/actions are usually uppercase constants or lowercase
                    # dotted tokens; component classes normally contain a class-like
                    # final segment. Keep explicit app-package names regardless.
                    if (mp and fq.startswith(mp+'.')) or re.search(r'[A-Z$]',last):
                        seeds.add(fq.rsplit('.',1)[0])
        except OSError:pass
        base=Path(str(self.root)).name
        if re.fullmatch(r'[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){2,}',base) and not base.startswith(APP_SCOPE_DENY_PREFIXES):
            seeds.add(base)
        return tuple(sorted(x for x in seeds if x and not x.startswith(APP_SCOPE_DENY_PREFIXES)))

    def _scope_file_data(self,file_data):
        seeds=self._application_package_seeds();self.stats['application_scope_seed_count']=len(seeds)
        if not seeds:
            self.stats['application_scope_mode']='fallback_all_nonthirdparty'
            return file_data
        selected=set()
        rel_to_idx={d[1]:i for i,d in enumerate(file_data)}
        fq_to_rel={c.fqcn:d[1] for d in file_data for _pos,c in d[6]}
        for d in file_data:
            pkg=d[4]
            if any(pkg==s or pkg.startswith(s+'.') for s in seeds):selected.add(d[1])
        # Follow explicit application imports to convergence. A resource cap is
        # applied afterwards and reported; a fixed import-hop count would silently
        # drop long but otherwise resolvable application wrapper chains.
        pending=deque(sorted(selected))
        while pending:
            rel=pending.popleft();d=file_data[rel_to_idx[rel]]
            for fq in d[5].values():
                target=fq_to_rel.get(fq)
                if target and target not in selected:
                    selected.add(target);pending.append(target)
        # If seeds exist but no matching decoded source exists, do not silently drop
        # the graph: fall back to the original safe set.
        if not selected:
            self.stats['application_scope_mode']='seed_no_source_match_fallback_all'
            return file_data
        self.stats['application_scope_mode']='manifest_or_root_seed_plus_import_closure'
        self.stats['application_scope_selected_files']=len(selected)
        self.stats['application_scope_excluded_files']=max(0,len(file_data)-len(selected))
        return [d for d in file_data if d[1] in selected]

    def _build(self):
        files=[]
        seeds=self._application_package_seeds()
        for p in self.root.rglob('*'):
            if not self._time_ok():break
            if not p.is_file() or p.suffix.lower() not in {'.java','.kt'}:continue
            rel=safe_rel(p,self.root)
            if _third_party_file(rel) or _reference_file(rel):continue
            try:
                if p.stat().st_size>MAX_FILE_BYTES:
                    self.truncated=True;self.stats['source_size_cap_hit']+=1;continue
            except OSError:continue
            files.append(p)
        self.stats['source_files_considered']=len(files)
        # Derive scope before spending the method-graph file budget. Source-tree
        # order (often thousands of SDK or unrelated classes first) is not an
        # application ownership signal. Reading package/import headers is much
        # cheaper than lexing every method of those unrelated files.
        def priority(p):
            rel='/'+safe_rel(p,self.root).replace('\\','/')
            return (not any('/'+s.replace('.','/')+'/' in rel for s in seeds),rel)
        files.sort(key=priority)
        headers=[];source_text={}
        for p in files:
            if not self._time_ok():break
            try:text=p.read_text(encoding='utf-8',errors='replace')
            except OSError:
                self.stats['source_read_failures']+=1;continue
            rel=safe_rel(p,self.root);source_text[rel]=text
            # A package/import declaration belongs to the compilation-unit
            # header. If a long comment fills the probe, read the full unit so
            # it cannot silently remove an application package from scope.
            header=_masked(text[:65536])
            if len(text)>65536 and not PKG_RE.search(header):header=_masked(text)
            package=(PKG_RE.search(header).group(1) if PKG_RE.search(header) else '')
            imports={x.rsplit('.',1)[-1]:x for x in IMPORT_RE.findall(header) if not x.endswith('.*')}
            decls=[]
            for cm in CLASS_RE.finditer(header):
                name=cm.group('name');fq=(package+'.'+name) if package else name
                decls.append((cm.start(),ClassInfo(fq,name,package,cm.group('kind'),[],rel)))
            if not decls:
                ci=ClassInfo((package+'.'+p.stem) if package else p.stem,p.stem,package,'class',[],rel)
                decls=[(0,ci)]
            headers.append((p,rel,'','',package,imports,decls))
        scoped=self._scope_file_data(headers)
        self.stats['application_scope_files_before_cap']=len(scoped)
        if len(scoped)>MAX_FILES:
            self.truncated=True;self.stats['file_cap_hit']=1
            self.stats['source_files_omitted_by_cap']=len(scoped)-MAX_FILES
            scoped=scoped[:MAX_FILES]
        self.stats['source_files']=len(scoped)
        file_data=[]
        for p,rel,_text,_code,_package,_imports,_decls in scoped:
            if not self._time_ok():break
            text=source_text[rel]
            code=_masked(text)
            package=(PKG_RE.search(code).group(1) if PKG_RE.search(code) else '')
            imports={x.rsplit('.',1)[-1]:x for x in IMPORT_RE.findall(code) if not x.endswith('.*')}
            decls=[]
            for cm in CLASS_RE.finditer(code):
                simple=cm.group('name');fq=(package+'.'+simple) if package else simple;tail=cm.group('tail') or ''
                bases=[]
                ex=re.search(r'\bextends\s+([\w.$]+)',tail)
                if ex:bases.append(ex.group(1))
                im=re.search(r'\bimplements\s+([^\{]+)',tail)
                if im:bases.extend(x.strip() for x in im.group(1).split(',') if re.fullmatch(r'[\w.$]+',x.strip()))
                # Kotlin "class X : Base(), Interface".
                km=re.search(r':\s*([^\{]+)',tail)
                if km:
                    for x in _split_args(km.group(1)):
                        n=re.match(r'([A-Za-z_$][\w.$]*)',x.strip())
                        if n:bases.append(n.group(1))
                ci=ClassInfo(fq,simple,package,cm.group('kind'),bases,rel);self.classes[fq]=ci;decls.append((cm.start(),ci))
            file_data.append((p,rel,text,code,package,imports,decls))
        # Fast type-resolution indexes are critical on large decompiled trees.
        for fq in self.classes:
            self.simple_classes[fq.rsplit('.',1)[-1]].append(fq)
        # resolve hierarchy after all classes known
        imports_by_rel={d[1]:d[5] for d in file_data}
        for ci in self.classes.values():
            resolved=[]
            imports=imports_by_rel.get(ci.rel,{})
            for b in ci.bases:
                q=self._resolve_type_fast(b,ci.package,imports)
                if q:resolved.append(q);self.class_children[q].add(ci.fqcn)
            ci.bases=resolved
        method_file_data=file_data
        for p,rel,text,code,package,imports,decls in method_file_data:
            if not self._time_ok():break
            ranges=_method_ranges(text)
            for a,b,name in ranges:
                if len(self.methods)>=MAX_METHODS:self.truncated=True;self.stats['method_cap_hit']=1;break
                ci=None
                for pos,c in decls:
                    if pos<=a:ci=c
                    else:break
                if ci is None:continue
                header=text[a:min(b,a+3000)]
                nm=re.search(r'\b'+re.escape(name)+r'\s*\(',header)
                if not nm:continue
                op=a+nm.end()-1;cl=_matching_paren(text,op)
                if not cl or cl>b:continue
                raw=text[op+1:cl-1];parts=_split_args(raw);params=[];ptypes=[]
                for part in parts:
                    part=re.sub(r'@[\w.$]+(?:\s*\([^)]*\))?\s*','',part).strip()
                    if not part:continue
                    km=re.match(r'([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w.$<>?\[\]]*)',part)
                    if km:params.append(km.group(1));ptypes.append(km.group(2));continue
                    ids=re.findall(ID,part.replace('...',' '))
                    if not ids:params=[];ptypes=[];break
                    params.append(ids[-1]);ptypes.append(ids[-2] if len(ids)>=2 else '')
                mid=f'{rel}::{ci.fqcn}::{name}/{len(params)}@{a}'
                body=text[a:b];bcode=code[a:b]
                local={}
                for n,t in zip(params,ptypes):local[n]=t
                for m in JAVA_LOCAL_RE.finditer(bcode):local.setdefault(m.group('var'),m.group('type'))
                for m in KOTLIN_LOCAL_RE.finditer(bcode):local.setdefault(m.group('var'),m.group('type'))
                # also fields visible in the file; local/params override these.
                for m in JAVA_LOCAL_RE.finditer(code):local.setdefault(m.group('var'),m.group('type'))
                mi=MethodInfo(mid,rel,p,package,imports,ci.fqcn,ci.kind,name,len(params),params,ptypes,a,b,body,bcode,local)
                self.methods[mid]=mi;self.by_class_name[(ci.fqcn,name,len(params))].append(mid)
        self.stats['classes']=len(self.classes);self.stats['methods']=len(self.methods)
        self._extract_calls_and_local_summaries()
        self._fixed_return_point()
        self._refresh_direct_sink_paths()
        self._fixed_point()

    def _resolve_type_fast(self,name,package,imports):
        raw=re.sub(r'<.*?>','',str(name or '')).replace('[]','').replace('?','').strip()
        if not raw:return ''
        if raw in self.classes:return raw
        simple=raw.rsplit('.',1)[-1]
        imp=imports.get(simple,'') if imports else ''
        if imp in self.classes:return imp
        same=(package+'.'+simple) if package else simple
        if same in self.classes:return same
        matches=self.simple_classes.get(simple,())
        return matches[0] if len(matches)==1 else ''

    def _descendants(self,fqcn):
        cached=self._desc_cache.get(fqcn)
        if cached is not None:return cached
        out=set();q=list(self.class_children.get(fqcn,()))
        while q:
            x=q.pop()
            if x in out:continue
            out.add(x);q.extend(self.class_children.get(x,()))
        frozen=tuple(sorted(out));self._desc_cache[fqcn]=frozen
        return frozen

    def _resolve_class_method(self,fqcn,name,arity,virtual=False):
        key=(fqcn,name,arity,bool(virtual));cached=self._method_resolve_cache.get(key)
        if cached is not None:return list(cached)
        cands=list(self.by_class_name.get((fqcn,name,arity),()))
        if virtual:
            for sub in self._descendants(fqcn):cands.extend(self.by_class_name.get((sub,name,arity),()))
        # inherited method only if not overridden/duplicated and exact class has none
        if not cands:
            ci=self.classes.get(fqcn)
            for base in (ci.bases if ci else []):cands.extend(self.by_class_name.get((base,name,arity),()))
        ans=tuple(sorted(set(cands)));self._method_resolve_cache[key]=ans
        return list(ans)

    def _local_allocation_type(self,mi,var,pos=None):
        """Return an exact locally allocated runtime type when it is provable.

        Only assignments before the call are considered. Every reaching lexical
        assignment to the receiver must be `new SameConcreteType(...)`; any factory,
        alias, parameter value, field load, or differing allocation makes it unknown.
        This is intentionally much narrower than general points-to analysis, but safely
        resolves a common obfuscation/interface-dispatch pattern.
        """
        upto=len(mi.code) if pos is None else max(0,int(pos));types=[]
        for m in ASSIGN_RE.finditer(mi.code[:upto]):
            if m.group('lhs')!=var:continue
            rhs=mi.code[m.start('rhs'):m.end('rhs')].strip()
            nm=re.match(r'(?:\([^)]{1,200}\)\s*)?new\s+([A-Za-z_$][\w.$]*)\s*\(',rhs)
            if not nm:return ''
            q=self._resolve_type_fast(nm.group(1),mi.package,mi.imports)
            if not q:return ''
            types.append(q)
        return types[0] if types and len(set(types))==1 else ''

    def _resolve_edge(self,mi,full,name,args,pos=None):
        if name in SKIP_CALL_NAMES:return '', 'ignored', 0, ''
        if '.' not in full:
            c=self._resolve_class_method(mi.fqcn,name,len(args),virtual=False)
            return (c[0],'direct_same_class',1,mi.fqcn) if len(c)==1 else ('','ambiguous_or_unresolved',len(c),mi.fqcn)
        owner=full.rsplit('.',1)[0]
        if owner=='this':
            c=self._resolve_class_method(mi.fqcn,name,len(args),virtual=False)
            return (c[0],'direct_this',1,mi.fqcn) if len(c)==1 else ('','ambiguous_or_unresolved',len(c),mi.fqcn)
        if owner=='super':
            c=[]
            for b in self.classes.get(mi.fqcn,ClassInfo('','','','')).bases:c+=self._resolve_class_method(b,name,len(args),virtual=False)
            return (c[0],'direct_super',1,'super') if len(set(c))==1 else ('','ambiguous_super',len(set(c)),'super')
        first=owner.removeprefix('this.').split('.')[0]
        # Static/class-qualified call.
        q=self._resolve_type_fast(first,mi.package,mi.imports)
        if q and first not in mi.local_types:
            c=self._resolve_class_method(q,name,len(args),virtual=False)
            return (c[0],'static_exact',1,q) if len(c)==1 else ('','ambiguous_static',len(c),q)
        alloc=self._local_allocation_type(mi,first,pos)
        if alloc:
            c=self._resolve_class_method(alloc,name,len(args),virtual=False)
            if len(c)==1:return c[0],'virtual_allocation_exact',1,alloc
        typ=mi.local_types.get(first,'');q=self._resolve_type_fast(typ,mi.package,mi.imports)
        if q:
            c=self._resolve_class_method(q,name,len(args),virtual=True)
            kind='virtual_unique' if len(c)==1 else 'virtual_ambiguous'
            return (c[0],kind,1,q) if len(c)==1 else ('',kind,len(c),q)
        return '', 'receiver_type_unresolved', 0, owner

    def _extract_reflection(self,mi):
        text=mi.text;code=mi.code;class_vars={};method_vars={};edges=[]
        # Literal Class.forName and Foo.class assignments.
        for m in re.finditer(r'\b(?:Class(?:\s*<[^;=]+>)?\s+)?(?P<v>'+ID+r')\s*=\s*Class\s*\.\s*forName\s*\(\s*["\'](?P<c>[\w.$]+)["\']\s*\)\s*;',text):
            class_vars[m.group('v')]=m.group('c')
        for m in re.finditer(r'\b(?:Class(?:\s*<[^;=]+>)?\s+)?(?P<v>'+ID+r')\s*=\s*(?P<c>[\w.$]+)\s*\.\s*class\s*;',text):
            q=self._resolve_type_fast(m.group('c'),mi.package,mi.imports) or m.group('c');class_vars[m.group('v')]=q
        for m in re.finditer(r'\b(?:Method|java\.lang\.reflect\.Method)\s+(?P<v>'+ID+r')\s*=\s*(?P<cv>'+ID+r')\s*\.\s*(?:getDeclaredMethod|getMethod)\s*\(\s*["\'](?P<n>'+ID+r')["\'](?P<tail>[^;]{0,2000})\)\s*;',text,re.S):
            fq=class_vars.get(m.group('cv'),'')
            if not fq:continue
            tail=m.group('tail').strip();arity=0
            if tail.startswith(','):
                arity=len(_split_args(tail[1:]))
            method_vars[m.group('v')]=(fq,m.group('n'),arity,m.start())
        # Direct class-literal assignment: Method m = Foo.class.getDeclaredMethod("x", ...)
        for m in re.finditer(r'\b(?:Method|java\.lang\.reflect\.Method)\s+(?P<v>'+ID+r')\s*=\s*(?P<c>[\w.$]+)\s*\.\s*class\s*\.\s*(?:getDeclaredMethod|getMethod)\s*\(\s*["\'](?P<n>'+ID+r')["\'](?P<tail>[^;]{0,2000})\)\s*;',text,re.S):
            fq=self._resolve_type_fast(m.group('c'),mi.package,mi.imports) or m.group('c')
            tail=m.group('tail').strip();arity=len(_split_args(tail[1:])) if tail.startswith(',') else 0
            method_vars[m.group('v')]=(fq,m.group('n'),arity,m.start())
        # Literal Class.forName chain assigned before a later invoke.
        for m in re.finditer(r'\b(?:Method|java\.lang\.reflect\.Method)\s+(?P<v>'+ID+r')\s*=\s*Class\s*\.\s*forName\s*\(\s*["\'](?P<c>[\w.$]+)["\']\s*\)\s*\.\s*(?:getDeclaredMethod|getMethod)\s*\(\s*["\'](?P<n>'+ID+r')["\'](?P<tail>[^;]{0,2000})\)\s*;',text,re.S):
            tail=m.group('tail').strip();arity=len(_split_args(tail[1:])) if tail.startswith(',') else 0
            method_vars[m.group('v')]=(m.group('c'),m.group('n'),arity,m.start())
        for m in re.finditer(r'\b(?P<mv>'+ID+r')\s*\.\s*invoke\s*\((?P<args>[^;]{0,5000})\)\s*;',text,re.S):
            spec=method_vars.get(m.group('mv'))
            if not spec:continue
            fq,name,arity,_=spec;parts=_split_args(m.group('args'))
            actual=parts[1:] if parts else []
            if len(actual)!=arity:continue
            c=self._resolve_class_method(fq,name,arity,virtual=False)
            if len(c)==1:
                edges.append(CallEdge(mi.mid,m.start(),m.group('mv')+'.invoke',name,actual,c[0],'reflection_literal_exact',1,f'{fq}.{name}/{arity}'))
                self.stats['reflection_exact']+=1
            else:self.stats['reflection_ambiguous_or_missing']+=1
        # Direct literal chain: Class.forName("X").getDeclaredMethod("m",...).invoke(...)
        for m in re.finditer(r'Class\s*\.\s*forName\s*\(\s*["\'](?P<c>[\w.$]+)["\']\s*\)\s*\.\s*(?:getDeclaredMethod|getMethod)\s*\(\s*["\'](?P<n>'+ID+r')["\'](?P<types>[^)]*)\)\s*\.\s*invoke\s*\((?P<args>[^;]{0,5000})\)',text,re.S):
            fq=m.group('c');typetail=m.group('types').strip();arity=len(_split_args(typetail[1:])) if typetail.startswith(',') else 0
            parts=_split_args(m.group('args'));actual=parts[1:] if parts else []
            if len(actual)!=arity:continue
            c=self._resolve_class_method(fq,m.group('n'),arity,virtual=False)
            if len(c)==1:
                edges.append(CallEdge(mi.mid,m.start(),m.group('n'),m.group('n'),actual,c[0],'reflection_literal_exact',1,f'{fq}.{m.group("n")}/{arity}'))
                self.stats['reflection_exact']+=1
        resolved={e.pos for e in edges}
        invoke_sites={m.start() for m in re.finditer(r'\b'+ID+r'\s*\.\s*invoke\s*\(',text)}
        self.stats['reflection_unresolved']+=len(invoke_sites-resolved)
        self.stats['reflection_proxy_boundaries']+=len(re.findall(r'\bProxy\s*\.\s*newProxyInstance\s*\(',text))
        return edges

    def _extract_calls_and_local_summaries(self):
        for mi in self.methods.values():
            if not self._time_ok():break
            code=mi.code;text=mi.text
            # Parse call sites first. Method signatures and constructor tokens are
            # not call sites. Constructor-chain dispatch (new X().m(...)) is handled
            # explicitly before the generic call matcher.
            body_start=code.find('{')
            occupied=set()
            for nm in NEW_CALL_RE.finditer(code):
                if nm.start() <= body_start:continue
                opening=nm.end()-1;end=_matching_paren(code,opening)
                if not end:continue
                args=_split_args(text[opening+1:end-1]);q=self._resolve_type_fast(nm.group('cls'),mi.package,mi.imports)
                c=self._resolve_class_method(q,nm.group('name'),len(args),virtual=False) if q else []
                target=c[0] if len(c)==1 else '';kind='constructed_receiver_exact' if target else 'constructed_receiver_unresolved'
                edge=CallEdge(mi.mid,nm.start(),nm.group('cls')+'.'+nm.group('name'),nm.group('name'),args,target,kind,len(c),q or nm.group('cls'))
                mi.calls.append(edge);self.stats['calls']+=1
                occupied.add((nm.start('name'),nm.group('name')))
                if target:self.stats['resolved_calls']+=1;self.stats['dispatch_'+kind]+=1
            for cm in CALL_RE.finditer(code):
                if cm.start() <= body_start:continue
                if len(mi.calls)+self.stats['calls']>=MAX_CALLS:self.truncated=True;self.stats['call_cap_hit']=1;break
                full=cm.group('full');name=cm.group('name')
                if name in SKIP_CALL_NAMES or (cm.start('name'),name) in occupied:continue
                # Skip constructor names and method declarations accidentally shaped
                # like calls in decompiler output.
                prefix=code[max(body_start+1,cm.start()-8):cm.start()]
                if re.search(r'\bnew\s*$',prefix):continue
                opening=cm.end()-1;end=_matching_paren(code,opening)
                if not end:continue
                args=_split_args(text[opening+1:end-1])
                target,kind,ncand,ev=self._resolve_edge(mi,full,name,args,cm.start())
                edge=CallEdge(mi.mid,cm.start(),full,name,args,target,kind,ncand,ev);mi.calls.append(edge);self.stats['calls']+=1
                if target:self.stats['resolved_calls']+=1;self.stats['dispatch_'+kind]+=1
                elif kind.startswith('virtual'):self.stats['virtual_ambiguous']+=1
            refl=self._extract_reflection(mi)
            if refl:
                rpos={e.pos for e in refl};before=len(mi.calls)
                mi.calls=[e for e in mi.calls if not (e.pos in rpos and e.full.endswith('.invoke'))]
                self.stats['calls']-=before-len(mi.calls)
            mi.calls.extend(refl);self.stats['calls']+=len(refl);self.stats['resolved_calls']+=len(refl)
            # Sequentially propagate formal dependencies through local assignments.
            env={p:{i:[]} for i,p in enumerate(mi.params)}
            events=[]
            for m in ASSIGN_RE.finditer(code):events.append((m.start(),'assign',m))
            for m in RETURN_RE.finditer(code):events.append((m.start(),'return',m))
            for edge in mi.calls:events.append((edge.pos,'call',edge))
            # Direct sink events are line-oriented to preserve receiver typing.
            line_off=0;types=receiver_types(text)
            for line in text.splitlines(True):
                proto,pat=_sink_kind(line,types)
                if proto:events.append((line_off,'sink',(proto,pat,line)))
                line_off+=len(line)
            events.sort(key=lambda x:(x[0],{'assign':0,'call':1,'return':2,'sink':3}.get(x[1],4)))

            def expr_state(expr):
                masked=_masked(expr);out={}
                for v,st in env.items():
                    if re.search(r'(?<![\w$])'+re.escape(v)+r'(?![\w$])',masked):
                        for idx,ch in st.items():out.setdefault(idx,list(ch))
                return out

            for _pos,kind,obj in events:
                if kind=='assign':
                    lhs=obj.group('lhs');rhs=obj.group('rhs');st=expr_state(rhs)
                    # Preserve recognizable serializer/encoding/crypto transforms,
                    # including nested calls such as cipher.doFinal(raw.getBytes()).
                    calls=list(CALL_RE.finditer(_masked(rhs)))
                    if st and calls:
                        labels=[]
                        for c in reversed(calls):
                            full=c.group('full');recv=full.rsplit('.',1)[0] if '.' in full else ''
                            recvtyp=mi.local_types.get(recv.removeprefix('this.').split('.')[0],'')
                            label,cat=_transform_label(full,recvtyp,self.proto_type_tokens)
                            if cat!='unknown_call' or len(calls)==1:labels.append(label)
                        for idx in list(st):st[idx]=st[idx]+labels
                    if st:env[lhs]=st
                    else:env.pop(lhs,None)
                elif kind=='return':
                    expr=obj.group('expr');st=expr_state(expr)
                    calls=list(CALL_RE.finditer(_masked(expr)))
                    labels=[];unknown=False
                    for c in reversed(calls):
                        full=c.group('full');recv=full.rsplit('.',1)[0] if '.' in full else ''
                        recvtyp=mi.local_types.get(recv.removeprefix('this.').split('.')[0],'')
                        label,cat=_transform_label(full,recvtyp,self.proto_type_tokens)
                        if cat!='unknown_call':labels.append(label)
                        else:unknown=True
                    # A formal mentioned only as an argument to an arbitrary unknown
                    # function is not enough to prove that the returned value depends
                    # on it. Resolved application calls are composed later from their
                    # own proven return summaries.
                    if calls and unknown and not labels:
                        st={}
                    for idx,ch in st.items():
                        ch=list(ch)+labels
                        old=mi.return_paths.get(idx)
                        if old is None or len(ch)<len(old):mi.return_paths[idx]=ch
                elif kind=='sink':
                    proto,pat,line=obj;st=expr_state(_sink_expr(line,pat))
                    for idx,ch in st.items():
                        mi.direct_sink_paths.setdefault(idx,[]).append({'protocol':proto,'transforms':list(ch),'sink':line.strip(),'sink_mid':mi.mid,'hops':0,'dispatch':[],'method_chain':[mi.mid]})
                elif kind=='call':
                    # Call-site states are recomputed later from source expressions using
                    # formal dependency extraction; no mutation here.
                    pass
        self.stats['direct_sink_param_bindings']=sum(len(v) for m in self.methods.values() for v in m.direct_sink_paths.values())

    @staticmethod
    def _path_rank(path):
        return (int(path.get('hops',0)),len(path.get('transforms',())),len(path.get('dispatch',())))

    def _merge_state(self,out,key,path):
        """Keep the best conservative dependency path for one source key."""
        cur=out.get(key)
        cand={'transforms':list(path.get('transforms',[])),'hops':int(path.get('hops',0)),
              'dispatch':list(path.get('dispatch',[])),'method_chain':list(path.get('method_chain',[]))}
        if cur is None or self._path_rank(cand)<self._path_rank(cur):out[key]=cand

    def _initial_param_env(self,mi):
        return {p:{i:{'transforms':[],'hops':0,'dispatch':[],'method_chain':[mi.mid]}} for i,p in enumerate(mi.params)}

    def _raw_calls(self,mi,expr):
        """Parse nested calls in one expression and return top-level call descriptors.

        This intentionally does not guess unresolved application dispatch. Unknown calls
        are value-flow boundaries. Known serializer/encoding/crypto operations and
        uniquely-resolved application return summaries can carry dependencies.
        """
        mask=_masked(expr);items=[]
        for cm in CALL_RE.finditer(mask):
            name=cm.group('name');full=cm.group('full')
            if name in SKIP_CALL_NAMES:continue
            pre=mask[max(0,cm.start()-8):cm.start()]
            if re.search(r'\bnew\s*$',pre):continue
            opening=cm.end()-1;end=_matching_paren(mask,opening,limit=max(128,len(mask)-opening+8))
            if not end or end>len(mask):continue
            args=_split_args(expr[opening+1:end-1])
            target,kind,ncand,ev=self._resolve_edge(mi,full,name,args)
            items.append({'start':cm.start(),'end':end,'full':full,'name':name,'args':args,
                          'target':target,'dispatch_kind':kind,'candidate_count':ncand,'evidence':ev})
        # Only evaluate outermost calls here. Nested calls are evaluated recursively as
        # their enclosing call's arguments; this prevents an ignored inner argument from
        # tainting the outer return value.
        top=[]
        for i,x in enumerate(items):
            if any(j!=i and y['start']<=x['start'] and x['end']<=y['end'] and (y['start']<x['start'] or x['end']<y['end']) for j,y in enumerate(items)):
                continue
            top.append(x)
        return top

    def _eval_expr_state(self,mi,expr,env,depth=0):
        """Evaluate proven dependency of an expression on tracked source values.

        `env` maps variable -> arbitrary source-key -> path descriptor. The source key is
        a formal-parameter index for call-graph summaries, but message recovery reuses the
        same evaluator with a synthetic key. Unknown calls are barriers, not implicit
        identity functions.
        """
        if depth>16:return {}
        expr=str(expr or '');mask=_masked(expr);out={}
        calls=self._raw_calls(mi,expr)
        # Direct variables outside top-level call spans affect ordinary expressions such
        # as aliases/concatenations. Values appearing only inside an unknown call do not.
        residual=list(mask)
        for c in calls:
            for i in range(c['start'],min(c['end'],len(residual))):
                if residual[i] not in '\r\n':residual[i]=' '
        residual=''.join(residual)
        for v,st in env.items():
            if re.search(r'(?<![\w$])'+re.escape(v)+r'(?![\w$])',residual):
                for key,path in st.items():self._merge_state(out,key,path)

        for c in calls:
            full=c['full'];target_mid=c['target'];owner=full.rsplit('.',1)[0] if '.' in full else ''
            recvvar=owner.removeprefix('this.').split('.')[0] if owner else ''
            recvtyp=mi.local_types.get(recvvar,'')
            label,cat=_transform_label(full,recvtyp,self.proto_type_tokens)
            call_state={}
            if target_mid:
                target=self.methods.get(target_mid)
                # Generated protobuf MessageLite.toByteArray() is receiver-dependent but
                # has no formal argument to propagate. Accept it only when the receiver
                # type is tied to one app-owned proto schema.
                if cat=='serializer' and label=='serializer:protobuf.toByteArray' and recvvar in env:
                    for key,path in env[recvvar].items():
                        cand=dict(path);cand['transforms']=list(path.get('transforms',[]))+[label]
                        self._merge_state(call_state,key,cand)
                # Ordinary application calls require a proven param->return summary.
                for j,arg in enumerate(c['args']):
                    ast=self._eval_expr_state(mi,arg,env,depth+1)
                    for rp in self.return_summary.get((target_mid,j),()):
                        rchain=list(rp.get('method_chain') or [target_mid])
                        if mi.mid in rchain:continue
                        for key,prefix in ast.items():
                            cand={'transforms':list(prefix.get('transforms',[]))+['dispatch_return:'+c['dispatch_kind']+':'+(target.fqcn+'.'+target.name if target else c['name'])]+list(rp.get('transforms',[])),
                                  'hops':int(prefix.get('hops',0))+int(rp.get('hops',0))+1,
                                  'dispatch':list(prefix.get('dispatch',[]))+[c['dispatch_kind']]+list(rp.get('dispatch',[])),
                                  'method_chain':list(prefix.get('method_chain',[]))+[x for x in rchain if x not in prefix.get('method_chain',[])]}
                            self._merge_state(call_state,key,cand)
            elif cat!='unknown_call':
                # Known external/value transforms: dependencies can come from receiver
                # (x.getBytes(), JSONObject.toString()) and/or arguments (gson.toJson(x),
                # Cipher.doFinal(x)).
                base={}
                if recvvar in env:
                    for key,path in env[recvvar].items():self._merge_state(base,key,path)
                for arg in c['args']:
                    ast=self._eval_expr_state(mi,arg,env,depth+1)
                    for key,path in ast.items():self._merge_state(base,key,path)
                for key,path in base.items():
                    cand=dict(path);cand['transforms']=list(path.get('transforms',[]))+[label]
                    self._merge_state(call_state,key,cand)
            # Unknown/unresolved calls contribute nothing by design.
            for key,path in call_state.items():self._merge_state(out,key,path)
        return out

    def _replay_assignments(self,mi,limit=None,env=None):
        env=self._initial_param_env(mi) if env is None else {k:{q:dict(p) for q,p in v.items()} for k,v in env.items()}
        upto=len(mi.code) if limit is None else max(0,int(limit))
        for m in ASSIGN_RE.finditer(mi.code[:upto]):
            lhs=m.group('lhs');rhs=mi.text[m.start('rhs'):m.end('rhs')]
            st=self._eval_expr_state(mi,rhs,env)
            if st:env[lhs]=st
            else:env.pop(lhs,None)
        return env

    def _method_return_candidates(self,mi):
        """Recompute param->return summaries with current callee return summaries."""
        env=self._initial_param_env(mi);events=[]
        for m in ASSIGN_RE.finditer(mi.code):events.append((m.start(),'assign',m))
        for m in RETURN_RE.finditer(mi.code):events.append((m.start(),'return',m))
        events.sort(key=lambda x:(x[0],0 if x[1]=='assign' else 1));out=[]
        for _pos,kind,obj in events:
            if kind=='assign':
                lhs=obj.group('lhs');rhs=mi.text[obj.start('rhs'):obj.end('rhs')]
                st=self._eval_expr_state(mi,rhs,env)
                if st:env[lhs]=st
                else:env.pop(lhs,None)
            else:
                expr=mi.text[obj.start('expr'):obj.end('expr')];st=self._eval_expr_state(mi,expr,env)
                for pidx,path in st.items():
                    cand=dict(path);chain=list(cand.get('method_chain',[]))
                    if mi.mid not in chain:chain=[mi.mid]+chain
                    cand['method_chain']=chain;out.append((pidx,cand))
        return out

    def _refresh_direct_sink_paths(self):
        """Replay methods after return fixed point so helper-return -> sink is precise."""
        total=0
        for mi in self.methods.values():
            if not self._time_ok():break
            mi.direct_sink_paths={};env=self._initial_param_env(mi);events=[]
            for m in ASSIGN_RE.finditer(mi.code):events.append((m.start(),'assign',m))
            off=0;types=receiver_types(mi.text)
            for line in mi.text.splitlines(True):
                proto,pat=_sink_kind(line,types)
                if proto:events.append((off,'sink',(proto,pat,line)))
                off+=len(line)
            events.sort(key=lambda x:(x[0],0 if x[1]=='assign' else 1))
            for pos,kind,obj in events:
                if kind=='assign':
                    lhs=obj.group('lhs');rhs=mi.text[obj.start('rhs'):obj.end('rhs')]
                    st=self._eval_expr_state(mi,rhs,env)
                    if st:env[lhs]=st
                    else:env.pop(lhs,None)
                else:
                    proto,pat,line=obj;expr=_sink_expr(line,pat);st=self._eval_expr_state(mi,expr,env)
                    for pidx,path in st.items():
                        mi.direct_sink_paths.setdefault(pidx,[]).append({'protocol':proto,
                            'transforms':list(path.get('transforms',[])),'sink':line.strip(),'sink_mid':mi.mid,
                            'hops':int(path.get('hops',0)),'dispatch':list(path.get('dispatch',[])),
                            'method_chain':list(path.get('method_chain',[])) or [mi.mid]})
                        total+=1
        self.stats['direct_sink_param_bindings']=total

    def _param_dependency_at_call_lexical(self,mi,edge):
        """Conservative lexical reaching dependencies for each call argument.

        Replays assignments only up to the call.  This avoids stale aliases and keeps
        fixed-point composition independent from statement order in callees.
        """
        env={p:{i:[]} for i,p in enumerate(mi.params)}
        prefix=mi.code[:edge.pos];orig=mi.text[:edge.pos]
        assignments=list(ASSIGN_RE.finditer(prefix))
        def expr_state(expr):
            masked=_masked(expr);out={}
            for v,st in env.items():
                if re.search(r'(?<![\w$])'+re.escape(v)+r'(?![\w$])',masked):
                    for idx,ch in st.items():out.setdefault(idx,list(ch))
            return out
        for m in assignments:
            lhs=m.group('lhs');rhs=mi.text[m.start('rhs'):m.end('rhs')];st=expr_state(rhs)
            calls=list(CALL_RE.finditer(_masked(rhs)))
            if st and calls:
                labels=[]
                for c in reversed(calls):
                    full=c.group('full');recv=full.rsplit('.',1)[0] if '.' in full else ''
                    recvtyp=mi.local_types.get(recv.removeprefix('this.').split('.')[0],'')
                    label,cat=_transform_label(full,recvtyp,self.proto_type_tokens)
                    if cat!='unknown_call' or len(calls)==1:labels.append(label)
                for idx in list(st):st[idx]=st[idx]+labels
            if st:env[lhs]=st
            else:env.pop(lhs,None)
        return [expr_state(a) for a in edge.args]

    def _param_dependency_at_call(self,mi,edge):
        """Reaching formal dependencies for each actual argument at this call."""
        env=self._replay_assignments(mi,edge.pos)
        return [self._eval_expr_state(mi,arg,env) for arg in edge.args]

    def _add_return_summary(self,mid,pidx,path):
        key=(mid,pidx);arr=self.return_summary[key]
        sig=(tuple(path.get('transforms',[])),tuple(path.get('dispatch',[])),tuple(path.get('method_chain',[])))
        if any((tuple(x.get('transforms',[])),tuple(x.get('dispatch',[])),tuple(x.get('method_chain',[])))==sig for x in arr):return False
        arr.append(path);arr.sort(key=lambda x:(int(x.get('hops',0)),len(x.get('transforms',[]))))
        if len(arr)>MAX_PATHS_PER_PARAM:del arr[MAX_PATHS_PER_PARAM:]
        return path in arr

    def _fixed_return_point(self):
        """Compute parameter -> return dependencies to a finite whole-project fixed point.

        A caller is replayed whenever a callee acquires a new return summary. This handles
        arbitrarily deep (resource-bounded) helper-return chains, including assignments
        before return, without treating arbitrary function calls as identity functions.
        """
        self.return_summary.clear()
        incoming=defaultdict(set)
        for caller_mid,mi in self.methods.items():
            for edge in mi.calls:
                if edge.target:incoming[edge.target].add(caller_mid)
        q=deque(self.methods);queued=set(self.methods);steps=0
        while q and self._time_ok():
            mid=q.popleft();queued.discard(mid);steps+=1
            mi=self.methods.get(mid)
            if not mi:continue
            changed=False
            for pidx,path in self._method_return_candidates(mi):
                if self._add_return_summary(mid,pidx,path):changed=True
            if changed:
                for caller_mid in incoming.get(mid,()):
                    if caller_mid not in queued:q.append(caller_mid);queued.add(caller_mid)
        self.stats['return_summary_bindings']=len(self.return_summary)
        self.stats['return_fixed_point_steps']=steps
        self.stats['max_resolved_return_hops']=max((int(p.get('hops',0)) for paths in self.return_summary.values() for p in paths),default=0)

    def _fixed_point(self):
        # Worklist fixed point. Only calls that are reverse-reachable from an actual
        # network sink need argument dependency replay. This avoids spending most of
        # the budget on unrelated UI/business calls in large applications.
        incoming=defaultdict(list)
        for caller_mid,mi in self.methods.items():
            for edge in mi.calls:
                if edge.target:incoming[edge.target].append((caller_mid,edge))
        q=deque();queued=set()
        for mid,mi in self.methods.items():
            for pidx,paths in mi.direct_sink_paths.items():
                for p in paths:
                    p.setdefault('method_chain',[mid])
                    if self._add_summary(mid,pidx,p):
                        key=(mid,pidx)
                        if key not in queued:q.append(key);queued.add(key)
        arg_cache={};steps=0
        while q and self._time_ok():
            target_mid,target_param=q.popleft();queued.discard((target_mid,target_param));steps+=1
            target=self.methods.get(target_mid)
            if not target:continue
            target_paths=list(self.summary.get((target_mid,target_param),()))
            if not target_paths:continue
            for caller_mid,edge in incoming.get(target_mid,()):
                caller=self.methods.get(caller_mid)
                if not caller or target_param>=len(edge.args):continue
                ckey=(caller_mid,edge.pos,target_mid)
                arg_states=arg_cache.get(ckey)
                if arg_states is None:
                    arg_states=self._param_dependency_at_call(caller,edge);arg_cache[ckey]=arg_states
                if target_param>=len(arg_states):continue
                st=arg_states[target_param]
                if not st:continue
                for path in target_paths:
                    chain=list(path.get('method_chain') or [target_mid])
                    # Recursive SCCs are a boundary; never manufacture repeated cycles.
                    if caller_mid in chain:continue
                    for caller_param,prefix_path in st.items():
                        prefix_chain=list(prefix_path.get('transforms',[]))
                        prefix_dispatch=list(prefix_path.get('dispatch',[]))
                        prefix_methods=list(prefix_path.get('method_chain',[]))
                        new={'protocol':path['protocol'],
                             'transforms':prefix_chain+['dispatch:'+edge.dispatch_kind+':'+target.fqcn+'.'+target.name]+list(path.get('transforms',[])),
                             'sink':path['sink'],'sink_mid':path['sink_mid'],
                             'hops':int(prefix_path.get('hops',0))+int(path.get('hops',0))+1,
                             'dispatch':prefix_dispatch+[edge.dispatch_kind]+list(path.get('dispatch',[])),
                             'method_chain':prefix_methods+[x for x in chain if x not in prefix_methods]}
                        if self._add_summary(caller_mid,caller_param,new):
                            key=(caller_mid,caller_param)
                            if key not in queued:q.append(key);queued.add(key)
        self.stats['cached_call_argument_states']=len(arg_cache)
        self.stats['fixed_point_worklist_steps']=steps
        self.stats['fixpoint_iterations']=max((int(p.get('hops',0)) for paths in self.summary.values() for p in paths),default=0)+1 if self.summary else 0
        self.stats['sink_summary_bindings']=len(self.summary)
        max_hops=max((int(p.get('hops',0)) for paths in self.summary.values() for p in paths),default=0)
        self.stats['max_resolved_hops_to_sink']=max_hops
        self.stats['truncated']=int(self.truncated)

    def _add_summary(self,mid,idx,path):
        key=(mid,idx);arr=self.summary[key]
        sig=(path.get('protocol'),path.get('sink_mid'),tuple(path.get('transforms',[])),tuple(path.get('dispatch',[])))
        if any((x.get('protocol'),x.get('sink_mid'),tuple(x.get('transforms',[])),tuple(x.get('dispatch',[])))==sig for x in arr):return False
        arr.append(path);arr.sort(key=lambda x:(int(x.get('hops',0)),len(x.get('transforms',[]))))
        if len(arr)>MAX_PATHS_PER_PARAM:del arr[MAX_PATHS_PER_PARAM:]
        return path in arr

    def method_summary_for_call(self,caller_mid,edge):
        """Return sink paths reachable from each actual argument at this call."""
        if not edge.target:return []
        out=[]
        for j,arg in enumerate(edge.args):
            for p in self.summary.get((edge.target,j),()):out.append((j,arg,p))
        return out

    def summary_row(self,sample_id,set_name,category):
        return {'sample_id':sample_id,'set_name':set_name,'category':category,
                'application_source_files_indexed':self.stats.get('source_files',0),'class_count':self.stats.get('classes',0),
                'method_count':self.stats.get('methods',0),'call_site_count':self.stats.get('calls',0),
                'resolved_call_site_count':self.stats.get('resolved_calls',0),'direct_same_class_count':self.stats.get('dispatch_direct_same_class',0)+self.stats.get('dispatch_direct_this',0),
                'static_exact_count':self.stats.get('dispatch_static_exact',0),'constructed_receiver_exact_count':self.stats.get('dispatch_constructed_receiver_exact',0),'virtual_unique_count':self.stats.get('dispatch_virtual_unique',0),
                'virtual_allocation_exact_count':self.stats.get('dispatch_virtual_allocation_exact',0),
                'reflection_literal_exact_count':self.stats.get('reflection_exact',0),'virtual_ambiguous_count':self.stats.get('virtual_ambiguous',0),
                'reflection_unresolved_count':self.stats.get('reflection_unresolved',0)+self.stats.get('reflection_ambiguous_or_missing',0),
                'sink_summary_binding_count':self.stats.get('sink_summary_bindings',0),'return_summary_binding_count':self.stats.get('return_summary_bindings',0),
                'return_fixed_point_steps':self.stats.get('return_fixed_point_steps',0),'max_resolved_return_hops':self.stats.get('max_resolved_return_hops',0),
                'fixpoint_iterations':self.stats.get('fixpoint_iterations',0),
                'max_resolved_hops_to_sink':self.stats.get('max_resolved_hops_to_sink',0),'resource_cap_hit':int(self.truncated),
                'source_files_considered':self.stats.get('source_files_considered',0),
                'application_scope_files_before_cap':self.stats.get('application_scope_files_before_cap',0),
                'source_files_omitted_by_cap':self.stats.get('source_files_omitted_by_cap',0),
                'source_size_cap_hit':self.stats.get('source_size_cap_hit',0),
                'time_cap_hit':self.stats.get('time_cap_hit',0),'file_cap_hit':self.stats.get('file_cap_hit',0),
                'method_cap_hit':self.stats.get('method_cap_hit',0),'call_cap_hit':self.stats.get('call_cap_hit',0),
                'source_read_failures':self.stats.get('source_read_failures',0),
                'application_scope_mode':self.stats.get('application_scope_mode',''),
                'claim_boundary':'whole-project application-source fixed point; direct/static calls require unique target; virtual/interface calls require either one concrete implementation or one locally proven allocation type; reflection requires literal class+method; ambiguous dispatch/proxy/dynamic names/native/runtime loading are not guessed'}


def _root_key(root):
    try:return str(Path(str(root)).resolve())
    except Exception:return str(root)

@lru_cache(maxsize=16)
def _cached(root_key):
    return ProjectFlowIndex(root_key)

def project_flow_index(root):
    return _cached(_root_key(root))


def interprocedural_data_flows(sample_id,category,set_name,root,source_category_func):
    """Recover source -> arbitrary-depth uniquely-resolved wrapper -> network sink."""
    idx=project_flow_index(root);rows=[]
    for mi in idx.methods.values():
        # local source assignments; replay aliases to each resolved call.
        lines=mi.text.splitlines(True);off=0;sources=[]
        for line in lines:
            cat=source_category_func(line)
            if cat:
                for m in ASSIGN_RE.finditer(line):sources.append((off+m.start(),m.group('lhs'),cat,line.strip(),mi.text[:off+m.start()].count('\n')+1))
            off+=len(line)
        if not sources:continue
        for spos,svar,cat,sexpr,sline in sources:
            src_key='__flow_source__'
            env={svar:{src_key:{'transforms':[],'hops':0,'dispatch':[],'method_chain':[mi.mid]}}}
            events=[]
            for m in ASSIGN_RE.finditer(mi.code):
                if m.start()>spos:events.append((m.start(),'assign',m))
            for e in mi.calls:
                if e.pos>=spos and e.target:events.append((e.pos,'call',e))
            # Also observe local sinks so a source that passes through one or more
            # proven application return summaries can be closed back to a sink in the
            # caller. Plain same-method aliases remain owned by the legacy strict engine.
            line_off=0;types=receiver_types(mi.text)
            for line in mi.text.splitlines(True):
                if line_off>=spos:
                    proto,pat=_sink_kind(line,types)
                    if proto:events.append((line_off,'sink',(proto,pat,line)))
                line_off+=len(line)
            events.sort(key=lambda x:(x[0],{'assign':0,'call':1,'sink':2}.get(x[1],3)))
            for pos,kind,obj in events:
                if kind=='assign':
                    lhs=obj.group('lhs');rhs=mi.text[obj.start('rhs'):obj.end('rhs')]
                    st=idx._eval_expr_state(mi,rhs,env);path=st.get(src_key)
                    if path:env[lhs]={src_key:path}
                    else:env.pop(lhs,None)
                elif kind=='sink':
                    proto,pat,line=obj;expr=_sink_expr(line,pat);st=idx._eval_expr_state(mi,expr,env);path=st.get(src_key)
                    if not path:continue
                    chain=list(path.get('transforms',[]))
                    # Emit here only when an application return dependency was needed;
                    # otherwise the legacy method-local engine already owns the row.
                    if not any(x.startswith('dispatch_return:') for x in chain):continue
                    rows.append({'sample_id':sample_id,'set_name':set_name,'category':category,'data_category':cat,
                        'exact_source':sexpr,'source_origin':'app_code','source_file':mi.rel,'source_method':mi.name,'source_line':sline,
                        'transform':';'.join(chain),'protocol':proto,'sink':line.strip(),'sink_line':'',
                        'direction':'source_to_network','evidence_level':'transitive_return_def_use',
                        'path':f'{sexpr} -> {svar} -> {line.strip()}','stop_reason':'','variables':svar,
                        'interprocedural_hops':int(path.get('hops',0)),
                        'dispatch_chain':';'.join(path.get('dispatch',[])),
                        'sink_file':mi.rel,'sink_method':mi.name})
                else:
                    edge=obj
                    for j,arg,path in idx.method_summary_for_call(mi.mid,edge):
                        ast=idx._eval_expr_state(mi,arg,env);prefix=ast.get(src_key)
                        if not prefix:continue
                        chain=list(prefix.get('transforms',[]))+['dispatch:'+edge.dispatch_kind]+list(path.get('transforms',[]))
                        sink_mid=path.get('sink_mid','');sink=idx.methods.get(sink_mid)
                        rows.append({'sample_id':sample_id,'set_name':set_name,'category':category,'data_category':cat,
                            'exact_source':sexpr,'source_origin':'app_code','source_file':mi.rel,'source_method':mi.name,'source_line':sline,
                            'transform':';'.join(chain),'protocol':path.get('protocol',''),'sink':path.get('sink',''),'sink_line':'',
                            'direction':'source_to_network','evidence_level':'transitive_unique_dispatch_def_use',
                            'path':f'{sexpr} -> {svar} -> {edge.full}(arg[{j}]) -> {path.get("sink","")}',
                            'stop_reason':'','variables':svar,'interprocedural_hops':int(prefix.get('hops',0))+int(path.get('hops',0))+1,
                            'dispatch_chain':';'.join(list(prefix.get('dispatch',[]))+[edge.dispatch_kind]+list(path.get('dispatch',[]))),
                            'sink_file':sink.rel if sink else '','sink_method':sink.name if sink else ''})
    # dedupe
    ded=[];seen=set()
    for r in rows:
        k=(r['source_file'],r['source_method'],r['source_line'],r.get('sink_file',''),r.get('sink_method',''),r['data_category'],r['protocol'],r.get('path',''))
        if k not in seen:seen.add(k);ded.append(r)
    return ded


def _application_proto_schemas(idx):
    """Return app-owned protobuf schemas grouped by top-level message name.

    Simple message names are not assumed globally unique.  Every app-owned declaration
    is kept separately and later bound only when its Java/proto package makes the
    mapping unique, or when exactly one declaration with that simple name exists.
    Third-party/reference proto files remain excluded.
    """
    out=defaultdict(list)
    msg_re=re.compile(r'\bmessage\s+([A-Za-z_$][\w$]*)\s*\{')
    fld_re=re.compile(r'^\s*(?:optional\s+|required\s+|repeated\s+)?(?:map\s*<[^>]+>|[A-Za-z_$][\w.$<>]*)\s+([A-Za-z_$][\w$]*)\s*=\s*\d+\b')
    package_re=re.compile(r'(?m)^\s*package\s+([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*;')
    java_package_re=re.compile(r'(?m)^\s*option\s+java_package\s*=\s*["\']([^"\']+)["\']\s*;')
    for p in idx.root.rglob('*.proto'):
        if not p.is_file():continue
        rel=safe_rel(p,idx.root)
        low=rel.lower().replace('\\','/')
        if _third_party_file(rel) or _reference_file(rel) or '/google/protobuf/' in '/'+low:continue
        try:
            if p.stat().st_size>MAX_FILE_BYTES:continue
            text=p.read_text(encoding='utf-8',errors='replace')
        except OSError:continue
        code=_masked(text)
        pm=package_re.search(code); jm=java_package_re.search(text)
        proto_package=pm.group(1) if pm else ''
        java_package=jm.group(1).strip() if jm else ''
        for mm in msg_re.finditer(code):
            opening=code.find('{',mm.start()); end=_matching_brace(code,opening)
            if not end:continue
            body=text[opening+1:end-1];fields=_proto_top_level_fields(body)
            if fields:
                out[mm.group(1)].append({'fields':fields,'proto_package':proto_package,'java_package':java_package,'rel':rel})
    return out


def _match_proto_schema(schemas, simple, fqcn='', declared_type=''):
    """Return one unambiguous schema declaration for a declared message type."""
    cands=list(schemas.get(simple,()))
    if not cands:return None
    packages=[]
    if fqcn and '.' in fqcn:packages.append(fqcn.rsplit('.',1)[0])
    raw=re.sub(r'<.*?>','',str(declared_type or '')).replace('[]','').replace('?','').strip()
    if '.' in raw:packages.append(raw.rsplit('.',1)[0])
    for pkg in packages:
        exact=[x for x in cands if pkg and pkg in {x.get('java_package',''),x.get('proto_package','')}]
        if len(exact)==1:return exact[0]
        if len(exact)>1:return None
    return cands[0] if len(cands)==1 else None


def message_chain_rows(sample_id,set_name,category,root):
    """Recover schema/value -> serializer/transforms -> transport chains.

    Current strict sources are explicit JSONObject writes and DTO instances whose
    declared class contains explicit serializer field annotations.  A chain is emitted
    only when the source value itself reaches a network sink locally or through the
    whole-project unique-dispatch fixed point.
    """
    idx=project_flow_index(root);rows=[];seen=set()
    proto_schemas=_application_proto_schemas(idx)
    # DTO schema map from explicit annotations, attributed to the exact enclosing
    # application class rather than to every class sharing a source file.
    dto_fields=defaultdict(set)
    ann=re.compile(r'@(?:com\.google\.gson\.annotations\.)?SerializedName\s*\(\s*["\']([^"\']{1,160})["\']\s*\)|@(?:com\.fasterxml\.jackson\.annotation\.)?JsonProperty\s*\(\s*["\']([^"\']{1,160})["\']\s*\)|@(?:kotlinx\.serialization\.)?SerialName\s*\(\s*["\']([^"\']{1,160})["\']\s*\)|@(?:com\.squareup\.moshi\.)?Json\s*\(\s*name\s*=\s*["\']([^"\']{1,160})["\']\s*\)')
    by_rel=defaultdict(list)
    for ci in idx.classes.values():by_rel[ci.rel].append(ci)
    for rel,cis in by_rel.items():
        path=idx.root/rel
        if not path.is_file():continue
        try:file_text=path.read_text(encoding='utf-8',errors='replace')
        except OSError:continue
        file_code=_masked(file_text);ranges=[]
        for cm in CLASS_RE.finditer(file_code):
            end=_matching_brace(file_code,cm.end()-1)
            if not end:continue
            simple=cm.group('name');fq=next((c.fqcn for c in cis if c.simple==simple),'')
            if fq:ranges.append((cm.start(),end,fq))
        for am in ann.finditer(file_text):
            containing=[x for x in ranges if x[0]<=am.start()<x[1]]
            if not containing:continue
            _,_,fq=min(containing,key=lambda x:x[1]-x[0])
            field=next((x for x in am.groups() if x),None)
            if field:dto_fields[fq].add(field)
    for mi in idx.methods.values():
        text=mi.text;code=mi.code
        # Explicit JSONObject source objects and fields.
        sources=[]
        for dm in re.finditer(r'\b(?:JSONObject|org\.json\.JSONObject)\s+(?P<v>'+ID+r')\s*=\s*new\s+(?:JSONObject|org\.json\.JSONObject)\s*\(',text):
            var=dm.group('v');field_events=[]
            for pm in re.finditer(r'\b'+re.escape(var)+r'\s*\.\s*put\s*\(\s*["\']([^"\']{1,160})["\']\s*,',text):
                if pm.start()>dm.start():field_events.append((pm.start(),pm.group(1)))
            if field_events:sources.append((dm.start(),var,'JSONObject','json_object',field_events))
        # DTO locals/params with explicit annotated fields and app-owned protobuf
        # message types.  Type matching is exact on the declared simple message name;
        # a .proto definition by itself never creates a transport claim.
        for var,typ in mi.local_types.items():
            fq=idx._resolve_type_fast(typ,mi.package,mi.imports)
            pos=text.find(var)
            if fq and dto_fields.get(fq) and pos>=0:
                sources.append((pos,var,fq,'annotated_dto',[(pos,x) for x in sorted(dto_fields[fq])]))
            simple=_simple_type(typ)
            ps=_match_proto_schema(proto_schemas,simple,fq,typ)
            if ps and pos>=0:
                sources.append((pos,var,fq or simple,'protobuf_message',[(pos,x) for x in sorted(ps['fields'])]))
        for spos,var,stype,skind,field_events in sources:
            src_key='__message_source__'
            env={var:{src_key:{'transforms':[],'hops':0,'dispatch':[],'method_chain':[mi.mid]}}};events=[]
            for m in ASSIGN_RE.finditer(code):
                if m.start()>spos:events.append((m.start(),'assign',m))
            for e in mi.calls:
                if e.pos>=spos and e.target:events.append((e.pos,'call',e))
            # local sink events
            line_off=0;types=receiver_types(text)
            for line in text.splitlines(True):
                if line_off>=spos:
                    proto,pat=_sink_kind(line,types)
                    if proto:events.append((line_off,'sink',(proto,pat,line)))
                line_off+=len(line)
            events.sort(key=lambda x:(x[0],{'assign':0,'call':1,'sink':2}.get(x[1],3)))
            for pos,kind,obj in events:
                if kind=='assign':
                    lhs=obj.group('lhs');rhs=text[obj.start('rhs'):obj.end('rhs')]
                    st=idx._eval_expr_state(mi,rhs,env)
                    path=st.get(src_key)
                    if path:env[lhs]={src_key:path}
                    else:env.pop(lhs,None)
                elif kind=='sink':
                    proto,pat,line=obj;expr=_sink_expr(line,pat);st=idx._eval_expr_state(mi,expr,env)
                    path=st.get(src_key)
                    if path:
                        fields=sorted({name for fpos,name in field_events if fpos<=pos})
                        if fields:
                            _append_message_row(rows,seen,idx,mi,sample_id,set_name,category,skind,var,stype,fields,
                                list(path.get('transforms',[])),proto,line.strip(),mi.mid,int(path.get('hops',0)),list(path.get('dispatch',[])))
                else:
                    edge=obj
                    for j,arg,path in idx.method_summary_for_call(mi.mid,edge):
                        ast=idx._eval_expr_state(mi,arg,env);prefix=ast.get(src_key)
                        if not prefix:continue
                        fields=sorted({name for fpos,name in field_events if fpos<=pos})
                        if not fields:continue
                        target=idx.methods.get(edge.target)
                        chain=list(prefix.get('transforms',[]))+['dispatch:'+edge.dispatch_kind+':'+(target.fqcn+'.'+target.name if target else edge.name)]+list(path.get('transforms',[]))
                        dispatch=list(prefix.get('dispatch',[]))+[edge.dispatch_kind]+list(path.get('dispatch',[]))
                        hops=int(prefix.get('hops',0))+int(path.get('hops',0))+1
                        _append_message_row(rows,seen,idx,mi,sample_id,set_name,category,skind,var,stype,fields,chain,
                            path.get('protocol',''),path.get('sink',''),path.get('sink_mid',''),hops,dispatch)
    return rows


def _append_message_row(rows,seen,idx,mi,sample_id,set_name,category,skind,var,stype,fields,chain,proto,sink,sink_mid,hops,dispatch):
    explicit_serializers=[x for x in chain if x.startswith('serializer:') and (x!='serializer:protobuf.toByteArray' or skind=='protobuf_message')]
    serialize_like=[x for x in chain if x.startswith('serialize_like:')]
    # JSONObject.toString is a defined JSON serialization operation.  In contrast, an
    # arbitrary DTO.toString() is not sufficient to claim schema serialization.
    serializers=list(explicit_serializers)
    if skind=='json_object':serializers+=serialize_like
    crypto=[x for x in chain if x.startswith('crypto:')]
    encoding=[x for x in chain if x.startswith('encoding:') or x.startswith('bytes:') or x.startswith('compression:')]
    serialization_state='value_bound_serializer_recovered' if serializers else ('toString_only_not_accepted_as_dto_serializer' if serialize_like else 'serializer_not_recovered')
    encryption_state='value_bound_crypto_transform_recovered' if crypto else 'no_crypto_transform_observed_on_recovered_path'
    complete=int(bool(serializers and proto))
    sm=idx.methods.get(sink_mid)
    key=(mi.mid,var,tuple(fields),proto,sink_mid,tuple(chain))
    if key in seen:return
    seen.add(key)
    rows.append({'sample_id':sample_id,'set_name':set_name,'category':category,'source_kind':skind,'source_symbol':var,'source_type':stype,
        'schema_fields':'|'.join(fields),'field_count':len(fields),'serialization_state':serialization_state,
        'serializer_chain':';'.join(serializers),'encryption_state':encryption_state,'crypto_chain':';'.join(crypto),
        'encoding_or_compression_chain':';'.join(encoding),'transform_chain':' -> '.join(chain),'transport_protocol':proto,
        'transport_sink':sink,'source_file':mi.rel,'source_method':mi.name,'sink_file':sm.rel if sm else mi.rel,
        'sink_method':sm.name if sm else mi.name,'interprocedural_hops':hops,'dispatch_chain':';'.join(dispatch),
        'complete_schema_to_transport_chain':complete,
        'evidence_level':'transitive_unique_dispatch_message_chain' if hops else 'same_method_message_chain',
        'claim_boundary':'value-bound static chain over application source; serializer/crypto labels require recognizable call syntax, virtual dispatch requires a single concrete implementation, literal reflection may be followed; runtime branch feasibility, native/dynamic code, server receipt and cryptographic correctness are not proven'})
