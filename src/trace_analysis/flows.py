from __future__ import annotations
import re,sys
from pathlib import Path
from collections import defaultdict
from dataclasses import dataclass
from .constants import DATA_SOURCES, NETWORK_SINK_PATTERNS
from .util import safe_rel
from .transport import receiver_types, network_sink_allowed, typed_sink
from .scanner import _call_expressions

SRC_ASSIGN_RE=re.compile(r'(?P<lhs>(?:this\.)?[A-Za-z_$][\w$]*)\s*=\s*(?P<rhs>[^;]+)')
DECL_ASSIGN_RE=re.compile(r'(?:[A-Za-z_$][\w$<>\[\].?]*\s+)(?P<lhs>[A-Za-z_$][\w$]*)\s*=\s*(?P<rhs>[^;]+)')
CALLBACK_RE=re.compile(r'\b(onRecvCustomCmdMsg|onStreamMessage|onIMRecvCustomCommand|onMessage|onTextMessage|onMethodCall)\s*\((?P<params>[^)]*)\)')
METHOD_RE=re.compile(r'^\s*(?:(?:public|private|protected|static|final|synchronized|native|abstract|override|open|suspend)\s+)*(?:[\w.$<>\[\]?]+\s+)?(?P<name>(?!(?:if|for|while|switch|catch|try|else|do)\b)[A-Za-z_$][\w$<>]*)\s*\([^;{}]*\)\s*(?:throws[^\{]+)?\{')
VAR_RE=re.compile(r'\b[A-Za-z_$][\w$]*\b')

MEDIA_SOURCE=['MediaProjection','createVirtualDisplay','acquireLatestImage','ScreenCapturerAndroid','VirtualDisplay']
MEDIA_MID=['VideoSource','createVideoSource','VideoTrack','createVideoTrack','LocalVideoTrack','screenTrack','videoTrack','capturer']
MEDIA_PUBLISH=['addTrack(','startPublishingStream(','publishTrack(','publishVideoTrack(','setLocalVideoTrack(','sendStreamMessage(']
CONTROL_ACT=['dispatchGesture(','performGlobalAction(','.performAction(','ACTION_CLICK','ACTION_SET_TEXT','InputConnection','commitText(']
PARSE_MARK=['JSONObject','Gson','fromJson(','getString(','getInt(','parse','decode','WSMessage','NfcInfo']
# Message listener methods are source boundaries even when their concrete callback
# lives in a vendor SDK (for example Tencent V2TIM's C2C text listener). Keep the
# names API-shaped and explicit; a generic method named `onMessage` is handled by
# the existing callback signatures below.
REMOTE_MESSAGE_CALLBACKS=(
    'onRecvC2CTextMessage', 'onRecvGroupTextMessage',
    'onRecvC2CCustomMessage', 'onRecvGroupCustomMessage',
)


def _marker_present(text, marker):
    """Case-insensitive marker matching with identifier boundaries.

    Short semantic identifiers such as ``uid``, ``token`` and ``online`` must not
    match substrings of unrelated identifiers (e.g. ``fluid`` or ``tokenizer``).
    API expressions containing punctuation are matched literally.
    """
    if not text or not marker:
        return False
    if re.fullmatch(r'[A-Za-z_$][A-Za-z0-9_$]*', marker):
        return bool(re.search(r'(?<![A-Za-z0-9_$])'+re.escape(marker)+r'(?![A-Za-z0-9_$])', text, re.I))
    return marker.lower() in text.lower()


def _any_marker(text, markers):
    return any(_marker_present(text, x) for x in markers)


def _unquoted_text(text):
    return re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', ' ', text)


def _semantic_source_marker_present(line, marker):
    """Require stronger evidence than a bare semantic string literal.

    `webSocket.send("token")` is not evidence that an authentication token was
    uploaded.  Bare identifiers must occur as code identifiers, unless they are read
    from a keyed getter such as `json.getString("token")`. API-shaped source markers
    (Build.MODEL, getDeviceId(), processCommandApdu, ...) remain literal matches.
    """
    if not re.fullmatch(r'[A-Za-z_$][A-Za-z0-9_$]*', marker):
        return _marker_present(line, marker)
    if _marker_present(_unquoted_text(line), marker):
        return True
    # A quoted semantic key is source evidence only when used by a value-retrieval
    # API, not by put()/send()/log()/comparison as a constant label.
    q=re.escape(marker)
    getter=re.compile(r'(?i)\b(?:getString|optString|getInt|optInt|getLong|optLong|getBoolean|optBoolean|get|valueForKey)\s*\(\s*["\']'+q+r'["\']')
    return bool(getter.search(line))


def _source_category(line):
    for cat,pats in DATA_SOURCES.items():
        if any(_semantic_source_marker_present(line,p) for p in pats):return cat
    return None

def _sink(line,types=None):
    # A method declaration is not a network call. Without this guard the
    # generic source-to-sink pass treats SDK joinRoom/joinChannel signatures
    # as direct flows whenever a semantic parameter name (for example token)
    # appears in the declaration itself.
    declaration=re.compile(
        r'^\s*(?:(?:public|protected|private|internal|static|final|synchronized|override|open|abstract|suspend|native)\s+)*'
        r'(?:[\w.$<>?\[\],]+\s+)?(?:fun\s+)?(?:joinRoom|joinChannel|joinChannelWithUserAccount|enterRoom|loginRoom|createRTCRoom)\s*\([^;{}]*\)\s*(?:throws\s+[^{}]+)?\{\s*$'
    )
    if declaration.match(line):return None,None
    code=_unquoted_text(line);low=code.lower()
    for proto,pats in NETWORK_SINK_PATTERNS.items():
        for p in pats:
            if p.lower() in low and network_sink_allowed(code,proto,types):
                match=re.search(r'(?<![\w$])'+re.escape(p),code,re.I)
                if match:return proto,match.group()
    # Typed renamed transport receivers are not limited to literal variable names.
    typed=typed_sink(line,types or {})
    if typed:return typed,'typed_transport_send'
    if network_sink_allowed(line,'socket_send',types) and re.search(r'\.(?:send|write)\s*\(',line):
        return 'socket_send','typed_transport_send'
    return None,None

def _sink_expression(line,pat):
    patterns=[pat] if pat!='typed_transport_send' else ['.send(','.write(','.publish(','.sendText(']
    for p in patterns:
        for a,b,expr in _call_expressions(line,p):return expr
    return ''


def _split_args(text):
    out=[];cur=[];depth=0;quote=None;esc=False
    for ch in text:
        if quote:
            cur.append(ch)
            if esc: esc=False
            elif ch=='\\': esc=True
            elif ch==quote: quote=None
            continue
        if ch in {'"',"'"}: quote=ch;cur.append(ch)
        elif ch in '([{<': depth+=1;cur.append(ch)
        elif ch in ')]}>': depth=max(0,depth-1);cur.append(ch)
        elif ch==',' and depth==0: out.append(''.join(cur).strip());cur=[]
        else: cur.append(ch)
    if cur or text.strip(): out.append(''.join(cur).strip())
    return out

def _brace_delta(line):
    line=re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', '', line)
    line=line.split('//',1)[0]
    return line.count('{')-line.count('}')


def _methods(path:Path,text=None):
    if text is None:
        try:text=path.read_text(encoding='utf-8',errors='ignore')
        except:return []
    lines=text.splitlines()
    # Smali uses explicit .method/.end method boundaries. Treating a whole smali
    # file as one method creates false cross-method def-use edges, so parse these
    # boundaries explicitly and return no fallback pseudo-method when absent.
    if path.suffix.lower()=='.smali':
        out=[];active=False;current=[];start=0;name=''
        for i,line in enumerate(lines,1):
            st=line.strip()
            if st.startswith('.method '):
                if active and current: out.append((name,start,i-1,current))
                active=True;start=i;current=[(i,line)]
                m=re.search(r'([A-Za-z_$<>][\w$<>-]*)\s*\(',st)
                name=m.group(1) if m else '<smali_method>'
                continue
            if active:
                current.append((i,line))
                if st.startswith('.end method'):
                    out.append((name,start,i,current));active=False;current=[]
        if active and current:out.append((name,start,len(lines),current))
        return out
    out=[];start=0;name='<file>'
    current=[];brace=0;active=False
    for i,line in enumerate(lines,1):
        m=METHOD_RE.match(line)
        if m and not active:
            active=True;name=m.group('name');start=i;current=[(i,line)];brace=_brace_delta(line)
            if brace<=0:out.append((name,start,i,current));active=False
            continue
        if active:
            current.append((i,line));brace+=_brace_delta(line)
            if brace<=0:out.append((name,start,i,current));active=False;current=[]
    # If Java/Kotlin method boundaries cannot be recovered, do not collapse the
    # whole file into one pseudo-method: that would create false cross-method
    # def-use edges. Presence/baseline scans can still use the file text, while
    # TRACE stops at this parser boundary.
    return out

def strict_data_flows(sample_id,category,set_name,root:Path):
    rows=[]
    files=[p for p in root.rglob('*') if p.is_file() and p.suffix.lower() in {'.java','.kt','.smali'}]

    # Reuse the project-wide return summaries to prevent a local false-positive class:
    #   source -> helper(source) where helper returns a constant -> network sink.
    # The legacy line engine cannot prove helper return dependencies by itself.  When a
    # Java/Kotlin call resolves uniquely to application code, require a proven formal
    # parameter -> return dependency before carrying taint through that assignment.
    ipidx=None;mi_map=defaultdict(list)
    try:
        from .interproc import project_flow_index, CALL_RE as _IP_CALL_RE, _matching_paren as _ip_matching_paren, _masked as _ip_masked
        ipidx=project_flow_index(root)
        for _mi in ipidx.methods.values():mi_map[(_mi.rel,_mi.name,_mi.arity)].append(_mi)
    except Exception:
        ipidx=None

    def _method_arity(items):
        sig=items[0][1] if items else ''
        m=re.search(r'\(([^)]*)\)',sig)
        return len(_split_args(m.group(1))) if m and m.group(1).strip() else 0

    def _method_info(path,method,items):
        if ipidx is None or path.suffix.lower()=='.smali':return None
        cands=mi_map.get((safe_rel(path,root),method,_method_arity(items)),())
        return cands[0] if len(cands)==1 else None

    def _app_call_return_dependency(mi,rhs,srcvars):
        """Return (relevant_resolved_call_seen, proven_dependency_seen).

        Only application calls whose argument contains a currently tainted variable are
        relevant.  External/unresolved calls keep the legacy behavior; uniquely resolved
        application helpers are proof-gated by the fixed-point return summary.
        """
        if ipidx is None or mi is None or not srcvars:return False,False
        mask=_ip_masked(rhs);relevant=False;proven=False
        for cm in _IP_CALL_RE.finditer(mask):
            full=cm.group('full');name=cm.group('name');opening=cm.end()-1;end=_ip_matching_paren(mask,opening)
            if not end:continue
            args=_split_args(rhs[opening+1:end-1])
            target,kind,ncand,ev=ipidx._resolve_edge(mi,full,name,args)
            if not target:continue
            for j,arg in enumerate(args):
                if not any(re.search(r'\b'+re.escape(v)+r'\b',_unquoted_text(arg)) for v in srcvars):continue
                relevant=True
                if ipidx.return_summary.get((target,j)):proven=True
        return relevant,proven

    # First build conservative one-level wrapper summaries: which formal parameters
    # of a method can reach a network sink through intra-method def-use.
    wrapper={}
    for p in files:
        for method,ms,me,items in _methods(p):
            mi=_method_info(p,method,items)
            types=receiver_types('\n'.join(x for _,x in items))
            if not any(_sink(line,types)[0] for _,line in items):continue
            sig=items[0][1] if items else ''
            sm=re.search(r'\(([^)]*)\)',sig)
            params=[]
            if sm:
                for part in sm.group(1).split(','):
                    tok=part.strip().split()
                    if tok: params.append(tok[-1].replace('...',''))
            taint={v:{i} for i,v in enumerate(params)}
            sinks=[]
            for ln,line in items:
                for rx in [DECL_ASSIGN_RE,SRC_ASSIGN_RE]:
                    m=rx.search(line)
                    if not m: continue
                    lhs=m.group('lhs').replace('this.',''); rhs=m.group('rhs')
                    idx=set();srcvars=[]
                    for v,ids in taint.items():
                        if re.search(r'\b'+re.escape(v)+r'\b',_unquoted_text(rhs)):
                            idx |= ids;srcvars.append(v)
                    relevant,proven=_app_call_return_dependency(mi,rhs,srcvars)
                    # Any uniquely resolved application helper is handled by the whole-
                    # project return-summary engine. Do not mislabel it as a legacy
                    # intra-method dependency, even when the return dependency is proven.
                    if relevant:idx=set()
                    if idx: taint[lhs]=idx
                    else: taint.pop(lhs,None)
                proto,pat=_sink(line,types)
                if proto:
                    ids=set()
                    for v,ix in taint.items():
                        if re.search(r'\b'+re.escape(v)+r'\b',_unquoted_text(_sink_expression(line,pat))): ids |= ix
                    if ids: sinks.append((ids,proto,ln,line.strip()))
            if sinks:
                wrapper.setdefault((str(p),method,len(params)),[]).extend((p,params,*x) for x in sinks)

    wrapper_names_by_file=defaultdict(set)
    for key in wrapper:wrapper_names_by_file[key[0]].add(key[1])
    for p in files:
        for method,ms,me,items in _methods(p):
            mi=_method_info(p,method,items)
            types=receiver_types('\n'.join(x for _,x in items))
            wrapper_names=wrapper_names_by_file[str(p)]
            if not any(_sink(line,types)[0] or any(name+'(' in line for name in wrapper_names) for _,line in items):continue
            taint={} # var -> (category, source_line, source_expr, transforms)
            for ln,line in items:
                cat=_source_category(line)
                for rx in [DECL_ASSIGN_RE,SRC_ASSIGN_RE]:
                    m=rx.search(line)
                    if m and cat:
                        taint[m.group('lhs').replace('this.','')]=(cat,ln,line.strip(),[])
                for rx in [DECL_ASSIGN_RE,SRC_ASSIGN_RE]:
                    m=rx.search(line)
                    if not m:continue
                    lhs=m.group('lhs').replace('this.','');rhs=m.group('rhs')
                    srcvars=[v for v in taint if re.search(r'\b'+re.escape(v)+r'\b',_unquoted_text(rhs))]
                    if srcvars:
                        relevant,proven=_app_call_return_dependency(mi,rhs,srcvars)
                        if relevant:
                            # Advanced interprocedural analysis emits the correctly
                            # labelled return-dependent flow; legacy local flow stops here.
                            taint.pop(lhs,None)
                        else:
                            base=taint[srcvars[0]];trans=list(base[3])
                            for x in ['Base64','Gson','toJson','fromJson','encode','decode','hex','JSONObject']:
                                if x.lower() in rhs.lower():trans.append(x)
                            taint[lhs]=(base[0],base[1],base[2],trans)
                    elif not _source_category(line):
                        # Strong update: a non-tainted redefinition kills the previous
                        # taint. Otherwise stale values can be falsely reported as sent.
                        taint.pop(lhs,None)
                proto,pat=_sink(line,types)
                if proto:
                    sink_expr=_sink_expression(line,pat);sink_code=_unquoted_text(sink_expr)
                    used=[]
                    for v,info in taint.items():
                        if re.search(r'\b'+re.escape(v)+r'\b',sink_code):used.append((v,info))
                    if used:
                        for v,info in used:
                            rows.append({'sample_id':sample_id,'set_name':set_name,'category':category,'data_category':info[0],'exact_source':info[2],'source_origin':'app_code','source_file':safe_rel(p,root),'source_method':method,'source_line':info[1],'transform':';'.join(info[3]),'protocol':proto,'sink':line.strip(),'sink_line':ln,'direction':'source_to_network','evidence_level':'method_local_def_use','path':f'{info[2]} -> {v} -> {line.strip()}','stop_reason':'','variables':v})
                    elif cat and _source_category(sink_expr):
                        rows.append({'sample_id':sample_id,'set_name':set_name,'category':category,'data_category':cat,'exact_source':line.strip(),'source_origin':'app_code','source_file':safe_rel(p,root),'source_method':method,'source_line':ln,'transform':'','protocol':proto,'sink':line.strip(),'sink_line':ln,'direction':'source_to_network','evidence_level':'direct_source_to_sink','path':line.strip(),'stop_reason':'','variables':''})

                # One-level wrapper: tainted caller argument -> callee formal parameter -> callee network sink.
                for cm in re.finditer(r'\b([A-Za-z_$][\w$]*)\s*\(([^;]*)\)',line):
                    callee,args_txt=cm.group(1),cm.group(2)
                    args=_split_args(args_txt)
                    summaries=wrapper.get((str(p),callee,len(args)),[])
                    if not summaries: continue
                    for hp,params,idxs,wproto,wln,wsink in summaries:
                        for idx in idxs:
                            if idx>=len(args): continue
                            arg=args[idx]
                            used=next(((v,info) for v,info in taint.items() if re.search(r'\b'+re.escape(v)+r'\b',_unquoted_text(arg))),None)
                            if used:
                                v,info=used
                                rows.append({'sample_id':sample_id,'set_name':set_name,'category':category,'data_category':info[0],'exact_source':info[2],'source_origin':'app_code','source_file':safe_rel(p,root),'source_method':method,'source_line':info[1],'transform':';'.join(info[3]),'protocol':wproto,'sink':wsink,'sink_line':wln,'direction':'source_to_network','evidence_level':'one_level_wrapper_def_use','path':f'{info[2]} -> {v} -> {callee}({arg}) -> parameter[{idx}] -> {wsink}','stop_reason':'','variables':v})
    # Whole-project fixed-point supplement.  This follows any number of uniquely
    # resolved application-source wrapper hops, including a unique virtual target or
    # literal reflection target.  Ambiguous dispatch is never promoted to strict flow.
    try:
        from .interproc import interprocedural_data_flows
        rows.extend(interprocedural_data_flows(sample_id,category,set_name,root,_source_category))
    except Exception:
        # The legacy/local strict analyzer remains usable if the advanced index hits
        # an unexpected parser boundary; pipeline-level coverage tables still surface
        # reflection/boundary markers rather than manufacturing a flow.
        pass
    ded=[];seen=set()
    for r in rows:
        k=(r['source_file'],r['source_method'],r['source_line'],r['sink_line'],r['data_category'],r['protocol'],r['evidence_level'])
        if k not in seen:seen.add(k);ded.append(r)
    return ded

def meeting_strict_paths(sample_id,set_name,root:Path,legacy_flows=None,server_linkages=None):
    rows=[]
    legacy_flows=legacy_flows or []
    # Legacy analyzer already performs variable-aware NFC/meeting control recovery; retain strong control flow.
    for f in legacy_flows:
        ft=f.get('flow_type','')
        if ft=='network_command_to_local_input_actuator':
            rows.append({'sample_id':sample_id,'set_name':set_name,'category':'meeting','path_type':'remote_message_to_local_control','confirmed':1,'source':f.get('source_role','network_callback_source'),'sink':f.get('sink_role','local_input_actuator'),'file':f.get('file',''),'method':f.get('method',''),'source_line':f.get('source_line',''),'sink_line':f.get('sink_line',''),'evidence_level':f.get('evidence_level',''),'path':f.get('path',''),'stop_reason':''})
    # Recover one-level callback -> helper -> local actuator chains missed by purely
    # intra-method analysis. A helper is accepted only when the corresponding formal
    # parameter is actually used by the actuator or by a control/parse guard that
    # precedes the actuator. Merely having an actuator somewhere in an unrelated helper
    # is not sufficient evidence.
    if not any(r['path_type']=='remote_message_to_local_control' and r['confirmed'] for r in rows):
        methods_by_name={};callbacks=[]
        for p in root.rglob('*'):
            if not p.is_file() or p.suffix.lower() not in {'.java','.kt'}: continue
            for method,ms,me,items in _methods(p):
                mt='\n'.join(x for _,x in items)
                sig=items[0][1] if items else ''
                sm=re.search(r'\(([^)]*)\)',sig);params=[]
                if sm:
                    for part in _split_args(sm.group(1)):
                        tok=part.strip().split()
                        if tok:params.append(tok[-1].replace('...',''))
                # A method without an actuator cannot be a helper-to-actuator
                # summary; skip its expensive parameter propagation, not evidence.
                if any(x.lower() in mt.lower() for x in CONTROL_ACT):
                    methods_by_name.setdefault((str(p),method,len(params)),[]).append((p,items,mt,params))
                if any(x.lower() in mt.lower() for x in ['onrecvcustomcmdmsg','onstreammessage','onimrecvcustomcommand','onmessage(','ontextmessage','datachannel.observer', *(name.lower() for name in REMOTE_MESSAGE_CALLBACKS)]): callbacks.append((p,method,items,mt))

        def helper_param_to_actuator(items,params):
            taint={v:{i} for i,v in enumerate(params)}
            guard_idx=set();act=[]
            first_ln=items[0][0] if items else -1
            for ln,line in items:
                body_line=line.split('{',1)[1] if ln==first_ln and '{' in line else line
                for rx in [DECL_ASSIGN_RE,SRC_ASSIGN_RE]:
                    am=rx.search(body_line)
                    if not am:continue
                    lhs=am.group('lhs').replace('this.','');rhs=am.group('rhs');idx=set()
                    for v,ix in taint.items():
                        if re.search(r'\b'+re.escape(v)+r'\b',rhs):idx|=ix
                    if idx:taint[lhs]=idx
                    else:taint.pop(lhs,None)
                low=body_line.lower()
                if any(k in low for k in ['if (','if(','switch (','switch(','when (','when(','equals(','getstring(','getint(','parse','decode']):
                    for v,ix in taint.items():
                        if re.search(r'\b'+re.escape(v)+r'\b',body_line):guard_idx|=ix
                if any(x.lower() in low for x in CONTROL_ACT):
                    direct=set()
                    for v,ix in taint.items():
                        if re.search(r'\b'+re.escape(v)+r'\b',body_line):direct|=ix
                    relevant=direct|guard_idx
                    if relevant:act.append((relevant,ln,body_line.strip(),'direct_parameter_to_actuator' if direct else 'parameter_control_guard_to_actuator'))
            return act

        helper_summaries={}
        for key,defs in methods_by_name.items():
            sums=[]
            for hp,hitems,htext,params in defs:
                for idxs,ln,line,level in helper_param_to_actuator(hitems,params):sums.append((idxs,ln,line,level))
            if sums:helper_summaries[key]=sums

        for p,method,items,mt in callbacks:
            tainted=set();sig=items[0][1] if items else ''
            sm=re.search(r'\(([^)]*)\)',sig)
            callback_params=[]
            if sm:
                for part in _split_args(sm.group(1)):
                    tok=part.strip().split()
                    if tok:
                        callback_params.append(tok[-1].replace('...',''))
                        tainted.add(tok[-1].replace('...',''))
            # Some SDK listeners parse and dispatch the remote command inside the
            # callback itself. Analyze that path directly before looking for helpers;
            # otherwise a `super.onRecv...` call can be mistaken for a call back into
            # the callback method and create a misleading self-edge.
            found=False
            for idxs,aln,aline,level in helper_param_to_actuator(items,callback_params):
                idx=next(iter(sorted(idxs)))
                rows.append({'sample_id':sample_id,'set_name':set_name,'category':'meeting','path_type':'remote_message_to_local_control','confirmed':1,'source':method,'sink':aline,'file':safe_rel(p,root),'method':method,'source_line':items[0][0] if items else '', 'sink_line':aln,'evidence_level':'callback_local_'+level,'path':f'{method} -> callback parameter[{idx}] -> parsed/guarded command -> {aline}','stop_reason':''})
                found=True
                break
            if found:break
            calls=[];first_ln=items[0][0] if items else -1
            for ln,line in items:
                body_line=line.split('{',1)[1] if ln==first_ln and '{' in line else line
                am=DECL_ASSIGN_RE.search(body_line) or SRC_ASSIGN_RE.search(body_line)
                if am and any(re.search(r'\b'+re.escape(v)+r'\b',am.group('rhs')) for v in tainted):tainted.add(am.group('lhs').replace('this.',''))
                for cm in re.finditer(r'\b([A-Za-z_$][\w$]*)\s*\(([^;()]*(?:\([^)]*\)[^;()]*)*)\)',body_line):calls.append((ln,cm.group(1),cm.group(2),body_line.strip()))
            found=False
            for ln,name,args_txt,callline in calls:
                # A superclass callback invocation is not a local helper edge.
                # Nor should recursive same-name calls reuse this method's summary.
                if name==method:continue
                args=_split_args(args_txt)
                for idxs,aln,aline,level in helper_summaries.get((str(p),name,len(args)),[]):
                    matched=[]
                    for idx in idxs:
                        if idx>=len(args):continue
                        arg=args[idx]
                        if any(re.search(r'\b'+re.escape(v)+r'\b',arg) for v in tainted):matched.append((idx,arg))
                    if not matched:continue
                    idx,arg=matched[0]
                    rows.append({'sample_id':sample_id,'set_name':set_name,'category':'meeting','path_type':'remote_message_to_local_control','confirmed':1,'source':method,'sink':name+' -> '+aline,'file':safe_rel(p,root),'method':method,'source_line':items[0][0] if items else '', 'sink_line':aln,'evidence_level':'callback_taint_to_helper_'+level,'path':f'{method} -> tainted({arg}) -> {callline} -> parameter[{idx}] -> {name} -> {aline}','stop_reason':''})
                    found=True;break
                if found:break
            if found:break

    # Recover strong session-contract semantics with value/object linkage.
    # A semantic is confirmed only when its value is directly passed to the RTC join
    # or is stored in an object that is itself passed to the join call.
    existing_sem={r['path_type'] for r in rows if r['path_type'].startswith('rtc_join:') and r['confirmed']}
    semantics={
      'room_or_channel':['roomId','roomID','room_id','channelId','channelName','meetingNo','meetingNumber'],
      'auth_token':['userSig','accessToken','roomToken','channelToken','token','credential'],
      'device_or_peer':['userId','uid','deviceId','peerId','remoteId','clientId'],
      'session':['sessionId','session_id'],
    }
    join_names=['enterRoom','joinChannel','loginRoom','joinMeetingWithParams','startMeetingWithParams','joinRoom']
    for p in root.rglob('*'):
        if not p.is_file() or p.suffix.lower() not in {'.java','.kt','.smali'}: continue
        for method,ms,me,items in _methods(p):
            sink=None;sink_args=[]
            for ln,line in items:
                jm=next((name for name in join_names if name+'(' in line),None)
                if not jm: continue
                cm=re.search(r'\b'+re.escape(jm)+r'\s*\((.*)\)',line)
                sink=(ln,line.strip(),jm);sink_args=_split_args(cm.group(1)) if cm else []
                break
            if not sink: continue
            join_vars={v for arg in sink_args for v in VAR_RE.findall(arg)}
            # source candidates per semantic: lhs variable or direct field/parameter marker.
            sources={k:[] for k in semantics}
            for ln,line in items:
                if ln>sink[0]: break
                for sem,marks in semantics.items():
                    if not any(re.search(r'\b'+re.escape(m)+r'\b',line) for m in marks): continue
                    am=DECL_ASSIGN_RE.search(line) or SRC_ASSIGN_RE.search(line)
                    lhs=am.group('lhs').replace('this.','') if am else ''
                    marker=next((m for m in marks if re.search(r'\b'+re.escape(m)+r'\b',line)), '')
                    sources[sem].append((ln,line.strip(),lhs or marker))
            for sem,cands in sources.items():
                pt='rtc_join:'+sem
                if pt in existing_sem: continue
                confirmed=None
                for sl,sexpr,svar in cands:
                    # E3: the source variable/semantic is directly present in join arguments.
                    if svar and any(re.search(r'\b'+re.escape(svar)+r'\b',arg) for arg in sink_args):
                        confirmed=(sl,sexpr,'direct_value_to_join',f'{sexpr} -> {sink[1]}');break
                    # E2: source variable bound into an object which is passed to join.
                    if svar:
                        for aln,aline in items:
                            if not (sl<=aln<=sink[0]): continue
                            # obj.field = sourceVar / obj.setField(sourceVar)
                            for obj in join_vars:
                                field_assign=re.search(r'\b'+re.escape(obj)+r'\s*\.\s*[A-Za-z_$][\w$]*\s*=\s*[^;]*\b'+re.escape(svar)+r'\b',aline)
                                setter=re.search(r'\b'+re.escape(obj)+r'\s*\.\s*(?:set|with|put)[A-Za-z_$][\w$]*\s*\([^)]*\b'+re.escape(svar)+r'\b',aline,re.I)
                                ctor=re.search(r'\b'+re.escape(obj)+r'\s*=\s*new\s+[A-Za-z_$][\w$<>.]*\s*\([^;]*\b'+re.escape(svar)+r'\b',aline)
                                if field_assign or setter or ctor:
                                    confirmed=(sl,sexpr,'object_bound_to_join',f'{sexpr} -> {aline.strip()} -> {sink[1]}');break
                            if confirmed: break
                    if confirmed: break
                if confirmed:
                    sl,sexpr,level,path=confirmed
                    rows.append({'sample_id':sample_id,'set_name':set_name,'category':'meeting','path_type':pt,'confirmed':1,'source':sexpr,'sink':sink[1],'file':safe_rel(p,root),'method':method,'source_line':sl,'sink_line':sink[0],'evidence_level':level,'path':path,'stop_reason':''})
                    existing_sem.add(pt)

    # Strict media path: value-linked screen source -> media object/track -> publish boundary.
    # Mere source/mid/publish co-occurrence is retained only as an unconfirmed boundary.
    media_candidate_seen=False
    media_confirmed=False
    for p in root.rglob('*'):
        if not p.is_file() or p.suffix.lower() not in {'.java','.kt','.smali'}:continue
        for method,ms,me,items in _methods(p):
            taint={}  # var -> (source line, source expression, path list, depth)
            sdk_capture=[];has_source=False;has_mid=False;has_publish=False;ordered_lines=[]
            for ln,line in items:
                low=line.lower()
                if 'startscreencapture(' in low:sdk_capture.append((ln,line.strip()))
                if any(x.lower() in low for x in MEDIA_SOURCE):has_source=True;media_candidate_seen=True
                if any(x.lower() in low for x in MEDIA_MID):has_mid=True
                if any(x.lower() in low for x in MEDIA_PUBLISH) and 'startscreencapture(' not in low:has_publish=True

                # Seed explicit screen-source values.
                for rx in [DECL_ASSIGN_RE,SRC_ASSIGN_RE]:
                    m=rx.search(line)
                    if m and any(x.lower() in m.group('rhs').lower() for x in MEDIA_SOURCE):
                        v=m.group('lhs').replace('this.','')
                        taint[v]=(ln,line.strip(),[line.strip()],0)

                # Propagate through explicit media construction/assignment.
                for rx in [DECL_ASSIGN_RE,SRC_ASSIGN_RE]:
                    m=rx.search(line)
                    if not m:continue
                    lhs=m.group('lhs').replace('this.','');rhs=m.group('rhs')
                    parents=[v for v in taint if re.search(r'\b'+re.escape(v)+r'\b',rhs)]
                    if parents:
                        parent=max(parents,key=lambda v:taint[v][3])
                        base=taint[parent]
                        depth=base[3]+(1 if any(x.lower() in low for x in MEDIA_MID) else 0)
                        taint[lhs]=(base[0],base[1],base[2]+[line.strip()],depth)
                    elif not any(x.lower() in m.group('rhs').lower() for x in MEDIA_SOURCE):
                        taint.pop(lhs,None)

                # Publish requires the published argument/value to be tainted and at
                # least one explicit media intermediate after the source.
                if any(x.lower() in low for x in MEDIA_PUBLISH) and 'startscreencapture(' not in low:
                    used=[v for v,x in taint.items() if x[3]>=1 and re.search(r'\b'+re.escape(v)+r'\b',line)]
                    if used:
                        v=max(used,key=lambda z:taint[z][3]);base=taint[v]
                        rows.append({'sample_id':sample_id,'set_name':set_name,'category':'meeting','path_type':'screen_source_to_rtc_publish','confirmed':1,'source':base[1],'sink':line.strip(),'file':safe_rel(p,root),'method':method,'source_line':base[0],'sink_line':ln,'evidence_level':'media_value_def_use_to_publish','path':' -> '.join(base[2]+[line.strip()]),'stop_reason':''})
                        media_confirmed=True
            if sdk_capture:media_candidate_seen=True
            if not media_confirmed and (has_source or sdk_capture):
                if sdk_capture and not has_source:
                    reason='closed_sdk_media_path';source=sdk_capture[0]
                elif has_source and has_mid and has_publish:
                    reason='screen_media_publish_cooccurs_but_value_not_linked';source=next(((ln,l.strip()) for ln,l in items if any(x.lower() in l.lower() for x in MEDIA_SOURCE)),('', 'screen source present'))
                elif has_source and has_publish:
                    reason='screen_source_publish_without_media_intermediate';source=next(((ln,l.strip()) for ln,l in items if any(x.lower() in l.lower() for x in MEDIA_SOURCE)),('', 'screen source present'))
                else:
                    reason='screen_source_not_linked_to_publish';source=(sdk_capture[0] if sdk_capture else next(((ln,l.strip()) for ln,l in items if any(x.lower() in l.lower() for x in MEDIA_SOURCE)),('', 'screen source present')))
                rows.append({'sample_id':sample_id,'set_name':set_name,'category':'meeting','path_type':'screen_source_to_rtc_publish','confirmed':0,'source':source[1],'sink':'publish boundary not value-linked','file':safe_rel(p,root),'method':method,'source_line':source[0],'sink_line':'','evidence_level':'boundary_stop','path':source[1],'stop_reason':reason})
    # server linkage join semantics, only E2/E3
    for l in server_linkages or []:
        if l.get('linkage_type')=='rtc_join' and l.get('evidence_level') in {'E2_object_bound_to_sink','E3_direct_value_to_sink'}:
            sem=l.get('binding_semantic','')
            if sem in {'room_or_channel','auth_token','device_or_peer','session'}:
                rows.append({'sample_id':sample_id,'set_name':set_name,'category':'meeting','path_type':'rtc_join:'+sem,'confirmed':1,'source':l.get('source_expression',''),'sink':l.get('sink_call',''),'file':l.get('file',''),'method':l.get('method',''),'source_line':l.get('source_line',''),'sink_line':l.get('sink_line',''),'evidence_level':l.get('evidence_level',''),'path':l.get('path',''),'stop_reason':''})
    # if no control confirmation, preserve reason if actuator exists or network callback exists
    text=''
    try:
        text='\n'.join(p.read_text(encoding='utf-8',errors='ignore') for p in root.rglob('*') if p.is_file() and p.suffix.lower() in {'.java','.kt'} and p.stat().st_size<2_000_000)
    except:pass
    if not any(r['path_type']=='remote_message_to_local_control' and r['confirmed'] for r in rows):
        has_src=any(x.lower() in text.lower() for x in ['onRecvCustomCmdMsg','onStreamMessage','onIMRecvCustomCommand','onMessage(','DataChannel.Observer', *REMOTE_MESSAGE_CALLBACKS])
        has_act=any(x.lower() in text.lower() for x in CONTROL_ACT)
        if has_src or has_act:
            rows.append({'sample_id':sample_id,'set_name':set_name,'category':'meeting','path_type':'remote_message_to_local_control','confirmed':0,'source':'remote callback present' if has_src else 'not recovered','sink':'local actuator present' if has_act else 'not recovered','file':'','method':'','source_line':'','sink_line':'','evidence_level':'boundary_stop','path':'','stop_reason':'source_and_actuator_not_linked' if has_src and has_act else ('no_remote_source' if has_act else 'no_local_actuator')})
    # If a relation is recovered anywhere in the APK, do not also count a
    # method-local failed candidate for the same relation as a sample-level stop.
    # This keeps stop_reason × route statistics from saying both "recovered" and
    # "stopped" for the same sample/path type.
    confirmed_types={r.get('path_type') for r in rows if int(r.get('confirmed') or 0)==1}
    rows=[r for r in rows if int(r.get('confirmed') or 0)==1 or r.get('path_type') not in confirmed_types]
    # Dedupe equivalent evidence recovered by both legacy and TRACE meeting-path passes.
    # Generic interprocedural data-flow rows are intentionally NOT appended here:
    # they use a different schema and belong in strict_data_flows().
    ded=[];seen=set()
    for r in rows:
        k=(r.get('path_type'),r.get('file'),str(r.get('source_line')),str(r.get('sink_line')),int(r.get('confirmed') or 0))
        if k not in seen: seen.add(k); ded.append(r)
    return ded

def nfc_paths(sample_id,set_name,legacy_flows):
    rows=[]
    for f in legacy_flows or []:
        ft=str(f.get('flow_type','')); sink=f.get('sink_role','')
        direction=''
        if ft.startswith('apdu_command_to_network'):direction='local_card_data_to_network'
        elif sink=='hce_response_sink':direction='network_to_phone_card_emulation'
        elif 'reader' in ft:direction='network_to_local_card_to_network'
        if direction:
            rows.append({'sample_id':sample_id,'set_name':set_name,'category':'nfc','direction':direction,'confirmed':1,'source':f.get('source_role',''),'sink':sink,'file':f.get('file',''),'method':f.get('method',''),'source_line':f.get('source_line',''),'sink_line':f.get('sink_line',''),'evidence_level':f.get('evidence_level',''),'path':f.get('path',''),'stop_reason':''})
    return rows

_BASELINE_TEXT_SUFFIXES={'.java','.kt','.smali','.xml','.json'}
_WORKFLOW_TEXT_SUFFIXES={'.java','.kt','.smali','.xml','.json','.js','.dart'}
_PREDICTION_SOURCE_SUFFIXES={'.java','.kt','.smali'}
_BASELINE_SINK_MARKERS=tuple(x.lower() for pats in NETWORK_SINK_PATTERNS.values() for x in pats)
_RTC_JOIN_MARKS=('enterRoom(','joinChannel(','loginRoom(','joinMeetingWithParams(','startMeetingWithParams(')
_SESSION_MARKS=('roomId','roomID','channelId','channelName','userSig','token','userId','uid','deviceId','peerId')
_DISCOVERY_MARKS=('rendezvous','hbbs','id_server','device_id','peer_id','remote_id')
_RELAY_MARKS=('relay_server','hbbr')
_CONNECT_MARKS=('connect(','socket(','newwebsocket','enterroom(','joinchannel(')
_PROTOCOL_MARKS={
    'mqtt_data':({'mqtt_publish'},('mqttclient','mqttandroidclient','pushmessagetomqtt','.publish(')),
    'websocket_data':({'websocket_send'},('websocket','newwebsocket','sendtext(')),
    'http_socket_data':({'http_request','socket_send'},('okhttp','retrofit','httpurlconnection','socket(','outputstream.write','socketchannel.write')),
}
_NFC_MARKS=('processcommandapdu','sendresponseapdu','isodep','transceive(')
_NFC_NETWORK_MARKS=('mqtt','websocket','okhttp','retrofit','socket(','outputstream.write')
_MEETING_CALLBACK_MARKS=('onrecvcustomcmdmsg','onstreammessage','onimrecvcustomcommand','onmessage(','ontextmessage','datachannel.observer')
_MEETING_ACTUATOR_MARKS=tuple(x.lower() for x in CONTROL_ACT)
_MEDIA_SOURCE_MARKS=tuple(x.lower() for x in MEDIA_SOURCE)
_MEDIA_PUBLISH_MARKS=tuple(x.lower() for x in MEDIA_PUBLISH)


@dataclass(frozen=True)
class _PredictionScanFacts:
    """Small per-sample summary; never retains source text or parsed methods."""
    baseline_global_categories: frozenset
    baseline_sink_any: bool
    baseline_same_method_categories: frozenset
    workflow_global_marks: frozenset
    workflow_same_method_relations: frozenset
    workflow_source_any: bool


def _has_any(text_low, markers):
    return any(str(marker).lower() in text_low for marker in markers)


def _prediction_scan_facts(root:Path,strict_flows=()):
    """Read each relevant file once and reduce it immediately to booleans/sets.

    The two prediction tables intentionally have different suffix and size rules.
    Baseline method matching historically has no size cap; workflow method matching
    uses the <3MB workflow text rule. Both are preserved here.
    """
    strict_categories={r['data_category'] for r in strict_flows}
    baseline_categories=set();baseline_sink=False;baseline_method_categories=set()
    workflow_global=set();workflow_method_relations=set();workflow_source_any=False
    for p in root.rglob('*'):
        if not p.is_file():continue
        suffix=p.suffix.lower()
        size=p.stat().st_size
        baseline_global=(suffix in _BASELINE_TEXT_SUFFIXES and size<2_000_000)
        workflow_text_file=(suffix in _WORKFLOW_TEXT_SUFFIXES and size<3_000_000)
        baseline_methods=suffix in _PREDICTION_SOURCE_SUFFIXES
        workflow_method_file=baseline_methods and size<3_000_000
        if not (baseline_global or workflow_text_file or baseline_methods):continue
        try:text=p.read_text(encoding='utf-8',errors='ignore')
        except:continue
        low=text.lower()
        if baseline_global:
            baseline_categories.update(cat for cat,pats in DATA_SOURCES.items() if _any_marker(text,pats))
            if not baseline_sink and _has_any(low,_BASELINE_SINK_MARKERS):baseline_sink=True
        if workflow_text_file:
            workflow_source_any=workflow_source_any or any(_any_marker(text,pats) for pats in DATA_SOURCES.values())
            if _has_any(low,_SESSION_MARKS):workflow_global.add('rtc_session')
            if _has_any(low,_DISCOVERY_MARKS):workflow_global.add('discovery')
            if _has_any(low,_RELAY_MARKS):workflow_global.add('relay')
            for name,(_,marks) in _PROTOCOL_MARKS.items():
                if _has_any(low,marks):workflow_global.add('protocol:'+name)
            if _has_any(low,_NFC_MARKS):workflow_global.add('nfc_source')
            if _has_any(low,_NFC_NETWORK_MARKS):workflow_global.add('nfc_network')
            if _has_any(low,_MEETING_CALLBACK_MARKS):workflow_global.add('meeting_callback')
            if _has_any(low,_MEETING_ACTUATOR_MARKS):workflow_global.add('meeting_actuator')
            if _has_any(low,_MEDIA_SOURCE_MARKS):workflow_global.add('meeting_media_source')
            if _has_any(low,_MEDIA_PUBLISH_MARKS):workflow_global.add('meeting_media_publish')
        if not (baseline_methods or workflow_method_file):continue
        for _,_,_,items in _methods(p,text):
            mt='\n'.join(x for _,x in items);method_low=mt.lower()
            has_sink=_has_any(method_low,_BASELINE_SINK_MARKERS)
            if baseline_methods and has_sink:
                # Match baseline_predictions' historical DATA_SOURCES lookup for
                # any strict-flow category once a same-method sink is observed.
                for cat in strict_categories:DATA_SOURCES[cat]
                baseline_method_categories.update(cat for cat,pats in DATA_SOURCES.items() if _any_marker(mt,pats))
            if not workflow_method_file:continue
            has_source=any(_any_marker(mt,pats) for pats in DATA_SOURCES.values())
            if _has_any(method_low,_SESSION_MARKS) and _has_any(method_low,_RTC_JOIN_MARKS):workflow_method_relations.add('rtc_session')
            if _has_any(method_low,_DISCOVERY_MARKS+_RELAY_MARKS) and _has_any(method_low,_CONNECT_MARKS):workflow_method_relations.add('device_discovery_relay')
            for name,(_,marks) in _PROTOCOL_MARKS.items():
                if has_source and _has_any(method_low,marks):workflow_method_relations.add(name)
            if _has_any(method_low,_NFC_MARKS) and _has_any(method_low,_NFC_NETWORK_MARKS):workflow_method_relations.add('nfc_remote_relay')
            if _has_any(method_low,_MEETING_CALLBACK_MARKS) and _has_any(method_low,_MEETING_ACTUATOR_MARKS):workflow_method_relations.add('meeting_remote_control')
            if _has_any(method_low,_MEDIA_SOURCE_MARKS) and _has_any(method_low,_MEDIA_PUBLISH_MARKS):workflow_method_relations.add('meeting_screen_media_publish')
    return _PredictionScanFacts(frozenset(baseline_categories),baseline_sink,
        frozenset(baseline_method_categories),frozenset(workflow_global),
        frozenset(workflow_method_relations),workflow_source_any)


def baseline_predictions(sample_id,category,root:Path,strict_flows,scan_facts=None):
    # candidates are category/data-category pairs seen in the app or strict flows.
    facts=scan_facts or _prediction_scan_facts(root,strict_flows)
    cats=facts.baseline_global_categories | {r['data_category'] for r in strict_flows}
    rows=[]
    if facts.baseline_sink_any:
        for cat in cats:DATA_SOURCES[cat]
    for cat in sorted(cats):
        # Preserve the historical lookup behavior for strict-flow categories.
        A=int(facts.baseline_sink_any and cat in facts.baseline_global_categories)
        B=int(cat in facts.baseline_same_method_categories)
        T=int(any(r['data_category']==cat for r in strict_flows))
        rows.append({'sample_id':sample_id,'category':category,'relation_type':'data_to_network','data_category':cat,'baseline_a':A,'baseline_b':B,'trace':T})
    return rows


def workflow_validation_predictions(sample_id,category,root:Path,protocols,strict_flows,meeting_paths,nfc_path_rows,server_linkages,tech_core='',scan_facts=None):
    """Predictions for the stratified manual validation set required by Ch.5."""
    facts=scan_facts or _prediction_scan_facts(root)
    global_marks=facts.workflow_global_marks;method_relations=facts.workflow_same_method_relations
    out=[]
    def add(rel,A,B,T,note=''):
        out.append({'sample_id':sample_id,'category':category,'relation_type':rel,'data_category':'','baseline_a':int(bool(A)),'baseline_b':int(bool(B)),'trace':int(bool(T)),'validation_scope':note})

    rtc_presence=any(protocols.get(x) for x in ['trtc','agora','nertc','zego','webrtc'])
    add('rtc_session', rtc_presence and 'rtc_session' in global_marks,
        'rtc_session' in method_relations,
        any(int(r.get('confirmed') or 0) and str(r.get('path_type','')).startswith('rtc_join:') for r in meeting_paths),
        'session/binding to RTC join')

    strong_server=any(l.get('evidence_level') in {'E2_object_bound_to_sink','E3_direct_value_to_sink'} and any(x in str(l.get('service_role','')).lower() for x in ['rendezvous','relay']) for l in (server_linkages or []))
    trace_discovery=strong_server or (tech_core=='RustDesk-derived remote-control' and protocols.get('device_discovery') and protocols.get('relay'))
    add('device_discovery_relay',
        'discovery' in global_marks and 'relay' in global_marks,
        'device_discovery_relay' in method_relations,trace_discovery,
        'client-side discovery/relay architecture; not server liveness')

    for rel,(strict_protos,_) in _PROTOCOL_MARKS.items():
        add(rel,facts.workflow_source_any and 'protocol:'+rel in global_marks,
            rel in method_relations,any(r.get('protocol') in strict_protos for r in strict_flows),
            'strict source-to-protocol relation')

    if category=='nfc':
        add('nfc_remote_relay','nfc_source' in global_marks and 'nfc_network' in global_marks,
            'nfc_remote_relay' in method_relations,any(int(r.get('confirmed') or 0) for r in nfc_path_rows),
            'strict NFC request/response direction evidence')
    if category=='meeting':
        add('meeting_remote_control','meeting_callback' in global_marks and 'meeting_actuator' in global_marks,
            'meeting_remote_control' in method_relations,
            any(r.get('path_type')=='remote_message_to_local_control' and int(r.get('confirmed') or 0) for r in meeting_paths),
            'remote message to local input/control executor')
        add('meeting_screen_media_publish','meeting_media_source' in global_marks and 'meeting_media_publish' in global_marks,
            'meeting_screen_media_publish' in method_relations,
            any(r.get('path_type')=='screen_source_to_rtc_publish' and int(r.get('confirmed') or 0) for r in meeting_paths),
            'screen source through media object to publish boundary')
    return out
