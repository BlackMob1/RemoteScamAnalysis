"""Use-aware network targets; independent of heuristic IOC confidence scores.

No input execution, DNS, connection, quota, or domain allow/deny list. Raw audit
remains separate. Static construction/configuration is NOT runtime reachability.
"""
import bisect,hashlib,ipaddress,json,re
from collections import Counter,defaultdict
from urllib.parse import urlsplit,urljoin
from .artifacts import ArtifactPath
from .source_lex import lexical_spans,bounded_evidence
from .scanner import _method_ranges,_third_party_file

ID=r'[A-Za-z_$][\w$]*'
URI=re.compile(r'(?:https?|wss?|mqtts?|rtsp|rtsps|tcp|udp)://[^\s\"\'`<>\\]+',re.I)
SUPPORTED={'.java','.kt','.js','.dart','.bundle'}
MAX_SOURCE_BYTES=12*1024*1024

class View:
    def __init__(self,text,js=False):
        self.text=text;self.js=js;self.spans=list(lexical_spans(text,js));self.starts=[a for a,b,k in self.spans]
        parts=[];last=0
        for a,b,k in self.spans:
            parts.extend((text[last:a],' '*(b-a)));last=b
        parts.append(text[last:]);self.code=''.join(parts)
        self.methods=[] if js else _method_ranges(text)
    def literal_at(self,pos):
        i=bisect.bisect_right(self.starts,pos)-1
        return self.spans[i] if i>=0 and self.spans[i][0]<=pos<self.spans[i][1] else None
    def end(self,start,opening='(',closing=')',limit=16000):
        depth=0
        for m in re.finditer(re.escape(opening)+'|'+re.escape(closing),self.code[start:start+limit]):
            depth+=1 if m[0]==opening else -1
            if depth==0:return start+m.end()
        return None
    def method(self,pos):
        for a,b,name in self.methods:
            if a<=pos<b and b-a<=120000:return a,b,name
        return None

def _constant(expr):
    expr=expr.strip()
    if len(expr)>=2 and expr[0] in '\"\'`' and expr[-1]==expr[0]:
        # Literal only, not a quote-start/end concatenation or interpolation.
        v=View(expr,True)
        if len(v.spans)==1 and v.spans[0]==(0,len(expr),'string'):
            body=expr[1:-1]
            return body.replace(r'\/', '/').replace(r'\"','\"').replace(r"\'", "'")
    return None

def _composition(expr):
    """Preserve fixed path/query pieces; unresolved terms stay symbolic."""
    expr=expr.strip()
    if expr.startswith('`') and expr.endswith('`'):
        view=View(expr,True)
        if len(view.spans)==1 and view.spans[0]==(0,len(expr),'dynamic_template'):
            template=re.sub(r'\$\{([^{}]{1,600})\}',r'{\1}',expr[1:-1])
            return (template,True) if '${' not in template else ('',True)
    direct=_constant(expr)
    if direct is not None:return direct,False
    v=View(expr,True);positions=[];depth=0
    for token in re.finditer(r'[()\[\]{}+]',v.code):
        ch=token[0]
        if ch in '([{':depth+=1
        elif ch in ')]}':depth-=1
        elif depth==0:positions.append(token.start())
    if not positions:return '',True
    chunks=[];last=0
    for p in positions+[len(expr)]:chunks.append(expr[last:p].strip());last=p+1
    output=[]
    for chunk in chunks:
        if not chunk:return '',True
        fixed=_constant(chunk)
        if fixed is None:
            if not re.match(r'^(?:this\.)?'+ID,chunk) or ';' in View(chunk,True).code:return '',True
            output.append('{'+chunk+'}')
        else:output.append(fixed)
    return ''.join(output),True

def _authority(url):
    try:
        u=urlsplit(url);host=u.hostname or '';port=u.port
        if u.scheme.lower() not in {'http','https','ws','wss','mqtt','mqtts','rtsp','rtsps','tcp','udp'} or not host:return None
        if any(c in host for c in '{}$%') or host.endswith('.'):return None
        try:ip=ipaddress.ip_address(host);scope='global' if ip.is_global else ('loopback' if ip.is_loopback else 'private_or_non_global')
        except ValueError:
            if not re.fullmatch(r'(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})\.)+[A-Za-z][A-Za-z0-9-]{1,62}',host):return None
            scope='domain'
        return {'host':host.lower(),'port':str(port or ''),'scheme':u.scheme.lower(),'api_path':u.path or '',
                'query_template':u.query,'query_keys_json':json.dumps(sorted({p.split('=',1)[0] for p in u.query.split('&') if p}),ensure_ascii=False),
                'ip_scope':scope}
    except (ValueError,TypeError):return None

def _url_chain(v,pos,param=None):
    """Same-method URL -> openConnection receiver -> HTTP operation, no kills."""
    if not ('java.net.URL' in v.code and re.search(r'java\.net\.Https?URLConnection',v.code)):return None
    scope=v.method(pos)
    if scope is None:return None
    a,b,name=scope;code=v.code[a:b];text=v.text[a:b]
    ctor=re.compile(r'\b(?P<var>'+ID+r')\s*=\s*new\s+(?:java\.net\.)?URL\s*\(')
    for m in ctor.finditer(code):
        end=v.end(a+m.end()-1)
        if not end:continue
        arg=v.text[a+m.end():end-1]
        if param is None and not a+m.end()<=pos<end:continue
        if param is not None and arg.strip()!=param:continue
        urlvar=m['var'];tail=code[end-a:]
        conn=re.search(r'\b(?P<conn>'+ID+r')\s*=\s*(?:\(\s*(?:java\.net\.)?Https?URLConnection\s*\)\s*)?'+re.escape(urlvar)+r'\.openConnection\s*\(\s*\)',tail)
        if not conn:continue
        connpos=end+conn.start();between=v.code[end:connpos]
        if re.search(r'\b'+re.escape(urlvar)+r'\s*=(?!=)',between):continue
        connvar=conn['conn'];after=tail[conn.end():]
        op=re.search(r'\b'+re.escape(connvar)+r'\.(connect|getInputStream|getOutputStream|setRequestMethod)\s*\(',after)
        if not op or re.search(r'\b'+re.escape(connvar)+r'\s*=(?!=)',after[:op.start()]):continue
        operation=end+conn.end()+op.start();http_method=''
        request=re.search(r'\b'+re.escape(connvar)+r'\.setRequestMethod\s*\(\s*[\"\'](GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)[\"\']\s*\)',text)
        if request:http_method=request[1]
        return {'expression':arg,'binding':'same_method_url_openConnection_http_operation','http_method':http_method,
                'witnesses':[(a+m.start(),v.text[a+m.start():end]),(connpos,v.text[connpos:operation+len(connvar)+len(op[1])+3])],
                'method':name}
    return None

def _wrapper_proof(root,caller,text,classname):
    # Exact same package or explicit import, not a corpus-wide basename guess.
    pkg=re.search(r'(?m)^\s*package\s+([\w.]+)\s*;',text)
    imp=re.search(r'(?m)^\s*import\s+([\w.]+\.'+re.escape(classname)+r')\s*;',text)
    qualified=imp[1] if imp else ((pkg[1]+'.'+classname) if pkg else classname)
    path=root/('sources/'+qualified.replace('.','/')+'.java')
    if not path.is_file():return None
    try:
        if path.stat().st_size>MAX_SOURCE_BYTES:return None
        raw_body=path.read_bytes();body=raw_body.decode('utf-8',errors='replace').replace('\r\n','\n').replace('\r','\n');view=View(body)
    except OSError:return None
    if not re.search(r'\bclass\s+'+re.escape(classname)+r'\s+extends\s+(?:android\.os\.)?AsyncTask\s*<',view.code):return None
    if not ('android.os.AsyncTask' in view.code):return None
    if re.search(r'\b(?:void|\w+)\s+execute\s*\(',view.code):return None
    for a,b,name in view.methods:
        if name!='doInBackground':continue
        head=body[a:min(b,a+600)]
        parameter=re.search(r'\bString\s*\.\.\.\s*('+ID+r')\s*\)',head)
        if not parameter:continue
        alias=re.search(r'\b('+ID+r')\s*=\s*'+re.escape(parameter[1])+r'\[\s*0\s*\]\s*;',view.code[a:b])
        if not alias:continue
        if re.search(r'\b'+re.escape(parameter[1])+r'\s*=(?!=)',view.code[a:a+alias.start()]):continue
        proof=_url_chain(view,a+alias.end(),alias[1])
        if not proof:continue
        if re.search(r'\b'+re.escape(alias[1])+r'\s*=(?!=)',view.code[a+alias.end():proof['witnesses'][0][0]]):continue
        proof.update(wrapper_path=str(path.relative_to(root)),wrapper_sha256=hashlib.sha256(raw_body).hexdigest())
        return proof
    return None


def _resolve_java_source(root, caller_text, classname):
    """Resolve an exact Java class from caller package/import context.

    This deliberately refuses corpus-wide basename matching.  A one-level wrapper
    proof is accepted only when the target class is the caller's same-package class
    or an explicitly imported class.
    """
    pkg=re.search(r'(?m)^\s*package\s+([\w.]+)\s*;',caller_text)
    imp=re.search(r'(?m)^\s*import\s+([\w.]+\.'+re.escape(classname)+r')\s*;',caller_text)
    qualified=imp[1] if imp else ((pkg[1]+'.'+classname) if pkg else classname)
    path=root/('sources/'+qualified.replace('.','/')+'.java')
    return path if path.is_file() else None


def _call_arguments(v, opening):
    """Return top-level call arguments as absolute source spans."""
    end=v.end(opening)
    if not end:return []
    start=opening+1;last=start;depth=0;out=[]
    for i,ch in enumerate(v.code[start:end-1],start):
        if ch in '([{':depth+=1
        elif ch in ')]}':depth=max(0,depth-1)
        elif ch==',' and depth==0:
            out.append((last,i,v.text[last:i].strip()));last=i+1
    out.append((last,end-1,v.text[last:end-1].strip()))
    return out


def _call_containing(v,pos):
    """Nearest ordinary method call whose argument list contains *pos*."""
    scope=v.method(pos);start=scope[0] if scope else max(0,pos-6000)
    candidates=[]
    rx=re.compile(r'(?<![\w$])(?P<callee>'+ID+r'(?:\.'+ID+r')?)\s*\(')
    for m in rx.finditer(v.code[start:pos+1]):
        opening=start+m.end()-1;end=v.end(opening)
        if opening<pos< (end or -1):candidates.append((opening,end,m['callee']))
    if not candidates:return None
    opening,end,callee=max(candidates,key=lambda x:x[0])
    args=_call_arguments(v,opening)
    for idx,(a,b,expr) in enumerate(args):
        if a<=pos<=b:return {'callee':callee,'opening':opening,'end':end,'arg_index':idx,'args':args}
    return None


def _method_parameters(v,a,b,name):
    head=v.code[a:min(b,a+1400)]
    m=re.search(r'\b'+re.escape(name)+r'\s*\(',head)
    if not m:return []
    opening=a+m.end()-1;args=_call_arguments(v,opening);names=[]
    for _x,_y,param in args:
        param=re.sub(r'@[\w.$]+(?:\s*\([^)]*\))?\s*','',param).strip()
        if not param:continue
        km=re.match(r'('+ID+r')\s*:',param)
        if km:names.append(km[1]);continue
        ids=re.findall(ID,param.replace('...',' '))
        if not ids:return []
        names.append(ids[-1])
    return names



def _method_candidates(v,name):
    """Conservative method ranges plus a bounded inline/minified Java fallback."""
    out=[(a,b,n) for a,b,n in v.methods if n==name]
    if out:return out
    seen=set()
    rx=re.compile(r'(?<![\w$])(?:public\s+|private\s+|protected\s+|static\s+|final\s+|synchronized\s+|native\s+|abstract\s+)*[A-Za-z_$][\w$<>?.\[\], ]{0,220}\s+'+re.escape(name)+r'\s*\(')
    for m in rx.finditer(v.code):
        opening=m.end()-1;params_end=v.end(opening)
        if not params_end:continue
        j=params_end
        while j<len(v.code) and v.code[j].isspace():j+=1
        if j>=len(v.code) or v.code[j]!='{':continue
        body_end=v.end(j,'{','}')
        if not body_end or body_end-m.start()>120000:continue
        key=(m.start(),body_end)
        if key not in seen:seen.add(key);out.append((m.start(),body_end,name))
    return sorted(out)

def _typed_http_expression_proof(v,a,b,expression):
    """Prove one expression reaches a typed HTTP target sink in one method."""
    expr=expression.strip();esc=re.escape(expr);segment=v.code[a:b];text=v.text[a:b]
    # java.net.URL -> URLConnection -> an actual HTTP operation.
    chain=_url_chain(v,a+1,expr)
    if chain:return chain

    typed=[]
    if 'okhttp3.Request' in v.code or re.search(r'\bokhttp3\.Request\.Builder\b',v.code):
        typed.append(('url','Request',r'(?:okhttp3\.)?Request\.Builder'))
    if 'retrofit2.Retrofit' in v.code or re.search(r'\bretrofit2\.Retrofit\.Builder\b',v.code):
        typed.append(('baseUrl','Retrofit',r'(?:retrofit2\.)?Retrofit\.Builder'))
    for method,_typ,builder in typed:
        sink=re.search(r'\.\s*'+method+r'\s*\(\s*'+esc+r'\s*\)',segment)
        if not sink:continue
        prefix=segment[:sink.start()]
        # Either a fluent typed builder or a variable explicitly declared with
        # that builder type.  An unrelated object exposing .url() is insufficient.
        fluent=bool(re.search(r'new\s+'+builder+r'\s*\(\s*\)[^;{}]{0,1800}$',prefix,re.S))
        owner=re.search(r'('+ID+r')\s*\.\s*'+method+r'\s*\(\s*'+esc+r'\s*\)',segment[sink.start()-120:sink.end()+40])
        declared=False
        if owner:
            declared=bool(re.search(builder+r'\s+'+re.escape(owner[1])+r'\b',segment[:sink.start()]))
        if not (fluent or declared):continue
        abs_sink=a+sink.start();http_method=''
        after=text[sink.end():sink.end()+1200]
        mm=re.search(r'\.method\s*\(\s*["\'](GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)["\']',after,re.I)
        if mm:http_method=mm[1].upper()
        else:
            mm=re.search(r'\.(get|post|put|delete|patch|head)\s*\(',after,re.I)
            if mm:http_method=mm[1].upper()
        return {'expression':expr,'binding':'typed_http_wrapper_parameter','http_method':http_method,
                'witnesses':[(abs_sink,v.text[abs_sink:min(b,abs_sink+max(180,len(expr)+80))])],
                'method':next((n for x,y,n in v.methods if x==a and y==b),'')}
    return None


def _formal_parameter_http_proof(v,method,arg_index,max_nested_hops=1,stack=()):
    """Prove a formal parameter reaches a typed HTTP sink.

    At most ``max_nested_hops`` same-file helper calls may be followed.  Each
    hop requires the formal parameter to be passed as the complete argument,
    rejects reassignment before the call, refuses dotted/dynamic receivers, and
    requires a unique proof path.  This is deliberately much narrower than a
    general call-graph analysis.
    """
    proofs=[]
    for a,b,name in _method_candidates(v,method):
        params=_method_parameters(v,a,b,name)
        if arg_index>=len(params):continue
        key=(a,b,arg_index)
        if key in stack:continue
        param=params[arg_index]
        pr=_typed_http_expression_proof(v,a,b,param)
        if pr:
            first_witness=pr.get('witnesses',[(-1,'')])[0][0]
            if first_witness>=0 and re.search(r'(?<![\w$])'+re.escape(param)+r'\s*=(?!=)',v.code[a:first_witness]):
                pr=None
            if pr:
                proofs.append({**pr,'nested_wrapper_hops':0})
                continue
        if max_nested_hops<=0:continue
        # Follow only a direct same-file helper call where this formal is the
        # entire argument.  Receiver dispatch/type guessing is intentionally
        # excluded from the strict evidence layer.
        for pm in re.finditer(r'(?<![\w$])'+re.escape(param)+r'(?![\w$])',v.code[a:b]):
            pos=a+pm.start();call=_call_containing(v,pos)
            if not call or not (a<=call['opening']<b):continue
            callee=call['callee']
            if '.' in callee or callee==name:continue
            idx=call['arg_index']
            if call['args'][idx][2].strip()!=param:continue
            if re.search(r'(?<![\w$])'+re.escape(param)+r'\s*=(?!=)',v.code[a:call['opening']]):continue
            nested=_formal_parameter_http_proof(v,callee,idx,max_nested_hops-1,stack+(key,))
            if not nested:continue
            call_start=max(a,call['opening']-len(callee))
            proofs.append({**nested,
                'witnesses':[(call_start,v.text[call_start:call['end']])]+nested.get('witnesses',[]),
                'nested_wrapper_hops':int(nested.get('nested_wrapper_hops',0))+1})
    return proofs[0] if len(proofs)==1 else None


def _interprocedural_wrapper_proof(root,caller_path,caller_text,v,pos):
    """Bounded exact wrapper summary for direct URL arguments.

    The first hop may be a same-class helper or an exact same-package/explicit-
    import static class call.  From there, one additional same-file direct helper
    hop may be followed.  No receiver-type guessing or corpus-wide basename
    matching is performed.
    """
    call=_call_containing(v,pos)
    if not call:return None
    callee=call['callee'];idx=call['arg_index'];arg=call['args'][idx][2]
    if not arg:return None
    if '.' in callee:
        owner,method=callee.rsplit('.',1)
        if not owner[:1].isupper():return None
        target=_resolve_java_source(root,caller_text,owner)
        if target is None:return None
    else:
        method=callee;target=caller_path
    try:
        if target.stat().st_size>MAX_SOURCE_BYTES:return None
        raw=target.read_bytes();body=raw.decode('utf-8',errors='replace').replace('\r\n','\n').replace('\r','\n')
    except OSError:return None
    tv=View(body)
    pr=_formal_parameter_http_proof(tv,method,idx,max_nested_hops=1)
    if not pr:return None
    hops=int(pr.pop('nested_wrapper_hops',0))
    wrapper_rel=str(target.relative_to(root)).replace('\\','/')
    pr={**pr,'binding':('two_level_typed_http_wrapper_parameter' if hops else 'one_level_typed_http_wrapper_parameter'),'expression':arg,
        'wrapper_path':wrapper_rel,'wrapper_sha256':hashlib.sha256(raw).hexdigest(),
        'wrapper_witnesses':pr.get('witnesses',[]),
        'witnesses':[(call['opening']-len(callee),v.text[max(0,call['opening']-len(callee)):call['end']])]}
    return pr

def _same_file_return_factory_proof(v,pos):
    """Bind a zero-argument URL factory return to a typed sink in the same file."""
    scope=v.method(pos)
    if scope is None:return None
    a,b,name=scope
    if _method_parameters(v,a,b,name):return None
    returns=[]
    method_text=v.text[a:b]
    for m in re.finditer(r'\breturn\s+(?P<expr>[^;\n]{1,1200})\s*;',method_text):
        abs_return=a+m.start()
        if v.code[abs_return:abs_return+6] != 'return':continue
        x=a+m.start('expr');y=a+m.end('expr')
        if x<=pos<=y:returns.append((x,y,v.text[x:y].strip()))
    if len(returns)!=1:return None
    # Ambiguous overloads are deliberately not summarized.
    candidates=_method_candidates(v,name)
    if len(candidates)!=1:return None
    x,y,returned=returns[0];needle=name+'()';proofs=[]
    for sa,sb,sname in v.methods:
        if (sa,sb)==(a,b):continue
        pr=_typed_http_expression_proof(v,sa,sb,needle)
        if pr:proofs.append(pr)
    if len(proofs)!=1:return None
    pr=proofs[0]
    return {**pr,'binding':'same_file_zero_arg_url_factory_to_typed_http_sink','expression':returned,
            'witnesses':[(x,v.text[max(a,x-20):min(b,y+30)])]+pr.get('witnesses',[])}

def _argument_containing(v,pos):
    start=max(0,pos-600)
    for m in re.finditer(r'(?:\bnew\s+(?:java\.net\.)?URL|\bUri\.parse|\bHttpUrl\.parse|\.url|\.baseUrl)\s*\(',v.code[start:pos]):
        a=start+m.end()-1;end=v.end(a)
        if end and a<pos<end:return v.text[a+1:end-1]
    return ''

def _first_argument(v,opening):
    end=v.end(opening)
    if not end:return ''
    depth=0
    for m in re.finditer(r'[()\[\]{},]',v.code[opening+1:end-1]):
        ch=m[0]
        if ch in '([{':depth+=1
        elif ch in ')]}':depth-=1
        elif depth==0:return v.text[opening+1:opening+1+m.start()]
    return v.text[opening+1:end-1]

def _typed_builder(v,ev,pos):
    """An import somewhere in a file does NOT type every .url receiver."""
    sink=v.text.find(ev)
    if sink<0:return False
    scope=v.method(sink)
    if scope is None:return False
    prefix=v.code[max(scope[0],sink-1800):sink]
    typ='Retrofit' if '.baseUrl(' in ev else 'Request'
    if re.search(r'\bnew\s+(?:(?:okhttp3|retrofit2)\.)?'+typ+r'\.Builder\s*\(\s*\)(?:\s*\.'+ID+r'\s*\([^;{}]*\))*\s*$',prefix):return True
    owner=re.search(r'('+ID+r')\s*$',prefix)
    if owner:
        decl=re.search(r'\b'+typ+r'\.Builder\s+'+re.escape(owner[1])+r'\b',v.code[scope[0]:sink])
        if decl:return True
    return False

def _field_argument(v,pos,ev):
    if v.method(pos):return None
    prefix_start=max(0,pos-300)
    for m in re.finditer(r'\b(?:java\.lang\.)?String\s+(?P<name>'+ID+r')\s*=\s*(?P<expr>[^;\n]+);',v.text[prefix_start:pos+1500]):
        a=prefix_start+m.start('expr');b=prefix_start+m.end('expr')
        if not a<=pos<b:continue
        value=_constant(m['expr'])
        if value is None:return None
        name=m['name'];assignments=list(re.finditer(r'(?<![\w$])(?:this\.)?'+re.escape(name)+r'\s*=(?!=)',v.code))
        if len(assignments)!=1:return None
        sink=v.text.find(ev);scope=v.method(sink) if sink>=0 else None
        if scope is None:return None
        # A bare field name cannot bind a shadowing parameter/local of that name.
        method=v.code[scope[0]:scope[1]]
        if re.search(r'\b(?:String|Object|Uri|URL)\s+'+re.escape(name)+r'\b',method):return None
        expression=ev[ev.find('(')+1:-1];view=View(expression,True);matches=list(re.finditer(r'(?<![\w$])(?:this\.)?'+re.escape(name)+r'(?![\w$])',view.code))
        if not matches:return None
        for token in reversed(matches):expression=expression[:token.start()]+json.dumps(value)+expression[token.end():]
        return expression,a,m['expr'],sink

def _network_config_name(name):
    name=name.rsplit('.',1)[-1]
    words=re.sub(r'([a-z])([A-Z])',r'\1_\2',name).upper().split('_')
    return bool(set(words)&{'SERVER','HOST','ENDPOINT','BROKER','GATEWAY','API','BOSH','XMPP','MQTT','WEBSOCKET','STUN','TURN','RELAY','RENDEZVOUS','SIGNALING'} or
                ('BASE' in words and 'URL' in words))

def _metro_modules(v):
    modules=[]
    for m in re.finditer(r'\b__d\s*\(\s*function\s*\(([^{}()]*)\)\s*\{',v.code):
        params=[p.strip() for p in m[1].split(',')]
        if len(params)!=7 or not all(re.fullmatch(ID,p) for p in params):continue
        end=v.end(m.end()-1,'{','}',256000)
        if not end:continue
        tail=re.match(r'\s*,\s*(\d+)\s*,\s*\[\s*([\d,\s]*)\]\s*\)',v.code[end:end+50000])
        if not tail:continue
        deps=[int(n) for n in tail[2].split(',') if n.strip()]
        modules.append({'start':m.start(),'end':end,'id':int(tail[1]),'params':params,'deps':deps,
                        'registration':v.text[end:end+tail.end()]})
    return modules

def _metro_export_read(v,modules,pos,name):
    owner=next((m for m in modules if m['start']<=pos<m['end']),None)
    if not owner or not name.startswith(owner['params'][5]+'.'):return None
    if sum(m['id']==owner['id'] for m in modules)!=1:return None
    property_name=name.split('.',1)[1]
    for module in modules:
        req=module['params'][1];mapping=module['params'][6]
        pattern=r'\b'+re.escape(req)+r'\s*\(\s*'+re.escape(mapping)+r'\s*\[\s*(\d+)\s*\]\s*\)\s*\.'+re.escape(property_name)+r'\b'
        for use in re.finditer(pattern,v.code[module['start']:module['end']]):
            index=int(use[1])
            if index<len(module['deps']) and module['deps'][index]==owner['id']:
                a=module['start']+use.start()
                return [(owner['end'],owner['registration']),(module['end'],module['registration']),(a,v.text[a:a+len(use[0])])]
    return None

def symbolic(v,base,rel,sha):
    rows=[]
    for m in re.finditer(r'(?P<name>'+ID+r'(?:\.'+ID+r')*)\s*=(?!=)',v.code):
        if not re.search(r'(?i)(?:url|uri|endpoint|host|broker|gateway)',m['name']):continue
        start=m.end();depth=0;end=None
        for token in re.finditer(r'[()\[\]{},;]',v.code[start:start+1500]):
            ch=token[0]
            if ch in '([{':depth+=1
            elif ch in ')]}':
                if depth==0:end=start+token.start();break
                depth-=1
            elif depth==0:end=start+token.start();break
        if end is None:continue
        expr=v.text[start:end].strip();template,dynamic=_composition(expr)
        if not dynamic or not template or not re.match(r'^(?:https?|wss?|mqtts?)://',template):continue
        rows.append({**base,'url_template':template,'target_kind':'symbolic_configuration','relative_path':rel,'offset':start,
                     'offset_unit':'unicode_character','source_sha256':sha,'expression':expr,'name':m['name'],
                     'stop_reason':'runtime_values_unresolved','concrete_host':'','claim_boundary':'composition only, not a concrete or connected server'})
    return rows

def recover(sample_id,set_name,category,root,endpoints,recovery_inventory=()):
    root=ArtifactPath(root);base={'sample_id':sample_id,'set_name':set_name,'category':category}
    rows=[];pending=[];status=[];symbolic_rows=[];by_file=defaultdict(list)
    for e in endpoints:
        if e.get('host'):by_file[e.get('relative_path') or e.get('file','')].append(e)
    for r in recovery_inventory:
        if r.get('record_type')=='symbolic_endpoint_composition':by_file.setdefault(r.get('relative_path',''),[])
    for rel,es in sorted(by_file.items()):
        p=root/rel
        if p.suffix.lower() not in SUPPORTED:
            # Unbound binary addresses are audit artifacts, not restored targets.
            continue
        try:
            if p.stat().st_size>MAX_SOURCE_BYTES:
                status.append({**base,'relative_path':rel,'status':'source_size_boundary','stop_reason':'source_over_12MiB'});continue
            raw_source=p.read_bytes();text=raw_source.decode('utf-8',errors='replace').replace('\r\n','\n').replace('\r','\n')
            v=View(text,p.suffix.lower() in {'.js','.bundle'})
        except (OSError,RecursionError) as exc:
            status.append({**base,'relative_path':rel,'status':'source_read_failure','stop_reason':str(exc)});continue
        sha=hashlib.sha256(raw_source).hexdigest();sdk=_third_party_file(rel) or bool(re.search(r'\bpackage\s+(?:cn\.bmob\.|com\.zx\.a\.|com\.netease\.yunxin\.nos\.)',v.code))
        symbolic_rows.extend(symbolic(v,base,rel,sha));metro=_metro_modules(v) if p.suffix.lower()=='.bundle' else []
        for e in es:
            raw=e.get('endpoint_raw','');offset=e.get('offset','')
            try:pos=int(offset)
            except (ValueError,TypeError):continue
            if e.get('offset_unit')=='byte':
                pos=len(raw_source[:pos].decode('utf-8',errors='replace').replace('\r\n','\n').replace('\r','\n'))
            derived=str(e.get('derived_constant','')).lower() in {'1','true'}
            span=v.literal_at(pos)
            if derived:
                # Exact mathematical recovery is not usage proof. Small, deduped
                # review queue, never mixed into recovered/default counts.
                if _authority(raw):pending.append({**base,**_authority(raw),'url_template':raw,'relative_path':rel,'offset':offset,
                    'offset_unit':e.get('offset_unit','unicode_character'),'evidence':'verified_decoded_constant_usage_unresolved',
                    'context':bounded_evidence(e.get('context','')),'source_sha256':sha})
                continue
            if not span or span[2] not in {'string','dynamic_template'}:continue
            if raw not in text[max(span[0],pos-2):span[1]]:
                # Scanner's explicit constructor host/port pair points to the
                # quoted HOST; PORT lives in its separate numeric argument.
                paired=(e.get('port') and raw==e.get('host','')+':'+str(e['port']) and
                        _constant(text[span[0]:span[1]])==e.get('host') and
                        re.search(r'\bnew\s+(?:java\.net\.)?Socket\s*\(',e.get('linkage_evidence','')))
                if not paired:continue
            proof=None;kind='request_target_configuration';expression=raw;local_witnesses=[]
            if p.suffix.lower() in {'.java','.kt'}:
                proof=_url_chain(v,pos)
                if not proof:
                    around=v.code[max(0,span[0]-200):span[0]]
                    wrap=re.search(r'new\s+('+ID+r')\s*\(\s*\)\s*\.execute\s*\(\s*$',around)
                    if wrap:
                        proof=_wrapper_proof(root,p,text,wrap[1])
                        if proof:
                            proof={**proof,'binding':'same_package_async_parameter_0_to_http_operation','expression':text[span[0]:span[1]],
                                   'wrapper_witnesses':proof['witnesses'],'witnesses':[(max(0,span[0]-200)+wrap.start(),text[max(0,span[0]-200)+wrap.start():span[1]])]}
                # One exact interprocedural hop covers renamed/obfuscated wrappers
                # without turning arbitrary equal method names into network proof.
                if not proof:
                    proof=_interprocedural_wrapper_proof(root,p,text,v,pos)
                # A common decompiler shape is a zero-argument URL factory whose
                # return is consumed by a typed HTTP sink in another method.
                if not proof:
                    proof=_same_file_return_factory_proof(v,pos)
                if not proof and str(e.get('connection_linked'))=='1':
                    ev=e.get('linkage_evidence','')
                    if re.search(r'\.(?:url|baseUrl)\s*\(',ev) and re.search(r'\b(?:okhttp3|retrofit2)\.',v.code) and _typed_builder(v,ev,pos):
                        # The old scanner's local reaching-definition linkage is
                        # reused, but arbitrary .url methods are not sufficient.
                        if e.get('linkage_level') in {'direct_literal_to_connection','assigned_value_to_connection'}:
                            argument=_argument_containing(v,pos)
                            if not argument and raw in ev and ev.endswith(')'):argument=ev[ev.find('(')+1:-1]
                            exact_sink=text.find(ev)
                            proof={'binding':'typed_http_client_target_configuration','expression':argument or ('\"'+raw+'\"'),'http_method':'',
                                   'witnesses':[(span[0],text[span[0]:span[1]])]+([(exact_sink,ev)] if exact_sink>=0 else [])}
                        elif e.get('linkage_level')=='field_value_to_connection':
                            field=_field_argument(v,pos,ev)
                            if field:proof={'binding':'single_unmutated_field_to_typed_http_builder','expression':field[0],'http_method':'',
                                            'witnesses':[(field[1],field[2]),(field[3],ev)]}
                    elif e.get('linkage_level')=='assigned_value_to_connection' and '.url(' in ev:
                        callpos=text.find(ev);scope=v.method(callpos) if callpos>=0 else None
                        if scope and re.search(r'\b'+ID+r'\.get'+ID+r'ConfigBuilder\s*\(',v.code[scope[0]:callpos]):
                            proof={'binding':'uri_value_to_explicit_configuration_builder','expression':_argument_containing(v,pos) or ('\"'+raw+'\"'),
                                   'http_method':'','witnesses':[(span[0],text[span[0]:span[1]]),(callpos,ev)]};kind='referenced_configuration'
                    elif re.search(r'\bnew\s+(?:java\.net\.)?Socket\s*\(',ev) and 'java.net.Socket' in v.code:
                        host=e.get('host','');port=e.get('port','');host=('['+host+']') if ':' in host else host
                        proof={'binding':'typed_socket_constructor','expression':json.dumps('tcp://'+host+(':'+str(port) if port else '')),
                               'http_method':'','witnesses':[(span[0],text[span[0]:span[1]])]}
                    elif re.search(r'\bMqtt(?:Android)?Client\s*\(',ev) and re.search(r'\borg\.eclipse\.paho\.',v.code):
                        constructor=re.search(r'\bnew\s+(?:(?:'+ID+r'\.)*)Mqtt(?:Android)?Client\s*\(',v.code[max(0,span[0]-400):span[0]])
                        if constructor:
                            opening=max(0,span[0]-400)+constructor.end()-1
                            argument=_first_argument(v,opening)
                            if _constant(argument) is not None:
                                proof={'binding':'typed_paho_mqtt_constructor','expression':argument,'http_method':'',
                                       'witnesses':[(opening,text[opening:v.end(opening) or span[1]])]}
                # Public static default alone does not establish app deployment.
                if proof:
                    expression=proof.get('expression',raw)
                    if expression==raw:expression='\"'+raw+'\"'
                    # Preserve Retrofit interface-specific paths; no cross-class
                    # Cartesian product of every API path in the sample.
                    if '.baseUrl(' in e.get('linkage_evidence','') and re.search(r'\.create\s*\(\s*'+re.escape(p.stem)+r'\.class\s*\)',v.code):
                        for ann in re.finditer(r'@(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s*\(\s*([\"\'])([^\"\']+)\2\s*\)',text):
                            if v.code[ann.start()]!='@':continue
                            url=urljoin(raw,ann[3]);authority=_authority(url)
                            if authority:rows.append(_row(base,e,authority,url,False,'retrofit_interface_route',sdk,sha,
                                [{'relative_path':rel,'offset':text.find(e.get('linkage_evidence','')),'offset_unit':'unicode_character','expression':e.get('linkage_evidence','')},
                                 {'relative_path':rel,'offset':ann.start(),'offset_unit':'unicode_character','expression':ann[0]}],ann[1]))
            elif v.js:
                before=v.code[max(0,span[0]-200):span[0]]
                direct=re.search(r'(?:\bfetch|\bnew\s+WebSocket|\bnew\s+EventSource)\s*\(\s*$',before)
                if direct:
                    name=direct[0].split('(')[0].strip()
                    identifier=name.removeprefix('new ')
                    shadowed=re.search(r'\b(?:(?:function|class)\s+'+identifier+r'|(?:var|let|const)\s+'+identifier+r')\b',v.code)
                    parameter_shadow=re.search(r'(?:\bfunction(?:\s+'+ID+r')?\s*\([^()]*\b'+identifier+r'\b[^()]*\)|\([^()]*\b'+identifier+r'\b[^()]*\)\s*=>|\b'+identifier+r'\s*=>)',v.code)
                    if not shadowed and not parameter_shadow:
                        opening=max(0,span[0]-200)+direct.end()-1
                        proof={'binding':'javascript_network_api_literal','expression':_first_argument(v,opening),'http_method':'',
                               'witnesses':[(opening-len(name),text[max(0,opening-len(name)):v.end(opening) or span[1]])]}
                if not proof:
                    key_at=re.search(r'\burl\s*:\s*$',v.code[max(0,span[0]-120):span[0]])
                    if key_at:
                        window_start=max(0,span[0]-4000)
                        for call in re.finditer(r'\b(?:uni|wx)\.(?:request|connectSocket)\s*\(',v.code[window_start:span[0]]):
                            opening=window_start+call.end()-1;end=v.end(opening)
                            prefix=v.code[opening+1:span[0]]
                            if end and span[1]<=end and prefix.lstrip().startswith('{') and prefix.count('{')-prefix.count('}')==1:
                                # Only the top-level request url property, not
                                # a nested body.data.url or an unrelated literal.
                                expr_start=max(0,span[0]-120)+key_at.end()
                                expr_end=span[1]
                                for token in re.finditer(r'[,}]',v.code[expr_end:end]):
                                    expr_end+=token.start();break
                                proof={'binding':'javascript_request_top_level_url_property','expression':text[expr_start:expr_end],
                                       'http_method':'','witnesses':[(opening,text[opening:end])]};break
                # Named network configuration assigned in code AND read as the
                # same qualified property. Not a word in nearby prose.
                if not proof:
                    pre=text[max(0,span[0]-100):span[0]]
                    assignment=re.search(r'(?P<name>'+ID+r'(?:\.'+ID+r')*)\s*=\s*$',pre)
                    key=re.search(r'(?P<name>'+ID+r')\s*:\s*$',pre)
                    name=assignment['name'] if assignment else (key['name'] if key else '')
                    if assignment and '.' in name and re.search(r'(?i)(?:url|uri|host|server|endpoint|broker|gateway)',name):
                        uses=list(re.finditer(r'(?<![\w$])'+re.escape(name)+r'(?![\w$])',v.code)) if not metro else []
                        use=next((m for m in uses if m.start()>span[1] and
                                  not re.match(r'\s*=(?!=)',v.code[m.end():]) and
                                  not re.search(r'(?<![\w$])'+re.escape(name)+r'\s*=(?!=)',v.code[span[1]:m.start()])),None)
                        if use and _network_config_name(name):
                            proof={'binding':'static_named_configuration_with_property_read','expression':text[span[0]:span[1]],'http_method':'',
                                   'witnesses':[(span[0],text[span[0]:span[1]]),(max(0,use.start()-45),text[max(0,use.start()-45):use.end()+45])]};kind='referenced_configuration'
                        imported=_metro_export_read(v,metro,pos,name) if metro else None
                        if imported:
                            proof={'binding':'metro_module_dependency_export_value_read','expression':text[span[0]:span[1]],'http_method':'',
                                   'witnesses':[(span[0],text[span[0]:span[1]])]+imported}
                            kind='referenced_configuration' if _network_config_name(name) else 'auxiliary_resource_configuration'
                            if re.search(r'\.(?:html?|css|png|svg|gif|jpe?g)(?:[?#]|$)|/avatar/',raw,re.I):kind='auxiliary_resource_configuration'
                    # UniApp app-specific globalData field read; field may be
                    # renamed, so its spelling is not a vendor/domain signature.
                    if not proof and key:
                        prefix=v.code[max(0,span[0]-300):span[0]]
                        read=re.search(r'\.globalData\.'+re.escape(name)+r'\b',v.code)
                        if read and re.search(r'\bglobalData\s*:\s*\{[^{}]*$',prefix):
                            proof={'binding':'app_globalData_literal_and_same_field_read','expression':text[span[0]:span[1]],'http_method':'',
                                   'witnesses':[(span[0],text[span[0]:span[1]]),(max(0,read.start()-35),text[max(0,read.start()-35):read.end()+35])]};kind='referenced_configuration'
            if not proof:continue
            expression=proof.get('expression',expression)
            if expression==raw:expression='\"'+raw+'\"'
            url,dynamic=_composition(expression)
            if not url:
                if _authority(raw):pending.append({**base,**_authority(raw),'url_template':raw,'relative_path':rel,'offset':offset,
                    'offset_unit':e.get('offset_unit','unicode_character'),'evidence':'request_expression_not_resolved_without_transform_execution',
                    'context':bounded_evidence(expression),'source_sha256':sha})
                continue
            # A string explicitly separated by ++ is a stored list, not a URL
            # query delimiter. All members retained, no arbitrary target limit.
            members=url.split('++')
            stored_authority_list=(kind=='referenced_configuration' and len(members)>1 and all(_authority(u) and
                                   urlsplit(u).path in {'','/'} and not urlsplit(u).query and not urlsplit(u).fragment for u in members))
            urls=members if stored_authority_list else [url]
            witnesses=[{'relative_path':rel,'offset':a,'offset_unit':'unicode_character','expression':bounded_evidence(s)} for a,s in proof['witnesses']]
            if proof.get('wrapper_path'):
                witnesses.extend({'relative_path':proof['wrapper_path'],'offset':a,'offset_unit':'unicode_character','expression':bounded_evidence(s),
                                  'source_sha256':proof['wrapper_sha256']} for a,s in proof['wrapper_witnesses'])
            for url in urls:
                authority=_authority(url)
                if not authority:
                    if re.match(r'^(?:https?|wss?|mqtts?)://',url) and '{' in url:
                        symbolic_rows.append({**base,'url_template':url,'target_kind':'unresolved_request_template','relative_path':rel,'offset':offset,
                            'offset_unit':e.get('offset_unit','unicode_character'),'source_sha256':sha,'expression':expression,'name':'',
                            'stop_reason':'runtime_authority_unresolved','concrete_host':'','claim_boundary':'actual request expression; concrete host unresolved'})
                    continue
                row=_row(base,e,authority,url,dynamic,proof['binding'],sdk,sha,witnesses,proof.get('http_method',''))
                row['target_kind']=kind;rows.append(row)
    return deduplicate(rows),deduplicate(pending),status,deduplicate(symbolic_rows)

def _row(base,e,authority,url,dynamic,binding,sdk,sha,witnesses,http_method=''):
    witnesses=[{**w,'source_sha256':w.get('source_sha256',sha)} for w in witnesses]
    return {**base,**authority,'url_template':url,'dynamic_parameters':int(dynamic),'http_method':http_method,
            'target_kind':'request_target_configuration','origin':'recognized_sdk_code' if sdk else 'application_or_unclassified_code',
            'binding_evidence':binding,'relative_path':e.get('relative_path') or e.get('file',''),'offset':e.get('offset',''),
            'offset_unit':e.get('offset_unit','unicode_character'),'file_type':e.get('file_type',''),
            'source_sha256':sha,'evidence_locations_json':json.dumps(witnesses,ensure_ascii=False),
            'runtime_contact':'not_measured','physical_server_count':'not_inferable',
            'claim_boundary':'static target/configuration evidence; no execution, live server, or complete recall claim'}

def deduplicate(rows):
    groups=defaultdict(list)
    for row in rows:
        key=tuple(row.get(k,'') for k in ('sample_id','set_name','category','url_template','target_kind','origin'))
        groups[key].append(row)
    out=[]
    for key,rs in sorted(groups.items()):
        row=dict(rs[0]);row['source_occurrence_count']=len(rs)
        witnesses=[];seen=set()
        for r in rs:
            for w in json.loads(r.get('evidence_locations_json') or '[]'):
                marker=json.dumps(w,sort_keys=True)
                if marker not in seen:witnesses.append(w);seen.add(marker)
        if witnesses:row['evidence_locations_json']=json.dumps(witnesses,ensure_ascii=False)
        out.append(row)
    return out

def tables(results):
    targets=[r for x in results for r in x.get('network_targets',[])];pending=[r for x in results for r in x.get('network_target_review',[])]
    symbolic_rows=[r for x in results for r in x.get('network_target_symbolic',[])]
    auxiliary=[r for r in targets if r['target_kind']=='auxiliary_resource_configuration']
    remote=[r for r in targets if r['ip_scope'] in {'global','domain'} and r not in auxiliary]
    # Primary local/private output is application-facing.  Framework/SDK debug
    # sockets (for example AndroidX 127.0.0.1:5327) are valid code artifacts but
    # are not an application's local gateway.  Keep them out of the primary
    # local target table; audit/review evidence remains available elsewhere.
    sdk_or_framework_local=[r for r in targets
        if r['ip_scope'] not in {'global','domain'} and r not in auxiliary
        and (r.get('origin')=='recognized_sdk_code' or _third_party_file(str(r.get('relative_path') or '')))]
    local=[r for r in targets if r['ip_scope'] not in {'global','domain'} and r not in auxiliary and r not in sdk_or_framework_local]
    stats=[]
    for kind in sorted({r['target_kind'] for r in remote}):
        rs=[r for r in remote if r['target_kind']==kind]
        stats.append({'target_kind':kind,'sample_url_records':len(rs),'unique_url_templates':len({r['url_template'] for r in rs}),
                      'unique_hosts':len({r['host'] for r in rs}),'sample_host_pairs':len({(r['sample_id'],r['host']) for r in rs})})
    summary={'sample_count':len(results),'remote_sample_url_records':len(remote),'remote_unique_url_templates':len({r['url_template'] for r in remote}),
             'remote_unique_hosts':len({r['host'] for r in remote}),'local_or_private_sample_url_records':len(local),
             'remote_unique_IP_literals':len({r['host'] for r in remote if r['ip_scope']=='global'}),'tiers':stats,
             'review_only_sample_url_records':len(pending),'runtime_server_count':'not_measured','recall':'not_established_without_ground_truth',
             'count_boundary':'one full path/query template per sample/tier/origin; counts are not raw matches or physical servers',
             'unrecovered_remote_samples':[x['manifest'].get('sample_id') for x in results if not any(r['sample_id']==x['manifest'].get('sample_id') for r in remote)],
             'source_boundaries':[r for x in results for r in x.get('network_target_status',[])],
             'symbolic_configuration_records':len(symbolic_rows),'auxiliary_resource_configuration_records':len(auxiliary),
             'sdk_or_framework_local_targets_excluded_from_primary':len(sdk_or_framework_local)}
    return remote,local,pending,symbolic_rows,summary

def compatibility_rows(targets):
    """Old main filenames use the NEW evidence, never heuristic candidates."""
    urls=[];iocs=[];paths=[];endpoint_view=[]
    for t in targets:
        common={k:t.get(k,'') for k in ('sample_id','set_name','category','host','port','scheme','relative_path','offset','offset_unit','source_sha256','evidence_locations_json','target_kind','origin','file_type','api_path','query_template','http_method')}
        role='third_party_sdk_service' if t['origin']=='recognized_sdk_code' else 'configured_network_endpoint'
        urls.append({**common,'url':t['url_template'],'path':t['api_path'],'query':t['query_template'],'role':role,'confidence':'use_bound_static_evidence',
                     'provenance':t.get('file_type',''),'file':t['relative_path'],'connection_linked':int(t['target_kind']=='request_target_configuration'),
                     'linkage_level':t['binding_evidence'],'evidence_policy':'use_bound_full_targets_v1','claim_boundary':t['claim_boundary']})
        iocs.append({**common,'endpoint_kind':'domain' if t['ip_scope']=='domain' else 'ip','representative_value':t['url_template'],
                     'confidence':'use_bound_static_evidence','role':role,'network_blockable':0,'occurrence_count':t['source_occurrence_count'],
                     'provenance':t.get('file_type',''),'files':t['relative_path'],'contexts':t['evidence_locations_json'],
                     'evidence':t['binding_evidence'],'evidence_policy':'use_bound_full_targets_v1','claim_boundary':t['claim_boundary']})
        if t['api_path'] not in {'','/'}:
            paths.append({**common,'api_path':t['api_path'],'path_role':'host_bound_configuration_path','endpoint_bound':1,
                          'bound_endpoints':t['url_template'],'provenance':t.get('file_type',''),'file':t['relative_path'],
                          'confidence':'use_bound_static_evidence','claim_boundary':t['claim_boundary']})
        endpoint_view.append({**common,'endpoint_raw':t['url_template'],'endpoint_kind':'domain' if t['ip_scope']=='domain' else 'ip',
                              'endpoint_role':role,'endpoint_confidence':'high','actionable_static_ioc':0,'network_blockable':0,
                              'connection_linked':int(t['target_kind']=='request_target_configuration'),'linkage_level':t['binding_evidence'],
                              'file':t['relative_path'],'context':t['evidence_locations_json'],'ip_scope':t['ip_scope']})
    return urls,iocs,paths,endpoint_view
