"""Static arithmetic for a verified Base64/UTF8/RC4 constant-table family.

Whitelisted complete decoder AND rotation bodies, not keyword detection.
Different filenames, tables, keys, indices and rotations are parameterized.
Unsupported algorithms return explicit status. No eval, Node or input execution.
"""
import re, base64, hashlib, time
from .source_lex import lexical_spans

ID=r'[A-Za-z_$][\w$]*'
ROTATION_SHA='8d6dd5984e897a77bd086bae01416f42041faad370c9d76d5dccc21a97c9ece4'
DECODER_SHA='608cbc8138786170e00f3ae6a2f69e3b35c8ca3ee19acc8d153f5fc6c5b0651a'

def function_body(text,start):
    part=text[start:start+12000];spans=list(lexical_spans(part,True));j=0;depth=0;opened=False
    for i,ch in enumerate(part):
        while j<len(spans) and spans[j][1]<=i:j+=1
        if j<len(spans) and spans[j][0]<=i<spans[j][1]:continue
        if ch=='{':depth+=1;opened=True
        elif ch=='}':
            depth-=1
            if opened and depth==0:return part[:i+1]
    raise ValueError('bounded function body unavailable')

def normalize(text,properties=False):
    names={}
    def name(m):
        key=m.group();names.setdefault(key,'v'+str(len(names)));return names[key]
    # This family deliberately uses hex obfuscated identifiers. Outside this
    # verified naming grammar it remains unsupported, not heuristically decoded.
    text=re.sub(r'_0x[0-9a-f]+',name,text)
    if properties:
        props={};standard={'length','concat','slice','atob','replace','charAt','fromCharCode','indexOf','charCodeAt','toString'}
        def prop(m):
            key=m.group(1)
            if key in standard:return m.group()
            props.setdefault(key,'p'+str(len(props)));return "['"+props[key]+"']"
        text=re.sub(r"\['([A-Za-z]{5,9})'\]",prop,text)
    return hashlib.sha256(text.encode()).hexdigest()

def rc4(cipher,key):
    if not key or len(key)>128 or len(cipher)>512*1024:raise ValueError('constant size bound')
    data=base64.b64decode(cipher,validate=True).decode('utf-8')
    state=list(range(256));j=0
    for i in range(256):
        j=(j+state[i]+ord(key[i%len(key)]))%256
        state[i],state[j]=state[j],state[i]
    out=[];i=j=0
    for ch in data:
        i=(i+1)%256;j=(j+state[i])%256;state[i],state[j]=state[j],state[i]
        out.append(chr(ord(ch)^state[(state[i]+state[j])%256]))
    return ''.join(out)

def recover(text,max_seconds=15):
    report={'status':'not_recognized','decoded_occurrences':0,'decoded_unique_constants':0,'input_executed':False}
    marker=text.find('];}();if(function')
    if marker<0:return [],report
    try:
        started=time.monotonic()
        rot_start=marker+len('];}();if(');rotation=function_body(text,rot_start)
        filter_match=re.search(r'/\[([A-Za-z=]+)\]/g',rotation)
        if not filter_match:raise ValueError('rotation filter unsupported')
        rot_norm=re.sub(r'/\[[A-Za-z=]+\]/g','/[FILTER]/g',rotation)
        rot_norm=re.sub(r'return 0x[0-9a-f]+;','return RANDOM;',rot_norm)
        if normalize(rot_norm)!=ROTATION_SHA:raise ValueError('rotation body differs from verified algorithm')
        args=re.match(r'\((?P<table>'+ID+r'),(?P<rot>0x[0-9a-f]+),(?P<check>0x[0-9a-f]+)\)',text[rot_start+len(rotation):])
        if not args:raise ValueError('rotation arguments not constant')
        table_name=args['table'];rot=int(args['rot'],16)
        if not 1<=rot<=4096 or int(args['check'],16)!=rot<<8:raise ValueError('invalid rotation relation')
        table_start=text.find(table_name+'=[')
        if not 0<=table_start<marker:raise ValueError('table declaration missing')
        literal=text[table_start+len(table_name)+2:marker]
        if len(literal)>4*1024*1024:raise ValueError('table size bound')
        if not re.fullmatch(ID+r",(?:'[^'\\]*',)*'[^'\\]*'",literal):raise ValueError('nonconstant table contents')
        table=re.findall(r"'([^']*)'",literal)
        if not 2<=len(table)<=30000:raise ValueError('table length bound')
        sentinel=re.sub('['+filter_match[1]+']','',table[-1])
        if sentinel not in {'webpackJsonp','newwebpackJsonp'}:raise ValueError('rotation sentinel mismatch')
        dummy=literal.split(',',1)[0]
        if not re.search(r'\b'+re.escape(dummy)+r"='"+re.escape(sentinel)+"'",text[:table_start]):raise ValueError('initial sentinel binding not constant')
        table=table[:-1];rot%=len(table);table=table[rot:]+table[:rot]
        decoder=re.search(r'function (?P<name>'+ID+r')\('+ID+','+ID+r'\)\{'+ID+r'=~~',text[marker:marker+14000])
        if not decoder:raise ValueError('decoder unavailable')
        offset=marker+decoder.start();body=function_body(text,offset)
        if normalize(body,True)!=DECODER_SHA:raise ValueError('complete decoder body differs from verified algorithm')
        name=decoder['name']
        # Ensure the verified decoder reads the table whose rotation was verified.
        if not re.search(r'var '+ID+'='+re.escape(table_name)+r'\[',body):raise ValueError('decoder table identity mismatch')
        calls=re.compile(re.escape(name)+r"\('([\u202a-\u202e][0-9a-f]+)','([^'\\]{1,128})'\)")
        cache={};by_index={};records=[];byte_offset=0;previous=0
        for call in calls.finditer(text,offset+len(body)):
            if len(records)>=80000 or time.monotonic()-started>max_seconds:raise ValueError('bounded constant recovery exhausted')
            index=int(call[1][1:],16);key=call[2]
            if index>=len(table):raise ValueError('constant index out of bounds')
            value=cache.get((index,key))
            if value is None:value=rc4(table[index],key);cache[index,key]=value
            if index in by_index and by_index[index]!=value:raise ValueError('inconsistent cached constant index')
            by_index[index]=value
            byte_offset+=len(text[previous:call.start()].encode('utf-8'));previous=call.start()
            records.append({'offset':call.start(),'byte_offset':byte_offset,'encoded_call':call.group(),'decoded_constant':value})
        # Failed validation discards ALL speculative results, not merely the last.
        if not {'call','exports','prototype'}<=set(by_index.values()) and not {'webpackJsonp','push','app-service'}<=set(by_index.values()):
            raise ValueError('decoded structural validation failed')
        report.update(status='recognized_verified_constant_family',decoded_occurrences=len(records),decoded_unique_constants=len(by_index),
                      decoder_body_sha=DECODER_SHA,rotation_body_sha=ROTATION_SHA,
                      claim_boundary='derived constants only; no restored original source, execution, or endpoint use claim')
        selected=[r for r in records if re.search(r'https?://|wss?://|/api/|TRTC|Agora|ScreenCapture|joinChannel|enterRoom|requireNativePlugin',r['decoded_constant'],re.I)]
        return selected,report
    except (ValueError,UnicodeError,IndexError) as exc:
        report.update(status='unsupported_or_validation_failed',stop_reason=str(exc))
        return [],report
