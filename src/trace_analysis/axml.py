"""Bounded Android binary Manifest reader; no APK execution or XML repair.

Layout: AOSP ResourceTypes.h. Attribute IDs: AOSP public.xml and
google/bundletool AndroidManifest.java. All corruption is explicitly reported.
"""
import hashlib, struct, re

ATTRS={0x01010001:'label',0x01010002:'icon',0x01010003:'name',
       0x01010006:'permission',0x0101000e:'enabled',0x01010010:'exported',
       0x01010018:'authorities',0x01010011:'process',0x01010202:'targetActivity',
       0x0101020c:'minSdkVersion',0x0101021b:'versionCode',
       0x0101021c:'versionName',0x01010270:'targetSdkVersion'}

def manifest_fields(data):
    if not 8<=len(data)<=8*1024*1024:raise ValueError('Manifest size out of bounds')
    warnings=[];strings=[];resource_ids=[];nodes=[];stack=[]
    def get(fmt,off,end=None):
        limit=len(data) if end is None else end
        if off<0 or off+struct.calcsize(fmt)>limit:raise ValueError('binary chunk read out of bounds')
        return struct.unpack_from(fmt,data,off)
    kind,header,total=get('<HHI',0)
    if header!=8 or total!=len(data):raise ValueError('invalid binary XML root extent')
    if kind!=3:warnings.append('nonstandard root chunk type '+str(kind))
    def string(i):return strings[i] if 0<=i<len(strings) else None
    off=header
    while off<len(data):
        kind,h,size=get('<HHI',off)
        if not 8<=h<=size or off+size>len(data):raise ValueError('invalid chunk extent')
        end=off+size
        if kind==1:
            if h<28:raise ValueError('short string pool header')
            count,styles,flags,start,style_start=get('<IIIII',off+8,end)
            if not h<=start<=size:raise ValueError('invalid string data offset')
            effective=min(count,(start-h)//4)
            if effective>100000:raise ValueError('too many Manifest strings')
            if effective!=count:warnings.append('string count exceeds offset region; bounded salvage')
            strings=[]
            def len8(pos):
                x=get('<B',pos,end)[0];pos+=1
                if x&128:x=((x&127)<<8)|get('<B',pos,end)[0];pos+=1
                return x,pos
            for i in range(effective):
                try:
                    pos=off+start+get('<I',off+h+i*4,end)[0]
                    if not off+start<=pos<end:raise ValueError('invalid string offset')
                    if flags&256:
                        _,pos=len8(pos);n,pos=len8(pos)
                        if pos+n>=end or data[pos+n]!=0:raise ValueError('unterminated UTF8 string')
                        value=data[pos:pos+n].decode('utf-8')
                    else:
                        n=get('<H',pos,end)[0];pos+=2
                        if n&32768:n=((n&32767)<<16)|get('<H',pos,end)[0];pos+=2
                        if pos+n*2+2>end or data[pos+n*2:pos+n*2+2]!=b'\0\0':raise ValueError('unterminated UTF16 string')
                        value=data[pos:pos+n*2].decode('utf-16-le')
                    strings.append(value)
                except (ValueError,UnicodeError,struct.error):strings.append(None)
        elif kind==0x180:
            if (size-h)%4:raise ValueError('unaligned resource map')
            resource_ids=[get('<I',pos,end)[0] for pos in range(off+h,end,4)]
        elif kind==0x102:
            ext=off+h
            ns,name,start,stride,count,_,_,_=get('<IIHHHHHH',ext,end)
            if start<20 or stride<20 or ext+start+stride*count>end:raise ValueError('invalid attribute extent')
            if stride!=20:warnings.append('nonstandard attribute stride '+str(stride))
            attrs=[]
            for i in range(count):
                pos=ext+start+stride*i
                namespace,key,raw=get('<III',pos,end)
                vs,zero,typ,val=get('<HBBI',pos+12,end)
                if vs!=8 or zero!=0:continue
                rid=resource_ids[key] if key<len(resource_ids) else 0
                declared=string(key);official=ATTRS.get(rid)
                if official and declared and declared!=official:
                    warnings.append('attribute name/resource-ID conflict');continue
                attr=official or declared;literal=string(raw)
                if literal is None:
                    if typ==3:literal=string(val)
                    elif typ in (16,17):literal=str(val)
                    elif typ==18:literal='true' if val else 'false'
                    elif typ in (1,2):literal=f'@0x{val:08x}'
                if attr and literal is not None:
                    attrs.append({'name':attr,'value':literal,'byte_offset':pos,'resource_id':f'0x{rid:08x}',
                                  'name_basis':'official_android_attribute_id' if official else 'declared_string'})
            tag=string(name)
            nodes.append({'tag':tag,'parent':stack[-1] if stack else '', 'byte_offset':off,'attributes':attrs})
            stack.append(tag)
        elif kind==0x103:
            _,name=get('<II',off+h,end)
            if not stack or stack.pop()!=string(name):raise ValueError('mismatched binary XML element')
        off=end
    if stack:raise ValueError('unterminated binary XML hierarchy')
    root=next((n for n in nodes if n['tag']=='manifest' and not n['parent']),None)
    if root is None:raise ValueError('Manifest root element missing')
    def attrs(n):return {a['name']:a['value'] for a in n['attributes']} if n else {}
    r=attrs(root);pkg=r.get('package','')
    if not re.fullmatch(r'[A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)+',pkg):raise ValueError('invalid package name')
    app=next((n for n in nodes if n['tag']=='application' and n['parent']=='manifest'),None)
    a=attrs(app);sdk=attrs(next((n for n in nodes if n['tag']=='uses-sdk' and n['parent']=='manifest'),None))
    components=[n for n in nodes if n['tag'] in {'activity','activity-alias','service','receiver','provider'} and n['parent']=='application']
    def fqcn(v):return pkg+v if v.startswith('.') else pkg+'.'+v if v and '.' not in v else v
    details=[{'type':n['tag'],**{k:(fqcn(v) if k=='name' else v) for k,v in attrs(n).items()},
              'byte_offset':n['byte_offset'],'declaration_offset':n['byte_offset'],'declaration_line':'','offset_unit':'byte'}
             for n in components if attrs(n).get('name')]
    return {'package':pkg,'label':a.get('label',''),'icon':a.get('icon',''),'application_enabled':a.get('enabled',''),'main_activity':'',
            'components':[(n['tag'],attrs(n)['name']) for n in components if attrs(n).get('name')],
            'component_details':details,'versionName':r.get('versionName',''),'versionCode':r.get('versionCode',''),
            'minSdk':sdk.get('minSdkVersion',''),'targetSdk':sdk.get('targetSdkVersion',''),
            'permissions':sorted({attrs(n).get('name','') for n in nodes if n['tag'] in {'uses-permission','uses-permission-sdk-23'} and n['parent']=='manifest'}-{''}),
            'manifest_status':'binary_axml_salvaged' if warnings else 'binary_axml',
            'manifest_parse_error':';'.join(sorted(set(warnings))),
            'salvage_evidence':{'sha256':hashlib.sha256(data).hexdigest(),'offset_unit':'byte','nodes':nodes,
                                'warnings':sorted(set(warnings)),'claim_boundary':'metadata field salvage, not repaired XML or proof of APK installability'}}
