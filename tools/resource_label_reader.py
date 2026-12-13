"""Read-only bounded resource-ID lookup. No label guessed from strings or names."""
import hashlib,struct,json,time
from pathlib import Path

def lookup(path,resource_id,expected_package='',max_seconds=10):
    if path.stat().st_size>32*1024*1024:raise ValueError('resource table size bound')
    started=time.monotonic();data=path.read_bytes();warnings=[]
    if len(data)>32*1024*1024:raise ValueError('resource table size bound')
    def get(fmt,pos,end=None):
        if time.monotonic()-started>max_seconds:raise ValueError('resource lookup time bound')
        end=len(data) if end is None else end
        if not 0<=pos or pos+struct.calcsize(fmt)>end:raise ValueError('table bounds')
        return struct.unpack_from(fmt,data,pos)
    def pool(off):
        kind,h,size=get('<HHI',off);count,styles,flags,start,style_start=get('<IIIII',off+8,off+size)
        if kind!=1 or not 28<=h<=start<=size or off+size>len(data):raise ValueError('string pool bounds')
        effective=min(count,(start-h)//4)
        if effective!=count:warnings.append('declared string count exceeds bounded offset region')
        if effective>100000:raise ValueError('string count bound')
        out=[];locations=[];end=off+size
        def length8(pos):
            n=get('<B',pos,end)[0];pos+=1
            if n&128:n=((n&127)<<8)|get('<B',pos,end)[0];pos+=1
            return n,pos
        for i in range(effective):
            try:
                pos=off+start+get('<I',off+h+i*4,end)[0]
                if not off+start<=pos<end:raise ValueError('string offset bounds')
                if flags&256:
                    _,pos=length8(pos);length,pos=length8(pos)
                    if pos+length>=end or data[pos+length]!=0:raise ValueError('UTF8 bounds')
                    value=data[pos:pos+length].decode()
                else:
                    length=get('<H',pos,end)[0];pos+=2
                    if length&32768:length=((length&32767)<<16)|get('<H',pos,end)[0];pos+=2
                    if pos+length*2+2>end or data[pos+length*2:pos+length*2+2]!=b'\0\0':raise ValueError('UTF16 bounds')
                    value=data[pos:pos+length*2].decode('utf-16le')
                out.append(value);locations.append(pos)
            except (ValueError,UnicodeError):out.append(None);locations.append(None)
        return out,locations
    kind,h,total,package_count=get('<HHII',0)
    if kind!=2 or total!=len(data) or h<12:raise ValueError('resource root bounds')
    off=h;values=[];value_locations=[];matches=[]
    while off<len(data):
        kind,h,size=get('<HHI',off)
        if not 8<=h<=size or off+size>len(data):raise ValueError('resource chunk bounds')
        if kind==1:values,value_locations=pool(off)
        elif kind==0x200:
            package_id=get('<I',off+8,off+size)[0]
            package_name=data[off+12:off+268].decode('utf-16le').split('\0',1)[0]
            if package_id==resource_id>>24 and (not expected_package or package_name==expected_package):
                _,_,key_start,_=get('<IIII',off+268,off+size)
                keys,_=pool(off+key_start);inner=off+h;end=off+size
                while inner<end:
                    ck,ch,cs=get('<HHI',inner,end)
                    if not 8<=ch<=cs or inner+cs>end:raise ValueError('package child bounds')
                    if ck==0x201 and data[inner+8]==(resource_id>>16)&255:
                        flags=data[inner+9];count,entries_start=get('<II',inner+12,inner+cs);index=resource_id&65535
                        if flags!=0:raise ValueError('sparse/compact resource types not supported by this review reader')
                        if index<count and inner+ch+count*4<=inner+entries_start<=inner+cs:
                            relative=get('<I',inner+ch+index*4,inner+entries_start)[0]
                            if relative!=0xffffffff:
                                pos=inner+entries_start+relative;entry_size,entry_flags,key=get('<HHI',pos,inner+cs)
                                if entry_size<8 or entry_flags&1:raise ValueError('complex entry unsupported')
                                value_size,zero,value_type,value=get('<HBBI',pos+entry_size,inner+cs)
                                if value_size==8 and zero==0 and value_type==3 and value<len(values) and values[value] is not None:
                                    cfg=data[inner+20:inner+ch]
                                    matches.append({'value':values[value],'resource_key':keys[key] if key<len(keys) else None,
                                        'entry_byte_offset':pos,'string_byte_offset':value_locations[value],'global_string_index':value,
                                        'default_configuration':not any(cfg[4:]),'configuration_hex':cfg.hex()})
                    inner+=cs
        off+=size
    defaults=[m for m in matches if m['default_configuration']]
    return {'resource_id':f'0x{resource_id:08x}','relative_path':'resources.arsc','source_path':str(path),'source_sha256':hashlib.sha256(data).hexdigest(),
            'matches':matches,'default_values':sorted({m['value'] for m in defaults}),'warnings':warnings,
            'claim_boundary':'resource-ID -> entry -> global string mapping; not a heuristic application-name guess'}
