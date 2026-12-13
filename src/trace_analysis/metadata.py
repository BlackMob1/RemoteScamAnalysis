from __future__ import annotations
import hashlib,re,shutil,subprocess,tempfile,json,struct,xml.etree.ElementTree as ET
from pathlib import Path
from .util import run as external_run, safe_rel, sha256_file, shape, charset_class, identifier_template, ratio
from .artifacts import ArtifactPath

PKG_RE=re.compile(r'<manifest[^>]+\bpackage=["\']([^"\']+)',re.I)
APP_LABEL_RE=re.compile(r'<application[^>]+\bandroid:label=["\']([^"\']+)',re.I)
ACT_RE=re.compile(r'<activity(?:-alias)?[^>]+\bandroid:name=["\']([^"\']+)["\'][^>]*>(.*?)</activity(?:-alias)?>',re.I|re.S)
NAME_RE=re.compile(r'android:name=["\']([^"\']+)')
STRING_RE=re.compile(r'<string\s+name=["\']([^"\']+)["\'][^>]*>(.*?)</string>',re.I|re.S)

ANDROID_NS='http://schemas.android.com/apk/res/android'
def run(cmd, *, check=False, timeout=30, **kwargs):
    # Certificate/icon helpers are optional. An absent or hung utility is not a
    # reason to discard the whole sample's static evidence.
    try:return external_run(cmd,check=check,timeout=timeout,**kwargs)
    except (subprocess.TimeoutExpired,OSError) as exc:
        return subprocess.CompletedProcess(cmd,124,stdout='',stderr=repr(exc))

def _a(name):return '{'+ANDROID_NS+'}'+name

def _xml_manifest_fields(text):
    """Parse decoded Manifest with ElementTree; regex remains fallback for malformed XML."""
    try:
        root=ET.fromstring(text)
        if root.tag!='manifest':raise ValueError('root element is not manifest')
        pkg=root.attrib.get('package','')
        app=root.find('application')
        label=app.attrib.get(_a('label'),'') if app is not None else ''
        icon=app.attrib.get(_a('icon'),'') if app is not None else ''
        app_enabled=app.attrib.get(_a('enabled'),'') if app is not None else ''
        main='';components=[];details=[]
        if app is not None:
            for tag in ['activity','activity-alias','service','receiver','provider']:
                search_from=0
                for el in app.findall(tag):
                    name=el.attrib.get(_a('name'),'')
                    if name:
                        components.append((tag,name))
                        # Preserve the declaration position where decoded XML makes it
                        # available. This is descriptive evidence only; ElementTree does
                        # not preserve byte offsets, so the offset is a Unicode-character
                        # offset in the decoded Manifest text.
                        rx=re.compile(r'<'+re.escape(tag)+r'\b[^>]*\bandroid:name\s*=\s*["\']'+re.escape(name)+r'["\'][^>]*>',re.I|re.S)
                        dm=rx.search(text,search_from) or rx.search(text)
                        decl_offset=dm.start() if dm else ''
                        decl_line=(text.count('\n',0,dm.start())+1) if dm else ''
                        if dm: search_from=dm.end()
                        details.append({'type':tag,'name':_fqcn(name,pkg),
                            'exported':el.get(_a('exported'),''),'enabled':el.get(_a('enabled'),''),
                            'permission':el.get(_a('permission'),''),'authorities':el.get(_a('authorities'),''),
                            'process':el.get(_a('process'),''),'directBootAware':el.get(_a('directBootAware'),''),
                            'isolatedProcess':el.get(_a('isolatedProcess'),''),'foregroundServiceType':el.get(_a('foregroundServiceType'),''),
                            'stopWithTask':el.get(_a('stopWithTask'),''),'externalService':el.get(_a('externalService'),''),
                            'declaration_offset':decl_offset,'declaration_line':decl_line,'offset_unit':'unicode_character'})
                    if tag in {'activity','activity-alias'}:
                        for inf in el.findall('intent-filter'):
                            acts={x.attrib.get(_a('name'),'') for x in inf.findall('action')}
                            cats={x.attrib.get(_a('name'),'') for x in inf.findall('category')}
                            if 'android.intent.action.MAIN' in acts and 'android.intent.category.LAUNCHER' in cats:
                                if not main:main=el.attrib.get(_a('targetActivity'),'') or name
                                break
        sdk=root.find('uses-sdk')
        permissions=sorted({el.get(_a('name'),'') for tag in ('uses-permission','uses-permission-sdk-23') for el in root.findall(tag)}-{''})
        return {'package':pkg,'label':label,'icon':icon,'application_enabled':app_enabled,'main_activity':main,'components':components,'component_details':details,
                'versionName':root.get(_a('versionName'),root.get('versionName','')),'versionCode':root.get(_a('versionCode'),root.get('versionCode','')),
                'minSdk':sdk.get(_a('minSdkVersion'),sdk.get('minSdkVersion','')) if sdk is not None else '',
                'targetSdk':sdk.get(_a('targetSdkVersion'),sdk.get('targetSdkVersion','')) if sdk is not None else '',
                'permissions':permissions,'manifest_status':'decoded_xml','manifest_parse_error':''}
    except Exception as exc:
        return {'package':'','label':'','icon':'','main_activity':'','components':[],'manifest_status':'unparseable' if text else 'missing','manifest_parse_error':str(exc) if text else ''}

def _fqcn(name,pkg):
    if not name:return ''
    if name.startswith('.') and pkg:return pkg+name
    if '.' not in name and pkg:return pkg+'.'+name
    return name

def _resolve_icon_candidates(root:Path,icon_ref:str):
    if not icon_ref or not icon_ref.startswith('@') or '/' not in icon_ref:return []
    typ,name=icon_ref[1:].split('/',1)
    candidates=[]
    for base in [root/'resources'/'res',root/'res']:
        if not base.exists():continue
        for d in base.glob(typ+'*'):
            for ext in ['.png','.webp','.jpg','.jpeg','.xml']:
                p=d/(name+ext)
                if p.exists():candidates.append(p)
    return candidates

def _manifest(root:Path):
    root=ArtifactPath(root)
    # Standard decoded paths win without first enumerating unrelated assets.
    for p in (root/'resources'/'AndroidManifest.xml',root/'AndroidManifest.xml'):
        if p.exists():
            try:return p,p.read_text(encoding='utf-8',errors='ignore')
            except:pass
    for p in root.rglob('AndroidManifest.xml'):
        if p.is_file():
            try:return p,p.read_text(encoding='utf-8',errors='ignore')
            except OSError:pass
    return None,''

def _strings(root:Path):
    """Resolve string resources deterministically, preferring default values/.

    Filesystem glob order must not decide an app label. Localized values-* files are
    fallback only when the unqualified default resource is unavailable.
    """
    candidates=[]
    for p in set(list(root.glob('**/res/values*/strings.xml'))+list(root.glob('**/resources/res/values*/strings.xml'))):
        parent=p.parent.name.lower()
        priority=0 if parent=='values' else 1
        candidates.append((priority,str(p),p))
    d={}
    for _prio,_name,p in sorted(candidates):
        try:
            tree=ET.parse(p); rr=tree.getroot()
            for el in rr.findall('string'):
                k=el.attrib.get('name','')
                if not k or k in d:continue
                # itertext preserves nested formatting text while discarding XML tags.
                d[k]=''.join(el.itertext()).strip()
        except Exception:
            try:
                t=p.read_text(encoding='utf-8',errors='ignore')
                for k,v in STRING_RE.findall(t):d.setdefault(k,re.sub(r'<[^>]+>','',v).strip())
            except Exception:pass
    return d

def _resolve_label(v,strings):
    if v.startswith('@string/'):return strings.get(v.split('/',1)[1],v)
    return v

def _main_activity(text):
    for name,body in ACT_RE.findall(text):
        if 'android.intent.action.MAIN' in body and 'android.intent.category.LAUNCHER' in body:return name
    return ''


def _lp32(buf: bytes, off: int):
    if off+4>len(buf): raise ValueError('truncated length')
    n=int.from_bytes(buf[off:off+4],'little'); off+=4
    if n<0 or off+n>len(buf): raise ValueError('invalid length')
    return buf[off:off+n], off+n

def _parse_cert_tool_output(text:str):
    m=re.search(r'(?im)^\s*SHA256:\s*([0-9A-F:]+)\s*$',text)
    if not m:
        m=re.search(r'(?im)^sha256\s+Fingerprint\s*=\s*([0-9A-F:]+)\s*$',text)
    s=re.search(r'(?im)^\s*Owner:\s*(.+?)\s*$',text)
    if not s:
        s=re.search(r'(?im)^\s*subject\s*=\s*(.+?)\s*$',text)
    return {
        'cert_sha256':m.group(1).replace(':','').lower() if m else '',
        'cert_subject':s.group(1).strip() if s else '',
    }


def _cert_info_from_file(path:Path):
    """Read the first X.509 certificate without third-party Python packages.

    The historical TRACE environment already used a JDK for controlled replay,
    so ``keytool`` is preferred. OpenSSL is only a fallback if it already exists.
    No network access and no package installation are performed.
    """
    keytool=shutil.which('keytool')
    if keytool:
        cp=run([keytool,'-J-Duser.language=en','-J-Duser.country=US','-printcert','-file',path],check=False,timeout=30)
        if cp.returncode==0:
            d=_parse_cert_tool_output(cp.stdout+cp.stderr)
            if d['cert_sha256'] or d['cert_subject']:return d
    openssl=shutil.which('openssl')
    if openssl:
        # Direct DER/PEM X.509.
        for inform in ('DER','PEM'):
            cp=run([openssl,'x509','-inform',inform,'-in',path,'-noout','-fingerprint','-sha256','-subject','-nameopt','RFC2253'],check=False)
            if cp.returncode==0:
                d=_parse_cert_tool_output(cp.stdout+cp.stderr)
                if d['cert_sha256'] or d['cert_subject']:return d
        # JAR/APK v1 signature containers are normally PKCS#7 SignedData.
        with tempfile.TemporaryDirectory(prefix='trace-cert-') as td:
            pem=Path(td)/'certs.pem'
            for inform in ('DER','PEM'):
                cp=run([openssl,'pkcs7','-inform',inform,'-in',path,'-print_certs','-out',pem],check=False)
                if cp.returncode==0 and pem.exists() and pem.stat().st_size:
                    cp2=run([openssl,'x509','-in',pem,'-noout','-fingerprint','-sha256','-subject','-nameopt','RFC2253'],check=False)
                    if cp2.returncode==0:
                        d=_parse_cert_tool_output(cp2.stdout+cp2.stderr)
                        if d['cert_sha256'] or d['cert_subject']:return d
    return {'cert_sha256':'','cert_subject':''}


def _subject_from_der(cert_der:bytes):
    # SHA-256 fingerprint is defined over the DER certificate bytes and therefore
    # needs no X.509 library. Subject parsing is best-effort via existing JDK/OpenSSL.
    fp=hashlib.sha256(cert_der).hexdigest()
    subject=''
    with tempfile.TemporaryDirectory(prefix='trace-cert-') as td:
        path=Path(td)/'cert.der';path.write_bytes(cert_der)
        d=_cert_info_from_file(path);subject=d.get('cert_subject','')
    return fp,subject


def _apk_signing_block_cert(apk: Path):
    """Extract first X.509 signer certificate from APK Signature Scheme v2/v3 block.

    This is certificate extraction only, not signature verification. It lets identity
    fingerprinting work even when Android build-tools/apksigner is absent.
    """
    try:
        data=apk.read_bytes()
        eocd=data.rfind(b'PK\x05\x06')
        if eocd<0 or eocd+22>len(data): return None
        cd=int.from_bytes(data[eocd+16:eocd+20],'little')
        if cd<24 or cd>len(data): return None
        magic=b'APK Sig Block 42'
        if data[cd-16:cd]!=magic: return None
        size2=int.from_bytes(data[cd-24:cd-16],'little')
        start=cd-(size2+8)
        if start<0 or start+8>len(data): return None
        size1=int.from_bytes(data[start:start+8],'little')
        if size1!=size2:return None
        off=start+8; end=cd-24
        ids={0x7109871a:'v2',0xf05368c0:'v3',0x1b93ad61:'v3.1'}
        while off<end:
            if off+8>end:break
            plen=int.from_bytes(data[off:off+8],'little');off+=8
            if plen<4 or off+plen>end:break
            pid=int.from_bytes(data[off:off+4],'little'); val=data[off+4:off+plen];off+=plen
            if pid not in ids:continue
            try:
                signers,_=_lp32(val,0)
                signer,_=_lp32(signers,0)
                signed,_=_lp32(signer,0)
                _digests,pos=_lp32(signed,0)
                certs,pos=_lp32(signed,pos)
                cert_der,_=_lp32(certs,0)
                fp,subject=_subject_from_der(cert_der)
                return {'cert_sha256':fp,'cert_subject':subject,'cert_source':'apk_signing_block_'+ids[pid]}
            except Exception:
                continue
    except Exception:
        return None
    return None



def _cert_from_decompiled(root: Path):
    """Recover v1/JAR signer metadata from preserved META-INF artifacts.

    No third-party Python X.509 package is required. The first available signer
    certificate is parsed with the existing JDK ``keytool`` (the same Java
    environment used by the historical TRACE scripts), with an already-installed
    OpenSSL binary as a fallback. If neither tool can parse a certificate, TRACE
    leaves the certificate fields empty rather than guessing.
    """
    candidates=[]
    for pat in ('**/META-INF/*.RSA','**/META-INF/*.DSA','**/META-INF/*.EC','**/meta-inf/*.rsa','**/meta-inf/*.dsa','**/meta-inf/*.ec'):
        candidates.extend(root.glob(pat))
    seen=set()
    for path in sorted(candidates,key=lambda x:str(x)):
        try:
            rp=path.resolve()
            if rp in seen:continue
            seen.add(rp)
        except Exception:
            continue
        d=_cert_info_from_file(path)
        if d.get('cert_sha256') or d.get('cert_subject'):
            return {
                'cert_sha256':d.get('cert_sha256',''),
                'cert_subject':d.get('cert_subject',''),
                'cert_source':'decompiled_meta_inf:'+str(path.relative_to(root)),
            }
    return {'cert_sha256':'','cert_subject':'','cert_source':'unavailable_decompiled_no_v1_cert_or_parser'}

def _cert(apk:Path|None):
    if not apk:return {'cert_sha256':'','cert_subject':'','cert_source':''}
    block=_apk_signing_block_cert(apk)
    if block:return block
    apksigner=shutil.which('apksigner')
    if apksigner:
        cp=run([apksigner,'verify','--print-certs',apk],check=False)
        if cp.returncode==0:
            txt=cp.stdout+cp.stderr
            m=re.search(r'Signer #1 certificate SHA-256 digest:\s*([0-9a-fA-F:]+)',txt)
            s=re.search(r'Signer #1 certificate DN:\s*(.+)',txt)
            return {'cert_sha256':(m.group(1).replace(':','').lower() if m else ''),'cert_subject':(s.group(1).strip() if s else ''),'cert_source':'apksigner'}
    keytool=shutil.which('keytool')
    if keytool:
        cp=run([keytool,'-printcert','-jarfile',apk],check=False)
        if cp.returncode==0:
            txt=cp.stdout+cp.stderr
            m=re.search(r'SHA256:\s*([0-9A-F:]+)',txt)
            s=re.search(r'Owner:\s*(.+)',txt)
            return {'cert_sha256':(m.group(1).replace(':','').lower() if m else ''),'cert_subject':(s.group(1).strip() if s else ''),'cert_source':'keytool_v1'}
    return {'cert_sha256':'','cert_subject':'','cert_source':'unavailable'}

def _dhash(path: Path):
    """Return the 64-bit difference hash when Pillow is available."""
    try:
        from PIL import Image
        with Image.open(path) as image:
            pixels = list(image.convert("L").resize((9, 8), Image.Resampling.BILINEAR).getdata())
        value = 0
        for y in range(8):
            for x in range(8):
                value = (value << 1) | int(pixels[y * 9 + x] > pixels[y * 9 + x + 1])
        return f"{value:016x}"
    except (ImportError, OSError, ValueError, AttributeError):
        return ""


def _icon(root:Path, icon_ref=''):
    c=[]
    explicit=_resolve_icon_candidates(root,icon_ref)
    for p in explicit:
        try:c.append((2,p.stat().st_size,p))
        except Exception:pass
    if not c:
        for p in root.rglob('*'):
            if p.is_file() and p.suffix.lower() in {'.png','.webp','.jpg','.jpeg'} and any(x in p.name.lower() for x in ['icon','launcher','logo']):
                try:c.append((1,p.stat().st_size,p))
                except Exception:pass
    if not c:return {'icon_reference':icon_ref,'icon_path':'','icon_sha256':'','icon_phash':'','icon_selection':''}
    _,_,p=max(c,key=lambda x:(x[0],x[1],str(x[2])))
    return {'icon_reference':icon_ref,'icon_path':safe_rel(p,root),'icon_sha256':sha256_file(p),'icon_phash':_dhash(p) if p.suffix.lower()!='.xml' else '','icon_selection':'manifest_reference' if p in explicit else 'heuristic_fallback'}


def _component_implementation_evidence(root, details):
    """Attach bounded source/smali implementation evidence to Manifest components.

    The resolver is path-based and deliberately conservative.  A declaration can
    legitimately point to code that is generated, packed, native, absent from the
    decompiler output, or supplied by a split/module.  Therefore "not found" is a
    recovery state, never proof that the component is dead at runtime.

    Large-corpus note: Java/Kotlin paths are checked directly; smali is indexed at
    most once per sample rather than rescanning the tree for every component.
    """
    root=ArtifactPath(root)
    raw_details=[dict(x) if isinstance(x,dict) else {} for x in (details if isinstance(details,list) else [])]
    resolved={};need_smali=[]
    for idx,d in enumerate(raw_details):
        fq=str(d.get('name') or '')
        if not fq:continue
        outer=fq.split('$',1)[0];rel=Path(*outer.split('.'));found=[]
        for prefix in ('sources','src',''):
            base=(root/prefix/rel) if prefix else (root/rel)
            for ext,lang in (('.java','java'),('.kt','kotlin')):
                q=ArtifactPath(str(base)+ext)
                if q.is_file():found.append((q,lang))
        if found:
            q,lang=sorted(found,key=lambda x:({'java':0,'kotlin':1}.get(x[1],9),str(x[0])))[0]
            resolved[idx]=(q,lang)
        else:need_smali.append((idx,outer))
    if need_smali:
        wanted={outer for _,outer in need_smali};smali_index={}
        for q in root.rglob('*.smali'):
            if not q.is_file():continue
            rel=str(q.relative_to(root)).replace('\\','/')
            parts=rel.split('/')
            smali_pos=next((i for i,x in enumerate(parts[:-1]) if x.startswith('smali')),None)
            if smali_pos is None:continue
            logical='/'.join(parts[smali_pos+1:])
            if not logical.endswith('.smali'):continue
            fq=logical[:-6].replace('/','.')
            if fq in wanted and fq not in smali_index:smali_index[fq]=q
        for idx,outer in need_smali:
            if outer in smali_index:resolved[idx]=(smali_index[outer],'smali')
    out=[]
    for idx,d in enumerate(raw_details):
        if idx in resolved:
            q,lang=resolved[idx]
            d.update(implementation_present=1,implementation_relative_path=safe_rel(q,root),implementation_language=lang,
                     implementation_recovery_status='source_or_smali_file_found')
        elif d.get('name'):
            d.update(implementation_present=0,implementation_relative_path='',implementation_language='',
                     implementation_recovery_status='not_found_in_reverse_tree')
        out.append(d)
    return out


def extract(root:Path, apk:Path|None=None, raw_manifest_path:Path|None=None):
    root=ArtifactPath(root)
    mp,text=_manifest(root);strings=_strings(root);xf=_xml_manifest_fields(text)
    if xf.get('manifest_status')!='decoded_xml':
        from .axml import manifest_fields
        source=raw_manifest_path or mp
        if source:
            try:
                if source.stat().st_size>8*1024*1024:raise ValueError('Manifest exceeds size bound')
                xf=manifest_fields(source.read_bytes());mp=source
            except (OSError,ValueError,UnicodeError,struct.error) as exc:
                xf['manifest_parse_error']+='; binary fallback: '+str(exc)
    pkg=xf.get('package') or (PKG_RE.search(text).group(1) if PKG_RE.search(text) else '')
    lab=xf.get('label') or (APP_LABEL_RE.search(text).group(1) if APP_LABEL_RE.search(text) else '')
    lab=_resolve_label(lab,strings) if lab else ''
    label_status='resource_unresolved' if lab.startswith('@') else ('resolved' if lab else 'unavailable')
    if label_status=='resource_unresolved':lab=''
    act=xf.get('main_activity') or _main_activity(text)
    act=_fqcn(act,pkg)
    comps=[]
    for typ,name in xf.get('components',[]):
        fq=_fqcn(name,pkg)
        if fq:comps.append(f'{typ}:{fq}')
    component_details=_component_implementation_evidence(root,xf.get('component_details',[]))
    out={'manifest_package':pkg,'packageName':pkg,'application_label':lab,'app_name':lab,'application_label_reference':xf.get('label',''),'app_label_status':label_status,
         'main_activity':act,'manifest_components':';'.join(comps),'components_json':json.dumps(component_details,ensure_ascii=False),
         'application_enabled':xf.get('application_enabled',''),
         'manifest_path':safe_rel(mp,root) if mp else '', 'manifest_status':xf.get('manifest_status','missing'),'manifest_parse_error':xf.get('manifest_parse_error',''),
         'versionName':xf.get('versionName',''),'versionCode':xf.get('versionCode',''),'minSdk':xf.get('minSdk',''),'targetSdk':xf.get('targetSdk',''),
         'permissions':';'.join(xf.get('permissions',[])),'metadata_evidence_level':'decoded_manifest' if xf.get('manifest_status')=='decoded_xml' else ('bounded_binary_manifest' if xf.get('manifest_status','').startswith('binary_axml') else 'unavailable_or_partial'),
         'manifest_field_evidence_json':json.dumps(xf.get('salvage_evidence',{}),ensure_ascii=False)}
    out.update(_cert(apk) if apk else _cert_from_decompiled(root));out.update(_icon(root,xf.get('icon','')));return out

def native_library_rows(sample_id,set_name,category,root:Path):
    """Exhaustive .so filename/path inventory for implementation comparison.

    This table is descriptive only: a library filename alone does not prove that
    the library is executed or that a vendor service is contacted.
    """
    root=ArtifactPath(root);rows=[]
    common={'libflutter.so','libc++_shared.so','libstdc++.so','libssl.so','libcrypto.so','liblog.so','libandroid.so'}
    for p in sorted(root.rglob('*.so'),key=lambda x:str(x).lower()):
        try:size=p.stat().st_size
        except OSError:size=''
        rel=safe_rel(p,root).replace('\\','/')
        parts=rel.split('/')
        abi=''
        for cand in ('arm64-v8a','armeabi-v7a','x86_64','x86','armeabi','mips','mips64'):
            if cand in parts:abi=cand;break
        rows.append({'sample_id':sample_id,'set_name':set_name,'category':category,
                     'so_filename':p.name,'relative_path':rel,'abi':abi,'size_bytes':size,'sha256':sha256_file(p),
                     'common_runtime_library':int(p.name.lower() in common),
                     'evidence':'file_present_in_reverse_analysis_tree'})
    return rows


def identifier_rows(sample_id,set_name,category,root:Path,meta:dict):
    rows=[]
    def add(t,v,loc='',evidence='metadata'):
        if not v:return
        s=str(v); letters=sum(c.isalpha() for c in s);digits=sum(c.isdigit() for c in s);other=sum(not c.isalnum() for c in s)
        rows.append({'sample_id':sample_id,'set_name':set_name,'category':category,'identifier_type':t,'value':s,'location':loc,'evidence':evidence,'length':len(s),'letters':letters,'digits':digits,'other':other,'letter_fraction':ratio(letters,len(s)),'digit_fraction':ratio(digits,len(s)),'other_fraction':ratio(other,len(s)),'charset_class':charset_class(s),'shape':shape(s),'template':identifier_template(s)})
    add('app_name',meta.get('application_label'),'AndroidManifest.xml')
    add('package_name',meta.get('manifest_package'),'AndroidManifest.xml')
    add('main_activity',meta.get('main_activity'),'AndroidManifest.xml')
    cert_loc=meta.get('cert_source','') or 'certificate source unavailable'
    add('certificate_subject',meta.get('cert_subject'),cert_loc,'certificate_subject')
    add('certificate_sha256',meta.get('cert_sha256'),cert_loc,'cryptographic_fingerprint')
    add('icon_sha256',meta.get('icon_sha256'),meta.get('icon_path',''),'cryptographic_fingerprint')
    add('icon_phash',meta.get('icon_phash'),meta.get('icon_path',''),'perceptual_hash')
    for item in str(meta.get('manifest_components','')).split(';'):
        if ':' in item:
            typ,val=item.split(':',1);add('manifest_component_class',val,'AndroidManifest.xml',typ)
    for p in root.rglob('*.so'):add('so_filename',p.name,safe_rel(p,root),'file_name')
    for p in root.rglob('*'):
        if p.is_file() and any(x in str(p).replace('\\','/').lower() for x in ['/assets/','/res/raw/']) and p.suffix.lower() in {'.json','.cfg','.conf','.ini','.dat','.bin','.txt','.js','.dart'}:
            add('asset_config_filename',p.name,safe_rel(p,root),'file_name')
    # generation API evidence is sample-level and does NOT automatically prove any specific identifier is random.
    gen=[]
    for p in root.rglob('*'):
        if p.is_file() and p.suffix.lower() in {'.java','.kt','.smali'} and p.stat().st_size<3*1024*1024:
            try:t=p.read_text(encoding='utf-8',errors='ignore')
            except:continue
            for marker in ['UUID.randomUUID','SecureRandom','java.util.Random','kotlin.random.Random']:
                if marker in t:gen.append(f'{safe_rel(p,root)}:{marker}')
    if gen:
        for r in rows:r['generation_api_sample_evidence']=';'.join(gen[:20])
    return rows
