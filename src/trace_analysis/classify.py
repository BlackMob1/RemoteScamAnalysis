from __future__ import annotations
import re,hashlib,mmap
from pathlib import Path
from collections import Counter
from .util import printable_strings,printable_strings_file,read_prefix,safe_rel

_RUST_PROJECT_SEEDS=('rustdesk','flutter_hbb','hbb_common','session_get_rgba','wire_cm_can_elevate','wire_cm_check_click_time','wire_main_get_api_server','flutter_rust_bridge')
_RUST_SEED_RX=re.compile(b'|'.join(re.escape(s.encode(enc)) for s in _RUST_PROJECT_SEEDS for enc in ('ascii','utf-16le','utf-16be')),re.I)

NATIVE_SIGNATURE_MARKERS=[
 'rustdesk','flutter_hbb','rendezvous','relay_server','hbbs','hbbr','peer_id','remote_id','device_id',
 'trtc','txliteav','liteav','agora','nertc','nrtc','netease','zego','zoom','webex','daily','livekit','jitsi',
 'oray','wemeet','krtc','panortc','xylink','balanar','nodemedia','rtmp','vpaas','cicada','volcengine',
 'webrtc','nfcshare','nfu','nfcgate','processcommandapdu','sendresponseapdu','isodep','transceive',
 'hostapduservice','mqtt','websocket','okhttp','retrofit','nfcservice','hostemulationmanager','libnfc_nci_jni',
 'nfcdispatcher','registeredaidcache','cardemulationmanager'
]


CLASSIFY_VENDOR_NATIVE_HINTS=(
    'libflutter.so','libc++_shared.so','libstdc++.so','libvolcenginertc','libbytertc','libbyteplusrtc',
    'libwebrtc','libjingle_peerconnection','libzego','libagora','libnertc','libnrtc','libtxliteav','libliteav',
    'libzoom','libdaily-android-sdk','libtup_call_service','libcloudmeeting','libcloudroomvideosdk'
)

def _skip_vendor_native_text(p:Path):
    n=p.name.lower()
    return any(x in n for x in CLASSIFY_VENDOR_NATIVE_HINTS)

def _native_signature_tail(path:Path, limit=512):
    """Scan the whole native file for a small set of technical signatures.

    Only matching strings are retained, so large libraries do not become huge Python
    text blobs while markers beyond the first few MiB remain discoverable.
    """
    out=[]
    for _off,st in printable_strings_file(path,4):
        low=st.lower()
        if any(m in low for m in NATIVE_SIGNATURE_MARKERS):
            out.append(st)
            if len(out)>=limit:break
    return out

def collect_text(root:Path,limit_each=3_000_000,include_configs=True):
    """Technical evidence corpus.

    Visible application identity (Manifest package/label/icon/cert) is deliberately
    excluded. Package/import declarations are removed so delivery namespaces do not
    drive technical-core decisions. Config text can be included for named SDK/protocol
    detection, but clustering uses ``collect_stable_text`` below.
    """
    parts=[]
    for p in root.rglob('*'):
        if not p.is_file(): continue
        try:
            if p.suffix.lower() in {'.java','.kt','.smali','.js','.dart'}:
                t=read_prefix(p,limit_each).decode('utf-8','ignore')
                t=re.sub(r'(?m)^\s*(?:package|import)\s+[\w.$*]+\s*;?\s*$','',t)
                parts.append(t)
            elif p.suffix.lower()=='.so':
                # Named vendor SDKs are attributed from concrete library/path artifacts.
                # Scanning their multi-megabyte string pools adds noise and dominates runtime.
                if _skip_vendor_native_text(p):
                    continue
                b=read_prefix(p,limit_each);parts.extend(x for _,x in printable_strings(b,4));parts.extend(_native_signature_tail(p))
            elif include_configs and p.suffix.lower() in {'.json','.properties','.cfg','.conf','.ini'}:
                parts.append(read_prefix(p,limit_each).decode('utf-8','ignore'))
        except Exception:
            pass
    return '\n'.join(parts)

def collect_stable_text(root:Path,limit_each=3_000_000):
    """Code/native-only text used by technical sublineage similarity.

    Configuration values are excluded here because they frequently contain deployment
    identity (package names, app names, endpoints, tenant IDs). Those are Chapter 6
    variables, not stable implementation identity.
    """
    return collect_text(root,limit_each=limit_each,include_configs=False)

def native_libs(root): return sorted({p.name for p in root.rglob('*.so')})

def _rustdesk_core_so(p:Path):
    """Identify a renamed RustDesk-derived native core conservatively.

    Generic rendezvous/relay/device-id vocabulary is not sufficient.  A renamed
    core must expose several project-specific groups such as flutter_hbb/hbb_common,
    rendezvous_mediator, Rust/Flutter bridge symbols, or RustDesk itself.
    """
    groups={'canonical':False,'rendezvous':False,'relay':False,'bridge':False,'source_layout':False}
    try:
        # Every accepted branch requires a canonical or bridge seed. Search the
        # whole file (including UTF-16) cheaply before decoding all its strings.
        # Renamed cores are not excluded by filename or vendor assumptions.
        with p.open('rb') as handle:
            if not p.stat().st_size:return False
            with mmap.mmap(handle.fileno(),0,access=mmap.ACCESS_READ) as data:
                if not _RUST_SEED_RX.search(data):return False
        for _off,st in printable_strings_file(p,4):
            low=st.lower()
            if any(x in low for x in ['rustdesk','flutter_hbb','hbb_common']):groups['canonical']=True
            if any(x in low for x in ['rendezvous_mediator','hbbs','id_server']):groups['rendezvous']=True
            if any(x in low for x in ['relay_server','hbbr','relay server']):groups['relay']=True
            if any(x in low for x in ['session_get_rgba','wire_cm_can_elevate','wire_cm_check_click_time','wire_main_get_api_server','flutter_rust_bridge']):groups['bridge']=True
            if any(x in low for x in ['src/rendezvous_mediator.rs','hbb_common/src/','src/client/io_loop.rs']):groups['source_layout']=True
            if groups['canonical'] and sum(groups.values())>=3:return True
            if all(groups[x] for x in ['rendezvous','relay','bridge','source_layout']):return True
    except Exception:
        return False
    return bool(groups['canonical'] and sum(groups.values())>=3) or all(groups[x] for x in ['rendezvous','relay','bridge','source_layout'])


def rustdesk_project_evidence(root:Path,text:str):
    low=text.lower();libs=native_libs(root);e=[]
    direct=[]
    if re.search(r'\b(?:package|import)\s+(?:com\.carriez\.flutter_hbb|com\.rustdesk)\b',low):direct.append('canonical_project_namespace')
    if 'flutter_hbb' in low and 'hbb_common' in low and re.search(r'rendezvous_mediator|flutter_rust_bridge|wire_main_get_api_server',low):direct.append('multiple_project_specific_symbol_groups')
    if any(x.lower()=='librustdesk.so' for x in libs):direct.append('librustdesk.so')
    if direct:e.append('canonical:'+','.join(sorted(set(direct))))
    renamed=[]
    for so in root.rglob('*.so'):
        if _rustdesk_core_so(so):renamed.append(safe_rel(so,root))
    if renamed:e.append('renamed_core:'+','.join(sorted(renamed)))
    confirmed=bool(direct or renamed)
    return confirmed,';'.join(e)


def normalized_native_profile(root:Path,text:str):
    libs=native_libs(root); out=[]
    rust=any(x in text.lower() for x in ['rendezvous','relay_server','hbbs','flutter_hbb','rustdesk'])
    base={'libapp.so','libc++_shared.so','libflutter.so','libcrypto.so','libssl.so'}
    so_by_name={p.name:p for p in root.rglob('*.so')}
    for x in libs:
        renamed=False
        if rust and x not in base:
            if 'rustdesk' in x.lower():renamed=True
            elif x in so_by_name and _rustdesk_core_so(so_by_name[x]):renamed=True
        out.append('<rustdesk_core>.so' if renamed else x)
    return ';'.join(sorted(set(out)))

def _artifact_evidence(root:Path):
    """Return lower-cased library names and relative paths for canonical attribution.

    Product/SDK identity should come from concrete namespaces/modules, not a generic
    word found somewhere in a large native string pool.
    """
    libs={p.name.lower() for p in root.rglob('*.so')}
    rels={safe_rel(p,root).replace('\\','/').lower() for p in root.rglob('*') if p.is_file()}
    return libs,rels


def classify_meeting(text,root:Path,meta:dict,sdk_rows=None):
    project_keys={r['sdk_key'] for r in (sdk_rows or []) if r.get('evidence_kind')=='canonical_project_signatures'}
    libs,rels=_artifact_evidence(root)
    haslib=lambda *xs:any(any((lib==x.lower()) or lib.startswith(x.lower()) for x in xs) for lib in libs)
    haspath=lambda *xs:any(any(x.lower() in r for x in xs) for r in rels)
    rust_confirmed,rust_ev=rustdesk_project_evidence(root,text)

    # Canonical SDK/project attribution.  These checks intentionally use module
    # names or namespaces rather than free-form string occurrence.
    trtc=haslib('libtxliteav','libliteav') or haspath('sources/com/tencent/trtc/','sources/com/tencent/liteav/') or 'trtccloud.' in text.lower()
    agora=haslib('libagora') or haspath('sources/io/agora/')
    nertc=haslib('libnertc_sdk.so') or haspath('sources/com/netease/lava/nertc/')
    nrtc=haslib('libnrtc_sdk.so') or haspath('sources/com/netease/nrtc/')
    zego=haslib('libzego') or haspath('sources/im/zego/','sources/com/zego/')
    zoom=haslib('libzoom.so') or haspath('sources/us/zoom/','sources/com/zoom/')
    webex=haslib('libwbxdriver.so','libe2eemeeting.so') or haspath('sources/com/cisco/webex/meetings/','sources/com/ciscowebex/androidsdk/')
    daily=haslib('libdaily-android-sdk.so')
    huawei_tup=haslib('libtup_call_service.so')
    cloudroom=haslib('libcloudmeeting.so','libcloudroomvideosdk_android.so')
    livekit=haspath('sources/io/livekit/') or 'livekit' in project_keys
    jitsi=haspath('sources/org/jitsi/meet/') or 'jitsi' in project_keys
    oray=haslib('liborayservice_sdk.so','liborayinput_agent')
    wemeet=haslib('libwemeet_rooms_control_system.so') or haspath('sources/com/tencent/wemeet/')
    krtc=haslib('libkrtcengine.so')
    pano=haslib('libpanortc.so','libpanomeet.so')
    xylink=haslib('libxylinkaiengine.so','libcallmodule_balanar.so')
    nodemedia=haslib('libnodemediaclient.so') and haslib('librtmp-jni.so')
    vpaas=haslib('libvpaassdk.so')
    rts=haslib('librtssdk.so') and haslib('libcicada_plugin_artcsource.so')
    byteplus=haslib('libbyteplusrtc.so')
    bytertc=haslib('libvolcenginertc.so','libbytertc') or haspath('sources/com/ss/bytertc/')
    whatsapp=haslib('libwhatsapp') or haspath('sources/com/whatsapp/')
    webrtc=haslib('libwebrtc.so','libjingle_peerconnection_so.so') or haspath('sources/org/webrtc/') or 'webrtc' in project_keys

    if rust_confirmed:
        core='RustDesk-derived remote-control';ev='project-level RustDesk-derived evidence: '+rust_ev
    elif trtc and agora:core='TRTC + Agora hybrid';ev='canonical TRTC/TXLiteAV and Agora artifacts'
    elif nertc:core='NetEase NERtc';ev='canonical NERtc namespace/native module'
    elif nrtc:core='NetEase NRTC legacy';ev='canonical legacy NRTC namespace/native module'
    elif trtc:core='TRTC/TXLiteAV';ev='canonical TRTC/TXLiteAV namespace/native module'
    elif agora:core='Agora';ev='canonical Agora namespace/native module'
    elif zego:core='Zego RTC';ev='canonical Zego namespace/native module'
    elif zoom:core='Zoom-derived conference';ev='canonical Zoom namespace/native module'
    elif webex:core='Cisco Webex';ev='canonical Webex namespace/native module'
    elif daily:core='Daily RTC';ev='Daily Android RTC native module'
    elif huawei_tup:core='Huawei TUP conference';ev='Huawei TUP native module'
    elif cloudroom:core='CloudRoom/CloudMeeting';ev='CloudRoom native module'
    elif livekit:core='LiveKit';ev='canonical LiveKit namespace'
    elif jitsi:core='Jitsi';ev='canonical Jitsi Meet namespace'
    elif oray:core='Oray remote-control';ev='Oray remote-control native module'
    elif wemeet:core='Tencent Wemeet Rooms';ev='canonical Wemeet namespace/native module'
    elif krtc:core='Kuaishou KRTC';ev='KRTC native engine'
    elif pano:core='Pano RTC';ev='Pano RTC native engine'
    elif xylink:core='Balanar/Xylink-like conference';ev='Balanar/Xylink native module'
    elif nodemedia:core='NodeMedia/RTMP remote-control';ev='NodeMedia and RTMP native modules'
    elif vpaas:core='VPaaS remote-control';ev='VPaaS native SDK module'
    elif rts:core='RTS/Cicada remote-assist';ev='RTS and Cicada native modules'
    elif byteplus:core='BytePlus RTC';ev='canonical libbyteplusrtc.so native module'
    elif bytertc:core='ByteRTC/Volcengine RTC';ev='canonical ByteRTC/Volcengine namespace/native module'
    elif whatsapp:core='WhatsApp-derived communication';ev='canonical WhatsApp namespace/native module'
    elif webrtc:core='WebRTC substrate only';ev='canonical WebRTC namespace/native module without a more-specific named core'
    else:core='Unresolved/custom residual';ev='no canonical named core identified'
    return core,ev


def classify_nfc(text,root:Path,meta:dict):
    t=text.lower().replace('http://schemas.android.com/apk/res/android','')
    nfc=any(x in t for x in ['processcommandapdu','sendresponseapdu','isodep','transceive(','hostapduservice'])
    if any(x in t for x in ['nfcshare','nfu pay','nfu_pay','mqttchannel.fetch_channel','emulationservice']) and ('processcommandapdu' in t or 'transceive' in t):
        return 'NFU/NfcShare core','stable NfcShare/NFU relay code signature'
    # A bare textual mention of "NFCGate" is not enough. Require its canonical
    # namespace or NFC workflow evidence together with the family marker.
    if 'de.tu_darmstadt.seemoo.nfcgate' in t or ('nfcgate' in t and nfc):
        return 'NFCGate core','NFCGate code signature with NFC workflow evidence'
    # Distinguish Android system-stack lineage from independently written relays.
    net=any(x in t for x in ['mqtt','websocket','okhttp','http://','https://','socket(','outputstream.write'])
    aosp_hits=sum(1 for x in ['nfcservice','hostemulationmanager','libnfc_nci_jni','nfcdispatcher','registeredaidcache','cardemulationmanager'] if x in t)
    if aosp_hits>=2 and nfc and net:return 'AOSP NFC service network-capable candidate','Android system NFC stack signatures plus network capability; remote forwarding is not claimed without a strict path'
    if aosp_hits>=2:return 'AOSP NFC service lineage','multiple Android system NFC service source/native signatures'
    if nfc and net:return 'Custom NFC network-capable candidate','NFC card interaction and network capability coexist; remote forwarding is not claimed without a strict path'
    if nfc:return 'Local NFC implementation','NFC card interaction without confirmed network forwarding'
    return 'NFC unresolved/low-signal','insufficient NFC workflow evidence'

def _native_dynamic_loader_evidence(root:Path):
    """Detect a native payload loader/protector from implementation artifacts.

    This is intentionally structural rather than vendor/name based.  A library is
    reported only when it combines Android class-loader/Dex manipulation, an actual
    DEX payload marker, and native loading/JNI evidence.  A single ``dlopen`` or
    ``classes.dex`` string is not enough.
    """
    skip_names={
        'libflutter.so','libc++_shared.so','libstdc++.so','libssl.so','libcrypto.so',
        'libwebviewchromium.so','libmonochrome.so'
    }
    for so in root.rglob('*.so'):
        if so.name.lower() in skip_names or _skip_vendor_native_text(so):
            continue
        groups={'loader':False,'dex_api':False,'payload':False,'native_load':False}
        try:
            for _off,st in printable_strings_file(so,4):
                low=st.lower()
                if 'basedexclassloader' in low or 'dexpathlist' in low: groups['loader']=True
                if any(x in low for x in ('dexelements','makedexelements','makepathelements')): groups['dex_api']=True
                if 'classes.dex' in low or '.dex' in low: groups['payload']=True
                if 'dlopen' in low or 'jni_onload' in low or 'system.loadlibrary' in low: groups['native_load']=True
                if all(groups.values()):
                    return safe_rel(so,root)
        except Exception:
            continue
    return ''

def packaging_profile(text,root):
    libs,rels=_artifact_evidence(root);parts=[]
    if 'libflutter.so' in libs or any('flutter_assets/' in r for r in rels):parts.append('Flutter')
    if 'libweexcore.so' in libs or any(x in r for r in rels for x in ('sources/io/dcloud/','sources/com/taobao/weex/')):parts.append('UniApp')
    if 'libreactnativejni.so' in libs or any('sources/com/facebook/react/' in r for r in rels):parts.append('React Native')
    if any('mogo' in x for x in libs) or any('mogosec' in r for r in rels):parts.append('MogoSec')
    if any('jiagu' in x for x in libs):parts.append('Jiagu/360-like protector')
    if any('superpack' in x for x in libs):parts.append('Superpack')
    if any('lspatch' in r for r in rels):parts.append('LSPatch')
    loader=_native_dynamic_loader_evidence(root)
    if loader:parts.append('Native dynamic loader/protector')
    return ';'.join(dict.fromkeys(parts))


def subtype_seed(core,text,root,meta):
    """Technical subtype seed only. Packaging/protector choices are kept separate."""
    t=text.lower();libs=native_libs(root)
    if core=='RustDesk-derived remote-control':
        if 'libcrypto.so' in libs or 'libssl.so' in libs:return 'RustDesk crypto/SSL extension'
        return 'RustDesk base core'
    if core=='TRTC + Agora hybrid':return 'TRTC+Agora common technical template'
    if core=='BytePlus RTC':return 'BytePlus RTC core'
    if core=='NetEase NERtc':
        if 'lib_rongrtc_so.so' in libs:return 'NERtc + RongRTC hybrid'
        return 'NERtc base/extended core'
    if core=='NetEase NRTC legacy':return 'NRTC legacy stable core'
    if core=='TRTC/TXLiteAV':
        if 'libtuikitengineroom.so' in libs:return 'TUIRoomKit'
        if any(x in libs for x in ['libtraeimp-rtmp.so','liblive-rtmp.so']):return 'TRTC + RTMP/live extension'
        if 'libneonui_shared.so' in libs:return 'TRTC Neon/Qingyu integration'
        return 'TRTC base/other core'
    if core=='Agora':
        if 'libagorartcwrapper.so' in libs:return 'Agora wrapper integration'
        if 'libbrtccore_so.so' in libs:return 'BRTC wrapper'
        if 'libcrongxin-native-rtc.so' in libs:return 'Crongxin + Agora/RTMP'
        return 'Agora base/other core'
    if core=='NFU/NfcShare core':return 'NFU/NfcShare relay core'
    if core=='NFCGate core':return 'NFCGate relay core'
    if core in {'Custom NFC remote-forwarding','Custom NFC network-capable candidate'}:
        # For custom implementations, protocol organization is part of the implementation seed,
        # but concrete endpoints/tenant IDs remain excluded.
        prots=[]
        for q in ['mqtt','websocket','webrtc','socket']:
            if q in t:prots.append(q)
        if 'okhttp' in t or 'retrofit' in t or 'httpurlconnection' in t:prots.append('http')
        return 'custom:'+('+'.join(prots) if prots else 'unnamed-network')
    return core

TECH_VERSION_MARKERS={
 'rustdesk':['rustdesk','flutter_hbb'], 'trtc':['trtc','txliteav','liteav'],
 'agora':['agora'], 'nertc':['nertc','nrtc','netease'], 'zego':['zego'],
 'zoom':['zoom'], 'webex':['webex'], 'daily':['daily'], 'livekit':['livekit'],
 'jitsi':['jitsi'], 'webrtc':['webrtc'], 'bytertc':['bytertc','volcenginertc','byteplusrtc'], 'nfcgate':['nfcgate'],
 'nfcshare':['nfcshare','nfu'], 'paho':['paho','mqtt'], 'okhttp':['okhttp'],
 'retrofit':['retrofit'], 'flutter':['flutter'], 'react_native':['react native','reactnative'],
}
SEMVER_RE=re.compile(r'(?<![\d.])\d{1,3}\.\d{1,3}(?:\.\d{1,4})?(?:[-+._][A-Za-z0-9][A-Za-z0-9._-]{0,30})?(?![\d.])')

def technical_version_evidence(text,limit=24):
    """Return only versions syntactically anchored to a technology marker.

    Native/AOT string pools often place unrelated SDK names and OS/version numbers
    near each other.  Accept forms such as ``okhttp/4.12.0``, ``flutter_rust_bridge-1.80.1``
    or ``Zego version 3.10.0`` rather than proximity alone.
    """
    out=[]
    for tech,marks in TECH_VERSION_MARKERS.items():
        for mark in marks:
            esc=re.escape(mark)
            pats=[
                re.compile(r'(?i)\b'+esc+r'\b[\s_:/-]{0,12}(?:sdk\s*)?(?:version\s*[=:]?\s*|v\s*)?('+SEMVER_RE.pattern+r')'),
                re.compile(r'(?i)\b'+esc+r'[-_/]('+SEMVER_RE.pattern+r')'),
            ]
            for pat in pats:
                for m in pat.finditer(text):
                    prefix=text[max(0,m.start()-40):m.start()].lower()
                    if re.search(r'\b(?:since|requires?|minimum|min(?:imum)?\s+version|supports?|compatible\s+with)\s*$',prefix):
                        continue
                    ver=m.group(1);a=max(0,m.start()-50);b=min(len(text),m.end()+70);ctx=' '.join(text[a:b].split())[:220]
                    rec=f'{tech}={ver} @ {ctx}'
                    if rec not in out:out.append(rec)
                    if len(out)>=limit:return out
    return out


def stable_code_tokens(text):
    # Stable code tokens only; visible identity and network endpoints are excluded.
    clean=re.sub(r'https?://\S+|wss?://\S+|mqtts?://\S+',' ',text,flags=re.I)
    clean=re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b',' ',clean)
    clean=re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',' ',clean)
    toks=re.findall(r'\b[A-Za-z_$][A-Za-z0-9_$]{5,}\b',clean)
    ban={'public','private','protected','static','string','return','android','kotlin','override','boolean','integer','builder','activity','context','application','manifest','package','intent','category','resource','resources'}
    c=Counter(x for x in toks if x.lower() not in ban and not x.lower().startswith(('http','android','java','kotlin')))
    return [x for x,_ in c.most_common(80)]

APP_EVIDENCE_EXCLUDE_PATHS=(
    'sources/android/','sources/androidx/','sources/kotlin/','sources/kotlinx/',
    'sources/java/','sources/javax/','sources/org/webrtc/','sources/com/ss/bytertc/',
    'sources/io/agora/','sources/im/zego/','sources/com/zego/','sources/com/google/',
    'flutter_assets/packages/'
)


def capability_layers(root:Path):
    """Return independently observable control/capture capabilities.

    This deliberately separates *local UI automation capability* from a confirmed
    network-to-actuator remote-control path.  A declared AccessibilityService, a
    gesture actuator, and a MediaProjection capture implementation are different
    evidence levels and must not be collapsed into one ``remote_control`` flag.
    """
    declared=False;gesture=False;node_action=False;screen_code=False;screen_declared=False
    acc_gesture_declared=False;acc_screenshot_declared=False;acc_window_content_declared=False
    declared_files=[];actuator_files=[];screen_files=[]
    for p in root.rglob('*'):
        if not p.is_file():continue
        rel=safe_rel(p,root).replace('\\','/').lower()
        try:
            if p.suffix.lower() in {'.xml','.java','.kt','.smali','.dart','.js'}:
                txt=read_prefix(p,1_500_000).decode('utf-8','ignore');low=txt.lower()
                if p.suffix.lower()=='.xml':
                    if '<accessibility-service' in low or 'android.permission.bind_accessibility_service' in low:
                        declared=True;declared_files.append(safe_rel(p,root))
                        if re.search(r'canperformgestures\s*=\s*["\']true["\']',low):acc_gesture_declared=True
                        if re.search(r'cantakescreenshot\s*=\s*["\']true["\']',low):acc_screenshot_declared=True
                        if re.search(r'canretrievewindowcontent\s*=\s*["\']true["\']',low):acc_window_content_declared=True
                    if 'foregroundservicetype="mediaprojection"' in low or 'android.permission.foreground_service_media_projection' in low:
                        screen_declared=True;screen_files.append(safe_rel(p,root))
                if any(x in rel for x in APP_EVIDENCE_EXCLUDE_PATHS):
                    continue
                if 'dispatchgesture(' in low or 'performglobalaction(' in low:
                    gesture=True;actuator_files.append(safe_rel(p,root))
                service_here=('extends accessibilityservice' in low or ': accessibilityservice' in low or 'accessibilityservice {' in low)
                if service_here and ('performaction(' in low) and any(x in low for x in ['action_click','action_set_text','performaction(16','performaction(2097152']):
                    node_action=True;actuator_files.append(safe_rel(p,root))
                if any(x in low for x in ['mediaprojectionmanager','getmediaprojection(','createvirtualdisplay(','startscreenCapture('.lower(),'startscreenSharing('.lower()]):
                    screen_code=True;screen_files.append(safe_rel(p,root))
            elif p.suffix.lower()=='.so' and not _skip_vendor_native_text(p):
                # Application-controlled native/Flutter AOT may retain capability
                # markers even when Java/Dart logic is stripped or protected.
                cap=[]
                for _off,st in printable_strings_file(p,4):
                    low=st.lower()
                    if any(x in low for x in ['dispatchgesture','performglobalaction','mediaprojection','createvirtualdisplay']):
                        cap.append(low)
                        if len(cap)>=64:break
                joined=' '.join(cap)
                if 'dispatchgesture' in joined or 'performglobalaction' in joined:
                    gesture=True;actuator_files.append(safe_rel(p,root))
                if 'mediaprojection' in joined or 'createvirtualdisplay' in joined:
                    screen_code=True;screen_files.append(safe_rel(p,root))
        except Exception:
            pass
    if gesture or node_action:
        acc_level='actuator_confirmed'
    elif declared:
        acc_level='service_declared'
    else:
        acc_level='none_visible'
    if screen_code:
        screen_level='capture_code_present'
    elif screen_declared:
        screen_level='service_declared'
    else:
        screen_level='none_visible'
    return {
        'accessibility_evidence_level':acc_level,
        'accessibility_service_declared':int(declared),
        'accessibility_gesture_capability_declared':int(acc_gesture_declared),
        'accessibility_screenshot_capability_declared':int(acc_screenshot_declared),
        'accessibility_window_content_declared':int(acc_window_content_declared),
        'ui_actuator_confirmed':int(bool(gesture or node_action)),
        'gesture_or_global_action_confirmed':int(gesture),
        'node_action_confirmed':int(node_action),
        'accessibility_evidence_files':';'.join(sorted(set(declared_files+actuator_files))[:24]),
        'screen_capture_evidence_level':screen_level,
        'screen_capture_code_present':int(screen_code),
        'screen_capture_service_declared':int(screen_declared),
        'screen_capture_evidence_files':';'.join(sorted(set(screen_files))[:24]),
    }


def _workflow_evidence_text(root:Path):
    """Collect application-controlled workflow evidence while excluding known SDK code."""
    parts=[]
    vendor_path_hints=(
        'sources/com/ss/bytertc/','sources/org/webrtc/','sources/io/agora/','sources/im/zego/',
        'sources/com/zego/','sources/com/google/','flutter_assets/packages/zego_express_engine/'
    )
    vendor_native=('libvolcenginertc','libbytertc','libbyteplusrtc','libwebrtc','libjingle_peerconnection','libzego','libagora','libnertc','libtxliteav','libliteav','libflutter.so')
    for p in root.rglob('*'):
        if not p.is_file():continue
        rel=safe_rel(p,root).replace('\\','/').lower();name=p.name.lower()
        try:
            if p.suffix.lower() in {'.java','.kt','.smali','.dart','.js'}:
                if any(x in rel for x in vendor_path_hints):continue
                parts.append(read_prefix(p,1_000_000).decode('utf-8','ignore'))
            elif p.suffix.lower()=='.so':
                if any(x in name for x in vendor_native):continue
                kept=[]
                for _off,st in printable_strings_file(p,4):
                    low=st.lower()
                    if any(x in low for x in ['mediaprojection','createvirtualdisplay','screencapturerandroid','dispatchgesture','performglobalaction','action_set_text','enterroom(','joinchannel(','loginroom(','addtrack(','startpublishingstream(','sendstreammessage(','mqtt','websocket','rendezvous_mediator','hbbs','relay_server','hbbr','processcommandapdu','sendresponseapdu','hostapduservice','isodep','transceive(']):
                        kept.append(st)
                        if len(kept)>=256:break
                parts.extend(kept)
        except Exception:pass
    return '\n'.join(parts).lower()


def workflow_signature(category,core,root):
    """Presence-level application workflow markers.

    This field is descriptive only.  End-to-end claims are emitted separately by
    the strict recovered-path columns (for example remote_message_to_local_control
    and screen_source_to_rtc_publish).  In particular, local Accessibility actions
    are ``ui_automation`` and are never promoted to ``remote_control`` here.
    """
    t=_workflow_evidence_text(root);keys=[]
    rules={
      'rtc_join':['enterroom(','joinchannel(','loginroom('],
      'rtc_publish':['addtrack(','startpublishingstream(','sendstreammessage('],
      'mqtt':['mqttclient','.publish('],
      'websocket':['websocket','newwebsocket'],
    }
    for name,markers in rules.items():
        if any(x in t for x in markers):keys.append(name)
    caps=capability_layers(root)
    if str(caps.get('screen_capture_evidence_level') or '')!='none_visible':keys.append('screen_capture')
    if int(caps.get('ui_actuator_confirmed') or 0):keys.append('ui_automation')
    if category=='nfc':
        if any(x in t for x in ['isodep','transceive(']):keys.append('nfc_reader')
        if any(x in t for x in ['hostapduservice','processcommandapdu','sendresponseapdu']):keys.append('nfc_hce')
    # Rendezvous/relay are architecture claims here, so only expose them after
    # project-level RustDesk attribution rather than from generic vocabulary.
    if core=='RustDesk-derived remote-control':
        if any(x in t for x in ['rendezvous_mediator','hbbs']):keys.append('rendezvous')
        if any(x in t for x in ['relay_server','hbbr']):keys.append('relay')
    return ';'.join(dict.fromkeys(keys))


def refine_with_recovered_behavior(category, tech, nfc_path_rows=None):
    """Refine behavior-bearing NFC labels only after strict workflow recovery.

    Core recognition (NFU/NfcShare, NFCGate) is independent of whether this run can
    reconstruct the whole relay path. Generic/custom code is promoted to a
    ``remote-forwarding`` label only when at least one strict NFC direction is
    recovered. This avoids turning mere NFC+OkHttp coexistence into a relay claim.
    """
    out=dict(tech)
    if category!='nfc':
        return out
    paths=nfc_path_rows or []
    confirmed=any(int(x.get('confirmed') or 0)==1 for x in paths)
    directions=sorted({str(x.get('direction','')) for x in paths if int(x.get('confirmed') or 0)==1 and x.get('direction')})
    core=out.get('tech_core','')
    if core=='Custom NFC network-capable candidate' and confirmed:
        out['tech_core']='Custom NFC remote-forwarding'
        out['tech_core_evidence']='strict NFC-to-network/network-to-NFC workflow recovered without NFU/NFCGate/AOSP core'
    elif core=='AOSP NFC service network-capable candidate':
        if confirmed:
            out['tech_core']='AOSP NFC service-derived remote-forwarding'
            out['tech_core_evidence']='Android system NFC stack signatures plus strict recovered remote-forwarding workflow'
        else:
            out['tech_core']='AOSP NFC service lineage'
            out['tech_core_evidence']='Android system NFC stack with network capability, but no strict remote-forwarding path recovered'
    out['nfc_remote_forwarding_confirmed']=int(confirmed)
    out['nfc_confirmed_directions']=';'.join(directions)
    # Recompute generic custom subtype after behavior promotion; packaging stays separate.
    if out.get('tech_core')=='Custom NFC remote-forwarding' and str(out.get('subtype_seed','')).startswith('custom:'):
        pass
    elif out.get('tech_core')=='Custom NFC network-capable candidate' and str(out.get('subtype_seed','')).startswith('custom:'):
        pass
    return out

def technology_layers(category,core,text,root):
    """Return non-exclusive layers without collapsing product, substrate and behavior."""
    low=text.lower();libs=';'.join(native_libs(root)).lower()
    known_named={
        'RustDesk-derived remote-control','TRTC + Agora hybrid','NetEase NERtc','NetEase NRTC legacy',
        'TRTC/TXLiteAV','Agora','Zego RTC','Zoom-derived conference','Cisco Webex','Daily RTC',
        'Huawei TUP conference','CloudRoom/CloudMeeting','LiveKit','Jitsi','Oray remote-control',
        'Tencent Wemeet Rooms','Kuaishou KRTC','Pano RTC','Balanar/Xylink-like conference',
        'NodeMedia/RTMP remote-control','VPaaS remote-control','RTS/Cicada remote-assist',
        'BytePlus RTC','ByteRTC/Volcengine RTC','WhatsApp-derived communication','NFU/NfcShare core','NFCGate core'
    }
    if core in known_named:
        level='named_core_confirmed';named=core
    elif core=='WebRTC substrate only':
        level='substrate_only';named=''
    elif core in {'AOSP NFC service lineage','AOSP NFC service network-capable candidate','AOSP NFC service-derived remote-forwarding','Custom NFC network-capable candidate','Custom NFC remote-forwarding','Local NFC implementation'}:
        level='architecture_or_lineage';named=''
    else:
        level='unresolved';named=''
    substrates=[]
    if any(x in low or x in libs for x in ['org.webrtc','org/webrtc','libwebrtc.so','libjingle_peerconnection_so.so']):substrates.append('WebRTC')
    rtc_named={'TRTC + Agora hybrid','NetEase NERtc','NetEase NRTC legacy','TRTC/TXLiteAV','Agora','Zego RTC','Zoom-derived conference','Cisco Webex','Daily RTC','Huawei TUP conference','CloudRoom/CloudMeeting','LiveKit','Jitsi','Kuaishou KRTC','Pano RTC','Balanar/Xylink-like conference','BytePlus RTC','ByteRTC/Volcengine RTC'}
    if core in rtc_named:substrates.append('RTC SDK')
    if core=='RustDesk-derived remote-control':substrates.append('RustDesk native transport')
    arch=[]
    # Architecture labels require observable markers.  Named-core attribution by
    # itself does not claim that a particular workflow executed in this APK.
    if core=='RustDesk-derived remote-control':
        rdv=any(x in low for x in ['rendezvous_mediator','hbbs'])
        relay=any(x in low for x in ['relay_server','hbbr'])
        if rdv and relay:arch.append('rendezvous+relay remote-control architecture')
        elif rdv:arch.append('rendezvous remote-control architecture')
        elif relay:arch.append('relay remote-control architecture')
    if core in rtc_named or core=='WebRTC substrate only':arch.append('RTC-capable implementation')
    if category=='nfc':
        if any(x in low for x in ['processcommandapdu','sendresponseapdu','hostapduservice']):arch.append('HCE')
        if any(x in low for x in ['isodep','transceive(']):arch.append('NFC reader')
    return {'named_tech_core':named,'tech_attribution_level':level,'communication_substrate':';'.join(dict.fromkeys(substrates)),'architecture_profile':';'.join(dict.fromkeys(arch))}


def classify(category,root,meta,sdk_rows=None):
    if sdk_rows is None:
        from .inventory import sdk_inventory
        sdk_rows=sdk_inventory('','','',root)
    stable_text=collect_stable_text(root)
    configs=[]
    for p in root.rglob('*'):
        if p.is_file() and p.suffix.lower() in {'.json','.properties','.cfg','.conf','.ini'}:
            try:configs.append(read_prefix(p,3_000_000).decode('utf-8','ignore'))
            except OSError:pass
    text=stable_text+'\n'+'\n'.join(configs)
    if category=='nfc':core,ev=classify_nfc(text,root,meta)
    elif category=='meeting':core,ev=classify_meeting(text,root,meta,sdk_rows)
    else:core,ev='Unclassified category','input category is unknown; provide path/labels.csv before technical-core claims'
    layers=technology_layers(category,core,text,root)
    caps=capability_layers(root)
    remote_named={'RustDesk-derived remote-control','Oray remote-control','NodeMedia/RTMP remote-control','VPaaS remote-control','RTS/Cicada remote-assist'}
    rtc_named={'TRTC + Agora hybrid','NetEase NERtc','NetEase NRTC legacy','TRTC/TXLiteAV','Agora','Zego RTC','Zoom-derived conference','Cisco Webex','Daily RTC','Huawei TUP conference','CloudRoom/CloudMeeting','LiveKit','Jitsi','Tencent Wemeet Rooms','Kuaishou KRTC','Pano RTC','Balanar/Xylink-like conference','BytePlus RTC','ByteRTC/Volcengine RTC','WebRTC substrate only'}
    if core in remote_named:family='remote_control'
    elif core in {'Unresolved/custom residual','Unclassified category','Analysis failed/unresolved'}:family='unresolved'
    elif category=='meeting' and core in rtc_named:family='rtc_or_conference'
    elif category=='meeting':family='meeting_communication_other'
    elif category=='nfc':family='nfc'
    else:family='unknown'
    return {'tech_core':core,'tech_core_evidence':ev,**layers,'technology_family':family,**caps,'subtype_seed':subtype_seed(core,text,root,meta),'packaging_profile':packaging_profile(text,root),'normalized_native_profile':normalized_native_profile(root,text),'workflow_signature':workflow_signature(category,core,root),'workflow_signature_scope':'application-controlled presence markers; strict *_confirmed columns carry recovered end-to-end path claims','stable_code_tokens':';'.join(stable_code_tokens(stable_text)),'technical_version_evidence':' || '.join(technical_version_evidence(text)),'raw_native_libraries':';'.join(native_libs(root))}
