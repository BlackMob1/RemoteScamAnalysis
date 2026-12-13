"""Conservative transport boundaries, independent of receiver variable names."""
import re

LOCAL_TYPES = {'ResultReceiver','Messenger','Handler','Message','IBinder','Binder',
               'BasicMessageChannel','MethodChannel','EventChannel','BinaryMessenger',
               'FileOutputStream','FileWriter','Writer','PrintWriter','ByteArrayOutputStream',
               'ObjectOutputStream','Parcel','ContentProviderClient','ServiceConnection'}
NETWORK_TYPES = {'Socket','SSLSocket','SocketChannel','DatagramSocket','DatagramChannel',
                 'WebSocket','WebSocketClient','MqttClient','MqttAndroidClient','DataChannel',
                 'HttpURLConnection','HttpsURLConnection'}
DECL = re.compile(r'\b(?P<type>[A-Za-z_$][\w.$]*(?:<[^;=()\n]*>)?(?:\[\])?)\s+(?P<var>[A-Za-z_$][\w$]*)\s*(?=[=;,)])')
CALL = re.compile(r'(?P<owner>(?:this\.)?[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\.\s*(?P<name>send|sendText|write|connect|publish)\s*\(')


def receiver_types(text, initial=None):
    types = dict(initial or {})
    for m in DECL.finditer(text):
        typ = m.group('type').split('<',1)[0].split('.')[-1]
        if typ not in {'return','throw','new'}: types[m.group('var')] = typ
    # OutputStream alone is not a transport. Trace its explicit Socket origin.
    for m in re.finditer(r'\b([A-Za-z_$][\w$]*)\s*=\s*(?:this\.)?([A-Za-z_$][\w$]*)\.getOutputStream\s*\(', text):
        if types.get(m.group(2)) in {'Socket','SSLSocket'}:
            types[m.group(1)] = 'SocketOutputStream'
    return types


def network_sink_allowed(line, kind, types=None):
    types = types or {}
    calls = list(CALL.finditer(line))
    accepted = []
    for m in calls:
        owner = m.group('owner').removeprefix('this.'); short = owner.split('.')[0]
        typ = types.get(owner, types.get(short, ''))
        if typ in LOCAL_TYPES or re.search(r'(?i)(?:^|\.)fileOutputStream$', owner):
            continue
        if typ in NETWORK_TYPES or typ == 'SocketOutputStream':
            accepted.append(m); continue
        # Existing explicit canonical receiver expressions remain supported;
        # generic renamed send/write/connect calls require actual type evidence.
        if owner in {'webSocket','WebSocket','mqttClient','MqttClient','mqttAndroidClient',
                     'MqttAndroidClient','SocketChannel','DatagramSocket','socket'}:
            accepted.append(m)
    if kind in {'generic_send','socket_send'}:
        if any(m.group('name') in {'send','write','sendText'} for m in accepted):return True
        m=re.search(r'([A-Za-z_$][\w$]*)\.getOutputStream\s*\(\)\.write\s*\(',line)
        return bool(m and types.get(m.group(1)) in {'Socket','SSLSocket','HttpURLConnection','HttpsURLConnection'})
    if kind == 'socket_connect':
        return bool(re.search(r'\bnew\s+(?:java\.net\.)?(?:Socket|DatagramSocket|InetSocketAddress)\s*\(',line) or any(m.group('name')=='connect' for m in accepted))
    if kind in {'websocket_send','mqtt_publish'}:
        # sendText is also an ambiguous method name without an owner type.
        methods={'send','sendText'} if kind=='websocket_send' else {'publish'}
        return bool(any(m.group('name') in methods for m in accepted) or 'pushMessageToMqtt(' in line)
    return True


def typed_sink(line,types):
    for m in CALL.finditer(line):
        owner=m.group('owner').removeprefix('this.');typ=types.get(owner,types.get(owner.split('.')[0],''));name=m.group('name')
        if typ in {'WebSocket','WebSocketClient'} and name in {'send','sendText'}:return 'websocket_send'
        if typ in {'MqttClient','MqttAndroidClient'} and name=='publish':return 'mqtt_publish'
        if typ=='DataChannel' and name=='send':return 'rtc_publish'
        if typ in {'Socket','SSLSocket','SocketChannel','DatagramSocket','DatagramChannel','SocketOutputStream'} and name in {'send','write'}:return 'socket_send'
    return None
