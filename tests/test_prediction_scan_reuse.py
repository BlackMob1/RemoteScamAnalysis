import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from trace_analysis.constants import DATA_SOURCES, NETWORK_SINK_PATTERNS
from trace_analysis.flows import (
    CONTROL_ACT, MEDIA_PUBLISH, MEDIA_SOURCE, _any_marker, _methods,
    _prediction_scan_facts, baseline_predictions, workflow_validation_predictions,
)


def _legacy_baseline_predictions(sample_id, category, root, strict_flows):
    """Pre-streaming implementation retained as a test oracle."""
    txt=[]
    for p in root.rglob('*'):
        if p.is_file() and p.suffix.lower() in {'.java','.kt','.smali','.xml','.json'} and p.stat().st_size<2_000_000:
            try:txt.append(p.read_text(encoding='utf-8',errors='ignore'))
            except:pass
    text='\n'.join(txt);text_low=text.lower()
    sink_markers=[x.lower() for pats in NETWORK_SINK_PATTERNS.values() for x in pats]
    sink_any=any(x in text_low for x in sink_markers)
    cats={cat for cat,pats in DATA_SOURCES.items() if _any_marker(text,pats)} | {r['data_category'] for r in strict_flows}
    rows=[];same_method_cats=set()
    for p in root.rglob('*'):
        if not p.is_file() or p.suffix.lower() not in {'.java','.kt','.smali'}:continue
        for _,_,_,items in _methods(p):
            mt='\n'.join(x for _,x in items);low=mt.lower()
            if not any(x in low for x in sink_markers):continue
            same_method_cats.update(cat for cat in cats if cat not in same_method_cats and _any_marker(mt,DATA_SOURCES[cat]))
        if same_method_cats>=cats:break
    for cat in sorted(cats):
        A=int(sink_any and _any_marker(text,DATA_SOURCES[cat]))
        B=int(cat in same_method_cats)
        T=int(any(r['data_category']==cat for r in strict_flows))
        rows.append({'sample_id':sample_id,'category':category,'relation_type':'data_to_network','data_category':cat,'baseline_a':A,'baseline_b':B,'trace':T})
    return rows


def _legacy_workflow_predictions(sample_id,category,root,protocols,strict_flows,meeting_paths,nfc_path_rows,server_linkages,tech_core=''):
    """Pre-streaming implementation retained as a test oracle."""
    texts=[];method_texts=[]
    for p in root.rglob('*'):
        if p.is_file() and p.suffix.lower() in {'.java','.kt','.smali','.xml','.json','.js','.dart'} and p.stat().st_size<3_000_000:
            try:t=p.read_text(encoding='utf-8',errors='ignore')
            except:continue
            texts.append(t)
            if p.suffix.lower() in {'.java','.kt','.smali'}:
                for _,_,_,items in _methods(p):method_texts.append('\n'.join(x for _,x in items).lower())
    text='\n'.join(texts).lower()
    source_any=any(_any_marker(text,pats) for pats in DATA_SOURCES.values())
    def same_method(a_marks,b_marks):
        for mt in method_texts:
            low=mt.lower()
            if any(x.lower() in low for x in a_marks) and any(x.lower() in low for x in b_marks):return 1
        return 0
    out=[]
    def add(rel,A,B,T,note=''):
        out.append({'sample_id':sample_id,'category':category,'relation_type':rel,'data_category':'','baseline_a':int(bool(A)),'baseline_b':int(bool(B)),'trace':int(bool(T)),'validation_scope':note})
    rtc_join_marks=['enterRoom(','joinChannel(','loginRoom(','joinMeetingWithParams(','startMeetingWithParams(']
    session_marks=['roomId','roomID','channelId','channelName','userSig','token','userId','uid','deviceId','peerId']
    rtc_presence=any(protocols.get(x) for x in ['trtc','agora','nertc','zego','webrtc'])
    add('rtc_session',rtc_presence and any(x.lower() in text for x in session_marks),same_method(session_marks,rtc_join_marks),any(int(r.get('confirmed') or 0) and str(r.get('path_type','')).startswith('rtc_join:') for r in meeting_paths),'session/binding to RTC join')
    discovery_marks=['rendezvous','hbbs','id_server','device_id','peer_id','remote_id']
    relay_marks=['relay_server','hbbr'];connect_marks=['connect(','socket(','newwebsocket','enterroom(','joinchannel(']
    strong_server=any(l.get('evidence_level') in {'E2_object_bound_to_sink','E3_direct_value_to_sink'} and any(x in str(l.get('service_role','')).lower() for x in ['rendezvous','relay']) for l in (server_linkages or []))
    trace_discovery=strong_server or (tech_core=='RustDesk-derived remote-control' and protocols.get('device_discovery') and protocols.get('relay'))
    add('device_discovery_relay',any(x in text for x in [m.lower() for m in discovery_marks]) and any(x in text for x in [m.lower() for m in relay_marks]),same_method(discovery_marks+relay_marks,connect_marks),trace_discovery,'client-side discovery/relay architecture; not server liveness')
    proto_groups={
        'mqtt_data':({'mqtt_publish'},['mqttclient','mqttandroidclient','pushmessagetomqtt','.publish(']),
        'websocket_data':({'websocket_send'},['websocket','newwebsocket','sendtext(']),
        'http_socket_data':({'http_request','socket_send'},['okhttp','retrofit','httpurlconnection','socket(','outputstream.write','socketchannel.write']),
    }
    for rel,(strict_protos,marks) in proto_groups.items():
        A=source_any and any(x in text for x in [m.lower() for m in marks]);B=0
        for mt in method_texts:
            low=mt.lower()
            if any(_any_marker(mt,pats) for pats in DATA_SOURCES.values()) and any(m.lower() in low for m in marks):B=1;break
        T=any(r.get('protocol') in strict_protos for r in strict_flows)
        add(rel,A,B,T,'strict source-to-protocol relation')
    if category=='nfc':
        nfc_marks=['processcommandapdu','sendresponseapdu','isodep','transceive(']
        net_marks=['mqtt','websocket','okhttp','retrofit','socket(','outputstream.write']
        add('nfc_remote_relay',any(x in text for x in nfc_marks) and any(x in text for x in net_marks),same_method(nfc_marks,net_marks),any(int(r.get('confirmed') or 0) for r in nfc_path_rows),'strict NFC request/response direction evidence')
    if category=='meeting':
        cb=['onrecvcustomcmdmsg','onstreammessage','onimrecvcustomcommand','onmessage(','ontextmessage','datachannel.observer']
        act=[x.lower() for x in CONTROL_ACT]
        add('meeting_remote_control',any(x in text for x in cb) and any(x in text for x in act),same_method(cb,act),any(r.get('path_type')=='remote_message_to_local_control' and int(r.get('confirmed') or 0) for r in meeting_paths),'remote message to local input/control executor')
        src=[x.lower() for x in MEDIA_SOURCE];pub=[x.lower() for x in MEDIA_PUBLISH]
        add('meeting_screen_media_publish',any(x in text for x in src) and any(x in text for x in pub),same_method(src,pub),any(r.get('path_type')=='screen_source_to_rtc_publish' and int(r.get('confirmed') or 0) for r in meeting_paths),'screen source through media object to publish boundary')
    return out


class PredictionScanReuseTests(unittest.TestCase):
    def _root(self):
        td=tempfile.TemporaryDirectory();root=Path(td.name);(root/'sources/app').mkdir(parents=True)
        return td,root

    def _call_tables(self,root,category='meeting',facts=None):
        strict=[{'data_category':'device_model','protocol':'mqtt_publish'},
                {'data_category':'session_authentication','protocol':'websocket_send'},
                {'data_category':'device_model','protocol':'http_request'}]
        meeting=[{'confirmed':1,'path_type':'rtc_join:room_or_channel'},
                 {'confirmed':1,'path_type':'remote_message_to_local_control'},
                 {'confirmed':1,'path_type':'screen_source_to_rtc_publish'}]
        nfc=[{'confirmed':1,'direction':'local_card_data_to_network'}]
        links=[{'evidence_level':'E2_object_bound_to_sink','service_role':'rendezvous'}]
        kwargs=(dict(scan_facts=facts) if facts is not None else {})
        base=baseline_predictions('s',category,root,strict,**kwargs)
        workflow=workflow_validation_predictions('s',category,root,{'trtc':1,'device_discovery':1,'relay':1},strict,meeting,nfc,links,'RustDesk-derived remote-control',**kwargs)
        return strict,meeting,nfc,links,base,workflow

    def test_streamed_facts_preserve_legacy_prediction_rows(self):
        td,root=self._root()
        try:
            (root/'sources/app/A.java').write_text('''class A {
 void rtc(){ String roomId="r"; enterRoom(roomId); }
 void http(){ String model=Build.MODEL; OkHttpClient c=null; c.newCall(request); }
 void mqtt(){ String model=Build.MODEL; MqttClient client=null; client.publish(topic,payload); }
 void ws(){ String model=Build.MODEL; WebSocket socket=null; socket.send(payload); }
 void discovery(){ String a="rendezvous", b="relay_server"; socket.connect(); }
 void nfc(){ processCommandApdu(apdu); MqttClient client=null; client.publish(topic,payload); }
 void control(){ onRecvCustomCmdMsg(payload); dispatchGesture(gesture,null,null); }
 void media(){ MediaProjection source=null; publishTrack(track); }
}''',encoding='utf-8')
            (root/'resources').mkdir();(root/'resources/strings.xml').write_text('<resources/>',encoding='utf-8')
            (root/'assets').mkdir();(root/'assets/config.json').write_text('{"endpoint":"https://api.example.test"}',encoding='utf-8')
            (root/'assets/client.js').write_text('const channel="roomId";',encoding='utf-8')
            strict,meeting,nfc,links,base,workflow=self._call_tables(root)
            facts=_prediction_scan_facts(root,strict)
            self.assertEqual(base,_legacy_baseline_predictions('s','meeting',root,strict))
            self.assertEqual(workflow,_legacy_workflow_predictions('s','meeting',root,{'trtc':1,'device_discovery':1,'relay':1},strict,meeting,nfc,links,'RustDesk-derived remote-control'))
            self.assertEqual(baseline_predictions('s','meeting',root,strict,scan_facts=facts),base)
            self.assertEqual(workflow_validation_predictions('s','meeting',root,{'trtc':1,'device_discovery':1,'relay':1},strict,meeting,nfc,links,'RustDesk-derived remote-control',scan_facts=facts),workflow)
            by_category={r['data_category']:r for r in base}
            self.assertEqual((by_category['device_model']['baseline_a'],by_category['device_model']['baseline_b'],by_category['device_model']['trace']),(1,1,1))
            by_relation={r['relation_type']:r for r in workflow}
            self.assertEqual(by_relation['rtc_session']['baseline_b'],1)
            self.assertEqual(by_relation['device_discovery_relay']['baseline_b'],1)
            self.assertEqual(by_relation['meeting_remote_control']['baseline_b'],1)
            self.assertEqual(by_relation['meeting_screen_media_publish']['baseline_b'],1)
            nfc_base=baseline_predictions('s','nfc',root,strict,scan_facts=facts)
            self.assertEqual(nfc_base,_legacy_baseline_predictions('s','nfc',root,strict))
            nfc_workflow=workflow_validation_predictions('s','nfc',root,{'trtc':1,'device_discovery':1,'relay':1},strict,meeting,nfc,links,'RustDesk-derived remote-control',scan_facts=facts)
            self.assertEqual(nfc_workflow,_legacy_workflow_predictions('s','nfc',root,{'trtc':1,'device_discovery':1,'relay':1},strict,meeting,nfc,links,'RustDesk-derived remote-control'))
            self.assertEqual(next(r for r in nfc_workflow if r['relation_type']=='nfc_remote_relay')['baseline_b'],1)
        finally:td.cleanup()

    def test_2_to_3mb_java_keeps_baseline_and_workflow_thresholds_distinct(self):
        td,root=self._root()
        try:
            body='''class A {
 void send(){ String model=Build.MODEL; OkHttpClient c=null; c.newCall(request); }
}\n'''
            path=root/'sources/app/Big.java'
            path.write_text(body+'//'+'x'*(2_500_000-len(body)-2),encoding='utf-8')
            self.assertGreater(path.stat().st_size,2_000_000);self.assertLess(path.stat().st_size,3_000_000)
            strict=[{'data_category':'device_model','protocol':'http_request'}]
            facts=_prediction_scan_facts(root,strict)
            base=baseline_predictions('s','meeting',root,strict,scan_facts=facts)
            row=next(r for r in base if r['data_category']=='device_model')
            self.assertEqual((row['baseline_a'],row['baseline_b'],row['trace']),(0,1,1))
            workflow=workflow_validation_predictions('s','meeting',root,{},strict,[],[],[],'',scan_facts=facts)
            http=next(r for r in workflow if r['relation_type']=='http_socket_data')
            self.assertEqual((http['baseline_a'],http['baseline_b'],http['trace']),(1,1,1))
        finally:td.cleanup()

    def test_over_3mb_java_still_contributes_only_to_unbounded_baseline_methods(self):
        td,root=self._root()
        try:
            body='''class A {
 void send(){ String model=Build.MODEL; OkHttpClient c=null; c.newCall(request); }
}\n'''
            path=root/'sources/app/Big.java'
            path.write_text(body+'//'+'x'*(3_100_000-len(body)-2),encoding='utf-8')
            self.assertGreater(path.stat().st_size,3_000_000)
            strict=[{'data_category':'device_model'}]
            facts=_prediction_scan_facts(root,strict)
            row=next(r for r in baseline_predictions('s','meeting',root,strict,scan_facts=facts) if r['data_category']=='device_model')
            self.assertEqual((row['baseline_a'],row['baseline_b'],row['trace']),(0,1,1))
            workflow=workflow_validation_predictions('s','meeting',root,{},strict,[],[],[],'',scan_facts=facts)
            http=next(r for r in workflow if r['relation_type']=='http_socket_data')
            self.assertEqual((http['baseline_a'],http['baseline_b'],http['trace']),(0,0,0))
        finally:td.cleanup()

    def test_one_traversal_one_read_and_one_method_parse_then_shared_facts(self):
        td,root=self._root()
        try:
            files=[root/'sources/app/A.java',root/'resources/AndroidManifest.xml',root/'assets/config.json',root/'assets/client.js']
            files[0].write_text('class A { void f(){ String model=Build.MODEL; client.newCall(r); } }',encoding='utf-8')
            files[1].parent.mkdir(parents=True)
            files[1].write_text('<manifest/>',encoding='utf-8')
            files[2].parent.mkdir(parents=True)
            files[2].write_text('{"server":"api.example.test"}',encoding='utf-8')
            files[3].write_text('const a="roomId";',encoding='utf-8')
            original_rglob=Path.rglob;original_read=Path.read_text;original_methods=_methods
            calls={'rglob':0,'read':[],'methods':[]}
            def counted_rglob(path,pattern):
                calls['rglob']+=1
                return original_rglob(path,pattern)
            def counted_read(path,*args,**kwargs):
                calls['read'].append(path)
                return original_read(path,*args,**kwargs)
            def counted_methods(path,text=None):
                calls['methods'].append(path)
                return original_methods(path,text)
            with patch.object(Path,'rglob',counted_rglob),patch.object(Path,'read_text',counted_read),patch('trace_analysis.flows._methods',side_effect=counted_methods):
                facts=_prediction_scan_facts(root,[{'data_category':'device_model'}])
                baseline_predictions('s','meeting',root,[{'data_category':'device_model'}],scan_facts=facts)
                workflow_validation_predictions('s','meeting',root,{},[],[],[],[],'',scan_facts=facts)
            self.assertEqual(calls['rglob'],1)
            self.assertCountEqual(calls['read'],files)
            self.assertEqual(calls['methods'],[files[0]])
            self.assertIsInstance(facts.baseline_global_categories,frozenset)
            self.assertIsInstance(facts.baseline_same_method_categories,frozenset)
            self.assertIsInstance(facts.workflow_global_marks,frozenset)
            self.assertIsInstance(facts.workflow_same_method_relations,frozenset)
            self.assertIsInstance(facts.workflow_source_any,bool)
        finally:td.cleanup()


if __name__=='__main__':unittest.main()
