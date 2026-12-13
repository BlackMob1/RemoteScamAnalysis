from __future__ import annotations

PROTOCOL_PATTERNS={
 'rustdesk':['librustdesk.so'],
 'bytertc':['com.ss.bytertc','libvolcenginertc'],
 'byteplus':['libbyteplusrtc','com.byteplus:BytePlusRTC'],
 'jitsi':['org.jitsi.meet'],
 'zoom':['us.zoom.sdk'],
 'webex':['com.ciscowebex.androidsdk'],
 'nrtc':['com.netease.nrtc','libnrtc'],
 'trtc':['TRTCCloud','TXLiteAV','enterRoom','libliteav'],
 'agora':['io.agora','RtcEngine','joinChannel','libagora'],
 'nertc':['NERtc','libnertc_sdk','com.netease.nrtc','libnrtc_sdk'],
 'zego':['ZegoExpressEngine','libzego','loginRoom'],
 'webrtc':['org.webrtc','PeerConnection','DataChannel','libwebrtc'],
 'mqtt':['MqttClient','MqttAndroidClient','pushMessageToMqtt','org.eclipse.paho','com.hivemq'],
 'websocket':['WebSocket','newWebSocket','wss://','ws://'],
 'http':['http://','https://','OkHttpClient','Retrofit','Request.Builder','HttpURLConnection'],
 'socket':['new Socket(','InetSocketAddress','DatagramSocket','SocketChannel'],
 'device_discovery':['rendezvous','hbbs','id_server','peer_id','remote_id'],
 'relay':['relay_server','hbbr','relay'],
}

DATA_SOURCES={
 'android_device_identifier':['Settings.Secure.ANDROID_ID','getDeviceId(','getImei(','getMeid(','Build.SERIAL'],
 'device_model':['Build.MODEL'],
 'device_manufacturer':['Build.MANUFACTURER','Build.BRAND'],
 'system_version':['Build.VERSION.RELEASE','Build.VERSION.SDK_INT'],
 'app_identity':['getPackageName(','versionName','VERSION_NAME','BuildConfig.VERSION_NAME'],
 'client_user_device_identity':['clientId','client_id','userId','user_id','deviceId','device_id','peerId','peer_id','uid'],
 'online_offline_status':['online','offline','isOnline','onlineStatus','offlineStatus','statusMessage'],
 'session_authentication':['roomId','roomID','channelId','channelName','sessionId','userSig','token','credential'],
 'nfc_card_identity':['cardId','card_id','cardUid','card_uid','UID','getTag().getId','Tag.getId'],
 'nfc_card_interaction':['processCommandApdu','transceive(','sendResponseApdu','cardBytes','apdu','APDU'],
}

NETWORK_SINK_PATTERNS={
 'rtc_join':['enterRoom(','joinChannel(','loginRoom(','joinMeetingWithParams(','startMeetingWithParams(','joinRoom('],
 'rtc_publish':['startPublishingStream(','addTrack(','sendStreamMessage(','sendCustomCmdMsg(','DataChannel.send('],
 'mqtt_publish':['MqttClient.publish(','mqttClient.publish(','MqttAndroidClient.publish(','mqttAndroidClient.publish(','pushMessageToMqtt('],
 'websocket_send':['WebSocket.send(','webSocket.send(','sendText('],
 'http_request':['.url(','.baseUrl(','newCall(','HttpURLConnection'],
 'socket_send':['OutputStream.write(','getOutputStream().write(','outputStream.write(','SocketChannel.write(','DatagramSocket.send(','socket.send('],
}

# Endpoint-use APIs are intentionally separate from payload/data sinks. An IP string
# passed to WebSocket.send(), for example, is payload data and must NOT be interpreted
# as the server being contacted. ``connection_linked`` in Chapter 6 is based only on
# these connection/configuration-style APIs.
ENDPOINT_USE_PATTERNS={
 'http_endpoint':['.url(','.baseUrl(','HttpUrl.parse(','URI.create(','new URL(','URL('],
 'websocket_endpoint':['newWebSocket(','WebSocketClient('],
 'mqtt_endpoint':['MqttClient(','MqttAndroidClient(','.setServerURI(','.setServerUri('],
 'socket_endpoint':['new Socket(','InetSocketAddress(','SocketChannel.open(','DatagramPacket('],
 'rtc_server_endpoint':['setServerUrl(','setServerURL(','setRelayServer(','setRendezvousServer(','setServerAddress('],
}

STOP_MARKERS={
 'closed_sdk_or_native':[' native ','System.loadLibrary','JNI','external fun','@JvmStatic external'],
 'reflection':['Class.forName(','getDeclaredMethod(','Method.invoke(','Proxy.newProxyInstance'],
 'dynamic_key':['getStringExtra(','getIntent(','SharedPreferences','remoteConfig','getProperty('],
 'serializer':['Gson','toJson(','fromJson(','JSONObject','kotlinx.serialization'],
 'bridge':['MethodChannel','EventChannel','BasicMessageChannel','UniModule','UniJSMethod','JavascriptInterface'],
}
