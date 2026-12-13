#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TRACE Incremental
======================

Incremental, source-location-aware analysis for already-decompiled Android APKs.
It does NOT rerun the prior measurement and does NOT modify prior results.

New outputs focus on capabilities that were missing or weak in prior analysis:
  1. RTC SDK activation/role resolution (packaged vs. lifecycle-supported use).
  2. Hybrid bridge evidence (Flutter/uni-app channel/plugin linkage).
  3. NFC forward and reverse APDU relay paths.
  4. Meeting capture/control-plane structure.
  5. Session/role binding and evidence levels.
  6. Static symbolic replay over recovered evidence graphs.

The analysis is intentionally conservative. Static evidence is never reported as
proof that a dead remote service was operational.
"""
from __future__ import annotations

import argparse
import time
import csv
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from functools import lru_cache
from concurrent.futures import ProcessPoolExecutor, as_completed
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple


ANALYZER_VERSION = "trace-incremental"
CACHE_VERSION = "trace-incremental-analysis"


# ------------------------------ patterns ------------------------------

FRAMEWORK_PREFIXES = (
    "android/", "androidx/", "java/", "javax/", "kotlin/", "kotlinx/",
    "com/google/", "com/facebook/", "org/apache/", "org/json/",
    "io/flutter/embedding/", "io/flutter/plugin/common/",
)

SDK_PATTERNS = {
    "trtc": {
        "package": [r"\bTRTCCloud\b", r"\bTXLiteAV\b", r"libliteav", r"trtc"],
        "create": [r"TRTCCloud\.sharedInstance", r"TRTCCloud\.create", r"getTRTCCloud"],
        "token": [r"userSig", r"usersig", r"sdkAppId", r"sdkappid"],
        "join": [r"\.enterRoom\s*\("],
        "publish": [r"\.startScreenCapture\s*\(", r"\.startLocalPreview\s*\("],
        "control": [r"sendCustomCmdMsg", r"sendSEIMsg"],
        "callback": [r"onRecvCustomCmdMsg", r"onEnterRoom", r"TRTCCloudListener"],
        "leave": [r"\.exitRoom\s*\(", r"destroySharedInstance"],
    },
    "agora": {
        "package": [r"io\.agora", r"\bRtcEngine\b", r"libagora"],
        "create": [r"RtcEngine\.create", r"RtcEngineConfig"],
        "token": [r"accessToken", r"channelToken", r"\btoken\b"],
        "join": [r"\.joinChannel\s*\("],
        "publish": [r"\.startScreenCapture\s*\(", r"\.startPreview\s*\("],
        "control": [r"createDataStream", r"sendStreamMessage"],
        "callback": [r"onStreamMessage", r"IRtcEngineEventHandler"],
        "leave": [r"\.leaveChannel\s*\(", r"RtcEngine\.destroy"],
    },
    "nertc": {
        "package": [r"com\.netease\.lava\.nertc", r"\bNERtc", r"libnertc"],
        "create": [r"NERtcEx\.getInstance", r"NERtcEx\.init", r"NERtcEx\.initialize"],
        "token": [r"\btoken\b", r"appKey", r"channelName"],
        "join": [r"\.joinChannel\s*\("],
        "publish": [r"\.startScreenCapture\s*\(", r"\.enableLocalVideo\s*\("],
        "control": [r"sendData", r"sendSEIMsg"],
        "callback": [r"onUserData", r"onJoinChannel", r"NERtcCallback"],
        "leave": [r"\.leaveChannel\s*\(", r"NERtcEx\.release"],
    },
    "zego": {
        "package": [r"im\.zego", r"\bZegoExpressEngine\b", r"libzego"],
        "create": [r"ZegoExpressEngine\.createEngine", r"createEngineWithProfile"],
        "token": [r"\btoken\b", r"roomID", r"roomId"],
        "join": [r"\.loginRoom\s*\("],
        "publish": [r"\.startPublishingStream\s*\(", r"\.startScreenCapture\s*\("],
        "control": [r"sendBroadcastMessage", r"sendCustomCommand"],
        "callback": [r"onIMRecvCustomCommand", r"onRoomState", r"IZegoEventHandler"],
        "leave": [r"\.logoutRoom\s*\(", r"destroyEngine"],
    },
    "zoom": {
        "package": [r"us\.zoom", r"\bMeetingService\b", r"libzoom"],
        "create": [r"ZoomSDK\.getInstance", r"initialize\s*\("],
        "token": [r"meetingNo", r"meetingNumber", r"zak", r"webDomain"],
        "join": [r"\.joinMeetingWithParams\s*\(", r"\.startMeetingWithParams\s*\("],
        "publish": [r"shareScreen", r"startShareScreen"],
        "control": [r"sendChatTo", r"sendCommand"],
        "callback": [r"MeetingServiceListener", r"onMeetingStatusChanged"],
        "leave": [r"\.leaveCurrentMeeting\s*\(", r"cleanupZoomSDK"],
    },
    "webrtc": {
        "package": [r"org\.webrtc", r"PeerConnectionFactory", r"libjingle_peerconnection"],
        "create": [r"PeerConnectionFactory\.initialize", r"createPeerConnectionFactory", r"createPeerConnection"],
        "token": [r"iceServers", r"stun", r"turn", r"credential"],
        "join": [r"setRemoteDescription", r"createOffer", r"createAnswer"],
        "publish": [r"ScreenCapturerAndroid", r"createVideoSource", r"addTrack"],
        "control": [r"createDataChannel", r"DataChannel\.send"],
        "callback": [r"DataChannel\.Observer", r"onMessage\s*\(", r"PeerConnection\.Observer"],
        "leave": [r"\.close\s*\(", r"\.dispose\s*\("],
    },
    "rustdesk": {
        "package": [r"rustdesk", r"librustdesk\.so", r"flutter_hbb"],
        "create": [r"flutter_hbb", r"RustDesk", r"init.*rustdesk"],
        "token": [r"rendezvous", r"relay_server", r"id_server"],
        "join": [r"connect.*peer", r"start.*session"],
        "publish": [r"MediaProjection", r"createVirtualDisplay"],
        "control": [r"dispatchGesture", r"performGlobalAction", r"performAction"],
        "callback": [r"onMessage\s*\(", r"MethodChannel"],
        "leave": [r"disconnect", r"close.*session"],
    },
}

BRIDGE_PATTERNS = {
    # Explicit framework APIs only. A previous prototype also matched generic
    # constructors with string arguments, which produced unacceptable false
    # positives in ordinary Java libraries.
    "flutter_method_channel": [
        r"\bMethodChannel\b", r"io\.flutter\.plugin\.common\.MethodChannel",
        r"setMethodCallHandler\s*\(", r"invokeMethod\s*\(",
    ],
    "flutter_event_channel": [
        r"\bEventChannel\b", r"\bBasicMessageChannel\b",
        r"setStreamHandler\s*\(", r"\bEventSink\b",
    ],
    "uniapp_module": [
        r"\bUniModule\b", r"\bUniJSMethod\b", r"io\.dcloud\.feature",
        r"plus\.bridge", r"nativePlugins", r"feature\.json",
    ],
}

NFC_SOURCE_PATTERNS = {
    "apdu_hce_source": [r"processCommandApdu\s*\("],
    "network_callback_source": [r"messageArrived\s*\(", r"onMessage\s*\(", r"onTextMessage\s*\(", r"WSMessage", r"getText\s*\("],
}
NFC_SINK_PATTERNS = {
    "network_sink": [r"pushMessageToMqtt\s*\(", r"\.publish\s*\(", r"WebSocket[^\n]*\.send\s*\(", r"\.sendText\s*\(", r"OutputStream[^\n]*\.write\s*\("],
    "hce_response_sink": [r"sendResponseApdu\s*\("],
    "reader_transceive_sink": [r"\.transceive\s*\("],
}
NFC_TRANSFORMS = [
    r"encodeHexStr", r"HexStringToByteArray", r"Base64", r"Gson", r"fromJson", r"toJson",
    r"decode\s*\(", r"encode\s*\(", r"getCardBytes\s*\(", r"ByteBuffer",
]
NFC_BINDINGS = [
    r"FETCH_CHANNEL", r"SEND_CHANNEL", r"ANSWER_CHANNEL", r"topic", r"sTopic", r"session",
    r"clientId", r"card_id", r"terminal_id", r"isPosMode", r"getIsPosMode", r"sender", r"receiver",
]

MEETING_CAPTURE = [r"MediaProjection", r"createVirtualDisplay", r"acquireLatestImage", r"startScreenCapture"]
MEETING_NETWORK_SINK = [
    r"enterRoom\s*\(", r"joinChannel\s*\(", r"loginRoom\s*\(", r"joinMeetingWithParams\s*\(",
    r"startPublishingStream\s*\(", r"sendCustomCmdMsg", r"sendStreamMessage", r"DataChannel[^\n]*send\s*\(",
    r"WebSocket[^\n]*send\s*\(", r"\.publish\s*\(",
]
MEETING_NETWORK_SOURCE = [
    r"onRecvCustomCmdMsg", r"onStreamMessage", r"onIMRecvCustomCommand", r"onMessage\s*\(",
    r"DataChannel\.Observer", r"onMethodCall\s*\(", r"setMethodCallHandler",
]
MEETING_ACTUATOR = [
    r"dispatchGesture\s*\(", r"performGlobalAction\s*\(", r"\.performAction\s*\(",
    r"ACTION_CLICK", r"ACTION_SET_TEXT", r"InputConnection", r"commitText\s*\(",
]
MEETING_BINDINGS = [r"roomId", r"roomID", r"room_id", r"channelId", r"channelName", r"meetingNo", r"meetingNumber", r"deviceId", r"peerId", r"sessionId", r"userSig", r"token"]

NETWORK_PARSE_MARKERS = [r"WSMessage", r"NfcInfo", r"fromJson", r"Gson", r"getText\s*\(", r"getCardBytes\s*\(", r"JSONObject", r"JSONArray"]
ROLE_MARKERS = [r"isPosMode", r"getIsPosMode", r"saveIsPosMode", r"appMode", r"clientId", r"发送端", r"接收端", r"readerMode", r"cardMode", r"terminalMode", r"getSender\s*\(", r"sender\s*[=:]", r"role\s*[=:]"]


PREFILTER_TOKENS = tuple(x.lower() for x in [
    "MediaProjection", "createVirtualDisplay", "acquireLatestImage", "AccessibilityService",
    "dispatchGesture", "performGlobalAction", "performAction", "InputConnection",
    "TRTCCloud", "TXLiteAV", "RtcEngine", "NERtc", "ZegoExpressEngine", "MeetingService",
    "PeerConnection", "DataChannel", "rustdesk", "flutter_hbb", "hbbs", "hbbr",
    "MethodChannel", "EventChannel", "BasicMessageChannel", "UniModule", "UniJSMethod", "io.dcloud",
    "HostApduService", "processCommandApdu", "sendResponseApdu", "NfcAdapter", "IsoDep", "transceive",
    "Mqtt", "WebSocket", "FETCH_CHANNEL", "SEND_CHANNEL", "ANSWER_CHANNEL", "NfcInfo", "WSMessage",
    "roomId", "channelId", "meetingNo", "deviceId", "peerId", "sessionId", "userSig", "token",
    "isPosMode", "clientId", "sender", "receiver", "cardBytes", "topic", "relay_server", "rendezvous",
])

METHOD_DECL_RE = re.compile(
    r"^\s*(?:@[\w.()\"', =]+\s*)*(?:(?:public|private|protected|static|final|native|synchronized|abstract|transient|strictfp)\s+)*"
    r"(?P<ret>[\w.$<>\[\]?]+)\s+(?P<name>[A-Za-z_$][\w$<>]*)\s*\((?P<params>[^)]*)\)\s*(?:throws[^\{]+)?\{\s*$"
)
CLASS_RE = re.compile(r"\b(?:class|interface|enum)\s+([A-Za-z_$][\w$]*)")
PACKAGE_RE = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.M)
IMPORT_RE = re.compile(r"^\s*import\s+([\w.$]+)\s*;", re.M)
FIELD_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|volatile|transient|synthetic)\s+)+(?P<type>[\w.$<>\[\]?]+)\s+(?P<name>[A-Za-z_$][\w$]*)\s*(?:=[^;]*)?;\s*$"
)
LOCAL_DECL_RE = re.compile(r"\b(?P<type>[A-Za-z_$][\w.$<>\[\]?]*)\s+(?P<name>[A-Za-z_$][\w$]*)\s*=")
ASSIGN_RE = re.compile(r"(?:^|[;{}]\s*)(?P<lhs>(?:this\.)?[A-Za-z_$][\w$]*)\s*=\s*(?P<rhs>.+?);\s*$")
CALL_RE = re.compile(r"(?P<target>(?:[A-Za-z_$][\w$]*\.)*[A-Za-z_$][\w$]*)\s*\((?P<args>[^;]*)\)")
STRING_RE = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"')


# ------------------------------ data model ------------------------------

@dataclass
class MethodInfo:
    class_name: str
    file: str
    name: str
    return_type: str
    params: List[Tuple[str, str]]
    start_line: int
    end_line: int
    lines: List[str]
    app_scope: bool
    local_types: Dict[str, str] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.class_name}.{self.name}@{self.start_line}"


@dataclass
class ClassInfo:
    fqcn: str
    simple_name: str
    package: str
    file: str
    fields: Dict[str, str]
    imports: Dict[str, str]
    methods: List[MethodInfo]
    app_scope: bool


@dataclass
class Evidence:
    sample_id: str
    category: str
    file: str
    method: str
    line: int
    role: str
    semantic: str
    statement: str
    app_scope: bool


@dataclass
class Flow:
    sample_id: str
    category: str
    flow_type: str
    source_role: str
    sink_role: str
    file: str
    method: str
    source_line: int
    sink_line: int
    variables: str
    transforms: str
    bindings: str
    evidence_level: str
    confidence: str
    claim: str
    path: str


# ------------------------------ helpers ------------------------------

def rel_file(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except Exception:
        return str(path)


def is_app_scope(relative: str) -> bool:
    rel = relative.replace("\\", "/")
    marker = "/sources/"
    wrapped = "/" + rel
    if marker in wrapped:
        rel = wrapped.split(marker, 1)[1]
    return not rel.startswith(FRAMEWORK_PREFIXES)


def read_text(path: Path, limit: int = 10_000_000) -> str:
    """Read at most *limit* bytes without allocating the entire file.

    Some decompiled sources in the real corpus are very large.  The historical
    implementation called ``read_bytes()`` and sliced afterwards, so every worker
    briefly allocated the whole file even though only the first 10 MiB were used.
    """
    try:
        with path.open("rb") as handle:
            data = handle.read(limit)
        return data.decode("utf-8", errors="replace")
    except Exception:
        return ""



@lru_cache(maxsize=512)
def _compile_any_cached(patterns: Tuple[str, ...]) -> re.Pattern:
    return re.compile("(?:" + ")|(?:".join(patterns) + ")", re.I)


def compile_any(patterns: Sequence[str]) -> re.Pattern:
    return _compile_any_cached(tuple(patterns))


def find_first(patterns: Sequence[str], text: str) -> Optional[re.Match]:
    return compile_any(patterns).search(text)


def find_all_lines(patterns: Sequence[str], lines: Sequence[str]) -> List[Tuple[int, str]]:
    rx = compile_any(patterns)
    return [(i + 1, line.strip()) for i, line in enumerate(lines) if rx.search(line)]


def split_args(arg_text: str) -> List[str]:
    args: List[str] = []
    current: List[str] = []
    depth = 0
    in_string = False
    escape = False
    for ch in arg_text:
        if in_string:
            current.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
            current.append(ch)
        elif ch in "([{<":
            depth += 1
            current.append(ch)
        elif ch in ")]}>":
            depth = max(0, depth - 1)
            current.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
    if current or arg_text.strip():
        args.append("".join(current).strip())
    return args


def parse_params(text: str) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    for part in split_args(text):
        part = re.sub(r"@[\w.()\"', =]+\s*", "", part).strip()
        part = re.sub(r"\bfinal\s+", "", part)
        tokens = part.split()
        if len(tokens) >= 2:
            out.append((" ".join(tokens[:-1]), tokens[-1].replace("...", "")))
    return out


def line_has(patterns: Sequence[str], line: str) -> bool:
    return bool(compile_any(patterns).search(line))


def extract_variables(expr: str) -> Set[str]:
    tokens = set(re.findall(r"\b(?:this\.)?[A-Za-z_$][\w$]*\b", expr))
    keywords = {
        "new", "return", "if", "else", "switch", "case", "true", "false", "null", "this",
        "String", "byte", "int", "long", "boolean", "try", "catch", "throw", "class",
    }
    return {t for t in tokens if t.split(".")[-1] not in keywords}


def resolve_import(type_name: str, cls: ClassInfo, classes: Mapping[str, ClassInfo]) -> Optional[str]:
    clean = re.sub(r"<.*?>", "", type_name).replace("[]", "").replace("?", "")
    if clean in classes:
        return clean
    simple = clean.split(".")[-1]
    if simple in cls.imports:
        return cls.imports[simple]
    candidate = f"{cls.package}.{simple}" if cls.package else simple
    if candidate in classes:
        return candidate
    matches = [fqcn for fqcn in classes if fqcn.endswith("." + simple) or fqcn == simple]
    return matches[0] if len(matches) == 1 else None


# ------------------------------ parsing ------------------------------

def extract_methods(text: str, relative: str, app_scope: bool) -> Tuple[str, str, Dict[str, str], Dict[str, str], List[MethodInfo]]:
    package_match = PACKAGE_RE.search(text)
    package = package_match.group(1) if package_match else ""
    class_match = CLASS_RE.search(text)
    simple = class_match.group(1) if class_match else Path(relative).stem
    fqcn = f"{package}.{simple}" if package else simple
    imports = {x.split(".")[-1]: x for x in IMPORT_RE.findall(text)}
    fields: Dict[str, str] = {}
    methods: List[MethodInfo] = []
    lines = text.splitlines()

    # Fields are only parsed outside methods approximately; false positives are harmless for call resolution.
    for line in lines:
        m = FIELD_RE.match(line)
        if m:
            fields[m.group("name")] = m.group("type")

    i = 0
    while i < len(lines):
        m = METHOD_DECL_RE.match(lines[i])
        if not m:
            i += 1
            continue
        start = i
        depth = lines[i].count("{") - lines[i].count("}")
        j = i + 1
        while j < len(lines) and depth > 0:
            depth += lines[j].count("{") - lines[j].count("}")
            j += 1
        body = lines[start:j]
        method = MethodInfo(
            class_name=fqcn,
            file=relative,
            name=m.group("name"),
            return_type=m.group("ret"),
            params=parse_params(m.group("params")),
            start_line=start + 1,
            end_line=j,
            lines=body,
            app_scope=app_scope,
        )
        for body_line in body:
            lm = LOCAL_DECL_RE.search(body_line)
            if lm:
                method.local_types[lm.group("name")] = lm.group("type")
        methods.append(method)
        i = max(j, i + 1)
    return package, simple, fields, imports, methods


def parse_source_tree(sample_root: Path, corpus: Optional[List[Tuple[str, str, bool]]] = None) -> Dict[str, ClassInfo]:
    classes: Dict[str, ClassInfo] = {}
    if corpus is None:
        corpus = build_text_corpus(sample_root)
    for relative, text, app_scope in corpus:
        if not relative.lower().endswith((".java", ".kt")) or not text:
            continue
        package, simple, fields, imports, methods = extract_methods(text, relative, app_scope)
        fqcn = f"{package}.{simple}" if package else simple
        classes[fqcn] = ClassInfo(
            fqcn=fqcn,
            simple_name=simple,
            package=package,
            file=relative,
            fields=fields,
            imports=imports,
            methods=methods,
            app_scope=app_scope,
        )
    return classes


def iter_text_files(sample_root: Path) -> Iterator[Path]:
    suffixes = {".java", ".kt", ".dart", ".js", ".json", ".xml", ".txt", ".properties", ".yaml", ".yml"}
    for path in sample_root.rglob("*"):
        if path.is_file() and path.suffix.lower() in suffixes:
            yield path


def build_text_corpus(sample_root: Path) -> List[Tuple[str, str, bool]]:
    """Read each semantically relevant text file once per sample.

    The prefilter is based on platform/SDK APIs and protocol concepts, not on
    sample-specific class names. This keeps the incremental pass tractable on
    large decompilations while retaining auditable evidence files.
    """
    corpus: List[Tuple[str, str, bool]] = []
    always_names = {"androidmanifest.xml", "manifest.json", "pages.json", "feature.json", "dcloud_control.xml"}
    for path in iter_text_files(sample_root):
        rel = rel_file(path, sample_root)
        try:
            with path.open("rb") as handle:
                data = handle.read(10_000_000)
        except Exception:
            continue
        low = data.lower()
        name = path.name.lower()
        if name not in always_names and not any(token.encode("utf-8", errors="ignore") in low for token in PREFILTER_TOKENS):
            continue
        text = data.decode("utf-8", errors="replace")
        corpus.append((rel, text, is_app_scope(rel)))
    return corpus


# ------------------------------ evidence ------------------------------

def classify_line(line: str, method: MethodInfo, sample_id: str, category: str, line_no: int) -> List[Evidence]:
    out: List[Evidence] = []
    specs: List[Tuple[str, str, Sequence[str]]] = []
    if category == "nfc":
        for semantic, patterns in NFC_SOURCE_PATTERNS.items():
            specs.append(("source", semantic, patterns))
        for semantic, patterns in NFC_SINK_PATTERNS.items():
            specs.append(("sink", semantic, patterns))
        specs += [("transform", "payload_transform", NFC_TRANSFORMS), ("binding", "session_or_channel_binding", NFC_BINDINGS)]
    else:
        specs += [
            ("source", "screen_or_ui_source", MEETING_CAPTURE),
            ("sink", "network_or_rtc_sink", MEETING_NETWORK_SINK),
            ("source", "network_or_control_callback", MEETING_NETWORK_SOURCE),
            ("sink", "local_input_actuator", MEETING_ACTUATOR),
            ("binding", "room_device_session_binding", MEETING_BINDINGS),
        ]
    for role, semantic, patterns in specs:
        if line_has(patterns, line):
            out.append(Evidence(
                sample_id=sample_id,
                category=category,
                file=method.file,
                method=method.key,
                line=line_no,
                role=role,
                semantic=semantic,
                statement=line.strip()[:700],
                app_scope=method.app_scope,
            ))
    return out


def collect_evidence(classes: Mapping[str, ClassInfo], sample_id: str, category: str) -> List[Evidence]:
    evidence: List[Evidence] = []
    for cls in classes.values():
        for method in cls.methods:
            for offset, line in enumerate(method.lines):
                evidence.extend(classify_line(line, method, sample_id, category, method.start_line + offset))
    return evidence


# ------------------------------ flow analysis ------------------------------

def seed_taint(method: MethodInfo, category: str, body_text: str) -> Dict[str, Set[str]]:
    taint: Dict[str, Set[str]] = defaultdict(set)
    param_names = [name for _, name in method.params]
    if category == "nfc":
        if method.name == "processCommandApdu" and param_names:
            taint[param_names[0]].add("apdu_command")
        if re.search(r"messageArrived|onMessage|onTextMessage", method.name, re.I) and param_names:
            taint[param_names[-1]].add("network_message")
        # Decompiled callbacks often store network payload in captured fields/Runnable state.
        if find_first(NETWORK_PARSE_MARKERS, body_text):
            for _, name in method.params:
                taint[name].add("network_message")
            for line in method.lines:
                if re.search(r"=\s*this\.[A-Za-z_$][\w$]*\s*;", line):
                    m = ASSIGN_RE.search(line.strip())
                    if m:
                        taint[m.group("lhs")].add("network_message")
    else:
        if re.search(r"onMessage|onStreamMessage|onRecvCustomCmdMsg|onMethodCall", method.name, re.I):
            for _, name in method.params:
                taint[name].add("network_command")
        if find_first(MEETING_NETWORK_SOURCE, body_text):
            for _, name in method.params:
                taint[name].add("network_command")
    return taint


def propagate_taint(method: MethodInfo, category: str) -> Tuple[List[Flow], Dict[str, Set[str]]]:
    body_text = "\n".join(method.lines)
    taint = seed_taint(method, category, body_text)
    flows: List[Flow] = []
    source_lines: Dict[str, int] = {}
    transforms_seen: Set[str] = set()
    bindings_seen: Set[str] = set()

    if category == "nfc" and method.name == "processCommandApdu":
        source_lines["apdu_command"] = method.start_line
    if category == "nfc" and find_first(NETWORK_PARSE_MARKERS, body_text):
        source_lines["network_message"] = method.start_line
    if category == "meeting" and find_first(MEETING_NETWORK_SOURCE, body_text):
        source_lines["network_command"] = method.start_line

    for offset, raw_line in enumerate(method.lines):
        line_no = method.start_line + offset
        line = raw_line.strip()
        if not line:
            continue

        if line_has(NFC_TRANSFORMS, line):
            transforms_seen.add(line[:120])
        if line_has(NFC_BINDINGS if category == "nfc" else MEETING_BINDINGS, line):
            bindings_seen.add(line[:120])

        # Local assignments, including taint through helper/JSON calls.
        m = ASSIGN_RE.search(line)
        if m:
            lhs = m.group("lhs")
            rhs = m.group("rhs")
            labels: Set[str] = set()
            for var, var_labels in list(taint.items()):
                if re.search(rf"(?<![\w$]){re.escape(var)}(?![\w$])", rhs):
                    labels.update(var_labels)
            if labels:
                taint[lhs].update(labels)

        # Cast assignments that do not fit ASSIGN_RE due labels/goto output.
        local = LOCAL_DECL_RE.search(line)
        if local:
            lhs = local.group("name")
            rhs = line.split("=", 1)[1] if "=" in line else ""
            labels: Set[str] = set()
            for var, var_labels in list(taint.items()):
                if re.search(rf"(?<![\w$]){re.escape(var)}(?![\w$])", rhs):
                    labels.update(var_labels)
            if labels:
                taint[lhs].update(labels)

        # Determine which tainted labels appear on this line.
        line_labels: Set[str] = set()
        used_vars: Set[str] = set()
        for var, labels in taint.items():
            if re.search(rf"(?<![\w$]){re.escape(var)}(?![\w$])", line):
                line_labels.update(labels)
                used_vars.add(var)

        if not line_labels:
            continue

        if category == "nfc":
            sinks: List[Tuple[str, Sequence[str], str]] = [
                ("network_sink", NFC_SINK_PATTERNS["network_sink"], "APDU or reader payload reaches a network-send wrapper."),
                ("hce_response_sink", NFC_SINK_PATTERNS["hce_response_sink"], "Network-derived payload reaches HostApduService.sendResponseApdu."),
                ("reader_transceive_sink", NFC_SINK_PATTERNS["reader_transceive_sink"], "Network-derived payload reaches IsoDep.transceive."),
            ]
            for sink_role, patterns, claim in sinks:
                if line_has(patterns, line):
                    for label in sorted(line_labels):
                        flow_type = f"{label}_to_{sink_role}"
                        flows.append(Flow(
                            sample_id="",
                            category=category,
                            flow_type=flow_type,
                            source_role=label,
                            sink_role=sink_role,
                            file=method.file,
                            method=method.key,
                            source_line=source_lines.get(label, method.start_line),
                            sink_line=line_no,
                            variables=";".join(sorted(used_vars)),
                            transforms=";".join(sorted(transforms_seen)),
                            bindings=";".join(sorted(bindings_seen)),
                            evidence_level="E4_data_flow_supported",
                            confidence="high" if method.app_scope else "medium",
                            claim=claim,
                            path=f"{label} -> {sink_role}",
                        ))
        else:
            if line_has(MEETING_ACTUATOR, line) and "network_command" in line_labels:
                flows.append(Flow(
                    sample_id="", category=category,
                    flow_type="network_command_to_local_input_actuator",
                    source_role="network_command", sink_role="local_input_actuator",
                    file=method.file, method=method.key,
                    source_line=source_lines.get("network_command", method.start_line), sink_line=line_no,
                    variables=";".join(sorted(used_vars)), transforms=";".join(sorted(transforms_seen)),
                    bindings=";".join(sorted(bindings_seen)), evidence_level="E4_data_flow_supported",
                    confidence="high" if method.app_scope else "medium",
                    claim="Network-derived command reaches an Android input actuator.",
                    path="network_command -> local_input_actuator",
                ))
    return flows, taint


def callback_semantic_flows(method: MethodInfo, category: str) -> List[Flow]:
    """Recover direct callback/parser/actuator paths missed by parameter-only taint.

    This specifically addresses synthetic Runnable/callback classes in which the
    payload is captured in a field and recovered inside run().
    """
    text = "\n".join(method.lines)
    flows: List[Flow] = []
    if category == "nfc" and find_first(NETWORK_PARSE_MARKERS, text):
        source_line = method.start_line
        parser_lines = find_all_lines(NETWORK_PARSE_MARKERS, method.lines)
        if parser_lines:
            source_line = method.start_line + parser_lines[0][0] - 1
        bindings = [s for _, s in find_all_lines(NFC_BINDINGS, method.lines)]
        transforms = [s for _, s in find_all_lines(NFC_TRANSFORMS, method.lines)]
        for sink_role, patterns, claim in [
            ("hce_response_sink", NFC_SINK_PATTERNS["hce_response_sink"], "Parsed network payload reaches sendResponseApdu in the same callback body."),
            ("reader_transceive_sink", NFC_SINK_PATTERNS["reader_transceive_sink"], "Parsed network payload reaches IsoDep.transceive in the same callback body."),
        ]:
            for rel_line, statement in find_all_lines(patterns, method.lines):
                flows.append(Flow(
                    sample_id="", category=category,
                    flow_type=f"network_callback_to_{sink_role}",
                    source_role="network_callback", sink_role=sink_role,
                    file=method.file, method=method.key,
                    source_line=source_line, sink_line=method.start_line + rel_line - 1,
                    variables="captured_callback_field_or_parameter",
                    transforms=";".join(transforms), bindings=";".join(bindings),
                    evidence_level="E4_data_flow_supported",
                    confidence="high" if method.app_scope else "medium",
                    claim=claim,
                    path=f"network_callback -> parse -> {sink_role}",
                ))
        # Common NFU reader branch: callback payload is passed to an NFC service helper and
        # the return value is immediately sent back on SEND_CHANNEL.
        for rel_line, statement in find_all_lines(NFC_SINK_PATTERNS["network_sink"], method.lines):
            if re.search(r"nfcService\.|IsoDep|transceive", statement, re.I) and re.search(r"SEND_CHANNEL", statement, re.I):
                flows.append(Flow(
                    sample_id="", category=category,
                    flow_type="network_callback_to_reader_to_network_response",
                    source_role="network_callback", sink_role="network_response",
                    file=method.file, method=method.key,
                    source_line=source_line, sink_line=method.start_line + rel_line - 1,
                    variables="captured_callback_field_or_parameter",
                    transforms=";".join(transforms), bindings=";".join(bindings),
                    evidence_level="E4_data_flow_supported",
                    confidence="high" if method.app_scope else "medium",
                    claim="Parsed network command is passed to an NFC reader helper and its result is returned on SEND_CHANNEL.",
                    path="network_callback -> NFC reader helper -> SEND_CHANNEL",
                ))
    return flows


def recover_flows(classes: Mapping[str, ClassInfo], sample_id: str, category: str) -> List[Flow]:
    flows: List[Flow] = []
    for cls in classes.values():
        for method in cls.methods:
            local_flows, _ = propagate_taint(method, category)
            local_flows.extend(callback_semantic_flows(method, category))
            for flow in local_flows:
                flow.sample_id = sample_id
            flows.extend(local_flows)

    flows.extend(recover_wrapper_flows(classes, sample_id, category))

    # De-duplicate logically equivalent evidence paths. The same statement may
    # be recovered once by local taint and again by wrapper/callback summaries.
    # Keep separate sinks, but do not inflate per-sample counts for the same
    # direction and sink location.
    def logical_direction(flow: Flow) -> str:
        if flow.flow_type.startswith("apdu_command_to_network"):
            return "apdu_to_network"
        if flow.sink_role == "hce_response_sink":
            return "network_to_hce_response"
        if "reader" in flow.flow_type:
            return "network_to_reader_to_network"
        if flow.flow_type == "network_command_to_local_input_actuator":
            return "network_to_input_actuator"
        return flow.flow_type

    unique: Dict[Tuple, Flow] = {}
    for flow in flows:
        key = (flow.file, flow.method, flow.sink_line, logical_direction(flow))
        previous = unique.get(key)
        if previous is None:
            unique[key] = flow
            continue
        # Prefer a direct local data-flow result over a wrapper summary when
        # both identify the same sink statement.
        previous_wrapper = "via_wrapper" in previous.flow_type
        current_wrapper = "via_wrapper" in flow.flow_type
        if previous_wrapper and not current_wrapper:
            unique[key] = flow
    return sorted(unique.values(), key=lambda f: (f.file, f.source_line, f.sink_line, f.flow_type))




def resolve_class_name(name: str, current: ClassInfo, classes: Mapping[str, ClassInfo]) -> Optional[ClassInfo]:
    if name in classes:
        return classes[name]
    if name in current.imports and current.imports[name] in classes:
        return classes[current.imports[name]]
    candidate = f"{current.package}.{name}" if current.package else name
    if candidate in classes:
        return classes[candidate]
    matches = [cls for cls in classes.values() if cls.simple_name == name]
    return matches[0] if len(matches) == 1 else None


def resolve_call_target(target: str, current: ClassInfo, method: MethodInfo, classes: Mapping[str, ClassInfo]) -> List[MethodInfo]:
    parts = target.split(".")
    if not parts:
        return []
    method_name = parts[-1]
    owner: Optional[ClassInfo] = None
    if len(parts) == 1:
        owner = current
    else:
        root = parts[0]
        # Local variable or instance field.
        type_name = method.local_types.get(root) or current.fields.get(root)
        if type_name:
            fqcn = resolve_import(type_name, current, classes)
            owner = classes.get(fqcn) if fqcn else None
        else:
            owner = resolve_class_name(root, current, classes)
        # Resolve chained static/instance fields, e.g., K.f4740d.e or Utils.mqttService.push.
        for field_name in parts[1:-1]:
            if owner is None:
                break
            field_type = owner.fields.get(field_name)
            if not field_type:
                owner = None
                break
            fqcn = resolve_import(field_type, owner, classes)
            owner = classes.get(fqcn) if fqcn else None
    if owner is None:
        return []
    return [m for m in owner.methods if m.name == method_name]


def method_semantic_roles(method: MethodInfo) -> Set[str]:
    text = "\n".join(method.lines)
    roles: Set[str] = set()
    if find_first(NFC_SINK_PATTERNS["network_sink"], text):
        roles.add("network_sink")
    if any("MqttChannel" in ptype or "MqttChannel" in pname for ptype, pname in method.params):
        roles.add("network_sink_wrapper")
    if re.search(r"mqtt|publish|sendMessage|pushMessage", method.name, re.I):
        roles.add("network_sink_wrapper")
    if find_first(NFC_SINK_PATTERNS["reader_transceive_sink"], text):
        roles.add("reader_transceive_sink")
    if find_first(NFC_SINK_PATTERNS["hce_response_sink"], text):
        roles.add("hce_response_sink")
    if find_first(MEETING_ACTUATOR, text):
        roles.add("meeting_actuator")
    if find_first(MEETING_NETWORK_SINK, text):
        roles.add("meeting_network_sink")
    return roles


def recover_wrapper_flows(classes: Mapping[str, ClassInfo], sample_id: str, category: str) -> List[Flow]:
    """Resolve one-hop wrappers using declared field/local types and method summaries."""
    roles = {m.key: method_semantic_roles(m) for cls in classes.values() for m in cls.methods}
    out: List[Flow] = []
    for cls in classes.values():
        for method in cls.methods:
            text = "\n".join(method.lines)
            is_apdu_source = category == "nfc" and method.name == "processCommandApdu" and bool(method.params)
            is_network_callback = category == "nfc" and bool(find_first(NETWORK_PARSE_MARKERS, text))
            source_var = method.params[0][1] if is_apdu_source else ""
            _existing_flows, final_taint = propagate_taint(method, category)
            apdu_tainted_vars = {var for var, labels in final_taint.items() if "apdu_command" in labels}
            for offset, line in enumerate(method.lines):
                line_no = method.start_line + offset
                calls = list(CALL_RE.finditer(line))
                if not calls:
                    continue
                for call in calls:
                    target = call.group("target")
                    args = call.group("args")
                    callees = resolve_call_target(target, cls, method, classes)
                    callee_roles = set().union(*(roles.get(c.key, set()) for c in callees)) if callees else set()
                    # APDU parameter passed to an auditable network wrapper with channel binding.
                    tainted_arg = any(re.search(rf"(?<![\w$]){re.escape(var)}(?![\w$])", args) for var in apdu_tainted_vars)
                    if is_apdu_source and tainted_arg:
                        if ("network_sink" in callee_roles or "network_sink_wrapper" in callee_roles) and re.search(r"FETCH_CHANNEL|SEND_CHANNEL|topic|channel", line, re.I):
                            out.append(Flow(
                                sample_id=sample_id, category=category,
                                flow_type="apdu_command_to_network_sink_via_wrapper",
                                source_role="apdu_command", sink_role="network_sink",
                                file=method.file, method=method.key,
                                source_line=method.start_line, sink_line=line_no,
                                variables=source_var, transforms="wrapper_or_inline_transform",
                                bindings=line.strip()[:240], evidence_level="E4_data_flow_supported",
                                confidence="high" if method.app_scope else "medium",
                                claim="APDU parameter is passed into a typed network-send wrapper under channel/topic binding.",
                                path=f"processCommandApdu({source_var}) -> {target} -> network wrapper",
                            ))
                    # Callback payload -> reader helper -> SEND_CHANNEL response.
                    if is_network_callback and re.search(r"SEND_CHANNEL", line, re.I):
                        nested_targets = [m.group(1) for m in re.finditer(r"((?:[A-Za-z_$][\w$]*\.)+[A-Za-z_$][\w$]*)\s*\(", line)]
                        nested_callees = []
                        for nested_target in nested_targets:
                            nested_callees.extend(resolve_call_target(nested_target, cls, method, classes))
                        nested_roles = set().union(*(roles.get(c.key, set()) for c in nested_callees)) if nested_callees else set()
                        if "reader_transceive_sink" in callee_roles or "reader_transceive_sink" in nested_roles:
                            reader_target = next((t for t in nested_targets if any("reader_transceive_sink" in roles.get(c.key, set()) for c in resolve_call_target(t, cls, method, classes))), target)
                            out.append(Flow(
                                sample_id=sample_id, category=category,
                                flow_type="network_callback_to_reader_to_network_response",
                                source_role="network_callback", sink_role="network_response",
                                file=method.file, method=method.key,
                                source_line=method.start_line, sink_line=line_no,
                                variables="parsed_network_payload", transforms="reader_helper",
                                bindings=line.strip()[:240], evidence_level="E4_data_flow_supported",
                                confidence="high" if method.app_scope else "medium",
                                claim="Parsed callback payload reaches a helper containing IsoDep.transceive and its result is sent on SEND_CHANNEL.",
                                path=f"network callback -> {reader_target}[transceive] -> SEND_CHANNEL",
                            ))
    return out

# ------------------------------ SDK activation ------------------------------

def scan_sdk_activation(sample_root: Path, classes: Mapping[str, ClassInfo], sample_id: str, category: str, source_blobs: List[Tuple[str, str, bool]]) -> List[dict]:

    # Native file names and limited strings are useful only for packaging evidence.
    native_names = [path.name for path in sample_root.rglob("*.so")]
    native_text = "\n".join(native_names)

    rows: List[dict] = []
    active_sdks: List[str] = []
    provisional: Dict[str, dict] = {}
    for sdk, stages in SDK_PATTERNS.items():
        stage_hits: Dict[str, List[str]] = {stage: [] for stage in stages}
        app_stage_hits: Dict[str, List[str]] = {stage: [] for stage in stages}
        for rel, text, app_scope in source_blobs:
            for stage, patterns in stages.items():
                if find_first(patterns, text):
                    # Store line-local, auditable examples.
                    examples = []
                    rx = compile_any(patterns)
                    for i, line in enumerate(text.splitlines(), 1):
                        if rx.search(line):
                            examples.append(f"{rel}:{i}:{line.strip()[:240]}")
                            if len(examples) >= 4:
                                break
                    stage_hits[stage].extend(examples or [f"{rel}:match"])
                    if app_scope:
                        app_stage_hits[stage].extend(examples or [f"{rel}:match"])
        if find_first(stages["package"], native_text):
            stage_hits["package"].append("native:" + ";".join(sorted(set(native_names))))
            app_stage_hits["package"].append("native:" + ";".join(sorted(set(native_names))))

        packaged = bool(stage_hits["package"])
        lifecycle = {stage: bool(app_stage_hits[stage]) for stage in ("create", "join", "publish", "control", "callback", "leave")}
        lifecycle_count = sum(lifecycle.values())
        token = bool(app_stage_hits["token"])

        # A generic lifecycle word without a package/namespace anchor is not enough.
        if not packaged and not (lifecycle["create"] and lifecycle["join"]):
            status = "not_observed"
            confidence = "none"
        elif sdk == "rustdesk":
            all_text = "\n".join(text for _rel, text, _scope in source_blobs)
            protocol_count = sum(1 for anchor in ("hbbs", "hbbr", "rendezvous", "relay_server") if re.search(rf"\b{anchor}\b", all_text, re.I))
            app_capture = any(_scope and find_first(MEETING_CAPTURE, text) for _rel, text, _scope in source_blobs)
            app_actuator = any(_scope and find_first(MEETING_ACTUATOR, text) for _rel, text, _scope in source_blobs)
            if packaged and protocol_count >= 2 and (app_capture or app_actuator):
                status = "packaged_with_capability_integration"
                confidence = "medium"
            elif packaged:
                status = "packaged_only_or_unresolved"
                confidence = "low"
            else:
                status = "not_observed"
                confidence = "none"
        elif packaged and ((lifecycle["create"] and lifecycle["join"]) or (lifecycle["join"] and (lifecycle["publish"] or lifecycle["callback"]))):
            status = "activation_supported"
            confidence = "high" if token or lifecycle["publish"] or lifecycle["callback"] else "medium"
            active_sdks.append(sdk)
        elif packaged and lifecycle_count >= 2:
            status = "partial_activation_supported"
            confidence = "medium"
        elif packaged:
            status = "packaged_only_or_unresolved"
            confidence = "low"
        else:
            status = "not_observed"
            confidence = "none"

        selector_patterns = [r"rtcType", r"sdkType", r"provider", r"useAgora", r"useTRTC", r"fallback", r"switch\s*\(", r"catch\s*\("]
        selector_hits: List[str] = []
        for rel, text, app_scope in source_blobs:
            if not app_scope:
                continue
            if find_first(selector_patterns, text) and any(find_first(stages[s], text) for s in ("create", "join", "publish")):
                rx = compile_any(selector_patterns)
                for i, line in enumerate(text.splitlines(), 1):
                    if rx.search(line):
                        selector_hits.append(f"{rel}:{i}:{line.strip()[:240]}")
                        if len(selector_hits) >= 5:
                            break

        row = {
            "sample_id": sample_id,
            "category": category,
            "sdk": sdk,
            "status": status,
            "confidence": confidence,
            "packaged_evidence": int(packaged),
            "create_evidence": int(lifecycle["create"]),
            "token_evidence": int(token),
            "join_evidence": int(lifecycle["join"]),
            "publish_evidence": int(lifecycle["publish"]),
            "control_evidence": int(lifecycle["control"]),
            "callback_evidence": int(lifecycle["callback"]),
            "leave_evidence": int(lifecycle["leave"]),
            "conditional_or_fallback_candidate": int(bool(selector_hits)),
            "selector_evidence": ";".join(selector_hits[:8]),
            "evidence": json.dumps({k: v[:6] for k, v in app_stage_hits.items() if v}, ensure_ascii=False),
            "claim_boundary": "Static lifecycle evidence only; not proof that a remote room/server was operational.",
        }
        provisional[sdk] = row

    # Multiple lifecycle-supported SDKs are conservatively marked as multi-active candidates,
    # not as simultaneous runtime use.
    for sdk, row in provisional.items():
        if len(active_sdks) > 1 and row["status"] == "activation_supported":
            row["role_resolution"] = "multi_sdk_active_candidate"
        elif row["status"] == "activation_supported":
            row["role_resolution"] = "single_sdk_active_candidate"
        elif row["status"] == "packaged_with_capability_integration":
            row["role_resolution"] = "integrated_core_candidate"
        elif row["status"] == "partial_activation_supported":
            row["role_resolution"] = "partial_or_conditional"
        elif row["status"] == "packaged_only_or_unresolved":
            row["role_resolution"] = "packaged_or_obscured"
        else:
            row["role_resolution"] = "not_observed"
        if row["status"] != "not_observed":
            rows.append(row)
    return rows


# ------------------------------ bridge and role ------------------------------

def scan_bridges(sample_root: Path, sample_id: str, category: str, corpus: List[Tuple[str, str, bool]]) -> List[dict]:
    """Locate explicit hybrid-framework bridge APIs conservatively.

    This function deliberately avoids inferring a bridge from generic string
    constructors. If only Flutter/uni-app runtime artifacts are present, it
    emits an unresolved runtime row rather than inventing a channel mapping.
    """
    rows: List[dict] = []
    sdk_or_actuator = compile_any(
        [p for sdk in SDK_PATTERNS.values() for stage in ("create", "join", "publish", "control", "callback") for p in sdk[stage]]
        + MEETING_ACTUATOR + NFC_SINK_PATTERNS["hce_response_sink"] + NFC_SINK_PATTERNS["reader_transceive_sink"]
    )

    explicit_count = 0
    for rel, text, app_scope in corpus:
        if not text:
            continue
        bridge_types = [name for name, patterns in BRIDGE_PATTERNS.items() if find_first(patterns, text)]
        if not bridge_types:
            continue
        explicit_count += 1
        linked = bool(sdk_or_actuator.search(text))
        evidence_lines: List[str] = []
        local_strings: Set[str] = set()
        rx = compile_any([p for name in bridge_types for p in BRIDGE_PATTERNS[name]])
        lines = text.splitlines()
        for i, line in enumerate(lines, 1):
            if rx.search(line):
                evidence_lines.append(f"{rel}:{i}:{line.strip()[:240]}")
                for literal in STRING_RE.findall(line):
                    if 3 <= len(literal) <= 180:
                        local_strings.add(literal)
            elif linked and sdk_or_actuator.search(line):
                evidence_lines.append(f"{rel}:{i}:{line.strip()[:240]}")
            if len(evidence_lines) >= 12:
                break
        for bridge_type in bridge_types:
            rows.append({
                "sample_id": sample_id,
                "category": category,
                "bridge_type": bridge_type,
                "file": rel,
                "app_scope": int(app_scope),
                "channel_or_plugin_strings": ";".join(sorted(local_strings)[:40]),
                "linked_to_sdk_or_actuator_in_same_file": int(linked),
                "evidence_level": "E3_structurally_bound" if linked else "E1_located",
                "evidence": ";".join(evidence_lines),
                "claim_boundary": "Explicit static bridge API only; Dart/JS runtime dispatch may remain unresolved.",
            })

    # Runtime artifacts are useful for reporting an analysis boundary, but they
    # are not treated as an explicit bridge edge.
    flutter_runtime = any(path.name in {"libflutter.so", "libapp.so"} for path in sample_root.rglob("*.so")) or any(
        path.is_dir() and path.name == "flutter_assets" for path in sample_root.rglob("flutter_assets")
    )
    uniapp_runtime = any(path.name.lower() in {"dcloud_control.xml", "pages.json"} for path in sample_root.rglob("*")) or any(
        "io.dcloud" in text for _rel, text, _scope in corpus
    )
    if explicit_count == 0 and flutter_runtime:
        rows.append({
            "sample_id": sample_id, "category": category,
            "bridge_type": "flutter_runtime_bridge_unresolved", "file": "native_or_assets",
            "app_scope": 0, "channel_or_plugin_strings": "",
            "linked_to_sdk_or_actuator_in_same_file": 0,
            "evidence_level": "E1_runtime_artifact",
            "evidence": "libflutter.so/libapp.so or flutter_assets present; no explicit MethodChannel mapping recovered",
            "claim_boundary": "Flutter runtime presence only; no bridge edge or Dart dispatch is claimed.",
        })
    if explicit_count == 0 and uniapp_runtime:
        rows.append({
            "sample_id": sample_id, "category": category,
            "bridge_type": "uniapp_runtime_bridge_unresolved", "file": "assets_or_sources",
            "app_scope": 0, "channel_or_plugin_strings": "",
            "linked_to_sdk_or_actuator_in_same_file": 0,
            "evidence_level": "E1_runtime_artifact",
            "evidence": "uni-app/DCloud runtime artifacts present; no explicit plugin-method mapping recovered",
            "claim_boundary": "uni-app runtime presence only; no JS-to-Java dispatch edge is claimed.",
        })
    return rows

def scan_role_state(sample_root: Path, sample_id: str, category: str, flows: Sequence[Flow], corpus: List[Tuple[str, str, bool]]) -> dict:
    text = "\n".join(text for _rel, text, _scope in corpus)
    hce = bool(re.search(r"HostApduService|processCommandApdu|sendResponseApdu", text, re.I))
    reader = bool(re.search(r"NfcAdapter|enableReaderMode|IsoDep|transceive", text, re.I))
    role_hits: List[str] = []
    if category == "nfc":
        role_rx = compile_any(ROLE_MARKERS)
        for rel, file_text, _scope in corpus:
            if not _scope or not rel.lower().endswith((".java", ".kt", ".js", ".dart")):
                continue
            for i, line in enumerate(file_text.splitlines(), 1):
                if role_rx.search(line):
                    role_hits.append(f"{rel}:{i}:{line.strip()[:220]}")
                    if len(role_hits) >= 30:
                        break
            if len(role_hits) >= 30:
                break
    forward = any(f.flow_type.startswith("apdu_command_to_network") for f in flows)
    reverse = any(f.sink_role == "hce_response_sink" for f in flows)
    reader_roundtrip = any("reader" in f.flow_type for f in flows)
    if category == "nfc":
        if hce and reader and role_hits and (reverse or reader_roundtrip):
            role_status = "runtime_role_selection_supported_by_static_branches"
            evidence_level = "E4_data_flow_supported"
        elif hce and reader:
            role_status = "statically_dual_capable_role_selection_unresolved"
            evidence_level = "E2_reachable_candidate"
        elif hce or reader:
            role_status = "single_role_capability_observed"
            evidence_level = "E1_located"
        else:
            role_status = "no_nfc_role_observed"
            evidence_level = "E0_context_only"
    else:
        role_status = "not_applicable"
        evidence_level = "NA"
    return {
        "sample_id": sample_id,
        "category": category,
        "hce_observed": int(hce),
        "reader_observed": int(reader),
        "dual_capable": int(hce and reader),
        "forward_apdu_network_flow": int(forward),
        "reverse_network_hce_flow": int(reverse),
        "reader_roundtrip_flow": int(reader_roundtrip),
        "role_status": role_status,
        "evidence_level": evidence_level,
        "role_evidence": ";".join(role_hits[:30]),
        "claim_boundary": "Role selection is inferred only when code branches/configuration and role-specific flows are both observed.",
    }


# ------------------------------ symbolic replay ------------------------------

def symbolic_replay(sample_id: str, category: str, flows: Sequence[Flow]) -> List[dict]:
    """Replay labels over recovered static flow edges.

    This is not APK execution. It validates that the recovered graph connects a
    source label to a sink under the extracted static edges.
    """
    graph: Dict[str, Set[str]] = defaultdict(set)
    paths: Dict[Tuple[str, str], List[str]] = {}
    for flow in flows:
        src = flow.source_role
        sink = flow.sink_role
        graph[src].add(sink)
        paths[(src, sink)] = [flow.path]

    seeds = ["apdu_command", "network_callback", "network_command", "screen_or_ui_source"]
    rows: List[dict] = []
    for seed in seeds:
        if seed not in graph:
            continue
        reached: Set[str] = set()
        queue = deque([(seed, [seed])])
        while queue:
            node, path = queue.popleft()
            for nxt in graph.get(node, set()):
                if nxt in reached:
                    continue
                reached.add(nxt)
                queue.append((nxt, path + [nxt]))
        rows.append({
            "sample_id": sample_id,
            "category": category,
            "seed": seed,
            "reached_sinks": ";".join(sorted(reached)),
            "replay_status": "static_graph_path_reached" if reached else "no_path",
            "validation_scope": "Static symbolic replay only; no remote infrastructure or Android runtime was executed.",
        })
    return rows


# ------------------------------ sample processing ------------------------------

def discover_samples(decompiled_root: Path) -> List[Tuple[str, str, Path]]:
    samples: List[Tuple[str, str, Path]] = []
    for category_dir in sorted(decompiled_root.iterdir() if decompiled_root.exists() else []):
        if not category_dir.is_dir():
            continue
        category = category_dir.name.lower()
        if category == "newmeeting":
            category = "meeting"
        if category == "newnfc":
            category = "nfc"
        if category not in {"meeting", "nfc"}:
            continue
        for sample_dir in sorted(category_dir.iterdir()):
            if not sample_dir.is_dir() or sample_dir.name.startswith("."):
                continue
            sample_id = sample_dir.name
            if ".incomplete." in sample_id:
                continue
            samples.append((category, sample_id, sample_dir))
    return samples


def process_sample_flows_only(category: str, sample_id: str, sample_root: Path) -> Dict[str, List[dict]]:
    """Recover only the legacy flow rows consumed by TRACE.

    TRACE does not use the legacy evidence/sdk/bridge/role/replay payloads here.
    Avoiding those passes materially reduces per-worker memory and CPU on large
    Meeting decompilations while preserving the exact ``recover_flows`` output.
    """
    corpus = build_text_corpus(sample_root)
    classes = parse_source_tree(sample_root, corpus)
    # ``classes`` owns the parsed method lines needed by recover_flows; the raw
    # corpus strings are no longer required and can be released before flow work.
    del corpus
    flows = recover_flows(classes, sample_id, category)
    return {"flows": [f.__dict__ for f in flows]}


def process_sample(category: str, sample_id: str, sample_root: Path) -> Dict[str, List[dict]]:
    corpus = build_text_corpus(sample_root)
    classes = parse_source_tree(sample_root, corpus)
    evidence = collect_evidence(classes, sample_id, category)
    flows = recover_flows(classes, sample_id, category)
    sdk = scan_sdk_activation(sample_root, classes, sample_id, category, corpus)
    bridges = scan_bridges(sample_root, sample_id, category, corpus)
    role = scan_role_state(sample_root, sample_id, category, flows, corpus)
    replay = symbolic_replay(sample_id, category, flows)

    evidence_rows = [e.__dict__ for e in evidence]
    flow_rows = [f.__dict__ for f in flows]
    quality = {
        "sample_id": sample_id,
        "category": category,
        "source_root": str(sample_root),
        "class_count": len(classes),
        "method_count": sum(len(c.methods) for c in classes.values()),
        "app_scope_method_count": sum(1 for c in classes.values() for m in c.methods if m.app_scope),
        "evidence_count": len(evidence_rows),
        "flow_count": len(flow_rows),
        "sdk_rows": len(sdk),
        "bridge_rows": len(bridges),
        "manifest_present": int((sample_root / "resources" / "AndroidManifest.xml").exists() or (sample_root / "AndroidManifest.xml").exists()),
        "analysis_status": "ok" if classes else "no_source_classes",
    }
    return {
        "evidence": evidence_rows,
        "flows": flow_rows,
        "sdk": sdk,
        "bridges": bridges,
        "roles": [role],
        "replay": replay,
        "quality": [quality],
    }


# ------------------------------ parallel execution/cache ------------------------------

def process_sample_worker(index: int, category: str, sample_id: str, sample_root_text: str) -> dict:
    """Process one sample in an isolated worker process.

    The function is top-level so it can be used safely with ProcessPoolExecutor.
    Results contain only JSON-serializable dictionaries/lists.
    """
    sample_root = Path(sample_root_text)
    try:
        result = process_sample(category, sample_id, sample_root)
        return {
            "index": index,
            "category": category,
            "sample_id": sample_id,
            "source_root": sample_root_text,
            "result": result,
            "error": "",
        }
    except Exception as exc:
        return {
            "index": index,
            "category": category,
            "sample_id": sample_id,
            "source_root": sample_root_text,
            "result": None,
            "error": repr(exc),
        }


def cache_path(cache_dir: Path, category: str, sample_id: str) -> Path:
    safe_category = re.sub(r"[^A-Za-z0-9_.-]+", "_", category)
    safe_sample = re.sub(r"[^A-Za-z0-9_.-]+", "_", sample_id)
    return cache_dir / f"{safe_category}__{safe_sample}.json"


def write_sample_cache(cache_dir: Path, payload: Mapping[str, object]) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    category = str(payload.get("category", ""))
    sample_id = str(payload.get("sample_id", ""))
    target = cache_path(cache_dir, category, sample_id)
    wrapper = {
        "cache_version": CACHE_VERSION,
        "payload": payload,
    }
    temporary = target.with_suffix(target.suffix + ".tmp")
    temporary.write_text(json.dumps(wrapper, ensure_ascii=False), encoding="utf-8")
    temporary.replace(target)


def read_sample_cache(cache_dir: Path, index: int, category: str, sample_id: str, source_root: Path) -> Optional[dict]:
    path = cache_path(cache_dir, category, sample_id)
    if not path.is_file():
        return None
    try:
        wrapper = json.loads(path.read_text(encoding="utf-8"))
        if wrapper.get("cache_version") != CACHE_VERSION:
            return None
        payload = wrapper.get("payload")
        if not isinstance(payload, dict):
            return None
        if payload.get("category") != category or payload.get("sample_id") != sample_id:
            return None
        if Path(str(payload.get("source_root", ""))).resolve() != source_root.resolve():
            return None
        payload["index"] = index
        return payload
    except Exception:
        return None


# ------------------------------ IO ------------------------------

def write_csv(path: Path, rows: Sequence[Mapping[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    fields: List[str] = []
    seen: Set[str] = set()
    for row in rows:
        for key in row.keys():
            if key not in seen:
                seen.add(key)
                fields.append(key)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in fields})


def copy_existing_results(existing: Optional[Path], bundle_dir: Path) -> Optional[str]:
    if not existing:
        return None
    target = bundle_dir / "existing_results"
    if existing.is_dir():
        shutil.copytree(existing, target, dirs_exist_ok=True)
        return str(target)
    if existing.is_file():
        target.mkdir(parents=True, exist_ok=True)
        shutil.copy2(existing, target / existing.name)
        return str(target / existing.name)
    return None



def read_existing_csv(existing: Optional[Path], filename: str) -> List[dict]:
    """Read one prior CSV from a directory, tar archive, or zip archive.

    This is used only for side-by-side comparison. Prior files are never
    modified and their rows are not merged into the new incremental tables.
    """
    if not existing or not existing.exists():
        return []
    try:
        if existing.is_dir():
            candidates = sorted(existing.rglob(filename))
            if not candidates:
                return []
            with candidates[0].open(newline="", encoding="utf-8", errors="replace") as handle:
                return list(csv.DictReader(handle))
        low = existing.name.lower()
        if low.endswith((".tar.gz", ".tgz", ".tar")):
            with tarfile.open(existing, "r:*") as archive:
                members = [m for m in archive.getmembers() if m.isfile() and Path(m.name).name == filename]
                if not members:
                    return []
                extracted = archive.extractfile(members[0])
                if extracted is None:
                    return []
                text = io.TextIOWrapper(extracted, encoding="utf-8", errors="replace")
                return list(csv.DictReader(text))
        if low.endswith(".zip"):
            with zipfile.ZipFile(existing) as archive:
                names = [n for n in archive.namelist() if Path(n).name == filename]
                if not names:
                    return []
                with archive.open(names[0]) as raw:
                    text = io.TextIOWrapper(raw, encoding="utf-8", errors="replace")
                    return list(csv.DictReader(text))
    except Exception:
        return []
    return []


def canonical_sample_id(value: object) -> str:
    text = str(value or "").strip()
    if ":" in text:
        text = text.rsplit(":", 1)[-1]
    return text


def build_prior_comparison(existing: Optional[Path], outputs: Dict[str, List[dict]]) -> List[dict]:
    prior_flows = read_existing_csv(existing, "egwr_def_use_supported_flows.csv")
    prior_by_sample: Dict[str, List[dict]] = defaultdict(list)
    for row in prior_flows:
        sid = canonical_sample_id(row.get("sample") or row.get("sample_id"))
        if sid:
            prior_by_sample[sid].append(row)

    new_flows: Dict[str, List[dict]] = defaultdict(list)
    new_sdk: Dict[str, List[dict]] = defaultdict(list)
    new_bridges: Dict[str, List[dict]] = defaultdict(list)
    for row in outputs.get("flows", []):
        new_flows[canonical_sample_id(row.get("sample_id"))].append(row)
    for row in outputs.get("sdk", []):
        new_sdk[canonical_sample_id(row.get("sample_id"))].append(row)
    for row in outputs.get("bridges", []):
        new_bridges[canonical_sample_id(row.get("sample_id"))].append(row)

    rows: List[dict] = []
    for quality in outputs.get("quality", []):
        sid = canonical_sample_id(quality.get("sample_id"))
        old = prior_by_sample.get(sid, [])
        new = new_flows.get(sid, [])
        prior_forward = sum(
            1 for row in old
            if str(row.get("semantic_id", "")).lower() in {"mqtt_publish", "network_send", "relay_publish"}
            or "apdu_command" in str(row.get("labels", "")).lower()
        )
        new_forward = sum(1 for row in new if str(row.get("flow_type", "")).startswith("apdu_command_to_network"))
        new_reverse = sum(1 for row in new if row.get("sink_role") == "hce_response_sink")
        new_reader = sum(1 for row in new if "reader" in str(row.get("flow_type", "")))
        additions: List[str] = []
        if new_reverse:
            additions.append("reverse_network_to_hce")
        if new_reader:
            additions.append("network_to_reader_to_network")
        if new_sdk.get(sid):
            additions.append("sdk_activation_stage")
        if new_bridges.get(sid):
            additions.append("hybrid_bridge_evidence")
        rows.append({
            "sample_id": sid,
            "category": quality.get("category", ""),
            "prior_def_use_flow_count": len(old),
            "prior_forward_apdu_flow_count": prior_forward,
            "incremental_flow_count": len(new),
            "incremental_forward_apdu_flow_count": new_forward,
            "incremental_reverse_hce_flow_count": new_reverse,
            "incremental_reader_roundtrip_count": new_reader,
            "incremental_sdk_rows": len(new_sdk.get(sid, [])),
            "incremental_bridge_rows": len(new_bridges.get(sid, [])),
            "new_evidence_types": ";".join(additions),
            "comparison_scope": "Prior results are read-only; incremental rows are stored separately and are not substituted into prior analysis tables.",
        })
    return rows

def write_analysis_report(out: Path, summaries: dict) -> None:
    text = "# TRACE Incremental Analysis\n\n"
    text += (
        f"Analyzed {summaries['sample_count']} decompiled samples. "
        "The incremental analysis supplements existing measurements with SDK activation, "
        "cross-framework bridging, bidirectional interaction flows, and static symbolic replay evidence.\n\n"
    )
    text += (
        f"Recovered {summaries['flow_count']} deduplicated static data or control paths: "
        f"{summaries['nfc_forward']} NFC APDU-to-network paths, "
        f"{summaries['nfc_reverse']} network-to-HCE response paths, "
        f"{summaries['nfc_reader_roundtrip']} network-to-reader-to-network paths, and "
        f"{summaries['meeting_control']} Meeting network-command-to-local-execution paths. "
        "Paths retain source-file, method, and line-number evidence. Static implementation evidence "
        "does not establish that the original remote infrastructure was operational.\n\n"
    )
    text += (
        f"SDK activation analysis produced {summaries['sdk_rows']} SDK-level records: "
        f"{summaries['sdk_active']} activation-supported and "
        f"{summaries['sdk_packaged']} packaged-only-or-unresolved. "
        "The presence of an SDK or native library alone does not establish runtime use. "
        "Multi-SDK active candidates require additional configuration, token, room-join, "
        "stream-publishing, and callback evidence to distinguish primary, fallback, and residual SDKs.\n\n"
    )
    text += (
        f"Static symbolic replay established a path from an identified source to at least one sink "
        f"in {summaries['replay_samples']} samples. Replay traverses the recovered evidence graph "
        "without executing APKs or remote servers. The results provide implementation-level "
        "validation, not operational validation.\n"
    )
    (out / "TRACE_INCREMENTAL_REPORT.md").write_text(text, encoding="utf-8")


def summarize(outputs: Dict[str, List[dict]]) -> dict:
    flows = outputs["flows"]
    sdk = outputs["sdk"]
    replay = outputs["replay"]
    return {
        "sample_count": len(outputs["quality"]),
        "flow_count": len(flows),
        "nfc_forward": sum(1 for r in flows if str(r.get("flow_type", "")).startswith("apdu_command_to_network")),
        "nfc_reverse": sum(1 for r in flows if r.get("sink_role") == "hce_response_sink"),
        "nfc_reader_roundtrip": sum(1 for r in flows if "reader" in str(r.get("flow_type", ""))),
        "meeting_control": sum(1 for r in flows if r.get("flow_type") == "network_command_to_local_input_actuator"),
        "sdk_rows": len(sdk),
        "sdk_active": sum(1 for r in sdk if r.get("status") == "activation_supported"),
        "sdk_packaged": sum(1 for r in sdk if r.get("status") == "packaged_only_or_unresolved"),
        "replay_samples": len({r.get("sample_id") for r in replay if r.get("replay_status") == "static_graph_path_reached"}),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--decompiled-root", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--existing-results", type=Path)
    parser.add_argument("--combined-archive", type=Path)
    parser.add_argument("--max-samples", type=int, default=0)
    parser.add_argument(
        "--workers",
        type=int,
        default=max(1, min(4, os.cpu_count() or 1)),
        help="Number of APK directories analyzed concurrently. Use 1 for sequential execution.",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Reuse same-version per-sample cache from OUT/.trace_cache after an interrupted run.",
    )
    args = parser.parse_args()

    started_at = time.time()
    args.workers = max(1, int(args.workers))
    args.out.mkdir(parents=True, exist_ok=True)
    cache_dir = args.out / ".trace_cache"
    discovered_samples = discover_samples(args.decompiled_root)
    discovered_count_before_scope = len(discovered_samples)

    # The reviewed scope file determines the sample inclusion criteria.
    # Category-aware keys avoid accidentally excluding the same digest if it
    # appears under a different corpus category.
    scope_rows = read_existing_csv(args.existing_results, "dataset_scope_flags.csv")
    excluded_scope_keys: Set[Tuple[str, str]] = set()
    global_excluded_ids: Set[str] = set()
    exclusion_rows: List[dict] = []
    for row in scope_rows:
        severity = str(row.get("severity", "")).strip().lower()
        if severity not in {"exclude", "exclude_or_control"}:
            continue
        sample_id = canonical_sample_id(row.get("sample_id") or row.get("sample"))
        if not sample_id:
            continue
        raw_category = str(row.get("category", "")).strip().lower()
        if raw_category == "newmeeting":
            raw_category = "meeting"
        if raw_category == "newnfc":
            raw_category = "nfc"
        if raw_category in {"meeting", "nfc"}:
            excluded_scope_keys.add((raw_category, sample_id))
        else:
            global_excluded_ids.add(sample_id)
        exclusion_rows.append({
            "sample_id": sample_id,
            "category": raw_category,
            "severity": row.get("severity", ""),
            "flag": row.get("flag", ""),
            "detail": row.get("detail", ""),
            "action": "excluded_from_incremental_analysis",
        })

    discovered_keys = {(item[0], canonical_sample_id(item[1])) for item in discovered_samples}
    actual_excluded_keys = {
        key for key in discovered_keys
        if key in excluded_scope_keys or key[1] in global_excluded_ids
    }
    for row in exclusion_rows:
        key = (row["category"], row["sample_id"])
        if row["category"] in {"meeting", "nfc"}:
            present = key in discovered_keys
        else:
            present = any(sample_id == row["sample_id"] for _, sample_id in discovered_keys)
        row["present_in_decompiled_root"] = int(present)
        row["action"] = (
            "excluded_from_incremental_analysis"
            if present
            else "scope_flag_not_present_in_input"
        )

    if scope_rows:
        samples = [
            item for item in discovered_samples
            if (item[0], canonical_sample_id(item[1])) not in actual_excluded_keys
        ]
        scope_filter_applied = True
    else:
        samples = list(discovered_samples)
        scope_filter_applied = False

    if args.max_samples:
        samples = samples[: args.max_samples]
    if not samples:
        raise SystemExit(f"No scoped meeting/NFC sample directories found under {args.decompiled_root}")

    write_csv(args.out / "trace_scope_exclusions.csv", exclusion_rows)

    outputs: Dict[str, List[dict]] = {k: [] for k in ("evidence", "flows", "sdk", "bridges", "roles", "replay", "quality")}
    errors: List[dict] = []
    results_by_index: Dict[int, dict] = {}
    pending: List[Tuple[int, str, str, Path]] = []
    cache_hits = 0

    for index, (category, sample_id, sample_root) in enumerate(samples, 1):
        cached = read_sample_cache(cache_dir, index, category, sample_id, sample_root) if args.resume else None
        if cached is not None:
            results_by_index[index] = cached
            cache_hits += 1
            print(f"[cached {cache_hits}/{len(samples)}] {category}/{sample_id}", flush=True)
        else:
            pending.append((index, category, sample_id, sample_root))

    completed = cache_hits
    worker_count = min(args.workers, max(1, len(pending))) if pending else 0
    if pending and worker_count == 1:
        for index, category, sample_id, sample_root in pending:
            payload = process_sample_worker(index, category, sample_id, str(sample_root))
            results_by_index[index] = payload
            write_sample_cache(cache_dir, payload)
            completed += 1
            status = "ok" if not payload.get("error") else "error"
            print(f"[{completed}/{len(samples)}] {category}/{sample_id} {status}", flush=True)
    elif pending:
        with ProcessPoolExecutor(max_workers=worker_count) as executor:
            future_map = {
                executor.submit(process_sample_worker, index, category, sample_id, str(sample_root)): (index, category, sample_id)
                for index, category, sample_id, sample_root in pending
            }
            for future in as_completed(future_map):
                index, category, sample_id = future_map[future]
                try:
                    payload = future.result()
                except Exception as exc:
                    payload = {
                        "index": index,
                        "category": category,
                        "sample_id": sample_id,
                        "source_root": "",
                        "result": None,
                        "error": repr(exc),
                    }
                results_by_index[index] = payload
                write_sample_cache(cache_dir, payload)
                completed += 1
                status = "ok" if not payload.get("error") else "error"
                print(f"[{completed}/{len(samples)}] {category}/{sample_id} {status}", flush=True)

    # Merge in deterministic discovery order even when workers finish out of order.
    for index in range(1, len(samples) + 1):
        payload = results_by_index.get(index)
        if payload is None:
            category, sample_id, sample_root = samples[index - 1]
            errors.append({
                "sample_id": sample_id,
                "category": category,
                "source_root": str(sample_root),
                "error": "missing_worker_result",
            })
            continue
        if payload.get("error"):
            errors.append({
                "sample_id": payload.get("sample_id", ""),
                "category": payload.get("category", ""),
                "source_root": payload.get("source_root", ""),
                "error": payload.get("error", ""),
            })
            continue
        result = payload.get("result") or {}
        for key in outputs:
            outputs[key].extend(result.get(key, []))

    names = {
        "evidence": "trace_incremental_evidence.csv",
        "flows": "trace_interaction_flows.csv",
        "sdk": "trace_sdk_activation.csv",
        "bridges": "trace_hybrid_bridges.csv",
        "roles": "trace_role_state.csv",
        "replay": "trace_symbolic_replay.csv",
        "quality": "trace_incremental_quality.csv",
    }
    for key, filename in names.items():
        write_csv(args.out / filename, outputs[key])
    write_csv(args.out / "trace_incremental_errors.csv", errors)
    prior_comparison = build_prior_comparison(args.existing_results, outputs)
    write_csv(args.out / "trace_prior_result_comparison.csv", prior_comparison)

    summary = summarize(outputs)
    elapsed_seconds = round(time.time() - started_at, 3)
    summary.update({
        "analyzer_version": ANALYZER_VERSION,
        "error_count": len(errors),
        "decompiled_root": str(args.decompiled_root.resolve()),
        "existing_results": str(args.existing_results.resolve()) if args.existing_results else "",
        "output_dir": str(args.out.resolve()),
        "discovered_count_before_scope": discovered_count_before_scope,
        "scope_filter_applied": scope_filter_applied,
        "scope_flag_count": len(excluded_scope_keys) + len(global_excluded_ids),
        "scope_excluded_count": len(actual_excluded_keys),
        "analyzed_count_after_scope": len(samples),
        "workers_requested": args.workers,
        "workers_used": worker_count,
        "parallel_analysis": bool(worker_count > 1),
        "resume_enabled": bool(args.resume),
        "cache_hits": cache_hits,
        "elapsed_seconds": elapsed_seconds,
    })
    (args.out / "TRACE_INCREMENTAL_SUMMARY.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write_analysis_report(args.out, summary)

    run_manifest = {
        "analyzer": "TRACE Incremental",
        "analyzer_version": ANALYZER_VERSION,
        "analysis_type": "incremental_static_source_analysis",
        "inputs": {
            "decompiled_root": str(args.decompiled_root.resolve()),
            "existing_results": str(args.existing_results.resolve()) if args.existing_results else "",
        },
        "outputs": {
            "output_dir": str(args.out.resolve()),
            "combined_archive": str(args.combined_archive.resolve()) if args.combined_archive else "",
        },
        "execution": {
            "workers_requested": args.workers,
            "workers_used": worker_count,
            "parallel_analysis": bool(worker_count > 1),
            "resume_enabled": bool(args.resume),
            "cache_hits": cache_hits,
            "elapsed_seconds": elapsed_seconds,
        },
        "scope": {
            "discovered_before_scope": discovered_count_before_scope,
            "excluded": len(actual_excluded_keys),
            "analyzed": len(samples),
        },
        "claim_boundary": "Static implementation evidence only; no original remote infrastructure was executed.",
    }
    (args.out / "TRACE_RUN_MANIFEST.json").write_text(json.dumps(run_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    validation = {
        "analysis_type": "incremental_static_source_analysis",
        "analyzer_version": ANALYZER_VERSION,
        "reran_prior_analysis": False,
        "modified_existing_results": False,
        "symbolic_replay_is_dynamic_execution": False,
        "claim_boundary": "Implementation evidence only; original infrastructure operational status is not inferred.",
        "sample_count": summary["sample_count"],
        "error_count": len(errors),
        "prior_comparison_rows": len(prior_comparison),
        "existing_results_read_only": bool(args.existing_results),
        "reviewed_scope_filter_applied": scope_filter_applied,
        "discovered_count_before_scope": discovered_count_before_scope,
        "scope_flag_count": len(excluded_scope_keys) + len(global_excluded_ids),
        "scope_excluded_count": len(actual_excluded_keys),
        "analyzed_count_after_scope": len(samples),
        "workers_used": worker_count,
        "parallel_analysis": bool(worker_count > 1),
        "output_files": sorted(p.name for p in args.out.iterdir() if p.is_file()),
    }
    (args.out / "TRACE_INCREMENTAL_VALIDATION.json").write_text(json.dumps(validation, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if args.combined_archive:
        stage = Path(tempfile.mkdtemp(prefix="trace_incremental_bundle_"))
        bundle_dir = stage / "TRACE_INCREMENTAL_COMBINED"
        shutil.copytree(args.out, bundle_dir / "incremental_results")
        copy_existing_results(args.existing_results, bundle_dir)
        (bundle_dir / "README.txt").write_text(
            "This archive contains prior results side-by-side with TRACE incremental outputs.\n"
            "The prior result files were not modified and prior analysis was not rerun.\n"
            "The incremental analyzer only extracts evidence not represented by the old tables,\n"
            "including SDK activation stages, hybrid bridges, reverse NFC paths, role state,\n"
            "and static symbolic replay.\n",
            encoding="utf-8",
        )
        args.combined_archive.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(args.combined_archive, "w:gz") as archive:
            archive.add(bundle_dir, arcname=bundle_dir.name)
        shutil.rmtree(stage)
        print(f"Combined archive: {args.combined_archive}")

    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
