#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TRACE server-coupled linkage supplement.

Purpose
-------
The existing TRACE pipeline recovers strict NFC data-flow directions and
Meeting SDK lifecycle / artifact evidence.  It does not, by itself, establish
that a Meeting binding token such as ``device_id`` or ``roomId`` is actually
used to connect to a remote service.

This supplement adds a conservative, source-location-aware pass for already
-decompiled APKs.  It separates four evidence levels:

  E0 artifact_only
      A binding/server token or endpoint string exists somewhere.
  E1 lifecycle_cooccurrence
      Binding semantics and a network lifecycle call occur in the same method,
      but direct variable linkage is not established.
  E2 object_bound_to_sink
      A binding value is written into an object whose object variable is then
      passed to a join/connect/publish/send call.
  E3 direct_value_to_sink
      A binding/endpoint-tainted variable is directly used as an argument to a
      join/connect/publish/send/network-construction call.

Only E2/E3 are suitable for statements such as "the client binds a room/device
identifier into a server-facing call".  E0/E1 must not be described as data
being sent to a server.

The analyzer does NOT claim that a remote server was alive or that historical
traffic is recovered.  It reconstructs client-side server coupling.
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

# Import the existing parser/helpers.  Keep the patch self-contained by placing
# trace_incremental.py in the same src directory.
from . import trace_incremental as ti

ANALYZER_VERSION = "trace-server-linkage"

# ---------------------------------------------------------------------------
# Semantics
# ---------------------------------------------------------------------------

BINDING_PATTERNS: Mapping[str, Sequence[str]] = {
    "room_or_channel": [
        r"\broomId\b", r"\broomID\b", r"\broom_id\b", r"\broom\b",
        r"\bchannelId\b", r"\bchannel_id\b", r"\bchannelName\b",
        r"\bmeetingNo\b", r"\bmeetingNumber\b",
    ],
    "session": [r"\bsessionId\b", r"\bsession_id\b", r"\bsession\b"],
    "auth_token": [
        r"\buserSig\b", r"\baccessToken\b", r"\broomToken\b",
        r"\bchannelToken\b", r"\btoken\b", r"\bcredential\b",
    ],
    "device_or_peer": [
        r"\bdeviceId\b", r"\bdevice_id\b", r"\bclientId\b", r"\bclient_id\b",
        r"\bpeerId\b", r"\bpeer_id\b", r"\bremoteId\b", r"\bremote_id\b",
        r"\buserId\b", r"\buid\b",
    ],
    "nfc_route_binding": [
        r"\btopic\b", r"\bchannel\b", r"\brole\b", r"\bsender\b", r"\breceiver\b",
        r"FETCH_CHANNEL", r"SEND_CHANNEL", r"ANSWER_CHANNEL", r"HCE_CHANNEL",
        r"readerMode", r"cardMode", r"terminalMode", r"isPosMode",
    ],
}

# Server/endpoint configuration names.  These are semantic anchors only; a
# match is not counted as a server-facing flow until it reaches a connection
# sink.
ENDPOINT_NAME_PATTERNS = [
    r"(?:api|base|server|host|domain|endpoint|url|uri|broker|relay|rendezvous|signal|signaling|gateway|ws|websocket)[A-Za-z0-9_]*",
    r"(?:hbbs|hbbr|id_server|relay_server)",
]

# Network / service lifecycle sinks.  Order matters: more specific service
# roles should be matched before generic send/connect.
SINK_PATTERNS: Mapping[str, Sequence[str]] = {
    "rtc_join": [
        r"\.enterRoom\s*\(", r"\.joinChannel\s*\(", r"\.loginRoom\s*\(",
        r"\.joinMeetingWithParams\s*\(", r"\.startMeetingWithParams\s*\(",
        r"\.joinRoom\s*\(",
    ],
    "rtc_publish": [
        r"\.startPublishingStream\s*\(", r"\.startScreenCapture\s*\(",
        r"\.addTrack\s*\(", r"\.sendCustomCmdMsg\s*\(", r"\.sendStreamMessage\s*\(",
        r"DataChannel[^\n]*\.send\s*\(",
    ],
    "websocket_connect": [
        r"newWebSocket\s*\(", r"WebSocketClient\s*\(", r"WebSocketFactory",
    ],
    "websocket_send": [r"WebSocket[^\n]*\.send\s*\(", r"\.sendText\s*\("],
    "mqtt_connect": [
        r"MqttClient\s*\(", r"MqttAndroidClient\s*\(", r"\.connect\s*\([^\n]*Mqtt",
    ],
    "mqtt_publish": [r"\.publish\s*\(", r"pushMessageToMqtt\s*\("],
    "http_request": [
        r"\.url\s*\(", r"\.baseUrl\s*\(", r"Request\.Builder", r"Retrofit\.Builder",
        r"HttpUrl\.parse\s*\(",
    ],
    "socket_connect": [
        r"new\s+Socket\s*\(", r"Socket\s*\(", r"\.connect\s*\(",
        r"DatagramSocket\s*\(", r"InetSocketAddress\s*\(",
    ],
    "generic_send": [
        r"OutputStream[^\n]*\.write\s*\(", r"\.write\s*\(", r"\.send\s*\(",
    ],
}

SERVICE_ROLE_MARKERS: Mapping[str, Sequence[str]] = {
    "rendezvous": [r"rendezvous", r"\bhbbs\b", r"id_server"],
    "relay": [r"relay_server", r"\bhbbr\b", r"\brelay\b"],
    "signaling_or_rtc": [r"trtc", r"agora", r"nertc", r"zego", r"webrtc", r"signaling"],
    "mqtt_broker": [r"mqtt", r"broker"],
    "websocket_service": [r"websocket", r"\bwss?://"],
    "http_api": [r"https?://", r"api", r"baseurl"],
}

URL_RE = re.compile(r"\b(?:https?|wss?|mqtts?)://[^\s\"'<>]{4,300}", re.I)
IP_PORT_RE = re.compile(r"(?<![\w.])(?P<ip>(?:\d{1,3}\.){3}\d{1,3})(?::(?P<port>\d{2,5}))?(?![\w.])")
DOMAIN_RE = re.compile(
    r"(?<![\w.-])(?P<host>(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,62})\.)+(?:com|net|org|io|cn|cc|xyz|top|app|cloud|live|vip|site|online|tech|me|co|dev))(?:[:/](?P<port>\d{2,5}))?",
    re.I,
)
ASSIGN_SIMPLE_RE = re.compile(r"(?P<lhs>(?:this\.)?[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*=\s*(?P<rhs>[^;]+)")
CALL_RE = re.compile(r"(?P<target>(?:[A-Za-z_$][\w$]*\.)*[A-Za-z_$][\w$]*)\s*\((?P<args>[^;]*)\)")
STRING_KEY_RE = re.compile(r"[\"'](?P<key>[A-Za-z0-9_.-]{2,80})[\"']")
VAR_RE = re.compile(r"\b[A-Za-z_$][\w$]*\b")


@dataclass
class Linkage:
    sample_id: str
    category: str
    evidence_level: str
    linkage_type: str
    binding_semantic: str
    service_role: str
    endpoint: str
    file: str
    method: str
    source_line: int
    sink_line: int
    source_expression: str
    sink_call: str
    path: str
    confidence: str
    claim_boundary: str


@dataclass
class EndpointArtifact:
    sample_id: str
    category: str
    endpoint: str
    scheme: str
    host: str
    port: str
    service_role: str
    file: str
    line: int
    app_scope: int
    connection_linked: int


def compile_patterns(patterns: Sequence[str]) -> re.Pattern:
    return re.compile("(?:" + ")|(?:".join(patterns) + ")", re.I)


BINDING_RX = {k: compile_patterns(v) for k, v in BINDING_PATTERNS.items()}
ENDPOINT_NAME_RX = compile_patterns(ENDPOINT_NAME_PATTERNS)
SINK_RX = {k: compile_patterns(v) for k, v in SINK_PATTERNS.items()}
SERVICE_ROLE_RX = {k: compile_patterns(v) for k, v in SERVICE_ROLE_MARKERS.items()}


def semantic_for_text(text: str) -> Set[str]:
    out: Set[str] = set()
    for semantic, rx in BINDING_RX.items():
        if rx.search(text):
            out.add(semantic)
    return out


def endpoint_service_role(text: str) -> str:
    roles = [role for role, rx in SERVICE_ROLE_RX.items() if rx.search(text)]
    return ";".join(roles) if roles else "unclassified_remote_service"


def normalize_endpoint(raw: str) -> Tuple[str, str, str, str]:
    raw = raw.strip().rstrip(".,;)]}")
    scheme = ""
    host = ""
    port = ""
    normalized = raw
    try:
        if "://" in raw:
            split = urlsplit(raw)
            scheme = split.scheme.lower()
            host = (split.hostname or "").lower()
            port = str(split.port or "")
            normalized = f"{scheme}://{host}" + (f":{port}" if port else "")
            if split.path and split.path != "/":
                normalized += split.path
        else:
            m = IP_PORT_RE.search(raw)
            if m:
                ipaddress.ip_address(m.group("ip"))
                host = m.group("ip")
                port = m.group("port") or ""
                normalized = host + (f":{port}" if port else "")
            else:
                m = DOMAIN_RE.search(raw)
                if m:
                    host = m.group("host").lower()
                    port = m.group("port") or ""
                    normalized = host + (f":{port}" if port else "")
    except Exception:
        pass
    return normalized, scheme, host, port


def extract_endpoint_literals(text: str) -> List[str]:
    found: List[str] = []
    for rx in (URL_RE, IP_PORT_RE, DOMAIN_RE):
        for m in rx.finditer(text):
            raw = m.group(0)
            if raw not in found:
                found.append(raw)
    # Prefer full URLs over host-only substrings and avoid double-counting a
    # domain that is already contained in a URL literal.
    urls = [x for x in found if "://" in x]
    non_urls = [x for x in found if "://" not in x and not any(x in u for u in urls)]
    return urls + non_urls


def choose_endpoint(values: Set[str]) -> str:
    if not values:
        return ""
    return sorted(values, key=lambda x: (0 if "://" in x else 1, -len(x), x))[0]


def sink_type(line: str, types=None) -> Optional[str]:
    from trace_analysis.transport import network_sink_allowed
    for name, rx in SINK_RX.items():
        if rx.search(line) and network_sink_allowed(line,name,types):
            return name
    return None


def variables_in(expr: str) -> Set[str]:
    return {
        token for token in VAR_RE.findall(expr)
        if token not in {"new", "this", "null", "true", "false", "String", "int", "long", "byte", "boolean"}
    }


def expression_semantics(expr: str) -> Set[str]:
    sem = semantic_for_text(expr)
    for m in STRING_KEY_RE.finditer(expr):
        sem |= semantic_for_text(m.group("key"))
    return sem


def endpoint_vars_from_assignment(line: str) -> Set[str]:
    out: Set[str] = set()
    m = ASSIGN_SIMPLE_RE.search(line)
    if not m:
        return out
    lhs = m.group("lhs").replace("this.", "")
    rhs = m.group("rhs")
    if extract_endpoint_literals(rhs) or ENDPOINT_NAME_RX.search(lhs) or ENDPOINT_NAME_RX.search(rhs):
        out.add(lhs.split(".", 1)[0])
    return out


def binding_seed_from_assignment(line: str) -> Tuple[str, Set[str]]:
    """Return the assignment LHS and any binding semantics visible in the assignment.

    A field assignment such as ``params.roomId = roomId`` must taint the
    *object contents* rather than treating ``params`` itself as the original
    value.  This distinction is what separates E2 object packing from E3 direct
    argument flow.
    """
    m = ASSIGN_SIMPLE_RE.search(line)
    if not m:
        return "", set()
    lhs = m.group("lhs").replace("this.", "")
    rhs = m.group("rhs")
    return lhs, expression_semantics(lhs + " " + rhs)


def scan_method_linkage(method: ti.MethodInfo, sample_id: str, category: str) -> List[Linkage]:
    """Conservative intra-method/object-field linkage.

    It intentionally does not infer through arbitrary calls.  Direct argument
    use and object-field packing are accepted; same-method co-occurrence is kept
    as E1 and never promoted to server-facing data flow.
    """
    var_sem: Dict[str, Set[str]] = defaultdict(set)
    object_sem: Dict[str, Set[str]] = defaultdict(set)
    endpoint_vars: Set[str] = set()
    endpoint_values: Dict[str, Set[str]] = defaultdict(set)
    first_source: Dict[str, Tuple[int, str]] = {}
    method_semantics: Set[str] = set()
    rows: List[Linkage] = []
    from trace_analysis.transport import receiver_types
    types=receiver_types('\n'.join(method.lines),{name:typ.split('.')[-1] for typ,name in method.params})

    # Parameter names can themselves carry stable SDK semantics.
    for _ptype, pname in method.params:
        sem = semantic_for_text(pname)
        if sem:
            var_sem[pname] |= sem
            method_semantics |= sem
            for s in sem:
                first_source.setdefault(s, (method.start_line, pname))

    for offset, raw in enumerate(method.lines):
        line_no = method.start_line + offset
        line = raw.strip()
        if not line:
            continue

        # Endpoint artifacts and endpoint variables.
        literals = extract_endpoint_literals(line)
        for var in endpoint_vars_from_assignment(line):
            endpoint_vars.add(var)
            endpoint_values[var].update(literals)

        # Seed binding variables from semantic variable names, field names, and
        # structured string keys (e.g., getString("roomId")).
        seed_lhs, seed_sem = binding_seed_from_assignment(line)
        if seed_sem and seed_lhs:
            root = seed_lhs.split(".", 1)[0]
            if "." in seed_lhs:
                object_sem[root] |= seed_sem
            else:
                var_sem[root] |= seed_sem
            method_semantics |= seed_sem
            for s in seed_sem:
                first_source.setdefault(s, (line_no, line[:240]))

        # Object/message packing through setters and map/JSON builders, e.g.
        # params.setRoomId(roomId) or json.put("deviceId", deviceId).
        for pack_call in CALL_RE.finditer(line):
            target = pack_call.group("target")
            args_text = pack_call.group("args")
            if "." not in target:
                continue
            owner, method_name = target.rsplit(".", 1)
            owner_root = owner.split(".", 1)[0]
            pack_sem = expression_semantics(method_name + " " + args_text)
            arg_vars_for_pack = variables_in(args_text)
            for av in arg_vars_for_pack:
                pack_sem |= var_sem.get(av, set())
                pack_sem |= object_sem.get(av, set())
            if pack_sem and (re.search(r"^(?:set|put|add|append|with|field)", method_name, re.I) or STRING_KEY_RE.search(args_text)):
                object_sem[owner_root] |= pack_sem
                method_semantics |= pack_sem
                for semantic in pack_sem:
                    first_source.setdefault(semantic, (line_no, line[:240]))

        # Generic assignment propagation.
        m = ASSIGN_SIMPLE_RE.search(line)
        if m:
            lhs_full = m.group("lhs").replace("this.", "")
            rhs = m.group("rhs")
            lhs_root = lhs_full.split(".", 1)[0]
            rhs_vars = variables_in(rhs)
            propagated: Set[str] = set()
            for rv in rhs_vars:
                propagated |= var_sem.get(rv, set())
                propagated |= object_sem.get(rv, set())
            propagated |= expression_semantics(rhs)
            if propagated:
                if "." in lhs_full:
                    object_sem[lhs_root] |= propagated
                else:
                    var_sem[lhs_root] |= propagated
                method_semantics |= propagated
                for s in propagated:
                    first_source.setdefault(s, (line_no, line[:240]))

            # Preserve endpoint values through assignments.
            endpoint_refs: Set[str] = set(literals)
            for rv in rhs_vars:
                endpoint_refs |= endpoint_values.get(rv, set())
                if rv in endpoint_vars:
                    endpoint_vars.add(lhs_root)
            if endpoint_refs:
                endpoint_vars.add(lhs_root)
                endpoint_values[lhs_root] |= endpoint_refs

        stype = sink_type(line,types)
        if not stype:
            continue

        # Extract the broadest call expression on the line.  Decompiled code may
        # contain nested calls; argument-variable evidence remains conservative.
        calls = list(CALL_RE.finditer(line))
        call = calls[-1] if calls else None
        args = call.group("args") if call else line
        arg_vars = variables_in(args)
        direct_sem: Set[str] = set()
        object_bound_sem: Set[str] = set()
        for var in arg_vars:
            direct_sem |= var_sem.get(var, set())
            object_bound_sem |= object_sem.get(var, set())

        endpoint_refs: Set[str] = set(extract_endpoint_literals(args))
        for var in arg_vars:
            endpoint_refs |= endpoint_values.get(var, set())
        direct_endpoint = bool(endpoint_refs or (arg_vars & endpoint_vars))

        # Direct binding value -> server-facing sink.
        for semantic in sorted(direct_sem):
            src_line, src_expr = first_source.get(semantic, (method.start_line, semantic))
            endpoint = choose_endpoint(endpoint_refs)
            role = endpoint_service_role(line + " " + endpoint)
            rows.append(Linkage(
                sample_id=sample_id, category=category,
                evidence_level="E3_direct_value_to_sink",
                linkage_type=stype,
                binding_semantic=semantic,
                service_role=role,
                endpoint=normalize_endpoint(endpoint)[0] if endpoint else "",
                file=method.file, method=method.key,
                source_line=src_line, sink_line=line_no,
                source_expression=src_expr,
                sink_call=line[:300],
                path=f"{semantic} value -> {stype}",
                confidence="high" if method.app_scope else "medium",
                claim_boundary="Client-side value reaches a server-facing call; remote server liveness and historical traffic are not inferred.",
            ))

        # Binding packed into an object -> object passed to sink.
        for semantic in sorted(object_bound_sem - direct_sem):
            src_line, src_expr = first_source.get(semantic, (method.start_line, semantic))
            endpoint = choose_endpoint(endpoint_refs)
            role = endpoint_service_role(line + " " + endpoint)
            rows.append(Linkage(
                sample_id=sample_id, category=category,
                evidence_level="E2_object_bound_to_sink",
                linkage_type=stype,
                binding_semantic=semantic,
                service_role=role,
                endpoint=normalize_endpoint(endpoint)[0] if endpoint else "",
                file=method.file, method=method.key,
                source_line=src_line, sink_line=line_no,
                source_expression=src_expr,
                sink_call=line[:300],
                path=f"{semantic} -> request/session object -> {stype}",
                confidence="high" if method.app_scope else "medium",
                claim_boundary="Client-side object containing binding semantics reaches a server-facing call; field-to-wire serialization is not assumed beyond the visible object boundary.",
            ))

        # Endpoint -> connection/request construction.
        if direct_endpoint:
            endpoint = choose_endpoint(endpoint_refs) if endpoint_refs else "endpoint_variable"
            role = endpoint_service_role(line + " " + endpoint)
            rows.append(Linkage(
                sample_id=sample_id, category=category,
                evidence_level="E3_direct_value_to_sink",
                linkage_type="endpoint_to_" + stype,
                binding_semantic="endpoint",
                service_role=role,
                endpoint=normalize_endpoint(endpoint)[0] if endpoint != "endpoint_variable" else endpoint,
                file=method.file, method=method.key,
                source_line=line_no, sink_line=line_no,
                source_expression=endpoint,
                sink_call=line[:300],
                path=f"endpoint -> {stype}",
                confidence="high" if method.app_scope else "medium",
                claim_boundary="Endpoint is directly used in client-side connection/request construction; server availability is not inferred.",
            ))

        # Co-occurrence only.  Keep as E1 and only when no stronger row for the
        # same sink/semantic has been created on this line.
        stronger = {(r.binding_semantic, r.sink_line) for r in rows if r.sink_line == line_no and r.evidence_level in {"E2_object_bound_to_sink", "E3_direct_value_to_sink"}}
        for semantic in sorted(method_semantics):
            if (semantic, line_no) in stronger:
                continue
            src_line, src_expr = first_source.get(semantic, (method.start_line, semantic))
            rows.append(Linkage(
                sample_id=sample_id, category=category,
                evidence_level="E1_lifecycle_cooccurrence",
                linkage_type=stype,
                binding_semantic=semantic,
                service_role=endpoint_service_role(line),
                endpoint="",
                file=method.file, method=method.key,
                source_line=src_line, sink_line=line_no,
                source_expression=src_expr,
                sink_call=line[:300],
                path=f"{semantic} ~same_method~ {stype}",
                confidence="medium" if method.app_scope else "low",
                claim_boundary="Binding semantics and a server-facing lifecycle call co-occur in one method, but direct value flow is not established.",
            ))

    return rows


def dedupe_linkages(rows: Iterable[Linkage]) -> List[Linkage]:
    rank = {"E0_artifact_only": 0, "E1_lifecycle_cooccurrence": 1, "E2_object_bound_to_sink": 2, "E3_direct_value_to_sink": 3}
    best: Dict[Tuple[str, str, str, int, str], Linkage] = {}
    for row in rows:
        key = (row.file, row.method, row.binding_semantic, row.sink_line, row.linkage_type)
        prev = best.get(key)
        if prev is None or rank[row.evidence_level] > rank[prev.evidence_level]:
            best[key] = row
    return sorted(best.values(), key=lambda r: (r.sample_id, r.file, r.sink_line, r.binding_semantic, r.linkage_type))


def scan_endpoints(corpus: Sequence[Tuple[str, str, bool]], sample_id: str, category: str, linked_endpoints: Set[str]) -> List[EndpointArtifact]:
    rows: List[EndpointArtifact] = []
    seen: Set[Tuple[str, str, int]] = set()
    for rel, text, app_scope in corpus:
        for line_no, line in enumerate(text.splitlines(), 1):
            for raw in extract_endpoint_literals(line):
                endpoint, scheme, host, port = normalize_endpoint(raw)
                key = (endpoint, rel, line_no)
                if not endpoint or key in seen:
                    continue
                seen.add(key)
                rows.append(EndpointArtifact(
                    sample_id=sample_id,
                    category=category,
                    endpoint=endpoint,
                    scheme=scheme,
                    host=host,
                    port=port,
                    service_role=endpoint_service_role(line + " " + endpoint),
                    file=rel,
                    line=line_no,
                    app_scope=int(app_scope),
                    connection_linked=int(endpoint in linked_endpoints),
                ))
    return rows


def process_sample_linkages_only(category: str, sample_id: str, sample_root: Path) -> Dict[str, List[dict]]:
    """Return only linkage rows consumed by TRACE.

    The full legacy routine also rescans every endpoint artifact, but TRACE already
    performs a separate provenance-aware endpoint pass.  Skipping the duplicate
    endpoint scan lowers worker memory/CPU without changing E1/E2/E3 linkage rows.
    """
    corpus = ti.build_text_corpus(sample_root)
    classes = ti.parse_source_tree(sample_root, corpus)
    del corpus
    linkages: List[Linkage] = []
    for cls in classes.values():
        for method in cls.methods:
            linkages.extend(scan_method_linkage(method, sample_id, category))
    linkages = dedupe_linkages(linkages)
    return {"linkages": [asdict(x) for x in linkages]}


def process_sample(category: str, sample_id: str, sample_root: Path) -> Dict[str, List[dict]]:
    corpus = ti.build_text_corpus(sample_root)
    classes = ti.parse_source_tree(sample_root, corpus)
    linkages: List[Linkage] = []
    for cls in classes.values():
        for method in cls.methods:
            linkages.extend(scan_method_linkage(method, sample_id, category))
    linkages = dedupe_linkages(linkages)
    linked_endpoints = {r.endpoint for r in linkages if r.endpoint and r.endpoint != "endpoint_variable" and r.evidence_level in {"E2_object_bound_to_sink", "E3_direct_value_to_sink"}}
    endpoints = scan_endpoints(corpus, sample_id, category, linked_endpoints)
    return {
        "linkages": [asdict(x) for x in linkages],
        "endpoints": [asdict(x) for x in endpoints],
    }


def discover_samples(root: Path) -> List[Tuple[str, str, Path]]:
    return ti.discover_samples(root)


def write_csv(path: Path, rows: Sequence[Mapping[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fields: List[str] = []
    for row in rows:
        for key in row:
            if key not in fields:
                fields.append(key)
    with path.open("w", newline="", encoding="utf-8") as handle:
        if not fields:
            handle.write("")
            return
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def summarize(linkages: Sequence[Mapping[str, object]], endpoints: Sequence[Mapping[str, object]]) -> Tuple[List[dict], dict]:
    by_sample: Dict[Tuple[str, str], List[Mapping[str, object]]] = defaultdict(list)
    eps_by_sample: Dict[Tuple[str, str], List[Mapping[str, object]]] = defaultdict(list)
    for row in linkages:
        by_sample[(str(row["category"]), str(row["sample_id"]))].append(row)
    for row in endpoints:
        eps_by_sample[(str(row["category"]), str(row["sample_id"]))].append(row)
    keys = sorted(set(by_sample) | set(eps_by_sample))
    app_rows: List[dict] = []
    for key in keys:
        category, sample_id = key
        lr = by_sample.get(key, [])
        er = eps_by_sample.get(key, [])
        strong = [r for r in lr if r.get("evidence_level") in {"E2_object_bound_to_sink", "E3_direct_value_to_sink"}]
        direct = [r for r in lr if r.get("evidence_level") == "E3_direct_value_to_sink"]
        semantics = sorted({str(r.get("binding_semantic")) for r in strong if r.get("binding_semantic") and r.get("binding_semantic") != "endpoint"})
        sink_types = sorted({str(r.get("linkage_type")) for r in strong})
        service_roles = sorted({str(r.get("service_role")) for r in strong if r.get("service_role")})
        app_rows.append({
            "sample_id": sample_id,
            "category": category,
            "endpoint_artifact_count": len(er),
            "connection_linked_endpoint_count": sum(int(r.get("connection_linked", 0) or 0) for r in er),
            "E1_lifecycle_cooccurrence_rows": sum(r.get("evidence_level") == "E1_lifecycle_cooccurrence" for r in lr),
            "E2_object_bound_to_sink_rows": sum(r.get("evidence_level") == "E2_object_bound_to_sink" for r in lr),
            "E3_direct_value_to_sink_rows": len(direct),
            "server_coupled_path_supported": int(bool(strong)),
            "binding_semantics": ";".join(semantics),
            "sink_types": ";".join(sink_types),
            "service_roles": ";".join(service_roles),
        })

    summary = {
        "analyzer_version": ANALYZER_VERSION,
        "sample_rows": len(app_rows),
        "samples_with_any_endpoint_artifact": sum(int(r["endpoint_artifact_count"] > 0) for r in app_rows),
        "samples_with_connection_linked_endpoint": sum(int(r["connection_linked_endpoint_count"] > 0) for r in app_rows),
        "samples_with_E2_or_E3_server_coupled_path": sum(int(r["server_coupled_path_supported"]) for r in app_rows),
        "samples_with_E3_direct_value_to_sink": sum(int(r["E3_direct_value_to_sink_rows"] > 0) for r in app_rows),
        "linkage_rows_by_level": dict(Counter(str(r.get("evidence_level")) for r in linkages)),
        "linkage_rows_by_type": dict(Counter(str(r.get("linkage_type")) for r in linkages)),
        "binding_semantics_E2_E3": dict(Counter(
            str(r.get("binding_semantic")) for r in linkages
            if r.get("evidence_level") in {"E2_object_bound_to_sink", "E3_direct_value_to_sink"}
            and r.get("binding_semantic") != "endpoint"
        )),
        "claim_boundary": "E2/E3 reconstruct client-side server coupling only. They do not prove server liveness or recover historical packet contents.",
    }
    return app_rows, summary


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--decompiled-root", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--category", choices=["meeting", "nfc", "all"], default="all")
    parser.add_argument("--max-samples", type=int, default=0)
    args = parser.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    all_linkages: List[dict] = []
    all_endpoints: List[dict] = []
    samples = discover_samples(args.decompiled_root)
    if args.category != "all":
        samples = [x for x in samples if x[0] == args.category]
    if args.max_samples:
        samples = samples[:args.max_samples]

    errors: List[dict] = []
    for idx, (category, sample_id, sample_root) in enumerate(samples, 1):
        try:
            result = process_sample(category, sample_id, sample_root)
            all_linkages.extend(result["linkages"])
            all_endpoints.extend(result["endpoints"])
            print(f"[{idx}/{len(samples)}] {category}/{sample_id}: linkages={len(result['linkages'])} endpoints={len(result['endpoints'])}", flush=True)
        except Exception as exc:
            errors.append({"category": category, "sample_id": sample_id, "error": repr(exc)})
            print(f"[{idx}/{len(samples)}] ERROR {category}/{sample_id}: {exc!r}", file=sys.stderr, flush=True)

    app_rows, summary = summarize(all_linkages, all_endpoints)
    write_csv(args.out / "TRACE_SERVER_LINKAGE_PATHS.csv", all_linkages)
    write_csv(args.out / "TRACE_SERVER_ENDPOINTS.csv", all_endpoints)
    write_csv(args.out / "TRACE_SERVER_LINKAGE_APP_SUMMARY.csv", app_rows)
    write_csv(args.out / "TRACE_SERVER_LINKAGE_ERRORS.csv", errors)
    (args.out / "TRACE_SERVER_LINKAGE_SUMMARY.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
