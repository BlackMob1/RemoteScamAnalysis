#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build server-architecture evidence from existing analysis records.

This is an architecture-level supplement for native/AOT-dominant samples where
field-to-network data flow cannot be reconstructed from Java/Kotlin source.
It asks a narrower question: do identity/binding semantics and remote service
roles occur in the same implementation artifact (source file or native lib)?

Same-artifact co-location is stronger than independent corpus-wide keyword
counts, but it does not establish a value-to-network sink flow.
"""
from __future__ import annotations
import argparse, csv, json, re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Sequence, Set, Tuple

BINDING = {
    "device_id": re.compile(r"\bdevice[_-]?id\b", re.I),
    "remote_id": re.compile(r"\bremote[_-]?id\b", re.I),
    "peer_id": re.compile(r"\bpeer[_-]?id\b", re.I),
    "room_or_channel": re.compile(r"\broom(?:id|_id)?\b|\bchannel(?:id|_id|name)?\b", re.I),
    "session": re.compile(r"\bsession(?:id|_id)?\b", re.I),
    "token_or_auth": re.compile(r"\busersig\b|\baccessToken\b|\broomToken\b|\btoken\b", re.I),
}
SERVICE = {
    "rendezvous": re.compile(r"rendezvous|\bhbbs\b|id_server", re.I),
    "relay": re.compile(r"relay_server|\bhbbr\b|\brelay\b", re.I),
    "websocket": re.compile(r"websocket", re.I),
    "rtc_service": re.compile(r"TRTCCloud|RtcEngine|NERtc|ZegoExpressEngine|PeerConnection|TXLiteAV", re.I),
    "mqtt_broker_or_transport": re.compile(r"MqttClient|MqttAndroidClient|\bmqtt\b|broker", re.I),
}

def read_csv(path: Path) -> List[dict]:
    with path.open(newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))

def write_csv(path: Path, rows: Sequence[Mapping[str, object]]) -> None:
    fields=[]
    for r in rows:
        for k in r:
            if k not in fields: fields.append(k)
    with path.open('w', newline='', encoding='utf-8') as f:
        if not fields: return
        w=csv.DictWriter(f, fieldnames=fields); w.writeheader(); w.writerows(rows)

def parse_evidence(text: str) -> List[Tuple[str,str,str]]:
    out=[]
    for item in (text or '').split(';'):
        item=item.strip()
        if not item: continue
        parts=item.split(':')
        path=parts[0] if parts else ''
        out.append((path, item, parts[-1] if parts else ''))
    return out

def classify(entries, patterns):
    by=defaultdict(set)
    evidence=defaultdict(list)
    for path,item,_kind in entries:
        for name,rx in patterns.items():
            if rx.search(item):
                by[name].add(path)
                evidence[name].append(item)
    return by,evidence

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--plan', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    args=ap.parse_args(); args.out.mkdir(parents=True,exist_ok=True)
    rows=read_csv(args.plan)
    output=[]; pair_counts=Counter(); role_counts=Counter(); route_pair_counts=defaultdict(Counter)
    for r in rows:
        category=r.get('category','')
        if category == 'meeting':
            binding_entries=parse_evidence(r.get('meeting_binding_evidence',''))
            service_entries=parse_evidence(r.get('remote_transport_evidence',''))
        else:
            binding_entries=parse_evidence(r.get('relay_binding_evidence',''))
            service_entries=parse_evidence(r.get('relay_transport_evidence',''))
        bfiles,be=classify(binding_entries, BINDING)
        sfiles,se=classify(service_entries, SERVICE)
        pairs=[]
        for b,bf in bfiles.items():
            role_counts['binding:'+b]+=1
            for s,sf in sfiles.items():
                shared=sorted(bf & sf)
                if shared:
                    pair=f'{b}+{s}'
                    pairs.append(pair)
                    pair_counts[pair]+=1
                    route_pair_counts[r.get('primary_route','')][pair]+=1
        for s in sfiles: role_counts['service:'+s]+=1
        output.append({
            'category':r.get('category',''), 'sample_id':r.get('sample_id',''), 'primary_route':r.get('primary_route',''),
            'binding_roles':';'.join(sorted(bfiles)), 'service_roles':';'.join(sorted(sfiles)),
            'same_artifact_binding_service_pairs':';'.join(sorted(pairs)),
            'architecture_level_server_evidence':int(bool(pairs)),
            'claim_boundary':'Same implementation artifact contains binding and service-role evidence; no field-to-network sink flow is inferred.',
        })
    write_csv(args.out/'TRACE_SERVER_ARCHITECTURE_APP_SUMMARY.csv',output)
    by_category={}
    for category in sorted({r.get('category','') for r in output}):
        cr=[r for r in output if r.get('category')==category]
        cpair=Counter()
        for r in cr:
            for pair in str(r.get('same_artifact_binding_service_pairs','')).split(';'):
                if pair: cpair[pair]+=1
        by_category[category]={
            'samples':len(cr),
            'samples_with_architecture_level_server_evidence':sum(int(r['architecture_level_server_evidence']) for r in cr),
            'same_artifact_pair_counts':dict(cpair),
        }
    summary={
        'samples':len(rows),
        'samples_with_architecture_level_server_evidence':sum(int(r['architecture_level_server_evidence']) for r in output),
        'by_category':by_category,
        'role_counts':dict(role_counts),
        'same_artifact_pair_counts':dict(pair_counts),
        'route_pair_counts':{k:dict(v) for k,v in route_pair_counts.items() if v},
        'claim_boundary':'Architecture-level evidence only. Use trace_server_linkage.py E2/E3 results for binding/endpoint values reaching server-facing calls.',
    }
    (args.out/'TRACE_SERVER_ARCHITECTURE_SUMMARY.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps(summary,ensure_ascii=False,indent=2))
if __name__=='__main__': main()
