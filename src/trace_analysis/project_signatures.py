"""Project evidence in JS bundles and Flutter AOT; presence is not execution."""
import mmap, re, bisect
from .source_lex import lexical_spans

MARKERS = {
 'livekit': (rb'package:livekit_client/(?:src/[A-Za-z0-9_./-]+|livekit_client\.dart)',),
 'jitsi': (rb'\.initJitsiConference\s*(?:=|\()', rb'https?://jitsi\.org/(?:protocol/jigasi|meet/e2ee)', rb'org\.jitsi\.meet'),
 'webrtc': (rb'(?:new\s+RTCPeerConnection\s*\(|window\.RTCPeerConnection)', rb'\.createOffer\s*\('),
}


def project_signatures(path):
    """Scan whole files without allocating complete source/native string pools.

    A vendor needs all its canonical project groups. Generic relay/rendezvous,
    PeerConnection and similarly broad vocabulary never identify a vendor.
    """
    found=[]; suffix=path.suffix.lower()
    keys=('livekit',) if suffix=='.so' else ('jitsi','webrtc') if suffix in {'.js','.bundle'} else ()
    if not keys:return found
    try:
        with path.open('rb') as handle:
            if not path.stat().st_size:return found
            with mmap.mmap(handle.fileno(),0,access=mmap.ACCESS_READ) as data:
                for key in keys:
                    matches=[re.search(pattern,data) for pattern in MARKERS[key]]
                    if not all(matches):continue
                    if suffix!='.so':
                        # Latin-1 preserves one character per original byte, so
                        # lexer intervals and mmap offsets have identical units.
                        spans=list(lexical_spans(data[:].decode('latin1'),True))
                        starts=[a for a,b,kind in spans]
                        code_matches=matches[:1] if key=='jitsi' else matches
                        invalid=False
                        for m in code_matches:
                            index=bisect.bisect_right(starts,m.start())-1
                            if index>=0 and m.start()<spans[index][1]:invalid=True
                        if invalid:continue
                    for m in matches:
                        found.append((key,m.start(),m.group().decode('ascii','replace'),
                                      data[max(0,m.start()-60):m.end()+100].decode('utf-8','replace')))
    except (OSError,ValueError):pass
    return found
