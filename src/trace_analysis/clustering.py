from __future__ import annotations
from collections import defaultdict

GENERIC_SUBTYPES={
    '', 'Unresolved/custom residual','WebRTC substrate only','NFC unresolved/low-signal',
    'Local NFC implementation','AOSP NFC service lineage','AOSP NFC service-derived remote-forwarding'
}

def _set(s):return {x for x in str(s or '').split(';') if x}

def jaccard(a,b):
    a=_set(a);b=_set(b)
    if not a and not b:return None  # no evidence, not perfect similarity
    return len(a&b)/len(a|b) if a|b else None

def similarity_detail(a,b,weights):
    """Evidence-normalized similarity.

    Missing-on-both features contribute no evidence. This prevents unresolved/empty
    samples from becoming a false high-similarity group. A generic subtype equal to
    the core is also not treated as independent evidence.
    """
    parts={};used_weight=0.0;weighted=0.0
    for name,key in [('native','normalized_native_profile'),('workflow','workflow_signature'),('tokens','stable_code_tokens')]:
        sc=jaccard(a.get(key),b.get(key))
        if sc is None:continue
        parts[name]=sc;weighted+=weights[name]*sc;used_weight+=weights[name]
    sa=str(a.get('subtype_seed') or '');sb=str(b.get('subtype_seed') or '')
    ca=str(a.get('tech_core') or '');cb=str(b.get('tech_core') or '')
    subtype_informative=bool(sa and sb and sa not in GENERIC_SUBTYPES and sb not in GENERIC_SUBTYPES and (sa!=ca or sb!=cb))
    if subtype_informative:
        sc=1.0 if sa==sb else 0.0
        parts['subtype']=sc;weighted+=weights['subtype']*sc;used_weight+=weights['subtype']
    score=weighted/used_weight if used_weight else 0.0
    informative=sum(1 for k,v in parts.items() if k!='subtype' or subtype_informative)
    return score,used_weight,informative,parts

def similarity(a,b,weights):return similarity_detail(a,b,weights)[0]

def complete_link(rows,threshold=0.72,weights=None,min_size=2,min_evidence_weight=0.45,min_comparable_features=2):
    weights=weights or {'native':0.34,'workflow':0.24,'tokens':0.24,'subtype':0.18}
    groups=[];audit=[]
    by=defaultdict(list)
    for r in rows:by[(str(r.get('category','')),str(r.get('tech_core','')))].append(r)
    for (category,core),items in sorted(by.items()):
        clusters=[[r] for r in sorted(items,key=lambda x:(x.get('set_name',''),x.get('category',''),x['sample_id']))]
        changed=True
        while changed:
            changed=False;best=None
            for i in range(len(clusters)):
                for j in range(i+1,len(clusters)):
                    details=[similarity_detail(a,b,weights) for a in clusters[i] for b in clusters[j]]
                    # complete-link: every cross-pair must have enough comparable evidence.
                    valid=all(w>=min_evidence_weight and nf>=min_comparable_features for _,w,nf,_ in details)
                    if not valid:continue
                    score=min(x[0] for x in details)
                    if score>=threshold and (best is None or score>best[0] or (score==best[0] and (i,j)<best[1:])):best=(score,i,j)
            if best:
                score,i,j=best;clusters[i]=clusters[i]+clusters[j];clusters.pop(j);changed=True
        for idx,c in enumerate(clusters,1):
            gid=f'{category}:{core}::G{idx:03d}'
            pair_details=[similarity_detail(c[i],c[j],weights) for i in range(len(c)) for j in range(i+1,len(c))]
            if len(c)<min_size:
                confirmed=0;reason=f'group_size_below_min_{min_size}'
            elif pair_details and not all(w>=min_evidence_weight and nf>=min_comparable_features for _,w,nf,_ in pair_details):
                confirmed=0;reason='insufficient_comparable_technical_evidence'
            else:
                confirmed=1;reason=''
            for r in c:
                groups.append({'sample_id':r['sample_id'],'set_name':r.get('set_name',''),'category':r.get('category',''),'tech_core':core,'technical_sublineage_candidate':gid,'group_size':len(c),'group_confirmed':confirmed,'failure_reason':reason})
            scores=[x[0] for x in pair_details]
            eweights=[x[1] for x in pair_details]
            audit.append({'candidate_group':gid,'category':category,'tech_core':core,'size':len(c),'confirmed':confirmed,'failure_reason':reason,'min_internal_similarity':min(scores) if scores else 1.0,'mean_internal_similarity':sum(scores)/len(scores) if scores else 1.0,'min_evidence_weight':min(eweights) if eweights else 0.0,'threshold':threshold,'required_evidence_weight':min_evidence_weight,'required_comparable_features':min_comparable_features,'members':';'.join(f"{x.get('set_name','')}:{x.get('category','')}:{x['sample_id']}" for x in c)})
    config={'method':'deterministic complete-link agglomerative clustering within category + tech_core','threshold':threshold,'minimum_group_size':min_size,'minimum_pair_evidence_weight':min_evidence_weight,'minimum_comparable_features':min_comparable_features,'weights':weights,'missing_feature_policy':'missing on both contributes no similarity/evidence','subtype_policy':'generic/core-equal subtype is not independent evidence','excluded_features':['IP','domain','port','package name','app label','MainActivity','certificate','icon','packaging/protector profile'],'claim_boundary':'technical_sublineage_candidate is not a gang/developer attribution; version/config/visible identity are reported separately and do not silently drive clustering'}
    return groups,audit,config

def _group(rows,key):
    d=defaultdict(list)
    for r in rows:d[r.get(key,'')].append(r)
    return d

def _sample_key(r):
    return (str(r.get('set_name','')),str(r.get('category','')),str(r.get('sample_id','')))


def same_name_diff_impl(identity,assign):
    """Strong table: only confirmed technical sublineages participate."""
    amap={_sample_key(r):r for r in assign if int(r.get('group_confirmed') or 0)==1};d=defaultdict(list)
    for r in identity:
        name=str(r.get('application_label','') or '').strip(); key=_sample_key(r);category=str(r.get('category',''))
        if name and key in amap:d[(category,name)].append((key,amap[key]['technical_sublineage_candidate'],r.get('tech_core','')))
    out=[]
    for (category,name),v in d.items():
        impl=sorted({x[1] for x in v})
        if len(impl)>1:
            out.append({'category':category,'application_label':name,'sample_count':len(v),'implementation_count':len(impl),'implementations':';'.join(impl),'sample_ids':';'.join(x[0][2] for x in v),'claim_boundary':'exact display-name match within the same study category across >=2 confirmed technical sublineages; not actor attribution'})
    return sorted(out,key=lambda x:(x['category'],-x['sample_count'],x['application_label']))


def same_impl_diff_name(identity,assign):
    """Strong table: only confirmed technical sublineages participate."""
    imap={_sample_key(r):r for r in identity};d=defaultdict(list)
    for a in assign:
        if int(a.get('group_confirmed') or 0)!=1:continue
        key=_sample_key(a)
        if key in imap:
            nm=str(imap[key].get('application_label','') or '').strip();d[a['technical_sublineage_candidate']].append((key,nm))
    out=[]
    for impl,v in d.items():
        names=sorted({x[1] for x in v if x[1]})
        if len(names)>1:
            category=v[0][0][1] if v else ''
            out.append({'category':category,'technical_sublineage_candidate':impl,'sample_count':len(v),'name_count':len(names),'application_labels':';'.join(names),'sample_ids':';'.join(x[0][2] for x in v),'claim_boundary':'multiple exact display names within one confirmed technical sublineage in one study category; not actor attribution'})
    return sorted(out,key=lambda x:(x['category'],-x['sample_count'],x['technical_sublineage_candidate']))
