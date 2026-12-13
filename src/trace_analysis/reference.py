from __future__ import annotations
import re,unicodedata
from collections import defaultdict,Counter
from pathlib import Path
from .util import read_csv,write_csv,write_json

def _norm_name(s):
    s=unicodedata.normalize('NFKC',str(s or '')).strip().casefold()
    # Conservative normalization only: whitespace and visual separators.
    return re.sub(r'[\s_\-]+','',s)

def evaluate_external_reference(reference_path:Path|None, identity_rows, out_dir:Path):
    if not reference_path or not Path(reference_path).exists():return None
    refs=read_csv(Path(reference_path))
    rows=[r for r in identity_rows if r.get('set_name')=='malicious']
    by_md5=defaultdict(list);by_sha=defaultdict(list);by_pkg=defaultdict(list);by_label=defaultdict(list);by_norm=defaultdict(list)
    for r in rows:
        sid=r.get('sample_id','');md=str(r.get('md5','') or sid).lower();sha=str(r.get('sha256','')).lower();pkg=str(r.get('manifest_package','')).strip();lab=str(r.get('application_label','')).strip()
        if md:by_md5[md].append(r)
        if sha:by_sha[sha].append(r)
        if pkg:by_pkg[pkg].append(r)
        if lab:by_label[lab].append(r);by_norm[_norm_name(lab)].append(r)
    out=[]
    for i,ref in enumerate(refs,1):
        rid=ref.get('reference_id') or ref.get('report_id') or f'R{i:04d}'
        md=(ref.get('md5') or '').strip().lower();sha=(ref.get('sha256') or '').strip().lower();pkg=(ref.get('package_name') or ref.get('package') or '').strip()
        family=(ref.get('app_family') or ref.get('application_name') or ref.get('app_name') or '').strip()
        aliases=[x.strip() for x in re.split(r'[;|]',ref.get('aliases','') or '') if x.strip()]
        names=[x for x in [family,*aliases] if x]
        matched=[];level='none';basis=''
        if sha and by_sha.get(sha):matched=by_sha[sha];level='sha256';basis=sha
        elif md and by_md5.get(md):matched=by_md5[md];level='md5';basis=md
        elif pkg and by_pkg.get(pkg):matched=by_pkg[pkg];level='package_exact';basis=pkg
        else:
            exact=[]
            for n in names:exact.extend(by_label.get(n,[]))
            if exact:matched=exact;level='label_exact';basis=';'.join(names)
            else:
                norm=[]
                for n in names:norm.extend(by_norm.get(_norm_name(n),[]))
                if norm:matched=norm;level='label_normalized';basis=';'.join(names)
        uniq={r['sample_id']:r for r in matched};matched=list(uniq.values())
        out.append({**ref,'reference_id':rid,'app_family':family,'matched':int(bool(matched)),'match_level':level,'match_basis':basis,'matched_sample_count':len(matched),'matched_sample_ids':';'.join(sorted(x['sample_id'] for x in matched)),'matched_tech_cores':' | '.join(f'{k}:{n}' for k,n in Counter(x.get('tech_core','') for x in matched).most_common()),'claim_boundary':'coverage is against this bounded external reference catalog only; not all in-the-wild NFC/Meeting fraud'})
    fam=defaultdict(list)
    for r in out:
        name=(r.get('app_family') or '').strip()
        if name:fam[name].append(r)
    famrows=[]
    for name,v in sorted(fam.items()):
        famrows.append({'app_family':name,'reference_item_count':len(v),'covered':int(any(int(x['matched']) for x in v)),'matched_sample_ids':';'.join(sorted({sid for x in v for sid in str(x.get('matched_sample_ids','')).split(';') if sid})),'matched_tech_cores':' | '.join(sorted({x.get('matched_tech_cores','') for x in v if x.get('matched_tech_cores')})),'claim_boundary':'family coverage within bounded external reference catalog'})
    summary={'reference_items':len(out),'matched_reference_items':sum(int(x['matched']) for x in out),'named_families':len(famrows),'covered_named_families':sum(int(x['covered']) for x in famrows),'reference_item_coverage':sum(int(x['matched']) for x in out)/len(out) if out else None,'named_family_coverage':sum(int(x['covered']) for x in famrows)/len(famrows) if famrows else None,'claim_boundary':'Do not describe this as complete real-world coverage. It measures coverage of the independently constructed bounded reference catalog.'}
    write_csv(out_dir/'external_reference_coverage.csv',out)
    write_csv(out_dir/'external_reference_family_coverage.csv',famrows)
    write_json(out_dir/'external_reference_coverage_summary.json',summary)
    return summary
