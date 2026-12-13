#!/usr/bin/env python3
"""Merge cohort review decisions into a labels.csv accepted by TRACE.

Decision CSV columns (minimal): sample_id,include,category,exclusion_reason
Optional: set_name,case_id,source_ref,notes

The script never changes a sample that has no explicit decision row.
"""
from __future__ import annotations
import argparse, csv
from pathlib import Path


def read(path):
    with Path(path).open(newline='',encoding='utf-8-sig') as f: return list(csv.DictReader(f))


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('corpus_manifest',type=Path)
    ap.add_argument('review_decisions',type=Path)
    ap.add_argument('output_labels',type=Path)
    a=ap.parse_args()
    manifest=read(a.corpus_manifest); dec=read(a.review_decisions)
    dm={(r.get('sample_id') or r.get('md5') or '').strip().lower():r for r in dec if (r.get('sample_id') or r.get('md5'))}
    fields=['path','sample_id','set_name','category','case_id','source_ref','include','exclusion_reason','notes']
    out=[]
    for m in manifest:
        sid=m.get('sample_id','').lower(); d=dm.get(sid,{})
        apk=Path(m.get('apk_path',''))
        row={
            'path':'', # MD5 lookup is authoritative, path is intentionally optional for moved corpora.
            'sample_id':sid,
            'set_name':d.get('set_name') or d.get('set') or m.get('set_name',''),
            'category':d.get('category') or m.get('category',''),
            'case_id':d.get('case_id') or m.get('case_id',''),
            'source_ref':d.get('source_ref') or m.get('source_ref',''),
            'include':d.get('include') if str(d.get('include','')).strip()!='' else m.get('include','1'),
            'exclusion_reason':d.get('exclusion_reason') or m.get('exclusion_reason',''),
            'notes':d.get('notes',''),
        }
        out.append(row)
    a.output_labels.parent.mkdir(parents=True,exist_ok=True)
    with a.output_labels.open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(out)
    print(f'wrote {len(out)} rows -> {a.output_labels}')

if __name__=='__main__': main()
