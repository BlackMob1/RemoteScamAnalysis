"""Dependency-free SVG heatmaps for Chapter 6 deployment measurements."""
from __future__ import annotations

import html
from collections import defaultdict
from pathlib import Path
from typing import Mapping, Sequence


def write_heatmap_svg(rows: Sequence[Mapping], path: Path, title: str, *, max_groups: int=24,
                      focus_disagreements: bool=False, focus_features: Sequence[str]=()) -> dict:
    """Render route/cluster prevalence, optionally showing only useful differences.

    The companion CSV remains the detailed table. Focused figures omit singleton
    groups, uniform cells, and features without any within-group disagreement.
    """
    grouped=defaultdict(dict)
    labels={}
    for row in rows:
        group=str(row.get('group_id') or '')
        feature=str(row.get('feature') or '')
        if not group or not feature:continue
        try:
            denominator=int(row.get('sample_count') or 0)
            numerator=int(row.get('sample_count_with_feature') or 0)
            rate=float(row.get('prevalence_pct')) if row.get('prevalence_pct') not in (None,'') else (100.0*numerator/denominator if denominator else 0.0)
        except (TypeError,ValueError):continue
        if denominator<0 or numerator<0 or numerator>denominator:continue
        grouped[group][feature]={'numerator':numerator,'denominator':denominator,'rate':max(0.0,min(100.0,rate))}
        labels[feature]=str(row.get('feature_label') or feature)
    features=[]
    for row in rows:
        f=str(row.get('feature') or '')
        if f in labels and f not in features:features.append(f)
    if not grouped or not features or not any(cell['denominator'] for cells in grouped.values() for cell in cells.values()):
        Path(path).write_text(_empty_svg(title,'No complete analyzed samples were available for this heatmap.'),encoding='utf-8')
        return {'status':'empty','group_count':len(grouped),'feature_count':len(features),'rendered_group_count':0}

    all_group_count=len(grouped)
    if focus_disagreements:
        selected=set(focus_features)
        features=[f for f in features if not selected or f in selected]
        varied_features=[f for f in features if any(
            int(cells.get(f,{}).get('denominator',0))>=2 and
            0<int(cells.get(f,{}).get('numerator',0))<int(cells.get(f,{}).get('denominator',0))
            for cells in grouped.values())]
        varied_groups=[group for group,cells in grouped.items() if any(
            int(cells.get(f,{}).get('denominator',0))>=2 and
            0<int(cells.get(f,{}).get('numerator',0))<int(cells.get(f,{}).get('denominator',0))
            for f in varied_features)]
        if not varied_features or not varied_groups:
            Path(path).write_text(_empty_svg(title,'No within-group differences were found among multi-sample groups for the selected traits.'),encoding='utf-8')
            return {'status':'no_within_group_disagreement','group_count':all_group_count,
                    'feature_count':0,'rendered_group_count':0,'scope':'multi-sample groups only'}
        features=varied_features
        grouped={group:grouped[group] for group in varied_groups}
        labels={feature:labels[feature] for feature in features}

    ordered=sorted(grouped,key=lambda group:(-max((v['denominator'] for v in grouped[group].values()),default=0),group))
    keep=ordered[:max(1,max_groups)]
    tail=ordered[len(keep):]
    display_groups=list(keep)
    if tail and not focus_disagreements:
        other=f'Other groups ({len(tail)})'
        display_groups.append(other)
        grouped[other]={}
        for feature in features:
            numerator=denominator=0
            for group in tail:
                cell=grouped[group].get(feature,{})
                numerator+=int(cell.get('numerator',0));denominator+=int(cell.get('denominator',0))
            grouped[other][feature]={'numerator':numerator,'denominator':denominator,
                'rate':100.0*numerator/denominator if denominator else 0.0}

    left=360;top=112;cell_w=122;row_h=34;right=40;bottom=74
    width=left+cell_w*len(features)+right
    height=top+row_h*len(display_groups)+bottom
    chunks=[f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="24" y="34" font-family="Arial,sans-serif" font-size="22" font-weight="600" fill="#172b3a">{html.escape(title)}</text>',
        ('<text x="24" y="60" font-family="Arial,sans-serif" font-size="12" fill="#536674">Percentages count static evidence recovered by TRACE; only within-group differences are shown. Hover for exact counts.</text>'
         if focus_disagreements else '<text x="24" y="60" font-family="Arial,sans-serif" font-size="12" fill="#536674">Cell color and label show the percentage of complete samples in that group; exact numerator/denominator are in the companion CSV.</text>'),
        '<text x="24" y="81" font-family="Arial,sans-serif" font-size="11" fill="#536674">A missing candidate means no static evidence was recovered; repeated host patterns do not prove a shared live backend.</text>']
    for col,feature in enumerate(features):
        x=left+col*cell_w+cell_w/2
        label=labels[feature]
        display=label if len(label)<=19 else label[:17]+'…'
        chunks.append(f'<text x="{x}" y="{top-14}" text-anchor="middle" font-family="Arial,sans-serif" font-size="10" fill="#263844"><title>{html.escape(label)}</title>{html.escape(display)}</text>')
    for index,group in enumerate(display_groups):
        y=top+index*row_h
        denominator=max((int(v.get('denominator',0)) for v in grouped[group].values()),default=0)
        group_label=f'{group} (n={denominator})' if focus_disagreements else group
        display=group_label if len(group_label)<=46 else group_label[:43]+'…'
        chunks.append(f'<text x="{left-12}" y="{y+20}" text-anchor="end" font-family="Arial,sans-serif" font-size="11" fill="#263844"><title>{html.escape(group)}</title>{html.escape(display)}</text>')
        for col,feature in enumerate(features):
            x=left+col*cell_w
            cell=grouped[group].get(feature,{'numerator':0,'denominator':0,'rate':0.0})
            mixed=(int(cell.get('denominator',0))>=2 and 0<int(cell.get('numerator',0))<int(cell.get('denominator',0)))
            shown=bool(cell['denominator']) and (not focus_disagreements or mixed)
            color=_color(float(cell['rate'])) if shown else '#f1f3f5'
            pct=f"{float(cell['rate']):.0f}%" if shown else '—'
            title_text=f"{group} · {labels[feature]}: {cell['numerator']}/{cell['denominator']} complete samples ({float(cell['rate']):.1f}%)"
            chunks.append(f'<rect x="{x+2}" y="{y+2}" width="{cell_w-4}" height="{row_h-4}" rx="3" fill="{color}" stroke="#ffffff" data-numerator="{cell["numerator"]}" data-denominator="{cell["denominator"]}"><title>{html.escape(title_text)}</title></rect>')
            chunks.append(f'<text x="{x+cell_w/2}" y="{y+21}" text-anchor="middle" font-family="Arial,sans-serif" font-size="11" fill="#172b3a">{pct}</text>')
    legend_y=height-36
    chunks.append(f'<text x="24" y="{legend_y+4}" font-family="Arial,sans-serif" font-size="11" fill="#536674">Prevalence</text>')
    for i,pct in enumerate((0,25,50,75,100)):
        x=105+i*76
        chunks.append(f'<rect x="{x}" y="{legend_y-10}" width="34" height="14" fill="{_color(pct)}"/>')
        chunks.append(f'<text x="{x+40}" y="{legend_y+2}" font-family="Arial,sans-serif" font-size="10" fill="#536674">{pct}%</text>')
    chunks.append('</svg>')
    Path(path).write_text('\n'.join(chunks),encoding='utf-8')
    return {'status':'rendered','group_count':all_group_count if focus_disagreements else len(ordered),'rendered_group_count':len(display_groups),
        'feature_count':len(features),'collapsed_group_count':len(tail),'width':width,'height':height,
        'excluded_uniform_group_count':max(0,all_group_count-len(ordered)) if focus_disagreements else 0,
        'within_group_disagreements_only':bool(focus_disagreements),
        'scale':'within-group prevalence among complete samples; 0–100%'}


def _color(value: float) -> str:
    """Linear pale-gray to teal interpolation, bounded to a percentage."""
    value=max(0.0,min(100.0,float(value)))/100.0
    start=(242,246,247);end=(29,112,132)
    rgb=tuple(round(a+(b-a)*value) for a,b in zip(start,end))
    return '#%02x%02x%02x'%rgb


def _empty_svg(title: str, note: str) -> str:
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="220" viewBox="0 0 1200 220">'
            '<rect width="100%" height="100%" fill="#fff"/>'
            f'<text x="30" y="48" font-family="Arial,sans-serif" font-size="22">{html.escape(title)}</text>'
            f'<text x="30" y="92" font-family="Arial,sans-serif" font-size="14">{html.escape(note)}</text></svg>')
