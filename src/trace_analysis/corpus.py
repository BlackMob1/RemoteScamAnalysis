from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterable
import re
import os

from .util import norm_bool, read_csv

# These names intentionally mirror the original TRACE server layout.  The old
# corpus used case/collection aliases rather than a newly created APK corpus.
CATEGORY_DIR_ALIASES = {
    'meeting': ('meeting', 'newmeeting', 'Meeting', 'NewMeeting'),
    'nfc': ('NFC', 'nfc', 'newNFC', 'newnfc'),
}


@dataclass
class Sample:
    sample_id: str
    set_name: str
    category: str
    input_path: Path
    apk_path: Path | None
    decompiled_root: Path | None
    md5: str = ''
    sha256: str = ''
    case_id: str = ''
    source_ref: str = ''
    include: int = 1
    exclusion_reason: str = ''
    label_origin: str = 'path'
    duplicate_paths: str = ''
    logical_sample_id: str = ''
    sample_stage: str = ''
    stage_order: str = ''
    raw_manifest_path: Path | None = None


class CorpusDiscoveryError(RuntimeError):
    pass

LEGACY_SAMPLE_ID_RE = re.compile(r'^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{64})$')
MAINTENANCE_DIR_RE = re.compile(r'(?:^[_\.]|backup|incomplete|failed|tmp|temp|cache|old|copy)', re.I)

def _legacy_candidate_name(name: str) -> bool:
    # The malicious static-pipeline sample directories are hash-named.  This
    # rejects maintenance trees observed in the original server corpus such as
    # _incomplete_jadx_outputs and <hash>.backup_before_..., without using
    # content/behavior as an inclusion criterion.
    return bool(LEGACY_SAMPLE_ID_RE.fullmatch(name))



def _labels_index(path: Path | None):
    """Index manual labels without assuming sample_id is globally unique.

    Priority during discovery is exact relative path, then physical-category +
    sample_id, then sample_id only when that ID occurs exactly once in the label
    file.  This keeps manual NFC→Meeting reclassification possible while
    avoiding an accidental decision being applied to two duplicate directories.
    """
    by_key = {}
    ambiguous_keys=set()
    by_rel = {}
    id_rows = {}
    global_id_rows = {}
    if not path:
        return by_key, {}, by_rel
    path=Path(path)
    if not path.is_file():
        raise CorpusDiscoveryError(f'labels file does not exist: {path}')
    for r in read_csv(path):
        sid = (r.get('sample_id') or r.get('md5') or r.get('sha256') or '').strip().lower()
        rel = (r.get('relative_path') or r.get('path') or '').strip().replace('\\', '/')
        cat = (r.get('source_category') or r.get('physical_category') or '').strip().lower()
        # If source_category is absent, a category column may be either the current
        # category or the requested new category.  Use it as a physical-key hint
        # only when there is no explicit reclassification marker.
        if not cat and not str(r.get('reclassify_from') or '').strip():
            cat = (r.get('category') or '').strip().lower()
        if sid:
            id_rows.setdefault(sid, []).append(r)
            if cat in {'meeting','nfc'}:
                key=(cat,sid)
                if key in by_key and by_key[key] != r:
                    prior=by_key[key]
                    if rel and (prior.get('relative_path') or prior.get('path')):
                        by_key.pop(key);ambiguous_keys.add(key)
                    else:raise CorpusDiscoveryError(f'duplicate labels for {cat}/{sid}; use distinct relative_path rows')
                elif key not in ambiguous_keys:by_key[key]=r
                elif not rel:raise CorpusDiscoveryError(f'ambiguous unscoped labels for {cat}/{sid}')
            if not rel and cat not in {'meeting','nfc'}:
                global_id_rows.setdefault(sid, []).append(r)
        if rel:
            if rel in by_rel and by_rel[rel] != r:
                raise CorpusDiscoveryError(f'duplicate labels for relative_path={rel}')
            by_rel[rel]=r
    unique_by_id={sid:rows[0] for sid,rows in global_id_rows.items() if len(rows)==1 and len(id_rows.get(sid,[]))==1}
    return by_key, unique_by_id, by_rel


def _apply(s: Sample, r: dict | None):
    if not r:
        return s
    s.set_name = (r.get('set_name') or s.set_name).lower().strip()
    s.category = (r.get('category') or s.category).lower().strip()
    s.case_id = r.get('case_id', '')
    s.source_ref = r.get('source_ref', '')
    if r.get('raw_manifest_path'):
        p=Path(r['raw_manifest_path']).expanduser()
        if not p.is_absolute() or not p.is_file():raise CorpusDiscoveryError('raw_manifest_path must be an existing absolute path')
        s.raw_manifest_path=p.resolve()
    s.logical_sample_id = (r.get('logical_sample_id') or '').strip()
    s.sample_id = (r.get('observation_id') or s.sample_id).strip()
    s.sample_stage = (r.get('sample_stage') or '').strip()
    s.stage_order = (r.get('stage_order') or '').strip()
    s.include = norm_bool(r.get('include'), 1)
    s.exclusion_reason = r.get('exclusion_reason', '')
    s.label_origin = 'labels.csv'
    return s


def _sample_children(category_dir: Path) -> Iterable[Path]:
    """Yield immediate decompiled sample directories.

    The legacy corpus is category/<sample_id>/..., and the analyzer itself can
    consume JADX-, apktool-, or mixed static-pipeline outputs recursively.  We
    therefore do *not* require sources/ or resources/ to exist here: native/AOT
    dominant samples can still be valid analysis targets.
    """
    try:
        children = sorted(category_dir.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        return []
    return [p for p in children if p.is_dir()]


def discover(
    input_root: Path,
    labels: Path | None = None,
    default_set_name: str = 'malicious',
    default_category: str | None = None,
):
    """Discover an already-decompiled TRACE corpus.

    Primary/production layout (the original server layout):

      dataset/decompiled/
        meeting/<sample_id>/
        newmeeting/<sample_id>/
        NFC/<sample_id>/
        newNFC/<sample_id>/

    Upper/lower-case compatibility aliases may be symlinks.  The same resolved
    directory is de-duplicated.  If the *same category/sample_id* resolves to
    two genuinely different directories, discovery fails instead of silently
    choosing one, because that ambiguity would make measurement denominators and
    per-sample evidence non-reproducible.

    A generic fallback is retained for synthetic/tests and manually prepared
    corpora containing .../<meeting|nfc>/<sample>/sources|resources, but raw APK
    files are deliberately ignored: TRACE is a decompiled-directory pipeline.
    """
    input_root = input_root.resolve()
    if not input_root.is_dir():
        raise CorpusDiscoveryError(f'decompiled root does not exist: {input_root}')

    by_key, unique_by_id, by_rel = _labels_index(labels)
    if default_category not in {None, 'meeting', 'nfc'}:
        raise CorpusDiscoveryError('category must be meeting or nfc')
    set_name_default = (default_set_name or 'malicious').lower().strip()

    candidates: list[tuple[str, Path, str]] = []  # category, path, alias
    alias_dirs_seen = False
    for category, aliases in CATEGORY_DIR_ALIASES.items():
        for alias in aliases:
            d = input_root / alias
            if not d.is_dir():
                continue
            alias_dirs_seen = True
            for child in _sample_children(d):
                rel = str(child.relative_to(input_root)).replace('\\','/')
                sid_key=child.name.lower()
                explicit = rel in by_rel or (category,sid_key) in by_key or sid_key in unique_by_id
                # Legacy malicious corpus uses MD5/SHA directory IDs.  Do not
                # let backup/incomplete/maintenance directories inflate the
                # corpus denominator.  Explicit labels can opt in a non-hash
                # sample if the upstream pipeline ever uses another ID scheme.
                if set_name_default == 'malicious' and not explicit and not default_category and not _legacy_candidate_name(child.name):
                    continue
                candidates.append((category, child, alias))

    # Generic fallback, useful for benign controls/test fixtures whose parent
    # tree already contains malicious/benign and meeting/nfc labels.
    if not alias_dirs_seen:
        roots=[]
        # Walk only directory names; prune a detected sample root so deep assets
        # cannot fail discovery and nested SDK folders cannot become samples.
        for current, dirs, files in os.walk(input_root, followlinks=False):
            dirs.sort(); p=Path(current)
            rel=str(p.relative_to(input_root)).replace('\\','/')
            if {'sources','resources','smali','lib','assets'} & set(dirs) or 'AndroidManifest.xml' in files or any(Path(f).suffix.lower() in {'.so','.dex'} for f in files) or rel in by_rel:
                roots.append(p);dirs[:]=[]
        for p in roots:
            rel_parts = [x.lower() for x in p.relative_to(input_root).parts]
            rel=str(p.relative_to(input_root)).replace('\\','/')
            label=by_rel.get(rel) or unique_by_id.get(p.name.lower())
            cats={cat for (cat,sid) in by_key if sid==p.name.lower()}
            explicit_cat=(label or {}).get('category') or (next(iter(cats)) if len(cats)==1 else '')
            if 'nfc' in rel_parts:
                cat = 'nfc'
            elif 'meeting' in rel_parts:
                cat = 'meeting'
            elif explicit_cat in {'meeting','nfc'}:
                cat=explicit_cat
            elif default_category:
                cat=default_category
            else:
                raise CorpusDiscoveryError(f'unclassified sample root: {p}; supply --category meeting|nfc or labels.csv')
            # Do not accidentally take a parent directory if it itself merely
            # contains sample roots.
            nested = False
            try:
                for q in p.iterdir():
                    if q.is_dir() and ((q / 'sources').is_dir() or (q / 'resources').is_dir()):
                        nested = True
                        break
            except OSError:
                pass
            if not nested:
                candidates.append((cat, p, p.parent.name))

    # Resolve alias/symlink duplicates and detect real ambiguity by
    # category/sample_id.
    unique_by_key: dict[tuple[str, str], tuple[Path, list[str]]] = {}
    for category, path, alias in candidates:
        sid = path.name
        resolved = path.resolve()
        rel = str(path.relative_to(input_root)).replace('\\', '/')
        label=by_rel.get(rel) or by_key.get((category,sid.lower())) or unique_by_id.get(sid.lower())
        key = (category, str((label or {}).get('observation_id') or sid).strip().lower())
        if key not in unique_by_key:
            unique_by_key[key] = (resolved, [rel])
            continue
        prior, paths = unique_by_key[key]
        if prior != resolved and not prior.samefile(resolved):
            raise CorpusDiscoveryError(
                f'ambiguous decompiled sample {category}/{sid}: {prior} vs {resolved}'
            )
        paths.append(rel)

    out: list[Sample] = []
    for (category, _sid_key), (resolved, paths) in sorted(unique_by_key.items()):
        sid = resolved.name
        # Preserve an explicitly encoded benign/malicious parent when present;
        # otherwise use caller-provided role (malicious for the legacy root).
        low_parts = [x.lower() for x in resolved.parts]
        if 'benign' in low_parts:
            set_name = 'benign'
        elif 'malicious' in low_parts:
            set_name = 'malicious'
        else:
            set_name = set_name_default
        rel0 = paths[0]
        s = Sample(
            sample_id=sid,
            set_name=set_name,
            category=category,
            input_path=resolved,
            apk_path=None,
            decompiled_root=resolved,
            md5=sid.lower() if len(sid) == 32 and all(c in '0123456789abcdefABCDEF' for c in sid) else '',
            sha256=sid.lower() if len(sid) == 64 and all(c in '0123456789abcdefABCDEF' for c in sid) else '',
            duplicate_paths=';'.join(paths[1:]),
        )
        label_row = None
        # Exact physical path wins, then physical category+ID, then globally
        # unique ID. This is important when a manually reviewed sample is moved
        # from the NFC study category to Meeting.
        for rel_candidate in paths:
            if rel_candidate in by_rel:
                label_row = by_rel[rel_candidate]; break
        if not label_row:
            label_row = by_key.get((category,sid.lower()))
        if not label_row:
            label_row = unique_by_id.get(sid.lower())
        out.append(_apply(s, label_row))

    return out


def validate_included_digest_uniqueness(samples: Iterable[Sample]) -> None:
    """Reject double-counting/ambiguous logical identities in an included study set.

    The historical corpus is hash-named, but explicitly labelled non-hash IDs are
    supported.  Downstream Chapter 5/6 tables use ``sample_id`` as the external
    identifier, so two included entries with the same set/sample_id are never safe:
    even if they resolve to the same physical directory, counting that directory in
    both Meeting and NFC would corrupt denominators and sample-keyed evidence.
    """
    seen = {}
    for s in samples:
        if int(s.include or 0) != 1:
            continue
        if s.set_name not in {'malicious','benign'}:
            raise CorpusDiscoveryError(
                f'included sample {s.sample_id} has invalid set_name={s.set_name!r}; '
                'use malicious/benign in labels.csv'
            )
        if s.category not in {'meeting','nfc'}:
            raise CorpusDiscoveryError(
                f'included sample {s.sample_id} has invalid category={s.category!r}; '
                'use meeting/nfc in labels.csv'
            )
        key=(s.set_name, s.sample_id.lower())
        prior=seen.get(key)
        if prior is not None:
            raise CorpusDiscoveryError(
                f'included sample_id appears more than once in one study set: {key[0]}/{key[1]}: '
                f'{prior.category}:{prior.decompiled_root} vs {s.category}:{s.decompiled_root}; '
                'exclude/reclassify one copy explicitly in labels.csv before computing aggregate statistics'
            )
        seen[key]=s


def discovery_counts(input_root: Path) -> dict:
    """Cheap precheck counts without analyzing sample contents."""
    root = input_root.resolve()
    rows = {}
    for category, aliases in CATEGORY_DIR_ALIASES.items():
        seen = set()
        for alias in aliases:
            d = root / alias
            if not d.is_dir():
                continue
            for child in _sample_children(d):
                if not _legacy_candidate_name(child.name):
                    continue
                st=child.stat()
                seen.add((child.name.lower(), st.st_dev, st.st_ino))
        rows[category] = len(seen)
    rows['total_alias_entries'] = rows.get('meeting', 0) + rows.get('nfc', 0)
    return rows
