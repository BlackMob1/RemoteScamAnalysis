from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path

from .pipeline import run_pipeline, VERSION
from .infrastructure import reader_status
from .corpus import discovery_counts, discover, CorpusDiscoveryError, validate_included_digest_uniqueness

DEFAULT_BASE = Path.cwd()
DEFAULT_DECOMPILED_ROOT = DEFAULT_BASE / 'dataset' / 'decompiled'
DEFAULT_OUTPUT_DIR = DEFAULT_BASE / 'results'


def _first_existing(root: Path, names):
    for name in names:
        p = root / 'dataset/mmdb' / name
        if p.exists():
            return p
    return root / 'dataset/mmdb' / names[0]


def default_mmdb_paths(root: Path):
    city = _first_existing(root, ['GeoLite2-City.mmdb', 'dbip-city-lite.mmdb', 'custom-city.mmdb'])
    country = _first_existing(root, ['GeoLite2-Country.mmdb', 'dbip-country-lite.mmdb', 'custom-country.mmdb'])
    asn = _first_existing(root, ['GeoLite2-ASN.mmdb', 'dbip-asn-lite.mmdb', 'custom-asn.mmdb'])
    return city, country, asn


def _env_path(name: str, default: Path) -> Path:
    return Path(os.environ.get(name, str(default))).expanduser()


def main(argv=None):
    ap = argparse.ArgumentParser(prog='trace-analysis')
    sp = ap.add_subparsers(dest='cmd', required=True)

    r = sp.add_parser('run', help='analyze existing reverse-analysis/decompiled directories')
    r.add_argument('input_root', type=Path, nargs='?', default=_env_path('TRACE_DECOMPILED_ROOT', DEFAULT_DECOMPILED_ROOT))
    r.add_argument('output_dir', type=Path, nargs='?', default=_env_path('TRACE_OUTPUT_DIR', DEFAULT_OUTPUT_DIR))
    r.add_argument('--project-root', type=Path, default=Path(__file__).resolve().parents[2])
    r.add_argument('--labels', type=Path)
    r.add_argument('--set-name', choices=['malicious', 'benign'], default='malicious', help='role for roots without malicious/benign in the path')
    r.add_argument('--benign-root', type=Path, help='optional separate already-decompiled benign-control root')
    r.add_argument('--benign-labels', type=Path)
    r.add_argument('--validation-ground-truth', type=Path)
    r.add_argument('--jobs', type=int, default=max(1, min(10, os.cpu_count() or 1)))
    r.add_argument('--category', choices=['meeting','nfc'], help='explicit routing for uncategorized flat/mixed-depth roots; labels override')
    r.add_argument('--sample-timeout', type=float, default=float(os.environ.get('TRACE_SAMPLE_TIMEOUT_SECONDS','1800')), help='per-sample wall-clock seconds including worker startup, hashes and analysis (default 1800)')
    r.add_argument('--compare-with', type=Path, help='previous output directory or ch6_stage_snapshots.json')
    r.add_argument('--resume', action='store_true', help=f'reuse compatible per-sample v{VERSION} checkpoints in OUTPUT_DIR/checkpoints')
    r.add_argument('--archive', action='store_true')
    r.add_argument('--city-mmdb', type=Path)
    r.add_argument('--country-mmdb', type=Path)
    r.add_argument('--asn-mmdb', type=Path)
    r.add_argument('--external-reference', type=Path, help='bounded external news/case reference catalog for coverage validation')
    r.add_argument('--feature-baselines', type=Path, help='versioned reference capability CSV for Chapter 4.3 comparisons')

    p = sp.add_parser('precheck')
    p.add_argument('--project-root', type=Path, default=Path(__file__).resolve().parents[2])
    p.add_argument('--decompiled-root', type=Path, default=_env_path('TRACE_DECOMPILED_ROOT', DEFAULT_DECOMPILED_ROOT))
    p.add_argument('--labels', type=Path, help='optional labels.csv; allows explicit opt-in of non-hash sample directory IDs')
    p.add_argument('--category', choices=['meeting','nfc'])

    a = ap.parse_args(argv)

    if a.cmd == 'precheck':
        root = a.project_root.resolve()
        decomp = a.decompiled_root.expanduser().resolve()
        city, country, asn = default_mmdb_paths(root)
        discovery_status = 'MISSING_ROOT'
        discovery_error = ''
        counts = {'meeting': 0, 'nfc': 0, 'total_alias_entries': 0}
        if decomp.is_dir():
            try:
                discovered = discover(decomp, a.labels, default_set_name='malicious',default_category=a.category)
                if not discovered:raise CorpusDiscoveryError('no samples discovered')
                validate_included_digest_uniqueness(discovered)
                counts = {
                    'meeting': sum(1 for x in discovered if x.category == 'meeting'),
                    'nfc': sum(1 for x in discovered if x.category == 'nfc'),
                }
                counts['total_alias_entries'] = counts['meeting'] + counts['nfc']
                discovery_status = 'PASS'
            except CorpusDiscoveryError as exc:
                # Keep cheap counts for diagnostics, but fail precheck: silently
                # choosing between two real directories would corrupt denominators.
                counts = discovery_counts(decomp)
                discovery_status = 'FAIL_INPUT_AMBIGUITY'
                discovery_error = str(exc)
        checks = {
            'python': sys.version.split()[0],
            'python_stdlib_only': True,
            'third_party_python_required': False,
            'network_required': False,
            'project_root': str(root),
            'version': VERSION,
            'input_mode': 'existing_decompiled_directories',
            'jadx_required': False,
            'jadx_invoked': False,
            'default_decompiled_root': str(decomp),
            'decompiled_root_exists': decomp.is_dir(),
            'discovery_status': discovery_status,
            'discovery_error': discovery_error,
            'meeting_alias_entries': counts.get('meeting', 0),
            'nfc_alias_entries': counts.get('nfc', 0),
            'process_parallel_default': max(1, min(10, os.cpu_count() or 1)),
            'strings': bool(shutil.which('strings')),
            'unzip': bool(shutil.which('unzip')),
            'java_existing_environment': bool(shutil.which('java')),
            'keytool_existing_environment': bool(shutil.which('keytool')),
            'openssl_optional_fallback': bool(shutil.which('openssl')),
            'apksigner_optional': bool(shutil.which('apksigner')),
            **reader_status(city, asn, country),
        }
        for k, v in checks.items():
            print(f'{k}={v}')
        return 0 if decomp.is_dir() and discovery_status == 'PASS' else 2

    root = a.project_root.resolve()
    d_city, d_country, d_asn = default_mmdb_paths(root)
    city = a.city_mmdb or d_city
    country = a.country_mmdb or d_country
    asn = a.asn_mmdb or d_asn
    s = run_pipeline(
        a.input_root.expanduser().resolve(),
        a.output_dir.expanduser().resolve(),
        root,
        a.labels,
        a.validation_ground_truth,
        a.jobs,
        a.archive,
        city,
        asn,
        a.external_reference,
        country_mmdb=country,
        default_set_name=a.set_name,
        benign_root=a.benign_root.expanduser().resolve() if a.benign_root else None,
        benign_labels=a.benign_labels,
        resume=a.resume,
        sample_timeout=a.sample_timeout,default_category=a.category,compare_with=a.compare_with,
        feature_baselines=a.feature_baselines,
    )
    print(s)
    return 3 if s.get('analysis_errors') or s.get('analysis_partial_samples') or s.get('analysis_timeout_samples') else 0


if __name__ == '__main__':
    raise SystemExit(main())
