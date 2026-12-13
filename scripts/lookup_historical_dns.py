#!/usr/bin/env python3
"""Query VirusTotal domain resolution history and enrich resolved IPs locally.

This is optional: it needs VT_API_KEY and external network access. It never
uploads APKs or source code. VirusTotal may add queried indicators to its own
dataset; see the API documentation before using this mode on sensitive domains.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from trace_analysis.infrastructure import enrich, reader_status  # noqa: E402

API_HOST = 'www.virustotal.com'
API_ROOT = f'https://{API_HOST}/api/v3'
TERMINAL_CACHE_STATES = {'ok', 'no_history', 'not_found'}
DOMAIN_LABEL = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$', re.I)


def normalize_domain(value: str) -> str:
    raw = (value or '').strip().rstrip('.').lower()
    if not raw or len(raw) > 253 or any(ch in raw for ch in '/:@?#[]{}* '):
        return ''
    try:
        raw = raw.encode('idna').decode('ascii')
    except UnicodeError:
        return ''
    if '.' not in raw or any(not DOMAIN_LABEL.fullmatch(label) for label in raw.split('.')):
        return ''
    try:
        ipaddress.ip_address(raw)
        return ''
    except ValueError:
        return raw


def source_domains(path: Path):
    by_domain = defaultdict(lambda: {'samples': set(), 'cohorts': defaultdict(set)})
    with path.open(encoding='utf-8-sig', newline='') as f:
        for row in csv.DictReader(f):
            if (row.get('endpoint_kind') or '').strip().lower() not in {'domain', 'hostname'}:
                continue
            domain = normalize_domain(row.get('host') or row.get('domain') or '')
            if not domain:
                continue
            sid = (row.get('sample_id') or '').strip()
            set_name = (row.get('set_name') or '').strip() or 'malicious'
            category = (row.get('category') or '').strip()
            if sid:
                by_domain[domain]['samples'].add(sid)
                by_domain[domain]['cohorts'][(set_name, category)].add(sid)
    return by_domain


def load_cache(path: Path):
    cached = {}
    if not path.is_file():
        return cached
    with path.open(encoding='utf-8') as f:
        for line in f:
            try:
                item = json.loads(line)
                domain = item.get('domain')
                if domain:
                    cached[domain] = item
            except (ValueError, TypeError):
                continue
    return cached


def _request_json(url: str, api_key: str, timeout: float, min_interval: float,
                  last_request: list[float]):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != 'https' or parsed.hostname != API_HOST or not parsed.path.startswith('/api/v3/'):
        raise ValueError('refusing non-VirusTotal API pagination URL')
    for attempt in range(3):
        wait = min_interval - (time.monotonic() - last_request[0])
        if wait > 0:
            time.sleep(wait)
        req = urllib.request.Request(url, headers={
            'accept': 'application/json',
            'x-apikey': api_key,
            'user-agent': 'TRACE historical-dns-enrichment',
        })
        last_request[0] = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=timeout) as response:
                return json.loads(response.read().decode('utf-8')), response.status
        except urllib.error.HTTPError as exc:
            if exc.code == 429 and attempt < 2:
                header = exc.headers.get('Retry-After', '')
                try:
                    delay = max(1, min(120, int(header)))
                except (ValueError, TypeError):
                    delay = max(15, min_interval)
                time.sleep(delay)
                continue
            if exc.code in {401, 403, 404}:
                return {}, exc.code
            return {}, exc.code
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, UnicodeError):
            if attempt == 2:
                return {}, 0
            time.sleep(min(5 * (attempt + 1), 10))
    return {}, 0


def fetch_domain(domain: str, api_key: str, timeout: float, min_interval: float,
                 max_pages: int, last_request: list[float]):
    url = f'{API_ROOT}/domains/{urllib.parse.quote(domain, safe=".-")}/resolutions?limit=40'
    records = []
    pages = 0
    status = 'ok'
    while url and pages < max_pages:
        body, code = _request_json(url, api_key, timeout, min_interval, last_request)
        if code != 200:
            status = {401:'unauthorized', 403:'forbidden_or_quota', 404:'not_found', 0:'network_error'}.get(code, f'http_{code}')
            break
        pages += 1
        data = body.get('data', []) if isinstance(body, dict) else []
        if not isinstance(data, list):
            status = 'malformed_response'
            break
        for item in data:
            attrs = item.get('attributes') if isinstance(item, dict) else None
            if not isinstance(attrs, dict):
                continue
            ip = str(attrs.get('ip_address') or '').strip()
            try:
                ip = str(ipaddress.ip_address(ip))
            except ValueError:
                continue
            epoch = attrs.get('date')
            try:
                epoch = int(epoch)
                observed = dt.datetime.fromtimestamp(epoch, dt.timezone.utc).isoformat()
            except (ValueError, TypeError, OverflowError, OSError):
                epoch = ''
                observed = ''
            records.append({
                'resolved_host': str(attrs.get('host_name') or domain).strip().lower(),
                'ip': ip,
                'observed_at_epoch': epoch,
                'observed_at_utc': observed,
                'resolver': str(attrs.get('resolver') or ''),
            })
        nxt = ((body.get('links') or {}).get('next') if isinstance(body, dict) else None)
        url = nxt if isinstance(nxt, str) and nxt else ''
        if url and pages >= max_pages:
            status = 'page_limit_reached'
    if status == 'ok' and not records:
        status = 'no_history'
    return {'domain': domain, 'status': status, 'pages': pages, 'records': records,
            'checked_at_utc': dt.datetime.now(dt.timezone.utc).isoformat()}


def write_csv(path: Path, rows, fields):
    with path.open('w', encoding='utf-8-sig', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction='ignore')
        writer.writeheader()
        writer.writerows(rows)


def repack_results(output: Path, archive: Path):
    if not archive:
        return
    archive.parent.mkdir(parents=True, exist_ok=True)
    temp = archive.with_suffix(archive.suffix + '.tmp')
    with zipfile.ZipFile(temp, 'w', zipfile.ZIP_DEFLATED, compresslevel=1, allowZip64=True) as z:
        for p in output.rglob('*'):
            if p.is_file() and p.name != 'RUN_STATUS.json' and '_work' not in p.parts:
                z.write(p, p.relative_to(output))
    with zipfile.ZipFile(temp) as z:
        bad = z.testzip()
        if bad:
            raise RuntimeError(f'results archive CRC failure: {bad}')
    temp.replace(archive)


def main(argv=None):
    ap = argparse.ArgumentParser(description='Query VT domain resolution history and GeoLite-enrich historical IPs.')
    ap.add_argument('--results', required=True, type=Path, help='TRACE output directory')
    ap.add_argument('--api-key', default=os.environ.get('VT_API_KEY'), help='defaults to VT_API_KEY environment variable')
    ap.add_argument('--delay-seconds', type=float, default=float(os.environ.get('TRACE_VT_DELAY_SECONDS', '15')),
                    help='minimum spacing between API requests (default 15s; tune to the account quota)')
    ap.add_argument('--max-pages', type=int, default=20, help='maximum history pages per domain (40 records/page)')
    ap.add_argument('--timeout', type=float, default=30)
    ns = ap.parse_args(argv)
    output = ns.results.expanduser().resolve()
    source = output / 'ch6_endpoint_inventory.csv'
    if not source.is_file():
        ap.error(f'missing TRACE endpoint inventory: {source}')
    if not ns.api_key:
        ap.error('set VT_API_KEY or pass --api-key; credentials are never stored in output')
    if ns.delay_seconds < 0 or ns.max_pages < 1 or ns.timeout <= 0:
        ap.error('delay must be >=0; max-pages and timeout must be positive')

    domains = source_domains(source)
    audit = output / 'audit'
    audit.mkdir(exist_ok=True)
    cache_path = audit / 'historical_dns_cache.jsonl'
    cached = load_cache(cache_path)
    last_request = [0.0]
    cache_path.parent.mkdir(parents=True, exist_ok=True)

    # Append one complete domain response at a time so an interrupted large
    # batch resumes without re-querying successfully completed domains.
    with cache_path.open('a', encoding='utf-8') as cache_file:
        for i, domain in enumerate(sorted(domains), 1):
            prior = cached.get(domain)
            if prior and prior.get('status') in TERMINAL_CACHE_STATES:
                continue
            item = fetch_domain(domain, ns.api_key, ns.timeout, ns.delay_seconds, ns.max_pages, last_request)
            cache_file.write(json.dumps(item, ensure_ascii=False, separators=(',', ':')) + '\n')
            cache_file.flush()
            os.fsync(cache_file.fileno())
            cached[domain] = item
            if item['status'] == 'unauthorized':
                print('ERROR: VirusTotal rejected VT_API_KEY (401); no key value was logged.', file=sys.stderr)
                break
            if i % 25 == 0 or i == len(domains):
                print(f'VT_HISTORY_PROGRESS domains={i}/{len(domains)} latest={item["status"]}')

    selected = {domain: cached.get(domain, {'domain':domain,'status':'not_queried','pages':0,'records':[]}) for domain in domains}
    domain_rows = []
    lookup_rows = []
    geo_inputs = []
    for domain, info in sorted(selected.items()):
        cohort_map = domains[domain]['cohorts']
        sample_ids = sorted(domains[domain]['samples'])
        domain_rows.append({
            'domain':domain, 'status':info.get('status',''), 'history_records':len(info.get('records') or []),
            'pages':info.get('pages',0), 'source_sample_count':len(sample_ids),
            'source_sample_ids':';'.join(sample_ids),
            'set_categories':';'.join(f'{s}:{c}' for s,c in sorted(cohort_map)),
            'checked_at_utc':info.get('checked_at_utc',''),
        })
        for record in info.get('records') or []:
            for (set_name, category), cohort_ids in sorted(cohort_map.items()):
                for sid in sorted(cohort_ids):
                    geo_inputs.append({'sample_id':sid,'set_name':set_name,'category':category,
                                       'endpoint_kind':'ip','host':record['ip'],'connection_linked':0})
                lookup_rows.append({
                    'query_domain':domain, 'resolved_host':record.get('resolved_host',''), 'ip':record['ip'],
                    'observed_at_epoch':record.get('observed_at_epoch',''),
                    'observed_at_utc':record.get('observed_at_utc',''), 'resolver':record.get('resolver',''),
                    'set_name':set_name, 'category':category, 'source_sample_count':len(cohort_ids),
                    'source_sample_ids':';'.join(sorted(cohort_ids)),
                })

    dbroot = ROOT / 'data' / 'mmdb'
    city, country, asn = (dbroot/'GeoLite2-City.mmdb', dbroot/'GeoLite2-Country.mmdb', dbroot/'GeoLite2-ASN.mmdb')
    geo = enrich(geo_inputs, city, asn, country) if geo_inputs else []
    geo_by_key = {(r['set_name'],r['category'],r['ip']):r for r in geo}
    for row in lookup_rows:
        g = geo_by_key.get((row['set_name'],row['category'],row['ip']),{})
        row.update({
            'ip_country':g.get('country',''), 'ip_country_iso_code':g.get('country_iso_code',''),
            'ip_asn':g.get('asn',''), 'ip_asn_organization':g.get('asn_organization',''),
            'geo_mmdb_source':g.get('geo_mmdb_source',''), 'asn_mmdb_source':g.get('asn_mmdb_source',''),
        })
    write_csv(output/'ch6_historical_dns.csv', lookup_rows, [
        'query_domain','resolved_host','ip','observed_at_epoch','observed_at_utc','resolver',
        'set_name','category','source_sample_count','source_sample_ids','ip_country','ip_country_iso_code',
        'ip_asn','ip_asn_organization','geo_mmdb_source','asn_mmdb_source'])
    write_csv(output/'ch6_historical_dns_domain_status.csv', domain_rows, [
        'domain','status','history_records','pages','source_sample_count','source_sample_ids','set_categories','checked_at_utc'])

    statuses = defaultdict(int)
    for row in domain_rows:
        statuses[row['status']] += 1
    summary = {
        'source': 'VirusTotal API v3 domain resolutions relationship',
        'source_documentation': 'https://docs.virustotal.com/reference/domain-object-resolutions',
        'queried_domains':len(domains), 'domain_status_counts':dict(sorted(statuses.items())),
        'resolution_rows':len(lookup_rows), 'unique_historical_ips':len({r['ip'] for r in lookup_rows}),
        'pages_per_domain_max':ns.max_pages, 'minimum_request_spacing_seconds':ns.delay_seconds,
        'api_key_written_to_results':False,
        'geolite_database_builds':{k:v for k,v in reader_status(city,asn,country).items() if k.endswith('_mmdb_build_utc')},
        'claim_boundary':'VirusTotal resolutions are observations in its dataset, not proof an app contacted the IP or that the IP hosted the service at that time. GeoLite ASN/country fields describe the bundled database version and do not establish historical ownership.',
        'privacy_notice':'VirusTotal states queried indicators can be added to its dataset; this mode should be used only for domains approved for external querying.',
    }
    (output/'ch6_historical_dns_summary.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    summary_path = output/'SUMMARY.json'
    archive = None
    if summary_path.is_file():
        try:
            trace_summary = json.loads(summary_path.read_text(encoding='utf-8'))
            trace_summary['historical_dns_enrichment'] = {
                'summary':'ch6_historical_dns_summary.json', 'records':'ch6_historical_dns.csv',
                'domain_status':'ch6_historical_dns_domain_status.csv', 'queried_domains':len(domains),
                'resolution_rows':len(lookup_rows),
            }
            summary_path.write_text(json.dumps(trace_summary,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
            archive_value = trace_summary.get('results_archive')
            if archive_value:
                archive = Path(archive_value)
        except (ValueError, OSError):
            pass
    if archive and archive.parent.exists():
        repack_results(output, archive)
    print('VT_HISTORY_COMPLETE', json.dumps({k:summary[k] for k in ('queried_domains','domain_status_counts','resolution_rows','unique_historical_ips')},ensure_ascii=False))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
