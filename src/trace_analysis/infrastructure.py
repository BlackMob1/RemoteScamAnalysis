from __future__ import annotations
from pathlib import Path
from collections import defaultdict
import ipaddress
import datetime
from .mmdb_stdlib import open_database as open_mmdb, InvalidDatabaseError

MMDB_MARKER=b'\xab\xcd\xefMaxMind.com'


def _reader(path:Path|None):
    """Open MMDB using TRACE's standard-library reader; no third-party package."""
    if not path or not Path(path).exists():return None
    try:return open_mmdb(Path(path))
    except Exception:return None


def _get_name(obj,lang='zh-CN'):
    if not isinstance(obj,dict):return ''
    names=obj.get('names',{}) or {}
    return names.get(lang) or names.get('zh-CN') or names.get('zh') or names.get('en') or next(iter(names.values()),'')


def _raw_probe(path:Path|None, expected_tokens=()):
    """Cheap structural probe that does not require the maxminddb Python module.

    It is intentionally *not* called a successful lookup. It only verifies that the file
    has the MaxMind DB metadata marker and, when possible, an expected database-type token
    near the metadata block. Real usability is tested by opening it with TRACE's bundled standard-library reader.
    """
    p=Path(path) if path else None
    out={'file_present':bool(p and p.is_file()),'file_size':0,'metadata_marker_present':False,'database_type_guess':'','structurally_plausible':False}
    if not p or not p.is_file():return out
    try:
        out['file_size']=p.stat().st_size
        with p.open('rb') as f:
            n=min(out['file_size'],262144)
            f.seek(max(0,out['file_size']-n));tail=f.read(n)
        out['metadata_marker_present']=MMDB_MARKER in tail
        toks=[b'GeoLite2-City',b'GeoLite2-Country',b'GeoLite2-ASN',b'GeoIP2-City',b'GeoIP2-Country',b'GeoIP2-ASN',b'DBIP-City',b'DBIP-ASN',b'dbip-city',b'dbip-asn']
        for t in toks:
            if t in tail:
                out['database_type_guess']=t.decode('ascii','ignore');break
        token_ok=not expected_tokens or any(t.lower() in out['database_type_guess'].lower() for t in expected_tokens)
        out['structurally_plausible']=bool(out['metadata_marker_present'] and out['file_size']>1024 and token_ok)
    except Exception:
        pass
    return out


def _metadata(path:Path|None):
    r=_reader(path)
    if not r:return {}
    try:
        m=r.metadata()
        epoch=getattr(m,'build_epoch',None)
        return {
            'database_type':getattr(m,'database_type','') or '',
            'build_epoch':epoch or '',
            'build_utc':datetime.datetime.fromtimestamp(epoch,datetime.timezone.utc).isoformat() if epoch else '',
            'ip_version':getattr(m,'ip_version','') or '',
            'record_size':getattr(m,'record_size','') or '',
            'node_count':getattr(m,'node_count','') or '',
        }
    except Exception:return {}
    finally:
        try:r.close()
        except Exception:pass


def _country_fields(d):
    d=d or {}
    country=d.get('country') or {}
    registered=d.get('registered_country') or {}
    continent=d.get('continent') or {}
    return {
        'country':_get_name(country),
        'country_iso_code':country.get('iso_code','') if isinstance(country,dict) else '',
        'registered_country':_get_name(registered),
        'registered_country_iso_code':registered.get('iso_code','') if isinstance(registered,dict) else '',
        'continent':_get_name(continent),
        'continent_code':continent.get('code','') if isinstance(continent,dict) else '',
    }


def enrich(endpoint_rows,city_mmdb:Path|None,asn_mmdb:Path|None,country_mmdb:Path|None=None):
    """Enrich IP evidence without mixing study sets/categories.

    The same address may occur in malicious and benign controls.  Infrastructure
    rows are therefore keyed by ``(set_name, category, ip)`` rather than by IP
    alone; otherwise benign-control endpoints would contaminate Chapter 6 scam
    infrastructure summaries and sample counts.
    """
    city=_reader(city_mmdb); country_db=_reader(country_mmdb) if country_mmdb else None; asn=_reader(asn_mmdb)
    by=defaultdict(lambda:{'samples':set(),'linked':set()})
    for r in endpoint_rows:
        if r.get('endpoint_kind')!='ip' or not r.get('host'):continue
        key=(str(r.get('set_name','')),str(r.get('category','')),str(r['host']))
        sid=str(r.get('sample_id',''))
        if sid:by[key]['samples'].add(sid)
        if sid and int(r.get('connection_linked') or 0):by[key]['linked'].add(sid)
    out=[]
    # Cache the immutable MMDB lookup per IP while preserving per-cohort rows.
    cache={}
    for (set_name,category,ip),v in sorted(by.items()):
        if ip not in cache:
            obj=ipaddress.ip_address(ip)
            cf={'country':'','country_iso_code':'','registered_country':'','registered_country_iso_code':'','continent':'','continent_code':''}
            region=cityname='';lat=lon='';tz='';accuracy='';asnnum=asnorg='';geo_source='';asn_source='';lookup_notes=[]
            if obj.is_global:
                if city:
                    try:
                        d=city.get(ip) or {}
                        cf=_country_fields(d)
                        cityname=_get_name(d.get('city',{}))
                        subs=d.get('subdivisions') or []; region=_get_name(subs[0]) if subs else ''
                        loc=d.get('location') or {}; lat=loc.get('latitude','');lon=loc.get('longitude','');tz=loc.get('time_zone','');accuracy=loc.get('accuracy_radius','')
                        if any([cf['country'],cityname,region,lat,lon]):geo_source=Path(city_mmdb).name if city_mmdb else ''
                    except Exception as e:lookup_notes.append('city_lookup_error:'+type(e).__name__)
                if country_db and not cf['country']:
                    try:
                        d=country_db.get(ip) or {}; cf=_country_fields(d)
                        if cf['country']:geo_source=Path(country_mmdb).name if country_mmdb else ''
                    except Exception as e:lookup_notes.append('country_lookup_error:'+type(e).__name__)
                if asn:
                    try:
                        d=asn.get(ip) or {};asnnum=d.get('autonomous_system_number','') or d.get('asn','');asnorg=d.get('autonomous_system_organization','') or d.get('as_name','') or d.get('organization','')
                        if asnnum or asnorg:asn_source=Path(asn_mmdb).name if asn_mmdb else ''
                    except Exception as e:lookup_notes.append('asn_lookup_error:'+type(e).__name__)
            else:
                lookup_notes.append('non_global_ip_not_geolocated')
            docs=[ipaddress.ip_network('192.0.2.0/24'),ipaddress.ip_network('198.51.100.0/24'),ipaddress.ip_network('203.0.113.0/24'),ipaddress.ip_network('2001:db8::/32')]
            if any(obj in n for n in docs):scope='documentation'
            elif obj.is_global:scope='global'
            elif obj.is_loopback:scope='loopback'
            elif obj.is_link_local:scope='link_local'
            elif obj.is_multicast:scope='multicast'
            elif obj.is_private:scope='private_or_non_global'
            elif obj.is_reserved:scope='reserved'
            else:scope='non_global'
            cache[ip]={
                'ip':ip,'ip_version':obj.version,'ip_scope':scope,'is_global_ip':int(obj.is_global),
                **cf,'region':region,'city':cityname,'latitude':lat,'longitude':lon,'time_zone':tz,'accuracy_radius_km':accuracy,
                'asn':asnnum,'asn_organization':asnorg,'provider':asnorg,'provider_candidate':asnorg,
                'provider_semantics':'ASN organization/network operator candidate; not proof of contractual ISP/cloud provider, infrastructure ownership, or actor attribution',
                'geo_mmdb_source':geo_source,'asn_mmdb_source':asn_source,
                'mmdb_lookup_status':'record_found' if (cf['country'] or cityname or asnnum or asnorg) else ('non_global_skipped' if not obj.is_global else 'no_record_or_database_unavailable'),
                'mmdb_lookup_notes':';'.join(lookup_notes),
                'claim_boundary':'MMDB enrichment describes address registration/network metadata, not historical server liveness, ownership, or actor attribution',
            }
        out.append({
            'set_name':set_name,'category':category,
            **cache[ip],
            'sample_count':len(v['samples']),'connection_linked_sample_count':len(v['linked']),
            'sample_ids':';'.join(sorted(v['samples'])),'connection_linked_sample_ids':';'.join(sorted(v['linked'])),
        })
    for r in [city,country_db,asn]:
        if r:
            try:r.close()
            except Exception:pass
    return out


def reader_status(city_mmdb:Path|None,asn_mmdb:Path|None,country_mmdb:Path|None=None):
    def usable(path):
        if not path or not Path(path).exists():return False
        r=_reader(Path(path))
        if not r:return False
        try:r.close()
        except Exception:pass
        return True
    city_probe=_raw_probe(city_mmdb,('City',)); country_probe=_raw_probe(country_mmdb,('Country',)); asn_probe=_raw_probe(asn_mmdb,('ASN',))
    cm=_metadata(city_mmdb); km=_metadata(country_mmdb); am=_metadata(asn_mmdb)
    return {
        'mmdb_reader_backend':'trace_builtin_stdlib',
        'external_maxminddb_required':False,
        'maxminddb_python_available':False,
        'city_mmdb_file':str(city_mmdb or ''),'country_mmdb_file':str(country_mmdb or ''),'asn_mmdb_file':str(asn_mmdb or ''),
        'city_mmdb_file_present':city_probe['file_present'],'country_mmdb_file_present':country_probe['file_present'],'asn_mmdb_file_present':asn_probe['file_present'],
        'city_mmdb_structurally_plausible':city_probe['structurally_plausible'],'country_mmdb_structurally_plausible':country_probe['structurally_plausible'],'asn_mmdb_structurally_plausible':asn_probe['structurally_plausible'],
        'city_mmdb_database_type':cm.get('database_type') or city_probe['database_type_guess'],
        'country_mmdb_database_type':km.get('database_type') or country_probe['database_type_guess'],
        'asn_mmdb_database_type':am.get('database_type') or asn_probe['database_type_guess'],
        'city_mmdb_build_utc':cm.get('build_utc',''),'country_mmdb_build_utc':km.get('build_utc',''),'asn_mmdb_build_utc':am.get('build_utc',''),
        'city_mmdb_usable':usable(city_mmdb),'country_mmdb_usable':usable(country_mmdb),'asn_mmdb_usable':usable(asn_mmdb),
    }

