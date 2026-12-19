#!/usr/bin/env python3
"""Shared rule engine and offline report renderer. Python >=3.8 on controller.
Can restore complete reports from the ZIP/base64 AAP artifact; see README.
"""
import argparse
import base64
import collections
import csv
import datetime
import gzip
import hashlib
import html
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
RULESET = json.loads((HERE / 'rules.json').read_text(encoding='utf-8'))
SOURCE_SNAPSHOT = json.loads((HERE / 'php_vendor_sources.json').read_text(encoding='utf-8')) if (HERE / 'php_vendor_sources.json').is_file() else {'records': []}
try:
    from zoneinfo import ZoneInfo
    MEXICO_TZ = ZoneInfo('America/Mexico_City')
except (ImportError, KeyError):
    # Python 3.8 / runtimes without tzdata: explicit fixed reference offset.
    MEXICO_TZ = datetime.timezone(datetime.timedelta(hours=-6), 'UTC-06:00')


def report_datetime(value):
    try:
        value = re.sub(r'(\.\d{6})\d+', r'\1', str(value).replace('Z', '+00:00'))
        result = datetime.datetime.fromisoformat(value)
        return result if result.tzinfo else result.replace(tzinfo=datetime.timezone.utc)
    except (ValueError, TypeError):
        return None


def mexico_datetime(value):
    instant = report_datetime(value)
    return instant.astimezone(MEXICO_TZ).strftime('%Y-%m-%d %H:%M:%S %z') if instant else 'no registrada'


def server_ips(host):
    values = [host.get('address', '')] + list(host.get('system', {}).get('ip_addresses') or [])
    result = []
    for value in values:
        try:
            address = str(ipaddress.ip_address(value))
            if address not in result:
                result.append(address)
        except ValueError:
            pass
    return result


def version_key(value):
    """Narrow numeric/Maven prerelease subset. Unknown suffix => human review."""
    m = re.fullmatch(r'(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-.]?(alpha|beta|rc)(\d+))?', str(value).strip(), re.I)
    if not m:
        return None
    nums = tuple(int(x or 0) for x in m.groups()[:4])
    stage = {'alpha': 0, 'beta': 1, 'rc': 2, None: 3}[m.group(5).lower() if m.group(5) else None]
    return nums + (stage, int(m.group(6) or 0))


def in_range(v, spec):
    if 'min' in spec and v < version_key(spec['min']):
        return False
    if 'max_exclusive' in spec and v >= version_key(spec['max_exclusive']):
        return False
    if 'max_inclusive' in spec and v > version_key(spec['max_inclusive']):
        return False
    return True


def trusted_advisory(url, provenance):
    from urllib.parse import urlsplit
    try:
        parsed = urlsplit(str(url))
        host = parsed.hostname or ''
    except ValueError:
        return False
    if parsed.scheme != 'https' or parsed.username or parsed.password:
        return False
    origins = provenance.get('origin_hosts', [])
    official_ubuntu = any(h in ('security.ubuntu.com', 'archive.ubuntu.com', 'ports.ubuntu.com') or h.endswith('.archive.ubuntu.com') for h in origins)
    if host == 'ubuntu.com': return official_ubuntu and provenance.get('provider') == 'ubuntu_declarado'
    providers = {'access.redhat.com': 'Red Hat', 'www.suse.com': 'SUSE', 'linux.oracle.com': 'Oracle'}
    return host in providers and provenance.get('provider') == providers[host]


def official_package_match(observation, rule, system):
    """Narrow positive allowlist checked against USN-8948-1 on 2026-10-29.
    Exact revisions only: no reuse of Ubuntu thresholds for PPA/third-party builds.
    Verifies package metadata against the bulletin, not memory/artifact integrity.
    """
    if (rule.get('family') != 'php' or system.get('ID') != 'ubuntu'
            or rule.get('cve') not in ('CVE-2026-109618', 'CVE-2026-109619')): return None
    release = system.get('VERSION_ID')
    matrix = {'22.04': ('8.1', '8.1.2-1ubuntu2.28'),
              '24.04': ('8.3', '8.3.6-0ubuntu0.24.04.13'),
              '26.04': ('8.5', '8.5.4-0ubuntu1.5'),
              '26.10': ('8.5', '8.5.9-0ubuntu2.1')}
    if release not in matrix: return None
    branch, fixed = matrix[release]
    package = observation.get('package', '')
    allowed = ['php' + branch + '-' + k for k in ('cli', 'cgi', 'fpm')] + ['libapache2-mod-php' + branch]
    provenance = observation.get('provenance') or {}
    source = 'https://ubuntu.com/security/notices/USN-8948-1'
    if (package in allowed and observation.get('package_version') == fixed
            and provenance.get('source_package') == 'php' + branch
            and provenance.get('source_version') == fixed
            and trusted_advisory(source, provenance)):
        return {'component':'php', 'package':package, 'installed_version':fixed,
                'cves':[rule['cve']], 'status':'fixed', 'advisory':source,
                'verification':'coincidencia_exacta_aviso_metadatos_origen_cache; memoria_no_verificada'}
    return None


def vendor_match(observation, rule, evidence):
    for e in evidence:
        if (e.get('advisory', '').rstrip('/') == 'https://ubuntu.com/security/notices/USN-8948-1'
                and rule.get('cve') not in ('CVE-2026-109618', 'CVE-2026-109619')):
            continue
        if (e.get('component') == observation.get('component')
            and observation.get('package') and e.get('package') == observation['package']
            and e.get('installed_version') == observation.get('package_version')
            and rule['cve'] in e.get('cves', [])
            and e.get('status') == 'fixed'
            and trusted_advisory(e.get('advisory', ''), observation.get('provenance', {}))):
            return e
    return None


def package_source_evidence(observation):
    """Exact source revision and local package association; never a fixed verdict."""
    provenance = observation.get('provenance') or {}
    if not isinstance(provenance, dict) or observation.get('host_file_identity_verified') is False:
        return None
    if 'ppa.launchpadcontent.net' not in provenance.get('origin_hosts', []): return None
    for row in SOURCE_SNAPSHOT['records']:
        if (row['source_package'] == provenance.get('source_package')
                and row['source_version'] == provenance.get('source_version')
                and row['source_version'] == observation.get('package_version')
                and observation.get('package')
                and row.get('packaging_hash_verified')):
            return row
    return None


def tomcat_key(value):
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:[-.]M(\d+))?", str(value).strip(), re.I)
    if not m:
        return None
    return tuple(int(x) for x in m.groups()[:3]) + (0 if m[4] else 1, int(m[4] or 0))


def java_key(value):
    # Do not lose build or PERF suffix; 8u and 1.8.0_ are equivalent syntax.
    v = str(value or '').strip().lower()
    m = re.fullmatch(r'(?:1\.8\.0_|8u)(\d+)(?:[-+]?b?(\d+))?(-perf)?', v)
    if m:
        return ('8', int(m[1]), int(m[2]) if m[2] else None, bool(m[3]))
    m = re.fullmatch(r'(?:1\.8\.0_|8u)(\d+)-perf(?:[-+]?b(\d+))?', v)
    if m:
        return ('8', int(m[1]), int(m[2]) if m[2] else None, True)
    # Build suffix for modern Java does not replace the five-part update.
    m = re.fullmatch(r'(\d+(?:\.\d+){2,4})(?:\+\d+)?', v)
    return tuple(int(x) for x in m[1].split('.')) if m else None


def classify_new(observation, rule):
    if rule['family'] == 'tomcat':
        v = tomcat_key(observation.get('version'))
        if not v or observation.get('version_source') != 'catalina_serverinfo':
            return 'requiere_validacion', 'Versión Tomcat sin metadato interno confiable o variante no reconocida.'
        spec = rule['tomcat_ranges'].get('.'.join(map(str,v[:2])))
        if not spec:
            return 'requiere_validacion_proveedor', 'Rama no cubierta por los avisos revisados; consultar proveedor y soporte.'
        if tomcat_key(spec['min']) <= v <= tomcat_key(spec['max_inclusive']):
            return 'potencialmente_afectado', 'Coincide con rango Apache; configuración y corrección del proveedor no verificadas.'
        return 'fuera_rango_version', 'Fuera del rango publicado para este CVE; no acredita corrección del producto ni exposición.'
    vendor = str(observation.get('java_vendor','')).strip().lower()
    owner, _ = component_owner(observation)
    if (vendor not in ('oracle corporation','oracle') or observation.get('version_source') != 'java_release_metadata'
            or owner in ('SAP','Huawei CloudReset','mixto_por_validar') or observation.get('java_variant') in ('graalvm','sapjvm')):
        return 'requiere_validacion_proveedor', 'Java: matriz Oracle no transferible a SAP JVM, Huawei, OpenJDK/GraalVM u origen no confirmado.'
    observed = java_key(observation.get('java_runtime_version') or observation.get('version'))
    if observed and observed in [java_key(v) for v in rule['oracle_affected_versions']]:
        return 'potencialmente_afectado', 'Coincide con versión Oracle publicada; verificar variante, build, parches y configuración.'
    return 'requiere_validacion_proveedor', 'Oracle enumera versiones soportadas afectadas, no un rango continuo; no se declara fuera de riesgo por discrepancia.'


def classify(observation, rule, evidence):
    if rule['family'] in ('tomcat', 'java'):
        return classify_new(observation, rule)
    checked = vendor_match(observation, rule, evidence)
    if checked:
        return 'corregido_segun_evidencia_proveedor', 'Declaración validada externamente para este paquete exacto: ' + checked['advisory']
    v = version_key(observation.get('version', ''))
    if v is None:
        return 'requiere_validacion', 'Versión desconocida, modificada o formato no reconocido.'
    if observation.get('version_source') in ('filename', 'conflict'):
        return 'requiere_validacion', 'La versión se infiere del nombre; confirmar metadatos y procedencia.'
    if rule['family'] == 'php':
        branch = str(v[0]) + '.' + str(v[1])
        if branch in rule['branch_minimums']:
            lower = rule.get('branch_lower_bounds', {}).get(branch)
            affected = (not lower or v >= version_key(lower)) and v < version_key(rule['branch_minimums'][branch])
        elif branch in rule.get('unaffected_branches', []):
            affected = False
        elif v[:2] < (8, 2):
            affected = any(in_range(v, r) for r in rule['older_ranges']) if 'older_ranges' in rule else True
        else:
            return 'requiere_validacion', 'Rama PHP fuera de la matriz comprobada; consultar aviso del proveedor.'
        if affected and observation.get('version_source') == 'package_db':
            return 'requiere_validacion_proveedor', 'Versión upstream anterior al mínimo; verificar errata y backport del paquete exacto.'
        if affected:
            return 'potencialmente_afectado', 'Versión en rango; falta validar uso, exposición y posibles correcciones del proveedor.'
        return 'fuera_rango_version', 'Fuera del rango numérico de este CVE; comprobar runtime web y correcciones efectivamente cargadas.'
    affected = any(in_range(v, r) for r in rule['ranges'])
    if affected:
        return 'potencialmente_afectado', 'Versión en rango; la configuración, backports y uso efectivo requieren validación.'
    if rule.get('bulletin') == 'S2-088' and v[0] == 6 and v >= version_key('6.13.0'):
        return 'requiere_validacion', 'La rama 6.x no trae esta corrección en el boletín revisado; comprobar alternativa oficial.'
    if rule.get('bulletin') and v[4] != 3:
        return 'requiere_validacion', 'Pre-release fuera de los intervalos publicados; confirmar con el proveedor.'
    if rule['cve'] == 'CVE-2024-53677' and v >= version_key('6.4.0'):
        return 'requiere_validar_migracion_upload', 'Verificar que la aplicación migró desde el interceptor antiguo; versión sola no acredita remediación.'
    return 'fuera_rango_version', 'Fuera del rango de este CVE; no significa ausencia de otras vulnerabilidades.'


def family_coverage(coverage, family):
    return coverage.get('families', {}).get(family, {}).get('status', coverage.get('file_search', 'no_evaluado'))


def incomplete_coverage(coverage, checks):
    return any(family_coverage(coverage, family) not in ('completado_en_rutas', 'completado_en_fuentes') for family in checks)


def component_owner(observation):
    """Path/vendor hints, not proof of maintenance responsibility."""
    path = str(observation.get('path', '')).replace('\\', '/').lower()
    parts = set(p for p in re.split(r'[/!]', path) if p)
    evidence = []
    if (parts.intersection({'sap', 'sap businessobjects', 'sap businessobjects enterprise xi 4.0',
                            'sap businessobjects enterprise xi 4.1', 'sap businessobjects enterprise xi 4.2',
                            'sap businessobjects enterprise xi 4.3', 'sapmnt', 'sapjvm'})
            or path.startswith(('/usr/sap/', '/sapmnt/'))
            or any(re.fullmatch(r'sapjvm(?:[_-][0-9][a-z0-9._-]*)?', p) for p in parts)
            or (observation.get('component') == 'java' and re.match(r'^sap(?:\s|$)', str(observation.get('java_vendor', '')), re.I))):
        evidence.append(('SAP', 'ruta SAP o implementador Java SAP'))
    if parts.intersection({'cloudresetpwdagent', 'cloudresetpwdupdateagent', 'cloudrresetpwdagent'}):
        evidence.append(('Huawei CloudReset', 'directorio del agente Huawei'))
    if parts.intersection({'instana', 'instana-agent'}):
        evidence.append(('Instana', 'directorio Instana'))
    if len(evidence) == 1:
        return evidence[0][0], evidence[0][1]
    if evidence:
        return 'mixto_por_validar', '; '.join(e[1] for e in evidence)
    return 'por_identificar', 'sin evidencia suficiente de aplicación propietaria'


def valid_sha256(value):
    return str(value).lower() if re.fullmatch(r'[0-9a-fA-F]{64}', str(value or '')) else ''


def component_inventory(host, observations, checks):
    """One row per observation, plus content groups only when a real hash exists."""
    rows = []
    group_map = {}
    for o in observations:
        component = o.get('component', '')
        family = ('php' if component == 'php' else 'struts' if component.startswith('struts2-') or component == 'xwork-core'
                  else component if component in ('tomcat', 'java') else 'log4j' if component in ('log4j-core', 'log4j-api', 'log4j1') else '')
        if family not in checks:
            continue
        row = {k: host[k] for k in ('host', 'address', 'customer')}
        row.update(family=family, component=component)
        row.update({k: o.get(k, '') for k in ('path', 'version', 'version_source', 'java_vendor', 'java_runtime_version', 'java_variant', 'java_version_hint', 'java_product_version', 'java_file_version', 'java_sap_build', 'java_sap_build_source', 'java_sap_dll_product_version', 'installation_context', 'hash_scope', 'package', 'package_version', 'runtime_state')})
        row['sha256'] = valid_sha256(o.get('sha256'))
        row['application_owner'], row['owner_evidence'] = component_owner(o)
        # Never combine different components, hosts or hash scopes.
        # Missing hashes are kept separate by exact path/version/source/package.
        if row['sha256']:
            key = (component, row['hash_scope'], row['sha256'])
        else:
            key = (component, '', row['path'], row['version'], row['version_source'], row['package'], row['package_version'])
        row['content_group'] = hashlib.sha256(json.dumps([host['host'], key], ensure_ascii=True).encode()).hexdigest()[:24]
        matches = [str(p.get('pid', '')) for p in host.get('processes', []) if p.get('executable') and
                   str(p['executable']).replace('\\', '/') == str(row['path']).replace('\\', '/')]
        if host.get('platform') == 'windows':
            matches = [str(p.get('pid', '')) for p in host.get('processes', []) if p.get('executable') and
                       str(p['executable']).replace('\\', '/').lower() == str(row['path']).replace('\\', '/').lower()]
        row['observed_pids'] = sorted(set(matches))
        rows.append(row)
        group_map.setdefault(row['content_group'], []).append(row)
    groups = []
    for group_id, items in group_map.items():
        first = items[0]
        owners = sorted(set(i['application_owner'] for i in items))
        paths = sorted(set(i['path'] for i in items if i['path']))
        group = {k: first[k] for k in ('host', 'address', 'customer', 'family', 'component', 'sha256', 'hash_scope')}
        group.update(content_group=group_id, paths=paths, path_count=len(paths),
                     observations=len(items), versions=sorted(set(str(i['version']) for i in items if i['version'])),
                     owners=owners, application_owner=owners[0] if len(owners) == 1 else 'mixto_por_validar',
                     grouping='sha256' if first['sha256'] else 'sin_hash_no_deduplicado_por_contenido')
        groups.append(group)
    return rows, groups


def build_report(payload):
    checks = payload.get('checks', ['php', 'log4j', 'struts'])
    rules = [r for r in RULESET['rules'] if r['family'] in checks]
    hosts = []
    findings = []
    components = []
    component_groups = []
    for host in payload.get('hosts', []):
        raw = host.get('raw', {})
        available = raw.get('status') == 'recolectado'
        coverage = raw.get('coverage', {})
        host_checks = coverage.get('limits', {}).get('checks', checks)
        hs = {k: host.get(k, '') for k in ('host', 'address', 'customer', 'security_coverage', 'security_coverage_source')}
        hs['security_coverage'] = hs['security_coverage'] or 'desconocido'
        if hs['security_coverage'] not in ('cubierto', 'no_cubierto', 'desconocido') or (hs['security_coverage'] != 'desconocido' and not hs['security_coverage_source']):
            hs['security_coverage'] = 'desconocido'
        hs.update(platform=raw.get('platform', ''), system=raw.get('system', {}),
                  collection_status=raw.get('status', 'no_evaluado'),
                  collection_reason=raw.get('reason', ''), coverage=coverage,
                  diagnostics=raw.get('diagnostics', {}), collector_version=raw.get('collector_version', 'anterior / no registrada'),
                  huawei_agent=raw.get('huawei_agent', {}), scan_request=host.get('scan_request', {}),
                  trend_local=raw.get('trend_local', {}), services=raw.get('services', []),
                  processes=raw.get('processes', []), containers=raw.get('containers', []),
                  php_web=raw.get('php_web', {}), service_coverage=raw.get('service_coverage', {}),
                  family_status={}, timestamp_utc=raw.get('timestamp_utc', ''))
        obs = raw.get('observations', []) if available else []
        rows, grouped = component_inventory(hs, obs, host_checks)
        hs['components'] = rows
        hs['component_groups'] = grouped
        components.extend(rows)
        component_groups.extend(grouped)
        for rule in rules:
            if rule['family'] not in host_checks:
                continue
            candidates = [o for o in obs if o.get('component') == rule['component'] and o.get('package_role') != 'supporting_package'] if available else []
            if not candidates:
                state = 'no_evaluado' if not available else 'no_detectado_en_rutas_revisadas'
                if available:
                    scope = family_coverage(coverage, rule['family'])
                    if scope == 'no_evaluado':
                        state = 'no_evaluado'
                    elif scope == 'completado_en_fuentes':
                        state = 'no_detectado_en_fuentes_consultadas'
                    elif scope != 'completado_en_rutas':
                        state = 'no_detectado_busqueda_parcial'
                candidates = [{'component': rule['component'], 'path': '', 'version': '', 'version_source': ''}]
            else:
                state = None
            for o in candidates:
                if state:
                    status, note = state, 'Ausencia de hallazgo no prueba ausencia global; revisar cobertura y contenido no inspeccionado.'
                else:
                    verified = official_package_match(o, rule, hs['system'])
                    evidence = list(host.get('vendor_evidence', [])) + ([verified] if verified else [])
                    status, note = classify(o, rule, evidence)
                finding = {k: hs[k] for k in ('host', 'address', 'customer', 'security_coverage')}
                finding.update(family=rule['family'], cve=rule['cve'], severity=rule['severity'],
                               component=o['component'], version=o.get('version', ''), path=o.get('path', ''),
                               version_source=o.get('version_source', ''), package=o.get('package', ''),
                               package_version=o.get('package_version', ''), jndi_lookup=o.get('jndi_lookup'),
                               status=status, note=note, action=rule['action'], source=rule.get('tomcat_ranges', {}).get('.'.join(str(o.get('version','')).split('.')[:2]), {}).get('source', rule['source']),
                               runtime_exposure='no_evaluada', application_owner='por_identificar')
                finding.update({k: o.get(k, '') for k in ('runtime_state', 'loaded_generation', 'sha256', 'provenance', 'hash_scope', 'java_vendor', 'java_runtime_version', 'java_variant', 'java_version_hint', 'java_product_version', 'java_file_version', 'java_sap_build', 'java_sap_build_source', 'java_sap_dll_product_version', 'installation_context')})
                finding['application_owner'], finding['owner_evidence'] = component_owner(o)
                if finding['application_owner'] == 'SAP':
                    finding['action'] = 'Coordinar con responsable SAP; no sustituir componentes empotrados automáticamente. ' + finding['action']
                if rule['family'] == 'php':
                    source_evidence = package_source_evidence(o)
                    if source_evidence and (rule['cve'] in ('CVE-2026-109618', 'CVE-2026-109619') or any(rule['cve'] in p.get('cves', []) for p in source_evidence.get('patches_listed_in_series', []))):
                        finding['vendor_source_evidence'] = source_evidence
                        patches = [p for p in source_evidence.get('patches_listed_in_series', []) if rule['cve'] in p.get('cves', [])]
                        if patches and finding['status'] != 'corregido_segun_evidencia_proveedor':
                            finding['status'] = 'backport_identificado_validacion_pendiente'
                            finding['note'] = 'Revisión fuente exacta del PPA: parche incluido en la serie que identifica este CVE. Se declara backport mínimo EOL; no acredita corrección integral del runtime instalado.'
                            finding['action'] = 'Validar artefacto instalado y configuración/carga efectiva; conservar evidencia de backport. No atribuir vulnerabilidad sólo por versión upstream ni certificar ausencia global.'
                identity = '\0'.join(str(finding.get(k, '')) for k in ('host', 'cve', 'component', 'path', 'version', 'package_version', 'version_source'))
                finding['id'] = hashlib.sha256(identity.encode()).hexdigest()[:20]
                findings.append(finding)
        for o in obs:
            if o.get('component') == 'php' and o.get('package_role') == 'supporting_package':
                f = {k: hs[k] for k in ('host', 'address', 'customer', 'security_coverage')}
                f.update(family='php', cve='', severity='informational', component='php',
                         version=o.get('version', ''), path=o.get('path', ''), version_source=o.get('version_source', ''),
                         package=o.get('package', ''), package_version=o.get('package_version', ''),
                         status='componente_informativo', note='Paquete de soporte o metapaquete; no se cuenta como runtime PHP ni se le atribuyen CVE de core directamente.',
                         action='Conservar relación con los paquetes y ejecutables PHP reales.', source='', runtime_exposure='no_evaluada')
                findings.append(f)
                continue
            if o.get('component') not in ('log4j-api', 'log4j1', 'xwork-core', 'tomcat', 'java'):
                continue
            family = 'struts' if o['component'] == 'xwork-core' else o['component'] if o['component'] in ('tomcat', 'java') else 'log4j'
            if family not in checks:
                continue
            f = {k: hs[k] for k in ('host', 'address', 'customer', 'security_coverage')}
            f.update(family=family, cve='', severity='informational', component=o['component'],
                     version=o.get('version', ''), path=o.get('path', ''), version_source=o.get('version_source', ''),
                     status='componente_informativo', note='No se atribuye automáticamente un CVE de core a este componente.',
                     action='Identificar aplicación y revisar aviso del proveedor.', source='', runtime_exposure='no_evaluada')
            f['application_owner'], f['owner_evidence'] = component_owner(o)
            f.update({k: o.get(k, '') for k in ('sha256', 'hash_scope', 'java_vendor','java_runtime_version','java_variant','java_version_hint','java_product_version','java_file_version', 'java_sap_build', 'java_sap_build_source', 'java_sap_dll_product_version', 'installation_context')})
            if family in ('tomcat', 'java'):
                f.update(status='inventario_requiere_validacion_cve', note='Inventario complementario; las filas CVE separadas cubren solo los avisos enumerados.',
                         action='Validar versión, variante, configuración y boletines del fabricante; no se acredita remediación.',
                         source=('https://tomcat.apache.org/security.html' if family == 'tomcat' else ''))
            if f['application_owner'] == 'SAP':
                f['action'] = 'Coordinar con responsable SAP. ' + f['action']
            findings.append(f)
        own = [f for f in findings if f['host'] == hs['host']]
        for family in checks:
            states = [f['status'] for f in own if f['family'] == family and f.get('cve')]
            priority = ['potencialmente_afectado', 'backport_identificado_validacion_pendiente', 'requiere_validacion_proveedor', 'requiere_validacion',
                        'requiere_validar_migracion_upload', 'no_evaluado', 'no_detectado_busqueda_parcial',
                        'no_detectado_en_rutas_revisadas', 'no_detectado_en_fuentes_consultadas', 'fuera_rango_version', 'corregido_segun_evidencia_proveedor']
            hs['family_status'][family] = next((s for s in priority if s in states), 'no_evaluado' if family in host_checks else 'no_solicitado')
        hs['observations_count'] = len(obs)
        hs['review_required'] = (any(f['status'].startswith(('potencialmente', 'requiere_', 'no_evaluado')) for f in own)
                                 or any(f['status'] == 'inventario_requiere_validacion_cve' for f in own)
                                 or incomplete_coverage(coverage, host_checks)
                                 or any(c.get('runtime_web') == 'pendiente_de_correlacion' for c in coverage.get('families', {}).values())
                                 or any(c.get('running') or c.get('status') == 'no_evaluado' for c in hs['containers']))
        hosts.append(hs)
    counts = dict(collections.Counter(f['status'] for f in findings if f.get('cve')))
    return enrich_php({'schema_version': 2, 'generated_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'rules_reviewed_on': RULESET['reviewed_on'], 'family_rules_reviewed_on': {'tomcat': RULESET.get('tomcat_reviewed_on'), 'java': RULESET.get('java_reviewed_on')}, 'job_id': payload.get('job_id',''), 'checks': checks,
            'inventory_audit': payload.get('inventory_audit', []), 'access_records_count': payload.get('access_records_count'), 'access_records_expected': payload.get('access_records_expected'),
            'scope_note': RULESET['scope_note'], 'summary': {'hosts': len(hosts),
                'hosts_not_evaluated': sum(h['collection_status'] != 'recolectado' for h in hosts),
                'hosts_partial': sum(h['collection_status'] == 'recolectado' and incomplete_coverage(h['coverage'], h['coverage'].get('limits', {}).get('checks', checks)) for h in hosts),
                'hosts_requiring_review': sum(h['review_required'] for h in hosts),
                'cve_observation_rows': sum(bool(f.get('cve')) for f in findings), 'component_observations': len(components),
                'component_groups': len(component_groups), 'component_groups_sha256': sum(bool(g['sha256']) for g in component_groups), 'statuses': counts},
            'hosts': hosts, 'findings': findings, 'components': components, 'component_groups': component_groups})



def php_result(finding, coverage=None):
    status = finding.get('status', '')
    if status == 'corregido_segun_evidencia_proveedor':
        if finding.get('runtime_state') in ('mod_php_mapeado', 'proceso_php_observado') and finding.get('loaded_generation') != 'verificada':
            return 'pendiente_no_evaluado'
        return 'correccion_verificada'
    if status in ('potencialmente_afectado', 'requiere_validacion_proveedor'):
        return 'afectacion_potencial'
    if status in ('no_detectado_en_fuentes_consultadas', 'no_detectado_en_rutas_revisadas'):
        return 'sin_hallazgo_en_alcance_consultado'
    # Numeric >= upstream minimum is useful evidence, but not package provenance,
    # artifact integrity, or proof that the corrected binary is loaded.
    return 'pendiente_no_evaluado'


def enrich_php(report):
    for host in report['hosts']:
        own = [f for f in report['findings'] if f['host'] == host['host'] and f['family'] == 'php' and f.get('cve')]
        web = host.get('php_web', {})
        for finding in own:
            finding['runtime_observed'] = finding.get('runtime_state', 'uso_no_confirmado')
            finding['runtime_web'] = web.get('status', host['coverage'].get('families', {}).get('php', {}).get('runtime_web', 'pendiente_no_evaluado'))
            finding['coverage_php'] = family_coverage(host['coverage'], 'php')
            finding['result'] = php_result(finding)
            finding['evidence'] = json.dumps({'version_source': finding.get('version_source'),
                'provenance': finding.get('provenance', {}), 'sha256': finding.get('sha256', ''),
                'loaded_generation': finding.get('loaded_generation', 'no_verificada'),
                'vendor_source_evidence': finding.get('vendor_source_evidence', {})}, ensure_ascii=False, sort_keys=True)
            if finding['status'] == 'fuera_rango_version':
                finding['action'] = 'Versión observada fuera del rango numérico conocido de este CVE. Verificar procedencia del artefacto y generación cargada; no se certifica un backport.'
            if finding['result'] == 'sin_hallazgo_en_alcance_consultado':
                finding['action'] = 'Conservar evidencia del alcance. Revisar contenedores, rutas alternativas y fuentes pendientes; no acredita ausencia global.'
        states = [f['result'] for f in own]
        host['php_result'] = next((s for s in ('afectacion_potencial', 'pendiente_no_evaluado', 'sin_hallazgo_en_alcance_consultado', 'correccion_verificada') if s in states), 'pendiente_no_evaluado')
        host['php_versions'] = ', '.join(sorted({f['version'] for f in own if f.get('version')}))
        host['runtime_web'] = web.get('status', host['coverage'].get('families', {}).get('php', {}).get('runtime_web', 'pendiente_no_evaluado'))
        host['coverage_php'] = family_coverage(host['coverage'], 'php')
        if host['coverage_php'] not in ('completado_en_fuentes', 'completado_en_rutas') and host['php_result'] != 'afectacion_potencial':
            host['php_result'] = 'pendiente_no_evaluado'
        host['next_action'] = ' | '.join(sorted({f.get('action', '') for f in own}))
        host['evidence'] = json.dumps({'php_web': web, 'service_coverage': host.get('service_coverage', {})}, ensure_ascii=False, sort_keys=True)
        host['review_required'] = host['review_required'] or ('php' in host.get('coverage', {}).get('limits', {}).get('checks', report['checks']) and (host['php_result'] == 'pendiente_no_evaluado' or host['runtime_web'] not in ('mod_php_observado', 'handler_y_worker_observados', 'sin_runtime_detectado_en_fuentes')))
    report['summary']['hosts_requiring_review'] = sum(h['review_required'] for h in report['hosts'])
    report['summary']['php_results'] = dict(collections.Counter(h['php_result'] for h in report['hosts']))
    report['summary']['access_records_consulted'] = report.get('access_records_count')
    expected = report.get('access_records_expected')
    report['summary']['access_records_expected'] = expected
    report['summary']['access_record_count_matches_expected'] = (report.get('access_records_count') == expected) if expected is not None else None
    report['summary']['inventory_audit_rows'] = len(report.get('inventory_audit', []))
    audit = report.get('inventory_audit', [])
    for row in audit:
        row['port_mismatch'] = str(row.get('inventory_port')) != str(row.get('prepared_port')) and 'no_explicito' not in (row.get('inventory_port'), row.get('prepared_port')) and row.get('in_aap', False) and row.get('in_access_records', False)
        row['audit_result'] = ('registro_sin_alias_aap' if not row.get('in_aap') else
            'no_evaluado_vault_no_cargado' if row.get('prepared_status') == 'vault_no_cargado' else
            'sin_acceso_preparado' if not row.get('in_access_records') else
            'puerto_discrepante' if row['port_mismatch'] else
            'pendiente' if row.get('prepared_status') != 'listo' else
            'referencia_llave_validar_machine' if row.get('mode') == 'key' else 'preparado_sin_prueba_global')
    report['summary']['inventory_audit_statuses'] = dict(collections.Counter(r['audit_result'] for r in audit))
    report['summary']['access_port_1024_records'] = sum(str(r.get('prepared_port')) == '1024' for r in audit)
    return report


def render_php_evidence(report):
    parts = []
    for host in report['hosts']:
        if 'php' not in host.get('coverage', {}).get('limits', {}).get('checks', report['checks']):
            continue
        parts += ['', 'EVIDENCIA PHP 1.6 | ' + str(host['host']), 'Resultado: ' + host.get('php_result', 'pendiente_no_evaluado'),
                  'Runtime observado: ' + host.get('runtime_web', 'pendiente_no_evaluado'),
                  'Cobertura PHP: ' + host.get('coverage_php', 'no_evaluado'),
                  'Omisiones de correlación PHP: ' + str(len(host.get('php_web', {}).get('errors', []))),
                  'Servicios auxiliares: ' + json.dumps(host.get('service_coverage', {}), ensure_ascii=False)]
        parts.append('Configuración, módulos, workers y omisiones (sin argumentos ni variables de entorno):')
        parts.append(json.dumps(host.get('php_web', {}), ensure_ascii=False, indent=2))
        for finding in report['findings']:
            if finding['host'] == host['host'] and finding['family'] == 'php':
                parts += ['  {} | {} | {}'.format(finding.get('cve'), finding.get('path'), finding.get('result')),
                          '    Estado de uso: ' + finding.get('runtime_observed', 'uso_no_confirmado'),
                          '    Evidencia: ' + finding.get('evidence', ''), '    Siguiente acción: ' + finding.get('action', '')]
        parts += ['Límite: la corrección de un paquete en disco no demuestra renovación de procesos ni una petición atendida.',
                  'Límite: contenedores, volúmenes y configuraciones no descubiertas quedan pendientes expresamente.']
    return '\r\n'.join(parts)


def csv_safe(value):
    if value is None:
        return ''
    text = str(value).replace('\x00', '')
    return "'" + text if text.lstrip().startswith(('=', '+', '-', '@')) else text


def csv_bytes(rows, fields):
    stream = io.StringIO(newline='')
    w = csv.DictWriter(stream, fieldnames=fields, extrasaction='ignore')
    w.writeheader()
    for row in rows:
        w.writerow({k: csv_safe(row.get(k, '')) for k in fields})
    return ('\ufeff' + stream.getvalue()).encode('utf-8')


def render_html(report):
    esc = lambda x: html.escape(str(x if x is not None else ''), quote=True)
    headers = ['Cliente', 'Servidor', 'Familia', 'CVE', 'Componente', 'Versión', 'Estado', 'Ruta / paquete', 'Producto probable', 'SHA256']
    rows = []
    for f in report['findings']:
        values = [f.get(k, '') for k in ('customer', 'host', 'family', 'cve', 'component', 'version', 'status', 'path', 'application_owner', 'sha256')]
        rows.append('<tr>' + ''.join('<td>' + esc(v) + '</td>' for v in values) + '</tr>')
    cover = []
    for h in report['hosts']:
        cov = h['coverage']
        cover.append('<details><summary>' + esc(h['host']) + ' · ' + esc(h['collection_status']) + ' · ' + esc(cov.get('file_search', 'no_evaluado')) + '</summary><pre>' + esc(json.dumps({'reason': h['collection_reason'], 'coverage': cov, 'containers': h['containers']}, ensure_ascii=False, indent=2)) + '</pre></details>')
    return ('<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            '<title>VIKO · Reconocimiento de vulnerabilidades</title><style>body{font:15px system-ui;margin:32px;color:#163044;background:#f4f7fa}h1{color:#07556b}table{border-collapse:collapse;background:white;width:100%}td,th{padding:10px;border-bottom:1px solid #dde5ed;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#07556b;color:white}pre{white-space:pre-wrap}details{background:white;padding:12px;margin:8px 0}.table{overflow:auto}.note{padding:16px;background:#fff3d5;border-left:4px solid #d08a00}</style>'
            '<h1>VIKO · Reconocimiento de vulnerabilidades</h1><p>' + esc(report['generated_utc']) + ' · Reglas revisadas: ' + esc(report['rules_reviewed_on']) + '</p>'
            '<p class="note">Reconocimiento de solo lectura. Los hallazgos son candidatos para validación; no se confirma explotación ni exposición pública. “Fuera de rango” corresponde solo al CVE indicado. Una búsqueda parcial o limitada a rutas no acredita ausencia global. Contenedores: inventario sin inspección de su contenido.</p>'
            '<pre>' + esc(json.dumps(report['summary'], ensure_ascii=False, indent=2)) + '</pre><div class="table"><table><thead><tr>'
            + ''.join('<th>' + esc(h) + '</th>' for h in headers) + '</tr></thead><tbody>' + ''.join(rows)
            + '</tbody></table></div><h2>Cobertura por servidor</h2>' + ''.join(cover) + '</html>').encode('utf-8')


def php_visible_status(host):
    """Presentation only: no new verdicts or changes to the underlying findings."""
    if host.get('collection_status') != 'recolectado':
        return 'PENDIENTE / NO EVALUADO'
    result = host.get('php_result', '')
    coverage = host.get('coverage_php') or family_coverage(host.get('coverage', {}), 'php')
    if result == 'afectacion_potencial':
        return 'POTENCIALMENTE VULNERABLE'
    if coverage not in ('completado_en_fuentes', 'completado_en_rutas'):
        return 'PENDIENTE / NO EVALUADO'
    if result == 'correccion_verificada':
        return 'NO VULNERABLE PARA LOS CVE VERIFICADOS (CORRECCIÓN VERIFICADA)'
    if result == 'sin_hallazgo_en_alcance_consultado':
        return 'NO VULNERABLE EN EL ALCANCE CONSULTADO (SIN HALLAZGOS)'
    return 'PENDIENTE DE VALIDACIÓN'


def render_text(report):
    """Human-readable evidence, including negative/partial/failed checks."""
    def clean(value):
        return re.sub(r'[\x00-\x1f\x7f]', ' ', str(value if value is not None else ''))

    summary = report['summary']
    lines = [
        'VIKO | RESULTADOS DEL RECONOCIMIENTO DE VULNERABILIDADES',
        'Fecha y hora del informe (CDMX): ' + mexico_datetime(report['generated_utc']),
        'Generado (UTC): ' + clean(report['generated_utc']),
        'Reglas revisadas: ' + clean(report['rules_reviewed_on']),
        'Reglas PHP verificadas: ' + clean(RULESET.get('php_reviewed_on', report['rules_reviewed_on'])),
        'Tomcat y Java: reglas revisadas 2026-12-18; cobertura acotada por producto y versión.',
        'Job: ' + clean(report.get('job_id','sin dato')),
        'Familias solicitadas: ' + ', '.join(report['checks']),
        '', 'RESUMEN GENERAL',
        'Servidores incluidos: ' + str(summary['hosts']),
        'Servidores no evaluados: ' + str(summary['hosts_not_evaluated']),
        'Servidores con cobertura parcial: ' + str(summary['hosts_partial']),
        'Servidores que requieren revisión: ' + str(summary['hosts_requiring_review']),
        'Filas de evaluación por componente/CVE: ' + str(summary['cve_observation_rows']),
    ]
    if len(report['hosts']) == 1 and 'php' in report['checks']:
        first = report['hosts'][0]
        lines[1:1] = [
            'SERVIDOR: ' + clean(first['system'].get('hostname') or first['host']),
            'ESTADO PHP: ' + php_visible_status(first),
            'Alcance: PHP y los CVE solicitados. No acredita ausencia global de vulnerabilidades.',
            '',
        ]
    for status, count in sorted(summary['statuses'].items()):
        lines.append('  ' + status + ': ' + str(count))
    lines += [
        '', 'ALCANCE DE LOS RESULTADOS',
        'Reconocimiento de solo lectura. No se aplicaron parches.',
        'Una versión en rango indica afectación potencial; falta validar configuración, proveedor y uso efectivo.',
        'Fuera de rango se refiere solo al CVE indicado. No detectado no acredita ausencia global.',
        'La cobertura de TrendAI requiere cruce con Seguridad; la exposición pública no se evaluó.',
        'Las imágenes y el contenido interno de contenedores no se inspeccionaron.',
    ]
    for host in report['hosts']:
        coverage = host['coverage']
        lines += [
            '', 'SERVIDOR: ' + clean(host['system'].get('hostname') or host['host']),
            'Estado PHP: ' + php_visible_status(host) if 'php' in report['checks'] else 'Estado: ver resultados por familia',
            'Nombre en inventario: ' + clean(host['host']),
            'Cliente: ' + clean(host['customer']),
            'IP(s) del servidor: ' + clean(', '.join(server_ips(host)) or 'no registrada'),
            'Destino de conexión (inventario): ' + clean(host['address']),
            'Sistema: ' + clean(host['system'].get('PRETTY_NAME', host['platform'])),
            'Fecha y hora del informe (CDMX): ' + mexico_datetime(report['generated_utc']),
            'Fecha y hora de recolección (CDMX): ' + mexico_datetime(host['timestamp_utc']),
            'Fecha de recolección (UTC): ' + clean(host['timestamp_utc'] or 'no registrada; equipo no evaluado'),
            'Estado de recolección: ' + clean(host['collection_status']),
            'Versión del recolector: ' + clean(host.get('collector_version', 'anterior / no registrada')),
            'Cobertura del recorrido: ' + clean(coverage.get('file_search', 'no_evaluado')),
            'Tiempo de recolección (s): ' + clean(coverage.get('elapsed_seconds', 'sin dato')),
            'Presupuesto solicitado (s): ' + clean(host.get('scan_request', {}).get('scan_seconds', 'sin dato')),
            'Presupuesto recibido por recolector (s): ' + clean(coverage.get('limits', {}).get('scan_seconds', 'sin dato')),
            'Timeout Ansible (s): ' + clean(host.get('scan_request', {}).get('task_timeout', 'sin dato')),
            'Archivos / archivos comprimidos / bytes hash: ' + clean([coverage.get(k,'sin dato') for k in ('files_seen','archives_seen','hashed_bytes')]),
            'Huawei CloudReset (inventario acotado): ' + clean(json.dumps(host.get('huawei_agent', {}), ensure_ascii=False)),
            'Última etapa registrada: ' + clean(coverage.get('last_stage', 'sin dato')),
            'Presupuesto agotado: ' + ('sí' if coverage.get('budget_exhausted') else 'no / sin dato'),
            'Cobertura TrendAI declarada: ' + clean(host['security_coverage']),
            'Fuente de cobertura TrendAI: ' + clean(host['security_coverage_source']),
        ]
        if 'archives_admitted' in coverage:
            lines.append('Comprimidos candidatos / admitidos / abiertos / omitidos por cuota: ' +
                         clean([coverage.get(k, 'sin dato') for k in ('archives_seen', 'archives_admitted', 'archives_opened', 'archives_omitted_budget')]))
            lines.append('Motivos de presupuesto: ' + clean(json.dumps(coverage.get('budget_reasons', {}), ensure_ascii=False, sort_keys=True)))
            lines.append('Omisiones por motivo (total, no solo ejemplos): ' + clean(json.dumps(coverage.get('problem_reasons', {}), ensure_ascii=False, sort_keys=True)))
            lines.append('Exclusiones de alcance: ' + clean(coverage.get('exclusions_count', 0)))
            for item in coverage.get('exclusion_examples', []):
                lines.append('  ' + clean(item.get('location','')) + ': ' + clean(item.get('reason','')))
            lines.append('Telemetría por volumen:')
            for drive in coverage.get('drive_telemetry', []):
                lines.append('  ' + clean(json.dumps(drive, ensure_ascii=False, sort_keys=True)))
        if host['collection_reason']:
            lines.append('Motivo de recolección pendiente: ' + clean(host['collection_reason']))
        diagnostic = host.get('diagnostics', {})
        if diagnostic:
            lines.append('Diagnóstico técnico (sin salida cruda):')
            for key in ('stage', 'code', 'exit_code', 'exception_type', 'line'):
                if key in diagnostic:
                    lines.append('  ' + key + ': ' + clean(diagnostic[key]))
        for family, info in coverage.get('families', {}).items():
            lines.append('Cobertura ' + clean(family) + ': ' + clean(info.get('status', 'no_evaluado')))
            lines.append('  Fuentes: ' + clean(', '.join(info.get('sources', []))))
            if info.get('runtime_web'):
                lines.append('  PHP utilizado por la aplicación web: ' + clean(info['runtime_web']))
            if info.get('note'):
                lines.append('  Alcance: ' + clean(info['note']))
        for label, key in [('Raíces solicitadas', 'roots_requested'), ('Raíces recorridas', 'roots_completed'),
                           ('Raíces ausentes', 'roots_absent'), ('Exclusiones', 'excluded')]:
            lines.append(label + ':')
            lines.extend('  ' + clean(p) for p in coverage.get(key, []))
            if not coverage.get(key):
                lines.append('  Sin dato / ninguna registrada.')
        lines.append('Estado por familia:')
        lines.extend('  ' + clean(k) + ': ' + clean(v) for k, v in host['family_status'].items())
        lines.append('Servicios relacionados (estado observado; no confirma uso de una biblioteca):')
        lines.extend('  ' + clean(s.get('name', '')) + ' | ' + clean(s.get('state', '')) + ' | ' + clean(s.get('substate', '')) for s in host['services'])
        if not host['services']:
            lines.append('  Ninguno registrado; no acredita ausencia.')
        lines.append('Procesos relacionados (nombre, PID y ejecutable; sin argumentos):')
        lines.extend('  ' + clean(p.get('name', '')) + ' | PID ' + clean(p.get('pid', '')) + ' | ' + clean(p.get('executable', 'no disponible')) for p in host['processes'])
        if not host['processes']:
            lines.append('  Ninguno registrado; no acredita ausencia.')
        if coverage.get('drive_discovery'):
            lines.append('Descubrimiento discos fijos: ' + clean(coverage['drive_discovery']))
            lines.append('Discos fijos accesibles: ' + clean(', '.join(coverage.get('fixed_drives', []))))
        if host.get('component_groups'):
            lines.append('Inventario de componentes (agrupación por SHA256 exacto cuando disponible):')
            for group in host['component_groups']:
                lines.append('  ' + clean(group['component']) + ' | versiones: ' + clean(', '.join(group['versions'])) +
                             ' | producto probable: ' + clean(group['application_owner']) + ' | rutas: ' + str(group['path_count']))
                lines.append('    SHA256: ' + clean(group['sha256'] or 'no disponible; no deduplicado por contenido'))
                lines.extend('    ' + clean(path) for path in group['paths'])
        lines.append('Detalle de resultados:')
        for finding in report['findings']:
            if finding['host'] != host['host']:
                continue
            lines += [
                '  ' + clean(finding.get('cve') or 'INFORMATIVO') + ' | ' + clean(finding['component']),
                '    Estado: ' + clean(finding['status']),
                '    Versión: ' + clean(finding.get('version') or 'no identificada'),
            ]
            if finding.get('path'):
                lines += ['    Ruta / archivo: ' + clean(finding['path']),
                          '    Fuente de versión: ' + clean(finding.get('version_source', ''))]
            if finding.get('application_owner'):
                lines.append('    Producto probable: ' + clean(finding['application_owner']) + ' | ' + clean(finding.get('owner_evidence','')))
            if finding.get('sha256'):
                lines.append('    SHA256: ' + clean(finding['sha256']))
            for key in ('java_runtime_version','java_variant','java_version_hint','java_product_version','java_file_version', 'java_sap_build', 'java_sap_build_source', 'java_sap_dll_product_version', 'installation_context'):
                if finding.get(key): lines.append('    '+key+': '+clean(finding[key]))
            if finding.get('java_vendor'):
                lines.append('    Implementador Java declarado: ' + clean(finding['java_vendor']))
            if finding.get('package'):
                lines.append('    Paquete: ' + clean(finding['package']) + ' | versión instalada: ' + clean(finding.get('package_version', '')))
            if finding.get('jndi_lookup') is not None:
                lines.append('    JndiLookup.class presente: ' + ('sí' if finding['jndi_lookup'] else 'no'))
            lines.append('    Interpretación: ' + clean(finding.get('note', '')))
            if finding.get('path'):
                lines.append('    Siguiente acción: ' + clean(finding.get('action', '')))
            if finding.get('source'):
                lines.append('    Aviso oficial: ' + clean(finding['source']))
        lines.append('Errores / omisiones registrados: ' + str(coverage.get('errors_count', 0)))
        for error in coverage.get('errors', []):
            lines.append('  ' + clean(error.get('location', '')) + ': ' + clean(error.get('reason', '')))
        if coverage.get('errors_count', 0) > len(coverage.get('errors', [])):
            lines.append('  Se alcanzó el límite de ejemplos de errores; el total incluye las omisiones restantes.')
        for container in host['containers']:
            lines.append('Contenedores ' + clean(container.get('engine', '')) + ': ' + clean(container.get('status', '')) + '; contenido interno pendiente.')
            for running in container.get('running', []):
                lines.append('  ' + clean(running.get('name', '')) + ' | imagen: ' + clean(running.get('image', '')))
        for limitation in coverage.get('limitations', []):
            lines.append('Límite de cobertura: ' + clean(limitation))
    # BOM + CRLF for straightforward opening in Windows Notepad.
    return ('\ufeff' + '\r\n'.join(lines) + '\r\n' + render_php_evidence(report) + '\r\n').encode('utf-8')


def per_server_texts(report):
    """Safe, distinct filenames carrying host identity, IP and report date."""
    def slug(value, limit):
        value = re.sub(r'[^A-Za-z0-9._-]+', '_', str(value)).strip('._-')
        return value[:limit] or 'sin_dato'

    instant = report_datetime(report['generated_utc'])
    stamp = instant.astimezone(MEXICO_TZ).strftime('%Y%m%d_%H%M%S') if instant else 'fecha_no_registrada'
    files = {}
    for host in report['hosts']:
        identity = host['system'].get('hostname') or host['host']
        ips = server_ips(host)
        basename = '{}_{}_{}.txt'.format(slug(identity, 48), slug(ips[0] if ips else 'IP_no_registrada', 42), stamp)
        if re.fullmatch(r'[0-9]+', str(report.get('job_id',''))):
            basename = basename[:-4] + '_job' + str(report['job_id']) + '.txt'
        name = 'por_servidor/' + basename
        if name in files:
            folder = hashlib.sha256((host['host'] + '\0' + host.get('address', '')).encode()).hexdigest()
            name = 'por_servidor/{}/{}'.format(folder, basename)
            if name in files:
                raise ValueError('Objetivo duplicado: ' + host['host'])
        findings = [f for f in report['findings'] if f['host'] == host['host']]
        single = dict(report, hosts=[host], findings=findings)
        single['summary'] = {
            'hosts': 1,
            'hosts_not_evaluated': int(host['collection_status'] != 'recolectado'),
            'hosts_partial': int(host['collection_status'] == 'recolectado' and incomplete_coverage(host['coverage'], host['coverage'].get('limits', {}).get('checks', report['checks']))),
            'hosts_requiring_review': int(host['review_required']),
            'cve_observation_rows': sum(bool(f.get('cve')) for f in findings),
            'statuses': dict(collections.Counter(f['status'] for f in findings if f.get('cve')))
        }
        files[name] = render_text(single)
    return files


def publish_texts(texts, directory):
    """Publish complete TXT files in one folder without replacing other reports."""
    destination = Path(directory)
    destination.mkdir(mode=0o700, parents=True, exist_ok=True)
    flat = {}
    for name, data in texts.items():
        basename = Path(name).name
        if basename in flat and flat[basename] != data:
            raise FileExistsError('Dos reportes diferentes tienen el mismo nombre: ' + basename)
        flat[basename] = data
    for basename, data in flat.items():
        target = destination / basename
        if target.is_symlink():
            raise FileExistsError('El destino TXT es un enlace: ' + basename)
        if target.exists() and target.read_bytes() != data:
            raise FileExistsError('Se conserva el TXT existente con contenido diferente: ' + basename)
    for basename, data in flat.items():
        target = destination / basename
        fd, temporary = tempfile.mkstemp(prefix='.viko-txt-', dir=str(destination))
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(temporary, str(target))
            except FileExistsError:
                if target.is_symlink() or target.read_bytes() != data:
                    raise FileExistsError('Se conserva el TXT existente con contenido diferente: ' + basename)
        finally:
            os.unlink(temporary)
    return len(flat)

def write_reports(report, out, txt_dir=''):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    hosts = []
    for h in report['hosts']:
        row = dict(h)
        row['coverage_status'] = h['coverage'].get('file_search', 'no_evaluado')
        row['coverage_errors'] = h['coverage'].get('errors_count', '')
        for family in ('php', 'log4j', 'struts', 'tomcat', 'java'):
            row[family] = h['family_status'].get(family, 'no_solicitado')
        row.update(scan_requested=h.get('scan_request',{}).get('scan_seconds',''), scan_received=h['coverage'].get('limits',{}).get('scan_seconds',''), elapsed_seconds=h['coverage'].get('elapsed_seconds',''), budget_exhausted=h['coverage'].get('budget_exhausted',''))
        row.update({k: h['coverage'].get(k, '') for k in ('archives_seen', 'archives_admitted', 'archives_opened', 'archives_omitted_budget', 'exclusions_count')})
        row['budget_reasons'] = json.dumps(h['coverage'].get('budget_reasons', {}), ensure_ascii=False, sort_keys=True) if 'budget_reasons' in h['coverage'] else ''
        hosts.append(row)
    files = {
        'resultados.txt': render_text(report),
        'reporte.json': json.dumps(report, ensure_ascii=False, indent=2).encode('utf-8'),
        'resumen.csv': csv_bytes(hosts, ['customer', 'host', 'address', 'platform', 'security_coverage', 'collection_status', 'coverage_status', 'coverage_errors', 'observations_count', 'php', 'php_result', 'php_versions', 'runtime_web', 'coverage_php', 'evidence', 'next_action', 'log4j', 'struts', 'tomcat', 'java', 'review_required', 'scan_requested', 'scan_received', 'elapsed_seconds', 'budget_exhausted', 'budget_reasons', 'archives_seen', 'archives_admitted', 'archives_opened', 'archives_omitted_budget', 'exclusions_count']),
        'hallazgos.csv': csv_bytes(report['findings'], ['customer', 'host', 'address', 'security_coverage', 'family', 'cve', 'severity', 'component', 'version', 'version_source', 'package', 'package_version', 'path', 'jndi_lookup', 'application_owner', 'owner_evidence', 'sha256', 'hash_scope', 'java_vendor', 'java_runtime_version', 'java_variant', 'java_version_hint', 'java_product_version', 'java_file_version', 'java_sap_build', 'java_sap_build_source', 'java_sap_dll_product_version', 'installation_context', 'status', 'result', 'runtime_observed', 'runtime_web', 'coverage_php', 'evidence', 'note', 'action', 'source']),
        'componentes.csv': csv_bytes(report.get('components', []), ['customer', 'host', 'address', 'family', 'component', 'version', 'version_source', 'java_vendor', 'java_runtime_version', 'java_variant', 'java_version_hint', 'java_product_version', 'java_file_version', 'java_sap_build', 'java_sap_build_source', 'java_sap_dll_product_version', 'installation_context', 'package', 'package_version', 'path', 'application_owner', 'owner_evidence', 'sha256', 'hash_scope', 'content_group', 'runtime_state', 'observed_pids']),
        'componentes_unicos.csv': csv_bytes(report.get('component_groups', []), ['customer', 'host', 'address', 'family', 'component', 'versions', 'application_owner', 'owners', 'sha256', 'hash_scope', 'content_group', 'grouping', 'path_count', 'observations', 'paths']),
        'reporte.html': render_html(report),
        'cruce_inventario.csv': csv_bytes(report.get('inventory_audit', []), ['host', 'customer', 'address', 'in_aap', 'in_access_records', 'inventory_port', 'prepared_port', 'mode', 'prepared_status', 'selected_this_job', 'port_mismatch', 'audit_result', 'note'])
    }
    files.update(per_server_texts(report))
    for name, data in files.items():
        p = out / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        os.chmod(str(p), 0o600)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    bundle = buffer.getvalue()
    p = out / 'resultados.zip'
    p.write_bytes(bundle)
    os.chmod(str(p), 0o600)
    if txt_dir:
        publish_texts(per_server_texts(report), txt_dir)
    return base64.b64encode(bundle).decode('ascii')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument('--input', help='Entrada consolidada privada producida por Ansible')
    g.add_argument('--restore-artifacts', help='JSON exportado del Job AAP o su objeto artifacts')
    p.add_argument('--out', required=True)
    p.add_argument('--txt-dir', default='', help='Carpeta común de TXT individuales')
    p.add_argument('--artifact-limit', type=int, default=700000)
    args = p.parse_args()
    os.umask(0o077)
    if args.restore_artifacts:
        a = json.loads(Path(args.restore_artifacts).read_text(encoding='utf-8-sig'))
        a = a.get('artifacts', a)
        value = a.get('viko_vuln_report_zip_base64', '')
        if not value:
            p.error('El Job no incluye el reporte completo. Recuperar desde almacenamiento persistente configurado.')
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        data = base64.b64decode(value, validate=True)
        if len(data) > 50 * 1024 * 1024:
            p.error('Paquete excede 50 MiB')
        # Only known basenames; do not extract arbitrary paths from external ZIPs.
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for name in ('reporte.json', 'resumen.csv', 'hallazgos.csv', 'reporte.html'):
                i = z.getinfo(name)
                if i.file_size > 100 * 1024 * 1024:
                    p.error('Archivo descomprimido excede límite')
                (out / name).write_bytes(z.read(i))
            for name in ('componentes.csv', 'componentes_unicos.csv'):
                if name in z.namelist():
                    info = z.getinfo(name)
                    if info.file_size > 100 * 1024 * 1024:
                        p.error('Inventario de componentes excede límite')
                    (out / name).write_bytes(z.read(info))
            if 'cruce_inventario.csv' in z.namelist():
                info = z.getinfo('cruce_inventario.csv')
                if info.file_size > 100 * 1024 * 1024: p.error('Cruce excede límite')
                (out / 'cruce_inventario.csv').write_bytes(z.read(info))
            if 'resultados.txt' in z.namelist():
                i = z.getinfo('resultados.txt')
                if i.file_size > 100 * 1024 * 1024:
                    p.error('TXT descomprimido excede límite')
                (out / 'resultados.txt').write_bytes(z.read(i))
            else:
                # Preserve compatibility with artifacts generated by v1.0.
                old_report = json.loads((out / 'reporte.json').read_text(encoding='utf-8'))
                (out / 'resultados.txt').write_bytes(render_text(old_report))
        restored_report = json.loads((out / 'reporte.json').read_text(encoding='utf-8'))
        for name, content in per_server_texts(restored_report).items():
            target = out / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        if args.txt_dir:
            publish_texts(per_server_texts(restored_report), args.txt_dir)
        print('Reportes recuperados en ' + str(out))
        return
    payload = json.loads(Path(args.input).read_text(encoding='utf-8'))
    report = build_report(payload)
    encoded = write_reports(report, args.out, args.txt_dir)
    include = len(encoded.encode('ascii')) <= args.artifact_limit
    artifact = {'viko_vuln_summary': report['summary'], 'viko_vuln_rules_reviewed_on': RULESET['reviewed_on'],
                'viko_vuln_report_dir': str(args.out),
                'viko_vuln_bundle_status': 'completo' if include else 'excede_limite_configurado_recuperar_resultados_zip_desde_directorio_persistente',
                'viko_vuln_report_zip_base64': encoded if include else '',
                'viko_vuln_bundle_bytes_base64': len(encoded)}
    print(json.dumps(artifact, separators=(',', ':')))


if __name__ == '__main__':
    main()
