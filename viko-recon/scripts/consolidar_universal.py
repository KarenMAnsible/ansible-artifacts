#!/usr/bin/env python3
"""Consolidate explicit VIKO report JSON/ZIP copies offline. No credential inputs."""
import argparse
import datetime as dt
import hashlib
import json
import os
import re
import tempfile
import zipfile
from collections import defaultdict
from pathlib import Path

LIMIT = 100 * 1024 * 1024
FAMILIES = ('php','log4j','struts','tomcat','java')


def date(value):
    value = re.sub(r'(\.\d{6})\d+', r'\1', str(value or '').replace('Z','+00:00'))
    d = dt.datetime.fromisoformat(value)
    if d.tzinfo is None:
        raise ValueError('Fecha UTC sin zona horaria')
    return d.astimezone(dt.timezone.utc)


def read_report(path):
    path = Path(path)
    if path.suffix.lower() == '.zip':
        with zipfile.ZipFile(path) as z:
            members = [i for i in z.infolist() if i.filename in ('reporte.json','resultados.json')]
            if len(members) != 1 or members[0].file_size > LIMIT:
                raise ValueError('ZIP sin JSON único o excede límite: '+path.name)
            with z.open(members[0]) as f:
                raw = f.read(LIMIT+1)
    elif path.suffix.lower() == '.json':
        with path.open('rb') as f:
            raw = f.read(LIMIT+1)
    else:
        raise ValueError('Solo JSON/ZIP de reportes: '+path.name)
    if len(raw) > LIMIT:
        raise ValueError('Reporte excede 100 MiB')
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def pick(row, fields):
    return {k:row.get(k,'') for k in fields}


def records(data):
    """Yield a host/family snapshot, including failed or partial newer jobs."""
    if data.get('schema_version') == 2 and 'checks' in data and 'hosts' in data:
        for host in data['hosts']:
            alias=host['host']; cov=host.get('coverage',{})
            for family in cov.get('limits',{}).get('checks',data['checks']):
                if family not in FAMILIES:
                    raise ValueError('Familia desconocida')
                if host.get('family_status',{}).get(family)=='no_solicitado':
                    continue
                yield dict(alias=alias, family=family, customer=host.get('customer',''), address=host.get('address',''),
                           date=data['generated_utc'], job=data.get('job_id',''), collection=host.get('collection_status','no_evaluado'),
                           coverage=cov.get('families',{}).get(family,{}).get('status',cov.get('file_search','no_evaluado')),
                           state=host.get('family_status',{}).get(family,'no_evaluado'), requested=host.get('scan_request',{}).get('scan_seconds',''),
                           received=cov.get('limits',{}).get('scan_seconds',''), elapsed=cov.get('elapsed_seconds',''),
                           budget=cov.get('budget_exhausted',''), budget_reasons=cov.get('budget_reasons',''), archives_seen=cov.get('archives_seen',''), archives_admitted=cov.get('archives_admitted',''), archives_opened=cov.get('archives_opened',''), archives_omitted_budget=cov.get('archives_omitted_budget',''), exclusions_count=cov.get('exclusions_count',''), drive_telemetry=cov.get('drive_telemetry',[]), errors=cov.get('errors_count',''), huawei=host.get('huawei_agent',{}), platform=host.get('platform',''),
                           hostname=host.get('system',{}).get('hostname',''),
                           findings=[f for f in data['findings'] if f['host']==alias and f['family']==family],
                           components=[c for c in data.get('components',[]) if c['host']==alias and c['family']==family])
    elif data.get('schema_version')==1 and 'catalog' in data and 'hosts' in data:
        for h in data['hosts']:
            m=h['metadata']; raw=h['raw']
            yield dict(alias=m['alias'], family='sap', customer=m.get('cliente',''), address=m.get('ip',''),
                       date=m['fecha_utc'], job=m.get('job',''), collection=raw.get('status','no_evaluado'),
                       coverage=m.get('cobertura','no_evaluado'), state='consultar_correlacion_sap',
                       findings=[dict(cve=f['cve'],component=f.get('producto',''),version=f.get('version_observada',''),
                                      status=f['estado'],source=f.get('url_nota',''),note=f.get('evidencia_componentes',''),
                                      severity=f.get('cvss_nota',''),action=f.get('accion','')) for f in h['correlation']],
                       components=[dict(component=o.get('name',''),path=o.get('path',''),version=o.get('version_text',''),version_source=o.get('source','')) for o in raw.get('observations',[])])
    elif data.get('schema_version')==1 and 'host' in data and 'findings' in data and 'observations' in data:
        o=data['observations']
        yield dict(alias=data['host'], family='iis', customer=data.get('customer',''),address=data.get('address',''),
                   date=o['fecha_utc'], job=data.get('job_id',''),collection=o.get('status','no_evaluado'),
                   coverage='consulta_acotada' if o.get('status')=='recolectado' else 'no_evaluado',
                   state='consultar_correlacion_iis', findings=data['findings'], components=[])
    else:
        raise ValueError('Formato no reconocido; no se omitirá silenciosamente')


def consolidate(paths):
    selected={}; history=[]; seen=set(); inventory={}
    for path in paths:
        data,digest=read_report(path)
        if digest in seen:
            continue
        seen.add(digest)
        for row in records(data):
            key=(row['alias'],row['family'])
            if not row['alias']:
                raise ValueError('Alias vacío')
            row.update(source_file=Path(path).name,source_sha256=digest)
            stamp=date(row['date'])
            history.append(row)
            inventory.setdefault(row['alias'],set()).add(row['address'])
            old=selected.get(key)
            if old and stamp==date(old['date']):
                # Treat parallel distinct snapshots with equal timestamp as ambiguous.
                raise ValueError('Fecha empatada para '+str(key)+'; seleccionar entradas explícitamente')
            if not old or stamp>date(old['date']):
                selected[key]=row
    return selected,history,inventory


SUMMARY=['alias','customer','address','family','date','job','collection','coverage','state','requested','received','elapsed','budget','budget_reasons','archives_seen','archives_admitted','archives_opened','archives_omitted_budget','exclusions_count','errors','source_file','source_sha256']
FINDING=['cve','severity','component','version','version_source','path','application_owner','java_vendor','java_runtime_version','java_variant','java_version_hint','java_sap_build','java_sap_build_source','java_sap_dll_product_version','installation_context','status','note','action','source','sha256']
COMPONENT=['component','version','version_source','path','application_owner','java_vendor','java_runtime_version','java_variant','java_version_hint','java_sap_build','java_sap_build_source','java_sap_dll_product_version','installation_context','java_product_version','java_file_version','sha256','content_group','observed_pids']


# V2.1.2: no changes to the assessment itself or to rule classifications.
FINDING += ['id','owner_evidence','hash_scope','package','package_version','jndi_lookup',
            'runtime_state','runtime_observed','runtime_exposure','loaded_generation',
            'provenance','vendor_source_evidence','result','runtime_web','coverage_php','evidence']
COMPONENT += ['owner_evidence','hash_scope','package','package_version','runtime_state']
DETAIL = ['row_id','contexto','runtime_observado','evidencia_runtime','responsables_sugeridos']
MERGED = ['filas_origen','n_evidencias','estados_observados','conflicto_estado',
          'conflicto_hash','fuentes_observadas','metodos_version','hashes_observados',
          'rutas_observadas','contextos_observados','responsables_sugeridos',
          'runtime_observado','evidencia_runtime']


def value(row, key):
    return str(row.get(key) or '')


def path_key(path):
    # Case insensitive only on an unmistakably Windows outer path; ZIP members
    # are case-sensitive, even on Windows. Never resolve aliases/symlinks.
    outer, sep, member = str(path or '').partition('!')
    if re.match(r'^[A-Za-z]:[\\/]', outer) or outer.startswith('\\\\'):
        outer = outer.replace('\\','/').lower()
    return outer + sep + member


def finding_key(row):
    return tuple(value(row,k) for k in ('alias','family','cve','component')) + (
        path_key(row.get('path')), value(row,'version'))


def unique(values):
    result = {}
    for v in values:
        if v is not None and v != '' and v != []:
            result[json.dumps(v,sort_keys=True,ensure_ascii=False)] = v
    return [result[k] for k in sorted(result)]


def sha(value):
    return str(value).lower() if re.fullmatch(r'[0-9a-fA-F]{64}',str(value or '')) else ''


def pids(row):
    v = row.get('observed_pids',[])
    if isinstance(v,str):
        try: v=json.loads(v)
        except ValueError: return []
    return [str(x) for x in v if str(x).isdigit() and int(x)>0] if isinstance(v,list) else []


def context(row, related=(), agents=()):
    path=path_key(row.get('path'))
    parts=set(re.split(r'[/\\!]',str(row.get('path') or '').lower()))
    backup=bool(parts & {'backup','backups','viko_backup','respaldos','respaldo'})
    installer=bool(parts & {'downloads','download','media','sapinst_instdir','installers','installer','instaladores'})
    evidence=[]
    for candidate in [row]+list(related):
        if path and '!' not in path:
            evidence.extend('PID '+p for p in pids(candidate))
            for k in ('runtime_state','runtime_observed'):
                if candidate.get(k) in ('proceso_php_observado','mod_php_mapeado'):
                    evidence.append(candidate[k])
    runtime=bool(evidence)
    if not path:
        label='sin_ruta'
    elif backup:
        label='posible_respaldo'
    elif installer:
        label='posible_instalador'
    elif row.get('installation_context')=='posible_copia_o_instalador':
        label='posible_copia_o_instalador'
    elif runtime:
        label='runtime_observado'
    elif any(a.get('registered_service_path') is True and path_key(a.get('path')) and
             (path == path_key(a['path']).rstrip('/') or
              path.startswith(path_key(a['path']).rstrip('/')+'/'))
             for a in agents if isinstance(a,dict)):
        label='ruta_servicio_registrado_uso_no_confirmado'
    elif row.get('installation_context')=='ruta_de_producto_uso_no_confirmado':
        label='ruta_producto_uso_no_confirmado'
    else:
        label='uso_no_confirmado'
    owner=value(row,'application_owner')
    owners={'SAP':'Equipo SAP (Fernando)','Huawei CloudReset':'Infraestructura',
            'Instana':'Monitoreo'}
    responsible=owners.get(owner,'Responsable de aplicación + Seguridad')
    if row.get('family')=='sap': responsible='Equipo SAP (Fernando)'
    if row.get('family')=='iis': responsible='Infraestructura + responsable de aplicación'
    responsibility=[responsible]
    if backup or installer:
        responsibility=unique(responsibility+['Infraestructura (validar copia/instalador)'])
    return dict(contexto=label,runtime_observado=runtime,evidencia_runtime=unique(evidence),
                responsables_sugeridos=responsibility)


def decorate(rows, components, selected):
    index=defaultdict(list)
    for c in components:
        index[finding_key(dict(c,cve=''))].append(c)
    for row in rows:
        related=[c for c in index[finding_key(dict(row,cve=''))]
                 if c.get('source_sha256')==row.get('source_sha256')
                 and not (sha(c.get('sha256')) and sha(row.get('sha256'))
                          and sha(c['sha256'])!=sha(row['sha256']))]
        snapshot=selected.get((row['alias'],row['family']),{})
        huawei=snapshot.get('huawei') or {}
        row.update(context(row,related,huawei.get('agents',[]) if isinstance(huawei,dict) else []))


def deduplicate(rows):
    groups=defaultdict(list)
    for row in rows:
        groups[finding_key(row)].append(row)
    result=[]
    for items in groups.values():
        # Preserve all individual evidence on Hallazgos originales.
        first=dict(items[0])
        for k in FINDING:
            vals=unique(i.get(k) for i in items)
            if len(vals)==1: first[k]=vals[0]
            elif len(vals)>1: first[k]=vals
        states=unique(i.get('status') for i in items)
        hashes=unique(sha(i.get('sha256')) for i in items)
        first.update(status=states[0] if len(states)==1 else 'estados_en_conflicto',
                     filas_origen=[i['row_id'] for i in items],n_evidencias=len(items),
                     estados_observados=states,conflicto_estado=len(states)>1,
                     conflicto_hash=len(hashes)>1,fuentes_observadas=unique(i.get('source') for i in items),
                     metodos_version=unique(i.get('version_source') for i in items),
                     hashes_observados=hashes,rutas_observadas=unique(i.get('path') for i in items),
                     contextos_observados=unique(i.get('contexto') for i in items),
                     responsables_sugeridos=unique(x for i in items for x in i.get('responsables_sugeridos',[])),
                     runtime_observado=any(i.get('runtime_observado') for i in items),
                     evidencia_runtime=unique(x for i in items for x in i.get('evidencia_runtime',[])))
        result.append(first)
    return result


def unique_components(rows):
    groups=defaultdict(list)
    for i in rows:
        digest=sha(i.get('sha256'))
        key=tuple(value(i,k) for k in ('alias','family','component','hash_scope'))
        # Missing hashes do not establish byte identity, even across equal paths.
        key += ('sha256',digest) if digest else ('sin_hash',i['row_id'])
        groups[key].append(i)
    result=[]
    for key,items in groups.items():
        first=items[0]
        result.append(dict(pick(first,['alias','customer','family','component','hash_scope']),
                           sha256=sha(first.get('sha256')),agrupacion=key[-2],
                           versiones=unique(i.get('version') for i in items),
                           rutas=unique(i.get('path') for i in items),
                           rutas_unicas=len(set(path_key(i.get('path')) for i in items if i.get('path'))),
                           observaciones=len(items),filas_origen=[i['row_id'] for i in items],
                           propietarios=unique(i.get('application_owner') for i in items),
                           contextos=unique(i['contexto'] for i in items),
                           runtime_observado=any(i['runtime_observado'] for i in items),
                           responsables_sugeridos=unique(x for i in items for x in i['responsables_sugeridos'])))
    return result


def is_cve(row):
    return bool(re.fullmatch(r'CVE-\d{4}-\d{4,}',value(row,'cve'),re.I))


def potential(row):
    return 'potencialmente_afectado' in row['estados_observados']


def executive(rows, findings, originals, components, groups):
    def cves(items):
        return {(i['alias'],value(i,'cve').upper()) for i in items if is_cve(i)}
    def partial(r):
        return r.get('collection')!='recolectado' or r.get('coverage') not in ('completo','completa','complete')
    def indicators(scope, current, before, comps, unique_comps):
        cv=[i for i in current if is_cve(i)]
        pot=[i for i in cv if potential(i)]
        return dict(servidores=len({r['alias'] for r in scope}),familias_evaluadas=len(scope),
                    cobertura_incompleta=sum(partial(r) for r in scope),
                    sin_recoleccion=sum(r.get('collection')!='recolectado' for r in scope),
                    filas_originales=len(before),filas_unicas=len(current),
                    filas_cve=len(cv),filas_informativas=len(current)-len(cv),
                    cve_servidor=len(cves(cv)),cve_distintos=len({c for _,c in cves(cv)}),
                    cve_servidor_potencial=len(cves(pot)),cve_distintos_potencial=len({c for _,c in cves(pot)}),
                    servidores_potenciales=len({i['alias'] for i in pot}),
                    filas_potenciales=len(pot),
                    filas_potenciales_runtime=len([i for i in pot if i['runtime_observado']]),
                    filas_potenciales_copias=len([i for i in pot if set(i['contextos_observados']) &
                        {'posible_respaldo','posible_instalador','posible_copia_o_instalador'}]),
                    componentes_observados=len(comps),grupos_componentes=len(unique_comps),
                    grupos_con_hash=sum(i['agrupacion']=='sha256' for i in unique_comps))
    summaries=[dict(alcance='TOTAL',**indicators(rows,findings,originals,components,groups))]
    for family in sorted({r['family'] for r in rows}):
        subsets=[[i for i in collection if i['family']==family] for collection in
                 (rows,findings,originals,components,groups)]
        summaries.append(dict(alcance=family,**indicators(*subsets)))
    servers=[]
    for alias in sorted({r['alias'] for r in rows}):
        subsets=[[i for i in collection if i['alias']==alias] for collection in
                 (rows,findings,originals,components,groups)]
        scope=subsets[0]
        servers.append(dict(alias=alias,clientes=unique(r['customer'] for r in scope),
                            direcciones=unique(r['address'] for r in scope),
                            ultimas_corridas={r['family']:pick(r,['date','job','state','coverage','collection']) for r in scope},
                            **indicators(*subsets)))
    return summaries,servers


# La vista corporativa es una proyección de V2.1.2; no reclasifica los CVE.
CORPORATE_FAMILIES = ('php','log4j','struts','tomcat','java')
NEGATIVE = {'no_detectado_en_fuentes_consultadas','no_detectado_en_rutas_revisadas',
            'no_detectado_busqueda_parcial','no_detectado_alcance_parcial',
            'no_detectado_en_alcance_os','no_detectado_en_alcance'}
CLOSED_SCOPE = {'fuera_rango_version','corregido_segun_evidencia_proveedor'}
MATCH = {'potencialmente_afectado','version_coincidente_validar_parche'}
PENDING = {'backport_identificado_validacion_pendiente','evidencia_actualizacion_requiere_validacion'}
COMPLETE = {'completo','completa','complete'}
FAMILY_NAMES = {'php':'PHP','log4j':'Log4j','struts':'Struts','tomcat':'Tomcat',
                'java':'Java','sap':'SAP','iis':'IIS / .NET / HTTP.sys'}
ACTION = {
    'php':'Confirmar rama, paquete y runtime; planear actualización soportada y verificar aplicación web.',
    'log4j':'Identificar aplicación propietaria. Actualizar la distribución soportada; no sustituir JAR aislados.',
    'struts':'Confirmar versión y configuración; actualizar la aplicación/framework con su responsable.',
    'tomcat':'Validar versión y configuración; actualizar distribución soportada y probar aplicaciones.',
    'java':'Confirmar fabricante, variante y build. Aplicar actualización del proveedor compatible con la aplicación.',
    'sap':'Equipo SAP: contrastar nota aplicable y revisión de parche; programar corrección soportada.',
    'iis':'Validar componente, build, KB aplicable y reinicio. Aplicar actualización oficial en ventana autorizada.'}


def _strings(value):
    if isinstance(value,(tuple,list)):
        return [str(x) for x in value if x]
    return [str(value)] if value else []


def corporate_rows(selected, findings, components):
    """Plain-language rows for the current report only, with explicit missing coverage."""
    fi=defaultdict(list);co=defaultdict(list)
    for n,f in enumerate(findings,2):
        fi[(f['alias'],f['family'])].append((n,f))
    for c in components:
        co[(c['alias'],c['family'])].append(c)
    by_alias=defaultdict(list)
    for r in selected.values():by_alias[r['alias']].append(r)
    # A dedicated SAP/IIS report is separate; never imply it was included in the universal scan.
    families=list(CORPORATE_FAMILIES)+[f for f in ('sap','iis') if any(k[1]==f for k in selected)]
    result=[]
    for alias, snapshots in sorted(by_alias.items()):
        for family in families:
            snap=selected.get((alias,family))
            fs=fi[(alias,family)]
            cv=[(n,f) for n,f in fs if is_cve(f)]
            statuses={s for _,f in cv for s in _strings(f.get('estados_observados') or f.get('status'))}
            matched=[(n,f) for n,f in cv if set(_strings(f.get('estados_observados') or f.get('status')))&MATCH]
            matches=sorted({f['cve'] for _,f in matched})
            partial=(not snap or snap.get('coverage') not in COMPLETE or
                     snap.get('budget') is True or any('parcial' in s for s in statuses))
            collected=bool(snap and snap.get('collection') in ('recolectado','evaluado_alcance_os','parcial'))
            state=snap.get('state','') if snap else ''
            if state and state not in ('consultar_correlacion_sap','consultar_correlacion_iis'):
                statuses.add(state)
            unknown=statuses-(MATCH|NEGATIVE|CLOSED_SCOPE|PENDING|{'no_evaluado'})
            if not snap:
                label='Sin reporte de esta familia';tone='gray'
                action='Programar assessment si aplica. No se puede concluir ausencia.'
            elif matched or statuses&MATCH:
                label='Afectación potencial' if family!='sap' else 'Coincidencia SAP; validar parche'
                tone='red';action=ACTION.get(family,'Validar con el proveedor.')
            elif not collected or 'no_evaluado' in statuses:
                label='No evaluado';tone='gray'
                action='Restablecer acceso o completar recolección antes de concluir.'
            elif unknown or statuses&PENDING or not cv:
                label='Requiere validación';tone='amber'
                action=ACTION.get(family,'Contrastar aviso del proveedor.')
            elif statuses&NEGATIVE:
                label='No detectado (búsqueda parcial)' if partial or any('parcial' in s for s in statuses) else 'No detectado en alcance'
                tone='amber' if partial or any('parcial' in s for s in statuses) else 'green'
                action='Ampliar cobertura y validar las rutas pendientes.' if tone=='amber' else 'Mantener vigilancia; sólo se niega detección en el alcance revisado.'
            elif statuses and statuses<=CLOSED_SCOPE:
                label='Fuera de rango / evidencia proveedor' if len(statuses)>1 else (
                    'Fuera de rango publicado' if 'fuera_rango_version' in statuses else 'Corrección con evidencia de proveedor')
                tone='amber' if partial else 'green'
                action='Confirmar procedencia, revisión y generación cargada; no certifica ausencia global.'
            else:
                label='Requiere validación';tone='amber'
                action='Revisar evidencia y alcance antes de concluir.'
            if snap and partial and tone in ('red','amber') and 'cobertura' not in action.lower():
                action+=' Completar cobertura pendiente.'
            relevant=matched or [(n,f) for n,f in cv if not set(_strings(f.get('estados_observados') or f.get('status')))<=NEGATIVE|CLOSED_SCOPE]
            versions=sorted({v for _,f in relevant for v in _strings(f.get('version'))})
            if not versions:
                versions=sorted({v for c in co[(alias,family)] for v in _strings(c.get('version'))})
            runtime=sum(bool(f.get('runtime_observado')) for _,f in matched)
            copies=sum(bool(set(_strings(f.get('contextos_observados')))&{'posible_respaldo','posible_instalador','posible_copia_o_instalador'}) for _,f in matched)
            if copies:
                action+=' Validar copias antes de depurarlas; no asumir que están inactivas.'
            if runtime:
                action+=' Priorizar runtime observado.'
            owners=sorted({o for _,f in relevant for o in _strings(f.get('responsables_sugeridos'))})
            # Remove redundant Infra labels from this presentation only.
            if 'Infraestructura' in owners and 'Infraestructura (validar copia/instalador)' in owners:
                owners.remove('Infraestructura (validar copia/instalador)')
            if not owners:
                owners=['Equipo SAP (Fernando)' if family=='sap' else 'Infraestructura + Seguridad' if family=='iis' or tone=='gray' else 'Seguridad + responsable de aplicación']
            snapshot=snap or {}
            # Missing family has no dated evidence; identity is only an alias hint.
            addresses=unique(r.get('address') for r in snapshots)
            customers=unique(r.get('customer') for r in snapshots)
            ref=(relevant or cv or fs)
            result.append(dict(alias=alias,family=family,customer=' / '.join(map(str,customers)),
                               address=value(snapshot,'address') or ' / '.join(map(str,addresses)),
                               hostname=value(snapshot,'hostname'),
                               label=label,tone=tone,matched_cves=matches,versions=versions,
                               runtime=runtime,copies=copies,action=action,owners=owners,
                               coverage=value(snapshot,'coverage') or 'sin reporte',job=value(snapshot,'job'),
                               date=value(snapshot,'date'),collected=collected,partial=partial,
                               detail_row=ref[0][0] if ref else None))
    return result


def add_corporate_sheet(wb,selected,findings,components):
    from openpyxl.styles import Font,PatternFill,Alignment
    from openpyxl.worksheet.hyperlink import Hyperlink
    from openpyxl.utils import get_column_letter
    import textwrap
    ws=wb.create_sheet('Resumen corporativo',0)
    ws.sheet_view.showGridLines=False;ws.sheet_view.zoomScale=85
    # Snapshot values, deliberately not editable assessment inputs.
    rows=corporate_rows(selected,findings,components)
    aliases={r['alias'] for r in rows}
    affected={r['alias'] for r in rows if r['tone']=='red'}
    pending={r['alias'] for r in rows if r['tone'] in ('gray','amber') or r['partial']}
    cves={(r['alias'],cve) for r in rows for cve in r['matched_cves']}
    def put(row,col,v):
        cell=ws.cell(row,col,v)
        if isinstance(v,str):
            cell.value=re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f]',' ',v)
            cell.data_type='s'
        cell.font=Font(name='Calibri',size=10,color='233B50')
        cell.alignment=Alignment(vertical='center',wrap_text=True)
        return cell
    def merged(row,col,end,v,size=10,bold=False,fill=None,color='183952'):
        ws.merge_cells(start_row=row,start_column=col,end_row=row,end_column=end)
        c=put(row,col,v);c.font=Font(name='Calibri',size=size,bold=bold,color=color)
        if fill:
            for k in range(col,end+1):ws.cell(row,k).fill=PatternFill('solid',fgColor=fill)
        return c
    widths=[34,12,27,23,26,18,48,25]
    for i,width in enumerate(widths,1):ws.column_dimensions[get_column_letter(i)].width=width
    merged(2,2,8,'VIKO | Assessment Universal',16,True)
    merged(3,2,8,'Resumen corporativo de vulnerabilidades y acciones recomendadas · Consolidación V1.2',11)
    merged(4,2,8,'Resultados por última ejecución de cada servidor y familia. No se ejecutan remediaciones desde este informe.')
    for col,label,num in [(1,'Servidores incluidos',len(aliases)),(3,'Servidores con posible afectación',len(affected)),
                          (5,'Pares servidor/CVE con coincidencia',len(cves)),(7,'Servidores con revisión pendiente',len(pending))]:
        merged(6,col,col+1,label,10,True,'E3F2F7').alignment=Alignment(horizontal='center',vertical='center',wrap_text=True)
        merged(7,col,col+1,num,20,True,'E3F2F7').alignment=Alignment(horizontal='center',vertical='center')
    merged(9,1,8,'Rojo: coincidencia potencial; ámbar: revisión pendiente o parcial; gris: sin evaluación; verde: resultado limitado al alcance, no certifica ausencia global.',10,False,'FFF2D9')
    merged(10,1,8,'Las cifras cuentan CVE distintos por servidor, no repeticiones por ruta. Los responsables son sugeridos. Pulse la familia para abrir la evidencia; filtre Hallazgos por servidor y familia.',10)
    for r,h in {2:24,3:20,4:20,6:26,7:32,9:30,10:28,12:30}.items():ws.row_dimensions[r].height=h
    headers=['Servidor / cliente / IP','Familia','Resultado','CVE con coincidencia','Versiones / uso observado','Cobertura / job','Acción recomendada','Responsable sugerido']
    for i,h in enumerate(headers,1):
        c=put(12,i,h);c.fill=PatternFill('solid',fgColor='183952');c.font=Font(name='Calibri',size=10,bold=True,color='FFFFFF')
    palette={'red':('FCE8E6','9C2424'),'amber':('FFF2D9','805000'),
             'gray':('EEF1F4','58636E'),'green':('E6F2E9','266038')}
    for n,r in enumerate(rows,13):
        matches=r['matched_cves']
        cv=('\n'.join(matches[:3])+('\n+'+str(len(matches)-3)+' más' if len(matches)>3 else '')) if matches else ''
        cv=(str(len(matches))+' CVE\n'+cv) if matches else ('No determinado' if r['tone'] in ('gray','amber') and not r['label'].startswith(('No detectado','Fuera de rango','Corrección')) else 'Sin coincidencia reportada')
        versions=', '.join(r['versions'][:4])+(' y más' if len(r['versions'])>4 else '')
        evidence=(versions or 'Sin versión confirmada')
        if r['runtime']:evidence+='\nRuntime observado: '+str(r['runtime'])+' filas CVE'
        if r['copies']:evidence+='\nPosibles copias: '+str(r['copies'])+' filas CVE'
        cov=r['coverage'].replace('_',' ')+(('\nJob '+r['job']) if r['job'] else '')
        if r['date']:cov+='\n'+r['date'][:10]+' (UTC)'
        identity=(r['hostname']+'\n' if r['hostname'] and r['hostname'].lower()!=r['alias'].lower() else '')+r['alias']+'\n'+r['customer']+'\n'+r['address']
        values=[identity,FAMILY_NAMES.get(r['family'],r['family']),r['label'],cv,evidence,cov,r['action'],'; '.join(r['owners'])]
        for i,v in enumerate(values,1):
            c=put(n,i,v)
            if n%2==0:c.fill=PatternFill('solid',fgColor='F4F8FA')
        fg,bg=palette[r['tone']]
        ws.cell(n,3).fill=PatternFill('solid',fgColor=fg);ws.cell(n,3).font=Font(name='Calibri',size=10,bold=True,color=bg)
        if r['detail_row']:
            c=ws.cell(n,2)
            c.hyperlink=Hyperlink(ref=c.coordinate,location="'Hallazgos'!A"+str(r['detail_row']))
            c.font=Font(name='Calibri',size=10,color='185B85',underline='single')
        lines=max(sum(max(1,len(textwrap.wrap(x,max(8,int(width*.9))))) for x in str(v).split('\n')) for v,width in zip(values,widths))
        ws.row_dimensions[n].height=min(250,max(54,lines*15+8))
    ws.freeze_panes='C13';ws.auto_filter.ref='A12:H'+str(ws.max_row)
    ws.print_title_rows='1:12';ws.sheet_properties.pageSetUpPr.fitToPage=True
    ws.page_setup.orientation='landscape';ws.page_setup.fitToWidth=1;ws.page_setup.fitToHeight=0
    wb.active=0
    return ws


def write_excel(paths,out,logo=None,extra_sheet=None):
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill
    from openpyxl.utils import get_column_letter
    selected,history,inventory=consolidate(paths)
    if not selected:
        raise ValueError('Sin objetivos en reportes')
    wb=Workbook();wb.remove(wb.active)
    def sheet(name,headers,rows):
        ws=wb.create_sheet(name);ws.append(headers)
        for row_number,row in enumerate(rows,2):
            if row_number>1048576:
                raise ValueError('Excede límite Excel; dividir entradas')
            values=[]
            for k in headers:
                v=row.get(k,'')
                if isinstance(v,(dict,list,tuple)):
                    v=json.dumps(v,ensure_ascii=False,sort_keys=True)
                if isinstance(v,str):
                    v=re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f]',' ',v)
                    if len(v)>32767:v=v[:32730]+' [TRUNCADO; revisar fuente JSON]'
                values.append(v)
            ws.append(values)
            for col,v in enumerate(values,1):
                c=ws.cell(row_number,col)
                if isinstance(v,str):c.data_type='s' # never formulas, including =, +, - and @
        for c in ws[1]:
            c.font=Font(bold=True,color='FFFFFF');c.fill=PatternFill('solid',fgColor='183952')
        ws.freeze_panes='A2';ws.auto_filter.ref=ws.dimensions
        ws.sheet_view.showGridLines=False
        for i,h in enumerate(headers,1):
            ws.column_dimensions[get_column_letter(i)].width=45 if h in ('path','note','action','source','source_sha256','huawei') else 23
    identity=SUMMARY[:6]+SUMMARY[-2:]
    rows=[selected[k] for k in sorted(selected)]
    raw_findings=[dict(pick(r,identity),**pick(f,FINDING)) for r in rows for f in r['findings']]
    components=[dict(pick(r,identity),**pick(c,COMPONENT)) for r in rows for c in r['components']]
    for prefix,items in [('H',raw_findings),('C',components)]:
        for n,item in enumerate(items,1): item['row_id']=prefix+str(n)
    decorate(components,[],selected)
    decorate(raw_findings,components,selected)
    findings=deduplicate(raw_findings)
    groups=unique_components(components)
    summaries,servers=executive(rows,findings,raw_findings,components,groups)
    metrics=list(summaries[0])
    labels={
        'servidores':'Servidores únicos','familias_evaluadas':'Filas servidor/familia seleccionadas',
        'cobertura_incompleta':'Filas con cobertura no completa','sin_recoleccion':'Filas sin recolección satisfactoria',
        'filas_originales':'Filas originales de hallazgos','filas_unicas':'Hallazgos deduplicados',
        'filas_cve':'Filas con CVE','filas_informativas':'Filas sin CVE',
        'cve_servidor':'Pares CVE/servidor con fila','cve_distintos':'CVE distintos con fila',
        'cve_servidor_potencial':'Pares CVE/servidor potencialmente afectados',
        'cve_distintos_potencial':'CVE distintos potencialmente afectados',
        'servidores_potenciales':'Servidores con afectación potencial',
        'filas_potenciales':'Filas con afectación potencial',
        'filas_potenciales_runtime':'Filas potenciales con runtime observado',
        'filas_potenciales_copias':'Filas potenciales en posibles copias/instaladores',
        'componentes_observados':'Observaciones de componentes',
        'grupos_componentes':'Grupos de componentes (incluye sin hash)',
        'grupos_con_hash':'Grupos de componentes con SHA256'}
    columns=['Indicador']+[i['alcance'] for i in summaries]
    sheet('Resumen ejecutivo',columns,[dict(Indicador=labels[k],**{i['alcance']:i[k] for i in summaries}) for k in metrics[1:]])
    ws=wb['Resumen ejecutivo']
    ws.column_dimensions['A'].width=58
    for col in range(2,len(columns)+1):
        ws.column_dimensions[get_column_letter(col)].width=15
    ws.freeze_panes='B2'
    for cell in ws['B'][1:]:
        cell.font=Font(bold=True,color='183952')
        cell.fill=PatternFill('solid',fgColor='E4EEF4')
    ws.insert_rows(1,4)
    ws.merge_cells('B2:E2')
    ws['B2']='VIKO | Assessment Universal'
    ws['B2'].font=Font(bold=True,size=14,color='183952')
    ws.merge_cells('B3:E3')
    ws['B3']='Últimos resultados por servidor y familia'
    ws.freeze_panes='B6'
    ws.auto_filter.ref='A5:'+get_column_letter(len(columns))+str(ws.max_row)
    for n in range(1,5): ws.row_dimensions[n].height=18
    sheet('Servidores',['alias','clientes','direcciones','ultimas_corridas']+metrics[1:],servers)
    sheet('Cobertura',SUMMARY,rows)
    sheet('Hallazgos',identity+FINDING+MERGED,findings)
    sheet('Componentes',identity+COMPONENT+DETAIL,components)
    sheet('Componentes unicos',list(groups[0]) if groups else
          ['alias','customer','family','component','hash_scope','sha256','agrupacion','versiones','rutas',
           'rutas_unicas','observaciones','filas_origen','propietarios','contextos','runtime_observado',
           'responsables_sugeridos'],groups)
    sheet('Hallazgos originales',identity+FINDING+DETAIL,raw_findings)
    assignments=defaultdict(list)
    for finding in findings:
        if not is_cve(finding) or not potential(finding): continue
        for responsible in finding['responsables_sugeridos']:
            assignments[(finding['alias'],finding['family'],responsible)].append(finding)
    sheet('Responsables',['alias','family','responsable_sugerido','cve_distintos_potencial','filas_potenciales','contextos','filas_origen'],
          [dict(alias=k[0],family=k[1],responsable_sugerido=k[2],
                cve_distintos_potencial=len({i['cve'] for i in v}),filas_potenciales=len(v),
                contextos=unique(x for i in v for x in i['contextos_observados']),
                filas_origen=unique(x for i in v for x in i['filas_origen'])) for k,v in sorted(assignments.items())])
    sheet('Historial',SUMMARY+['seleccionado'],[dict(r,seleccionado=selected[(r['alias'],r['family'])] is r) for r in history])
    # Keep Huawei evidence once per latest host run carrying that field.
    latest={}
    for r in rows:
        if r.get('huawei') and (r['alias'] not in latest or date(r['date'])>date(latest[r['alias']]['date'])):
            latest[r['alias']]=r
    sheet('Huawei',identity+['huawei'],list(latest.values()))
    # Latest selected snapshots: each job/drive once, not one row per family.
    volume_rows={}
    for r in rows:
        for drive in r.get('drive_telemetry', []):
            volume_rows[(r['alias'],r['job'],r['date'],drive.get('drive',''))]=dict(pick(r,identity),**drive)
    sheet('Volumenes',identity+['drive','status','files_seen','file_initial_quota','file_quota','archives_seen','archives_admitted','archives_opened','archives_omitted','archive_initial_quota','archive_quota','dirs_started','dirs_completed','duplicate_dirs','pending_dirs','pending_archives','errors','exclusions','elapsed_seconds','roots'], list(volume_rows.values()))
    sheet('Cambios IP',['alias','addresses','nota'],[dict(alias=k,addresses=sorted(v),nota='Validar identidad del activo; no fusionar por IP') for k,v in inventory.items() if len(v)>1])
    sheet('Alcance',['nota'],[{'nota':n} for n in ['Última corrida por alias/familia; fallo reciente no queda oculto por éxito antiguo.','No es inventario de todos los equipos: solo entradas seleccionadas.','SAP/IIS conservan estados originales; no equivalen a corregido.','No se prueban exposición, backports ni ausencia global.','Consultar los JSON de origen para evidencia completa.','Los recuentos son de entradas seleccionadas, no del inventario global. CVE-servidor cuenta cada par alias/CVE una vez; potencial no equivale a confirmado.','Filas originales y sus identificadores permiten reconstruir toda deduplicación. Los conflictos se muestran, no se elige un estado favorable.','Contextos de carpeta son indicios; PID o módulo observado no demuestra exposición ni que todos los JAR estén cargados.','Un SHA256 coincide únicamente dentro de alias/familia/componente/alcance de hash; sin hash no se afirma identidad.','Responsables sugeridos, no asignaciones. Regenerar el Excel desde JSON/ZIP para actualizar métricas.']])
    corporate=add_corporate_sheet(wb,selected,findings,components)
    if logo is not None:
        from openpyxl.drawing.image import Image
        logo=Path(logo)
        if logo.suffix.lower() not in ('.png','.jpg','.jpeg') or not logo.is_file():
            raise ValueError('Logo local PNG/JPG inexistente o formato no admitido')
        if logo.stat().st_size>5*1024*1024:
            raise ValueError('Logo excede 5 MiB')
        image=Image(str(logo))
        if image.width*image.height>16000000:
            raise ValueError('Logo excede 16 megapíxeles')
        scale=min(180/image.width,65/image.height,1)
        image.width=int(image.width*scale);image.height=int(image.height*scale)
        # Logo fits in the reserved four-row banner, in column A.
        ws=wb['Resumen ejecutivo']
        ws.add_image(image,'A1')
        # Independent image objects, so the original technical summary retains its logo.
        corporate_logo=Image(str(logo))
        corporate_logo.width=image.width;corporate_logo.height=image.height
        corporate.add_image(corporate_logo,'A2')
    if extra_sheet is not None: extra_sheet(wb)
    out=Path(out)
    if out.exists(): raise FileExistsError('No se reemplaza archivo existente: '+str(out))
    if not out.parent.is_dir(): raise ValueError('Directorio de salida inexistente')
    fd,tmp=tempfile.mkstemp(suffix='.xlsx',dir=out.parent)
    os.close(fd)
    try:
        wb.save(tmp);os.chmod(tmp,0o600)
        os.link(tmp,out) # atomic no-overwrite
    finally:
        os.unlink(tmp)
    return len(rows)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('reports',nargs='+',type=Path)
    p.add_argument('--out',type=Path,required=True)
    p.add_argument('--logo',type=Path,help='Logo local PNG/JPG opcional (requiere Pillow)')
    args=p.parse_args()
    print('Filas de cobertura actual:',write_excel(args.reports,args.out,args.logo))
