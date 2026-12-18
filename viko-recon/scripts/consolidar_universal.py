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
                           budget=cov.get('budget_exhausted',''), budget_reasons=cov.get('budget_reasons',''), archives_seen=cov.get('archives_seen',''), archives_admitted=cov.get('archives_admitted',''), archives_opened=cov.get('archives_opened',''), archives_omitted_budget=cov.get('archives_omitted_budget',''), exclusions_count=cov.get('exclusions_count',''), drive_telemetry=cov.get('drive_telemetry',[]), errors=cov.get('errors_count',''), huawei=host.get('huawei_agent',{}),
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


def write_excel(paths,out):
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill
    from openpyxl.utils import get_column_letter
    selected,history,inventory=consolidate(paths)
    if not selected:
        raise ValueError('Sin objetivos en reportes')
    wb=Workbook();wb.remove(wb.active)
    def sheet(name,headers,rows):
        ws=wb.create_sheet(name);ws.append(headers)
        for row in rows:
            if ws.max_row>=1048576:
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
            for c,v in zip(ws[ws.max_row],values):
                if isinstance(v,str):c.data_type='s' # never formulas, including =, +, - and @
        for c in ws[1]:
            c.font=Font(bold=True,color='FFFFFF');c.fill=PatternFill('solid',fgColor='183952')
        ws.freeze_panes='A2';ws.auto_filter.ref=ws.dimensions
        for i,h in enumerate(headers,1):
            ws.column_dimensions[get_column_letter(i)].width=45 if h in ('path','note','action','source','source_sha256','huawei') else 23
    identity=SUMMARY[:6]+SUMMARY[-2:]
    rows=[selected[k] for k in sorted(selected)]
    sheet('Cobertura',SUMMARY,rows)
    sheet('Hallazgos',identity+FINDING,[dict(pick(r,identity),**pick(f,FINDING)) for r in rows for f in r['findings']])
    sheet('Componentes',identity+COMPONENT,[dict(pick(r,identity),**pick(c,COMPONENT)) for r in rows for c in r['components']])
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
    sheet('Alcance',['nota'],[{'nota':n} for n in ['Última corrida por alias/familia; fallo reciente no queda oculto por éxito antiguo.','No es inventario de todos los equipos: solo entradas seleccionadas.','SAP/IIS conservan estados originales; no equivalen a corregido.','No se prueban exposición, backports ni ausencia global.','Consultar los JSON de origen para evidencia completa.']])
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
    args=p.parse_args()
    print('Filas de cobertura actual:',write_excel(args.reports,args.out))
