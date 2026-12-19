#!/usr/bin/env python3
"""Consolidate only a workflow execution's own job reports. Read-only API."""
import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'viko-tools'))
from aap_workflow_api import APIError,env_api
from consolidar_universal import FAMILIES,COMPLETE,read_report,records,date,write_excel
from openpyxl import load_workbook
from openpyxl.styles import Font,PatternFill

ROOT=Path('/viko-reportes')
TERMINAL={'successful','failed','error','canceled'}


def require(ok,msg):
    if not ok:raise ValueError(msg)


def positive(v):
    require(re.fullmatch('[1-9][0-9]*',str(v)) is not None,'ID inválido')
    return int(v)


def expected_nodes(manifest):
    require(isinstance(manifest,list) and bool(manifest),'Manifiesto ausente')
    result={};seen=set()
    for n in manifest:
        ident=n['identifier'];aliases=n['limit'].split(',')
        require(re.fullmatch(r'viko-(win-pass|lin-pass|lin-key)-[0-9]{2,}',ident) and ident not in result,'Identificador no válido')
        require(1<=len(aliases)<=20 and len(set(aliases))==len(aliases) and not seen.intersection(aliases),'Alias duplicado o lote inválido')
        require(all(re.fullmatch(r'[A-Za-z0-9_.-]+',v) for v in aliases),'Alias no válido')
        result[ident]=dict(n,aliases=aliases);seen.update(aliases)
    return result


def discover(api,wfid,consolidator_id,consolidator_template,recon_id,inventory_id,manifest):
    expected=expected_nodes(manifest)
    wf=api.detail('workflow_jobs',wfid)
    require(wf.get('id')==wfid and wf.get('type')=='workflow_job','Workflow no coincide')
    rows=api.listing(api.related(wf,'workflow_nodes'))
    byid={}
    for row in rows:
        ident=row['identifier']
        require(ident not in byid and ident in set(expected)|{'viko-consolidacion'},'Grafo histórico inesperado')
        require(row.get('workflow_job')==wfid,'Nodo de otro workflow')
        byid[ident]=row
    own=byid.get('viko-consolidacion',{})
    require(own.get('job')==consolidator_id and own.get('unified_job_template')==consolidator_template,'La consolidación no pertenece a este workflow')
    jobs=[];used=set()
    for ident,n in expected.items():
        row=byid.get(ident)
        job=None
        if row is not None:
            require(row.get('unified_job_template')==recon_id and row.get('limit')==n['limit'],'Nodo de reconocimiento no coincide: '+ident)
            jid=row.get('job')
            if jid is not None:
                jid=positive(jid);require(jid not in used and jid!=consolidator_id,'Job duplicado o incorrecto')
                used.add(jid);job=api.detail('jobs',jid)
                require(job.get('id')==jid and job.get('job_template')==recon_id and job.get('inventory')==inventory_id and job.get('limit')==n['limit'],'Job no coincide con manifiesto: '+ident)
                require(job.get('status') in TERMINAL,'Job aún no terminal: '+ident)
        jobs.append((n,job,'nodo_ausente' if row is None else 'job_ausente' if job is None else job['status']))
    return jobs


def report_checked(root,job,aliases):
    path=root/'jobs'/('job_'+str(job['id']))/'reporte.json'
    if not path.is_file():return None,'reporte_ausente'
    if path.is_symlink() or path.parent.is_symlink() or path.resolve()!=root.resolve()/'jobs'/path.parent.name/path.name:
        return None,'ruta_no_autorizada'
    try:
        data,digest=read_report(path)
        require(data.get('schema_version')==2 and positive(data.get('job_id'))==job['id'],'Identidad de reporte distinta')
        require(set(data['checks'])==set(FAMILIES) and len(data['checks'])==len(FAMILIES),'Familias incompletas')
        stamp=date(data['generated_utc'])
        require(job.get('started') and job.get('finished'),'Tiempo de job ausente')
        tolerance=dt.timedelta(minutes=5)
        require(date(job['started'])-tolerance<=stamp<=date(job['finished'])+tolerance,'Fecha fuera de job')
        actual=[h['host'] for h in data['hosts']]
        require(len(actual)==len(set(actual)) and set(actual)<=set(aliases),'Hosts duplicados o ajenos')
        for field in ('findings','components'):
            require(isinstance(data.get(field),list),'Colección inválida')
            require(all(x['host'] in actual and x['family'] in FAMILIES for x in data[field]),'Hallazgos/componentes ajenos')
        r=list(records(data))
        require(len(r)==len(actual)*len(FAMILIES) and {(x['alias'],x['family']) for x in r}=={(h,f) for h in actual for f in FAMILIES},'Cobertura de familias incompleta')
        return (path,data,digest),'reporte_valido'
    except (ValueError,KeyError,TypeError,OSError,AttributeError):
        return None,'reporte_invalido'


def missing_report(aliases,job,stamp):
    return dict(schema_version=2,generated_utc=stamp,job_id=job or '',checks=list(FAMILIES),findings=[],components=[],
                hosts=[dict(host=a,collection_status='no_evaluado',
                            coverage={'file_search':'no_evaluado','limits':{'checks':list(FAMILIES)}},
                            family_status={f:'no_evaluado' for f in FAMILIES}) for a in aliases])


def private_json(path,value):
    with path.open('x',encoding='utf-8') as f:
        os.chmod(path,0o600);json.dump(value,f,ensure_ascii=False,indent=2)


def append_campaign_sheet(path,manifest):
    wb=load_workbook(path)
    try:
        ws=wb.create_sheet('Campaña AAP')
        header=['Nodo','Job AAP','Estado AAP','Evidencia','Objetivos','Con reporte','Sin reporte','No recolectados','Cobertura no completa','Aliases sin reporte','SHA256 original']
        ws.append(['Workflow ID',manifest['workflow_job_id'],'Consolidación ID',manifest['consolidation_job_id']])
        ws.append(['Estado de campaña',manifest['status'],'Objetivos',manifest['expected_hosts']])
        ws.append(header)
        for r in manifest['nodes']:
            ws.append([r['identifier'],r['job_id'],r['job_status'],r['evidence'],r['expected_count'],r['reported_count'],
                       len(r['missing']),r['not_collected'],r['partial_hosts'],', '.join(r['missing']),r.get('report_sha256','')])
        for row in ws.iter_rows():
            for c in row:
                if isinstance(c.value,str):c.data_type='s'
        for c in ws[3]:c.font=Font(bold=True,color='FFFFFF');c.fill=PatternFill('solid',fgColor='183952')
        ws.auto_filter.ref='A3:K'+str(ws.max_row);ws.freeze_panes='A4'
        for col,w in zip('ABCDEFGHIJK',[32,14,18,22,14,14,14,18,22,70,68]):ws.column_dimensions[col].width=w
        wb.save(path)
    finally:wb.close()


def consolidate_campaign(api,wfid,cid,ctid,recon,inventory,manifest,root=ROOT,logo=None):
    jobs=discover(api,wfid,cid,ctid,recon,inventory,manifest)
    root=Path(root)
    require(root.is_dir(),'Montaje persistente no disponible')
    require(logo is not None and Path(logo).is_file(),'Logo corporativo no disponible')
    # Never search historical jobs. Every source is the explicit ID returned in this workflow.
    out=root/'consolidados'/'campanas'/('workflow_'+str(wfid))/('consolidacion_job_'+str(cid))
    out.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    require(out.parent.resolve()==root.resolve()/'consolidados'/'campanas'/('workflow_'+str(wfid)),'Directorio campaña inesperado')
    out.mkdir(mode=0o700,exist_ok=False)
    sources=out/'fuentes';sources.mkdir(mode=0o700)
    inputs=[];summary=[];now=dt.datetime.now(dt.timezone.utc).isoformat()
    for n,job,status in jobs:
        jid=job['id'] if job else None
        good,evidence=report_checked(root,job,n['aliases']) if job else (None,status)
        observed=set();not_collected=0;partial=0;digest=''
        if good:
            path,data,digest=good
            observed={h['host'] for h in data['hosts']}
            not_collected=sum(h.get('collection_status')!='recolectado' for h in data['hosts'])
            partial=len({r['alias'] for r in records(data) if r['collection']=='recolectado' and r['coverage'] not in COMPLETE})
            # Copy exactly the validated bytes; reject races, never pull historical fallback.
            raw=path.read_bytes()
            require(len(raw)<=100*1024*1024 and hashlib.sha256(raw).hexdigest()==digest,'Reporte cambió durante consolidación')
            dest=sources/('job_'+str(jid)+'.json')
            with dest.open('xb') as f:os.chmod(dest,0o600);f.write(raw)
            if observed:inputs.append(dest)
        missing=sorted(set(n['aliases'])-observed)
        if missing:
            dest=sources/('sin_evidencia_'+n['identifier']+'.json')
            private_json(dest,missing_report(missing,jid,now));inputs.append(dest)
        summary.append(dict(identifier=n['identifier'],job_id=jid,job_status=status,evidence=evidence,
                            expected_count=len(n['aliases']),reported_count=len(observed),missing=missing,
                            not_collected=not_collected,partial_hosts=partial,report_sha256=digest))
    incomplete=any(x['job_status']!='successful' or x['evidence']!='reporte_valido' or x['missing'] or x['not_collected'] for x in summary)
    m=dict(workflow_job_id=wfid,consolidation_job_id=cid,generated_utc=now,status='CON_INCIDENCIAS' if incomplete else 'REPORTES_RECIBIDOS',
           expected_hosts=sum(x['expected_count'] for x in summary),nodes=summary,
           note='Reportes recibidos no equivale a cobertura completa ni a ausencia de vulnerabilidades.')
    excel=out/('VIKO_Assessment_Workflow_'+str(wfid)+'.xlsx')
    write_excel(inputs,excel,logo=logo)
    append_campaign_sheet(excel,m)
    os.chmod(excel,0o600)
    private_json(out/'manifest.json',m)
    # The manifest is the completion marker. Failure before it leaves an incomplete directory, never reused.
    return m,excel


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--workflow-id',required=True);p.add_argument('--job-id',required=True)
    p.add_argument('--template-id',required=True);p.add_argument('--recon-id',required=True);p.add_argument('--inventory-id',required=True)
    p.add_argument('--logo',type=Path,required=True)
    a=p.parse_args()
    try:
        manifest=json.load(sys.stdin)
        m,excel=consolidate_campaign(env_api(),positive(a.workflow_id),positive(a.job_id),positive(a.template_id),
                                     positive(a.recon_id),positive(a.inventory_id),manifest,logo=a.logo)
        print(json.dumps({'status':m['status'],'expected_hosts':m['expected_hosts'],'excel':str(excel),'nodes':len(m['nodes'])}))
        return 2 if m['status']=='CON_INCIDENCIAS' else 0
    except (APIError,ValueError,KeyError,TypeError,OSError) as e:
        print('Consolidación detenida: '+str(e),file=sys.stderr);return 1

if __name__=='__main__':sys.exit(main())
