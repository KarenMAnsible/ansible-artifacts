#!/usr/bin/env python3
"""Build/resume a versioned workflow definition; never launches a job."""
import argparse
import hashlib
import math
import json
import os
import re
import sys
from pathlib import Path
import yaml
from aap_workflow_api import API,APIError,env_api
from workflow_rbac import WorkflowRBAC
from planificar_workflow_assessment import plan
from assessment_scope import BLOCK

ROOT=Path(__file__).resolve().parents[1]
RECON='VIKO - Assessment Universal'
CONSOL='VIKO - Consolidacion Universal'
CONSOL_PLAY='viko-recon/consolidacion_universal.yml'
MARK='VIKO WORKFLOW V1'
FAMILIES=['php','log4j','struts','tomcat','java']
GROUPS=(('windows','password'),('linux','password'),('linux','key'))
PILOT=('huawei_dacsa_huawei_crmdacsa_crmmarberw16','huawei_viko_new_pruebas_seguridad','aws_natasa_portal_des')
DEFAULT_ROOT='/viko-reportes'
POLICY_VARS={'vuln_access_mode','vuln_use_vault','vuln_checks','vuln_report_dir','vuln_txt_dir','vuln_fail_no_evidence'}
# Exclude variables capable of overriding runtime scope, connection, and internal facts.
ALLOWED_TEMPLATE_VARS=POLICY_VARS|{'vuln_windows_discover_fixed_drives','vuln_scan_seconds','vuln_task_timeout','vuln_hash_components','vuln_max_total_hash_mb','vuln_max_files','vuln_max_archives'}


def require(test,msg):
    if not test:raise ValueError(msg)


def obj(value):
    if isinstance(value,str):
        try:value=yaml.safe_load(value)
        except yaml.YAMLError:raise ValueError('Extra vars YAML inválidas') from None
    if value is None:return {}
    require(isinstance(value,dict),'Extra vars no son objeto')
    return value


def canonical(v):
    return json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(',',':'))


def make_graph(source,pilot=False,pilot_linux=PILOT[1]):
    require(not source.get('pending_key_mapping'),'KEY pendientes: regenerar plan')
    blocked=set(source['excluded'])
    require(isinstance(source['nodes'],list),'Plan sin nodos')
    branches={g:[] for g in GROUPS};seen=set()
    for node in source['nodes']:
        group=(node['platform'],node['access_mode']); label=node['machine_credential_label']
        aliases=node['limit'].split(',')
        require(group in branches and node['template']==RECON,'Nodo no autorizado')
        require(1<=len(aliases)<=20 and len(aliases)==node['host_count'],'Tamaño de lote inválido')
        require(len(set(aliases))==len(aliases) and not seen.intersection(aliases),'Alias duplicado')
        require(not any(not a or not re.fullmatch(r'[A-Za-z0-9_.-]+',a) or BLOCK.search(a) or a in blocked for a in aliases),'Alias excluido o inválido')
        require((isinstance(label,str) and bool(label.strip())) if group[1]=='key' else label is None,'Machine incompatible')
        require(node['extra_vars']=={'vuln_access_mode':group[1],'vuln_use_vault':True},'Extra vars de plan inesperadas')
        seen.update(aliases);branches[group].append((aliases,label))
    require(all(branches.values()),'Se requieren las tres ramas')
    if pilot:
        for group,alias in zip(GROUPS,(PILOT[0],pilot_linux,PILOT[2])):
            matches=[(a,label) for a,label in branches[group] if alias in a]
            require(len(matches)==1,'Alias piloto no elegible: '+alias)
            if group[1]=='key':require(matches[0][1]=='NATASA AWS CENTOS','Machine piloto no coincide')
            branches[group]=[([alias],matches[0][1])]
    result=[];edges=[];ends=[]
    for group in GROUPS:
        prefix={GROUPS[0]:'win-pass',GROUPS[1]:'lin-pass',GROUPS[2]:'lin-key'}[group]
        prev=None
        for i,(aliases,label) in enumerate(branches[group],1):
            ident='viko-'+prefix+'-%02d'%i
            result.append(dict(identifier=ident,limit=','.join(aliases),platform=group[0],mode=group[1],machine=label))
            if prev:edges.append((prev,ident))
            prev=ident
        ends.append(prev)
    edges.extend((n,'viko-consolidacion') for n in ends)
    return result,edges


def same(existing,expected,fields):
    for k in fields:
        left=existing.get(k);right=expected[k]
        if k in ('extra_vars','extra_data'):left,right=obj(left),obj(right)
        require(left==right,'Configuración distinta: '+k+' en '+str(existing.get('name',existing.get('identifier','recurso'))))


class Builder:
    def __init__(self,api,apply=False,update_existing=False,rbac=None):
        self.rbac=rbac
        self.api=api;self.apply=apply;self.actions=[];self.update_existing=update_existing
    def prepare_patch(self,resource,row,payload):
        path=self.api.endpoint(resource).rstrip('/')+'/'+str(row['id'])+'/'
        self.api.capability(path,method='PATCH',fields=tuple(payload))
        self.actions.append('ACTUALIZAR '+path+' campos '+','.join(payload))
        return path,payload
    def create(self,path,payload):
        self.api.capability(path,fields=tuple(payload))
        self.actions.append('CREAR '+str(payload.get('name',payload.get('identifier','recurso'))))
        return self.api.post(path,payload) if self.apply else None
    def attach(self,path,wanted):
        actual={r['id'] for r in self.api.listing(path)}
        require(actual<=set(wanted),'Relación inesperada; no se elimina automáticamente')
        for id in sorted(set(wanted)-actual):
            self.api.capability(path)
            self.actions.append('ASOCIAR ID '+str(id)+' a '+path)
            if self.apply:self.api.post(path,{'id':id})
        if self.apply:require({r['id'] for r in self.api.listing(path)}==set(wanted),'Relación no confirmada tras escritura')

    def configure(self,graph,edges,name,organization,project_name,inventory_name,vault_name,read_credential):
        a=self.api
        org=a.named('organizations',organization);oid=org['id']
        project=a.named('projects',project_name,organization=oid)
        inv=a.named('inventories',inventory_name,organization=oid)
        require(project.get('organization')==oid and inv.get('organization')==oid,'Organización no coincide')
        jt=a.named('job_templates',RECON)
        require(jt.get('project')==project['id'] and jt.get('inventory')==inv['id'] and jt.get('playbook')=='viko-recon/reconocimiento_universal.yml','Plantilla reconocimiento no coincide')
        for k in ('ask_limit_on_launch','ask_variables_on_launch','ask_credential_on_launch','allow_simultaneous'):
            require(jt.get(k) is True,'Activar '+k+' en plantilla reconocimiento')
        require(jt.get('job_slice_count')==1 and jt.get('job_type')=='run' and jt.get('forks')==3 and jt.get('timeout',0)>=7200,'Validar run, slicing 1, forks 3 y timeout >=7200')
        require(not jt.get('survey_enabled') and not jt.get('ask_inventory_on_launch') and not jt.get('job_tags') and not jt.get('skip_tags') and not jt.get('diff_mode'),'Survey/tags/diff incompatibles')
        require(not jt.get('limit'),'Limpiar Limit predeterminado de plantilla')
        defaults=obj(jt.get('extra_vars'))
        require(not (set(defaults)-ALLOWED_TEMPLATE_VARS),'Extra vars predeterminadas fuera de allowlist; revisar sin imprimir valores')
        scan=int(defaults.get('vuln_scan_seconds',180));task=int(defaults.get('vuln_task_timeout',240))
        require(scan>=1 and task>=scan+40,'Presupuesto de reconocimiento no válido')
        required_timeout=math.ceil(max(len(n['limit'].split(',')) for n in graph)/3)*task+300
        require(jt['timeout']>=required_timeout,'Timeout insuficiente para presupuesto estimado: mínimo '+str(required_timeout)+' s')
        ee=jt.get('execution_environment');require(type(ee) is int and ee>0,'EE explícito requerido')
        ce=a.named('execution_environments','VIKO - Consolidation EE',organization=oid)
        require(ce.get('organization')==oid,'EE de consolidación fuera de organización')
        require(ce.get('image')=='localhost/viko-ee-consolidacion:1.0.0','Imagen de consolidación incorrecta')
        require(ce.get('pull')=='never','EE de consolidación debe usar pull never')
        ceid=ce.get('id')
        require(type(ceid) is int and ceid>0 and ceid!=ee,'EE de consolidación inválido o no independiente')
        # Check API inventory has every planned alias, enabled. Scope groups are checked by V2.1.4 at execution.
        hosts=a.listing(a.related(inv,'hosts'))
        byname={h['name']:h for h in hosts}
        require(len(byname)==len(hosts),'Alias duplicados en AAP')
        require(all(x in byname and byname[x].get('enabled') is True for n in graph for x in n['limit'].split(',')),'Alias ausente/deshabilitado en inventario AAP')
        labels={vault_name:'vault',read_credential:'read'}
        labels.update({n['machine']:'ssh' for n in graph if n['machine']})
        creds={}
        for label,kind in labels.items():
            c=a.named('credentials',label,organization=oid)
            require(c.get('organization')==oid,'Credencial fuera de organización: '+label)
            t=a.detail('credential_types',c['credential_type'])
            require((t.get('name')=='VIKO AAP Campaign Read' and t.get('kind')=='cloud') if kind=='read' else t.get('kind')==kind,'Tipo credencial incompatible: '+label)
            creds[label]=c['id']
        require(len(set(creds.values()))==len(creds),'Credenciales repetidas')
        v=creds[vault_name];rc=creds[read_credential]
        require({c['id'] for c in a.listing(a.related(jt,'credentials'))}=={v},'Plantilla reconocimiento debe tener solo Vault predeterminado')
        # New local-only consolidation job template, with reader credential injected as env.
        cp=dict(name=CONSOL,description=MARK+' consolidacion local',job_type='run',project=project['id'],
                inventory=inv['id'],playbook=CONSOL_PLAY,execution_environment=ceid,ask_variables_on_launch=True,
                forks=1,timeout=3600,allow_simultaneous=False,job_slice_count=1,extra_vars='{}')
        ct=a.named('job_templates',CONSOL,optional=True)
        if ct:
            same(ct,cp,cp.keys())
            require(not ct.get('survey_enabled') and not ct.get('job_tags') and not ct.get('skip_tags') and not ct.get('limit'),'Consolidación con prompts/tags no previstos')
            require(not ct.get('ask_credential_on_launch') and not ct.get('ask_inventory_on_launch'),'Consolidación no debe preguntar credenciales/inventario')
            require({r['id'] for r in a.listing(a.related(ct,'credentials'))}<={rc},'Credenciales inesperadas en consolidación')
        else:
            a.capability(a.endpoint('job_templates'),fields=tuple(cp))
        manifest=[dict(identifier=n['identifier'],limit=n['limit'],platform=n['platform'],mode=n['mode'],machine=n['machine']) for n in graph]
        digest=hashlib.sha256(canonical({'manifest':manifest,'recon_id':jt['id'],'inventory_id':inv['id'],
                                        'credential_ids':creds,'edges':edges,'root':DEFAULT_ROOT}).encode()).hexdigest()
        wp=dict(name=name,organization=oid,description=MARK+' '+digest,allow_simultaneous=False,extra_vars='{}')
        wf=a.named('workflow_job_templates',name,optional=True,organization=oid)
        if wf:
            same(wf,wp,[k for k in wp if not (self.update_existing and k=='description')])
            if self.update_existing:
                require(re.fullmatch(re.escape(MARK)+r' [0-9a-f]{64}',wf.get('description','')),'Workflow no gestionado')
            require(not wf.get('survey_enabled') and not wf.get('ask_variables_on_launch') and not wf.get('ask_inventory_on_launch') and not wf.get('ask_limit_on_launch') and not wf.get('limit') and not wf.get('inventory'),'Workflow con prompts/overrides inesperados')
            existing=a.listing(a.related(wf,'workflow_nodes'))
            require(not any(x.get('identifier') not in {n['identifier'] for n in graph}|{'viko-consolidacion'} for x in existing),'Workflow contiene nodos ajenos')
            require(not existing or ct is not None,'Workflow existente sin plantilla de consolidación')
        else:
            a.capability(a.endpoint('workflow_job_templates'),fields=tuple(wp))
            existing=[]
        # Validate all existing nodes and edges before any writes.
        existing_map={x['identifier']:x for x in existing}
        require(len(existing_map)==len(existing),'Identificadores duplicados')
        specs={}
        for n in graph:
            ev={'vuln_access_mode':n['mode'],'vuln_use_vault':True,'vuln_checks':FAMILIES,
                'vuln_report_dir':DEFAULT_ROOT+'/jobs/job_{{ awx_job_id }}',
                'vuln_fail_no_evidence':True}
            specs[n['identifier']]=(dict(identifier=n['identifier'],unified_job_template=jt['id'],limit=n['limit'],
                                         extra_data=ev,all_parents_must_converge=False),
                                    ([creds[n['machine']]] if n['machine'] else []))
        cev={'viko_campaign_nodes':manifest,'viko_campaign_recon_id':jt['id'],'viko_campaign_inventory_id':inv['id']}
        def cspec(ctid):
            return dict(identifier='viko-consolidacion',unified_job_template=ctid,extra_data=cev,all_parents_must_converge=True)
        if ct:specs['viko-consolidacion']=(cspec(ct['id']),[])
        patches=[]
        if self.update_existing:
            require(wf is not None and ct is not None and set(existing_map)==set(specs),'Actualización requiere misma topología completa')
            old= obj(existing_map['viko-consolidacion'].get('extra_data'))
            old_manifest=old.get('viko_campaign_nodes')
            require(isinstance(old_manifest,list) and len(old_manifest)==len(manifest),'Manifiesto anterior inválido')
            old_digest=hashlib.sha256(canonical({'manifest':old_manifest,'recon_id':jt['id'],'inventory_id':inv['id'], 'credential_ids':creds,'edges':edges,'root':DEFAULT_ROOT}).encode()).hexdigest()
            require(wf['description']==MARK+' '+old_digest,'Huella anterior no coincide; revisar antes de actualizar')
            for before,after in zip(old_manifest,manifest):
                require({k:v for k,v in before.items() if k!='limit'}=={k:v for k,v in after.items() if k!='limit'},'Cambio de topología o Machine no permitido')
                require(existing_map[before['identifier']].get('limit')==before['limit'],'Limit anterior no coincide con manifiesto')
        for ident,ex in existing_map.items():
            payload,wanted=specs[ident]
            mutable='extra_data' if ident=='viko-consolidacion' else 'limit'
            same(ex,payload,[k for k in payload if not (self.update_existing and k==mutable)])
            if self.update_existing:
                left=ex.get(mutable);right=payload[mutable]
                if mutable=='extra_data':
                    left=obj(left)
                    require({k:v for k,v in left.items() if k!='viko_campaign_nodes'}=={k:v for k,v in right.items() if k!='viko_campaign_nodes'},'Variables de consolidación inesperadas')
                if left!=right:patches.append(self.prepare_patch('workflow_job_template_nodes',ex,{mutable:right}))
            require(not ex.get('inventory') and not ex.get('job_tags') and not ex.get('skip_tags') and not ex.get('scm_branch') and not ex.get('execution_environment') and not ex.get('job_type') and not ex.get('forks') and not ex.get('job_slice_count') and not ex.get('instance_groups'),'Override inesperado en nodo '+ident)
            require(({r['id'] for r in a.listing(a.related(ex,'credentials'))}==set(wanted) if self.update_existing else {r['id'] for r in a.listing(a.related(ex,'credentials'))}<=set(wanted)),'Credential extra en nodo '+ident)
            for rel in ('success_nodes','failure_nodes'):
                require(not a.listing(a.related(ex,rel)),'Arista ajena en '+ident)
            wanted_edges={existing_map[b]['id'] for p,b in edges if p==ident and b in existing_map}
            require(({r['id'] for r in a.listing(a.related(ex,'always_nodes'))}==wanted_edges if self.update_existing else {r['id'] for r in a.listing(a.related(ex,'always_nodes'))}<=wanted_edges),'Arista ALWAYS ajena')
        if self.update_existing and wf['description']!=wp['description']:
            patches.append(self.prepare_patch('workflow_job_templates',wf,{'description':wp['description']}))
        if wf and (self.apply or self.update_existing):
            # Never mutate an active workflow; filters are checked by the actual status.
            running=[x for x in a.listing(a.related(wf,'workflow_jobs'),status__in='new,pending,waiting,running')
                     if x.get('status') in ('new','pending','waiting','running')]
            require(not running,'Workflow activo; no modificar')
        if self.apply:
            for path,payload in patches:
                a.request('PATCH',path,payload)
        if not ct:ct=self.create(a.endpoint('job_templates'),cp)
        if ct:
            self.attach(a.related(ct,'credentials'),[rc])
            specs['viko-consolidacion']=(cspec(ct['id']),[])
        if not wf:wf=self.create(a.endpoint('workflow_job_templates'),wp)
        if not wf:
            self.actions.append('PREVISTO: %d nodos reconocimiento + consolidacion, %d enlaces ALWAYS'%(len(graph),len(edges)))
            return {'workflow':name,'digest':digest,'actions':self.actions,'graph':graph,'edges':edges,'applied':False}
        for ident,(payload,wanted) in specs.items():
            ex=existing_map.get(ident)
            if not ex:
                ex=self.create(a.related(wf,'workflow_nodes'),payload)
                if ex:existing_map[ident]=ex
            if ex:self.attach(a.related(ex,'credentials'),wanted)
        for src in {x for x,_ in edges}:
            if src in existing_map:
                targets=[existing_map[b]['id'] for p,b in edges if p==src and b in existing_map]
                self.attach(a.related(existing_map[src],'always_nodes'),targets)
        if self.apply:
            same(a.detail('workflow_job_templates',wf['id']),wp,wp.keys())
            actual=a.listing(a.related(wf,'workflow_nodes'))
            require(len(actual)==len(graph)+1,'Cantidad final de nodos incorrecta')
            final={x['identifier']:x for x in actual}
            for ident,(payload,wanted) in specs.items():
                x=final[ident];same(x,payload,payload.keys())
                require({r['id'] for r in a.listing(a.related(x,'credentials'))}==set(wanted),'Credenciales finales incorrectas')
                require({r['id'] for r in a.listing(a.related(x,'always_nodes'))}=={final[b]['id'] for p,b in edges if p==ident},'Aristas finales incorrectas')
                require(not a.listing(a.related(x,'failure_nodes')) and not a.listing(a.related(x,'success_nodes')),'Aristas extra')
        rbac_verified=self.rbac.ensure(wf['id'],self.apply,self.actions) if self.rbac else False
        launch_check={}
        if self.apply:
            meta=a.get(a.related(wf,'launch')) # GET metadata only; never POST launch.
            for field in ('can_start_without_user_input','passwords_needed_to_start','variables_needed_to_start','node_templates_missing','node_prompts_rejected'):
                if field in meta:launch_check[field]=meta[field] if isinstance(meta[field],bool) else bool(meta[field])
            require(meta.get('can_start_without_user_input',True) is not False and not any(meta.get(k) for k in ('passwords_needed_to_start','variables_needed_to_start','node_templates_missing','node_prompts_rejected')),'API launch GET indica componentes o prompts pendientes; no lanzar')
        return {'workflow':name,'id':wf['id'],'digest':digest,'actions':self.actions,'graph':graph,'edges':edges,'applied':self.apply,'launch_check':launch_check,'rbac_verified':rbac_verified}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--plan',type=Path,required=True);p.add_argument('--inventory',type=Path,default=ROOT/'inventories/assessment/hosts.yml')
    p.add_argument('--key-labels',type=Path,required=True);p.add_argument('--pilot',action='store_true')
    p.add_argument('--pilot-linux',default=PILOT[1]);p.add_argument('--name')
    p.add_argument('--organization',default='VIKO');p.add_argument('--project',default='Reconocimiento-Vulnerabilidades-VIKO')
    p.add_argument('--inventory-name',default='Assessment-Servidores');p.add_argument('--vault',default='VIKO - Vault Accesos')
    p.add_argument('--reader-credential',default='VIKO - AAP Campaign Read');p.add_argument('--apply',action='store_true')
    p.add_argument('--update-existing',action='store_true',help='Actualizar límites sin cambiar topología ni credenciales')
    args=p.parse_args()
    try:
        existing=json.loads(args.plan.read_text())
        current=plan(yaml.safe_load(args.inventory.read_text()),json.loads(args.key_labels.read_text()),20)
        require(existing==current,'Plan obsoleto o distinto del inventario/política/mapeo actual')
        graph,edges=make_graph(current,args.pilot,args.pilot_linux)
        name=args.name or ('VIKO - Workflow Assessment PILOTO V1' if args.pilot else 'VIKO - Workflow Assessment Universal V1')
        if args.apply:
            # Serialize runs on this admin host; do not run builder concurrently from other hosts.
            import fcntl
            lock=os.open(str(Path.home()/'.viko-workflow-v1.lock'),os.O_CREAT|os.O_RDWR,0o600)
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        admin=env_api()
        reader=API(os.environ.get('VIKO_AAP_URL',''),os.environ.get('VIKO_AAP_READ_TOKEN',''),os.environ.get('VIKO_AAP_CA_FILE') or None)
        rbac=WorkflowRBAC(admin,reader)
        result=Builder(admin,args.apply,args.update_existing,rbac).configure(graph,edges,name,args.organization,args.project,args.inventory_name,args.vault,args.reader_credential)
        print(json.dumps(result,ensure_ascii=False,indent=2))
    except (ValueError,APIError,OSError,KeyError) as e:
        print('DETENIDO: '+str(e),file=sys.stderr);return 1
    return 0

if __name__=='__main__':sys.exit(main())
