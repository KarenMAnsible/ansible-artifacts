from aap_workflow_api import env_api
api=env_api()
base=api.detail('job_templates',45)
if base['name']!='VIKO - Remediación de vulnerabilidades SAP': raise SystemExit('ID45 inesperado')
name='VIKO - Laboratorio SAP'
playbook='viko-lab/preparar_laboratorio_sap.yml'
project=api.detail('projects',base['project'])
if project.get('status')!='successful' or playbook not in api.get(api.related(project,'playbooks')): raise SystemExit('Sincronizar proyecto primero')
creds=api.listing(api.related(base,'credentials'))
if not any(c['id']==24 for c in creds): raise SystemExit('Vault ausente')
payload=dict(name=name,playbook=playbook,inventory=base['inventory'],project=base['project'],execution_environment=base.get('execution_environment'),job_type='run',forks=1,allow_simultaneous=False,ask_limit_on_launch=True,ask_credential_on_launch=True,ask_variables_on_launch=False,survey_enabled=False,timeout=1800,job_slice_count=1)
obj=api.named('job_templates',name,optional=True)
if obj:
 if obj['playbook']!=playbook or obj['project']!=base['project']: raise SystemExit('Plantilla homonima incompatible')
else:
 obj=api.post(api.endpoint('job_templates'),payload)
obj=api.detail('job_templates',obj['id'])
for k,v in payload.items():
 if obj.get(k)!=v: raise SystemExit('Configuracion distinta: '+k)
path=api.related(obj,'credentials')
if not any(c['id']==24 for c in api.listing(path)): api.post(path,{'id':24})
if not any(c['id']==24 for c in api.listing(path)): raise SystemExit('Vault no asociado')
print('LABORATORIO ID',obj['id'],obj['name'])
