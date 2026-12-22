from aap_workflow_api import env_api
api=env_api(); obj=api.detail('job_templates',45)
name='VIKO - Remediación de vulnerabilidades SAP'
if obj['name'] not in ('VIKO - Actualización Java SAP',name) or obj['playbook'] not in ('viko-remed/actualizar_java_sap.yml','viko-remed/remediar_sap.yml'): raise SystemExit('ID 45 no coincide; sin cambios')
other=api.named('job_templates',name,optional=True)
if other and other['id']!=45: raise SystemExit('Nombre duplicado; sin cambios')
creds=api.listing(api.related(obj,'credentials'))
if not any(c['id']==24 for c in creds): raise SystemExit('Vault ID24 ausente')
project=api.detail('projects',obj['project'])
if project.get('status')!='successful': raise SystemExit('Proyecto no sincronizado correctamente')
if 'viko-remed/remediar_sap.yml' not in api.get(api.related(project,'playbooks')): raise SystemExit('Playbook no disponible')
payload=dict(name=name,playbook='viko-remed/remediar_sap.yml',forks=3,allow_simultaneous=True,ask_limit_on_launch=True,ask_credential_on_launch=True,survey_enabled=False,ask_variables_on_launch=False,timeout=7200,job_slice_count=1)
path=api.endpoint('job_templates').rstrip('/')+'/45/'
api.capability(path,'PATCH',tuple(payload)); api.request('PATCH',path,payload)
result=api.detail('job_templates',45)
for k,v in payload.items():
    if result.get(k)!=v: raise SystemExit('Verificacion fallida: '+k)
print('ACTUALIZADA ID 45:',result['name'])
