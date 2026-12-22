from aap_workflow_api import env_api
import json
api=env_api()
src=api.named('job_templates','VIKO - Assessment Universal')
src=api.detail('job_templates',src['id'])
endpoint=api.endpoint('job_templates')
creds=api.listing(api.related(src,'credentials'))
for name,play in [('VIKO - Desinstalación Instana','viko-remed/desinstalar_instana.yml'),('VIKO - Actualización Java SAP','viko-remed/actualizar_java_sap.yml')]:
    payload={k:src[k] for k in ('inventory','project','execution_environment')}
    payload.update(name=name,playbook=play,job_type='run',forks=3,timeout=7200,allow_simultaneous=True,job_slice_count=1,ask_limit_on_launch=True,ask_credential_on_launch=True,survey_enabled=False,extra_vars=json.dumps({'vuln_access_mode':'auto','vuln_use_vault':True}))
    old=api.named('job_templates',name,optional=True)
    if old:
        print('EXISTENTE; revisar manualmente:',name,old['id']); continue
    api.capability(endpoint,'POST',tuple(payload))
    obj=api.post(endpoint,payload)
    for c in creds: api.post(api.related(obj,'credentials'),{'id':c['id']})
    print('CREADA:',name,obj['id'])
