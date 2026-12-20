"""Explicit, least-privilege gateway assignment and independent reader verification."""
from aap_workflow_api import APIError

ASSIGN='/api/gateway/v1/role_user_assignments/'
ROLES='/api/gateway/v1/role_definitions/'
USERS='/api/gateway/v1/users/'

class WorkflowRBAC:
    def __init__(self, admin, reader):
        self.admin=admin; self.reader=reader
        users=[u for u in admin.listing(USERS,username='svc_viko_assessment') if u.get('username')=='svc_viko_assessment']
        roles=[r for r in admin.listing(ROLES,name='VIKO WorkflowJobTemplate Read') if r.get('name')=='VIKO WorkflowJobTemplate Read']
        if len(users)!=1 or len(roles)!=1: raise APIError('Usuario/rol READ ausente o ambiguo')
        u,r=users[0],roles[0]
        if u.get('is_superuser') is not False or r.get('content_type')!='awx.workflowjobtemplate' or r.get('permissions')!=['awx.view_workflowjobtemplate']:
            raise APIError('Usuario o definición RBAC no cumple privilegio mínimo')
        me=reader.listing(reader.endpoint('me'))
        if len(me)!=1 or me[0].get('username')!=u['username'] or me[0].get('is_superuser') is not False:
            raise APIError('Token READ no corresponde al usuario de servicio')
        self.user=u['id'];self.role=r['id']
        admin.capability(ASSIGN,fields=('user','role_definition','object_id'))
    def ensure(self,wfid,apply,actions):
        payload=dict(user=self.user,role_definition=self.role,object_id=str(wfid))
        def matches():
            return [r for r in self.admin.listing(ASSIGN,user=self.user,role_definition=self.role,object_id=wfid) if r.get('user')==self.user and r.get('role_definition')==self.role and str(r.get('object_id'))==str(wfid)]
        rows=matches()
        if len(rows)>1: raise APIError('Asignación READ duplicada')
        if not rows:
            actions.append('ASIGNAR READ al workflow '+str(wfid))
            if not apply:return False
            self.admin.post(ASSIGN,payload)
            if len(matches())!=1:raise APIError('Asignación READ no confirmada')
        wf=self.reader.detail('workflow_job_templates',wfid)
        if wf.get('id')!=wfid:raise APIError('Workflow READ no coincide')
        self.reader.listing(self.reader.related(wf,'workflow_jobs'))
        self.reader.listing(self.reader.related(wf,'workflow_nodes'))
        return True
