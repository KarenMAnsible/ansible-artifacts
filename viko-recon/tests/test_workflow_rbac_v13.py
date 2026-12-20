import sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'viko-tools'))
from workflow_rbac import WorkflowRBAC, ASSIGN, USERS, ROLES
from aap_workflow_api import APIError

class Fake:
    def __init__(self):
        self.user=dict(id=7,username='svc_viko_assessment',is_superuser=False)
        self.role=dict(id=35,name='VIKO WorkflowJobTemplate Read',content_type='awx.workflowjobtemplate',permissions=['awx.view_workflowjobtemplate'])
        self.rows=[]; self.writes=[]; self.deny=False
    def listing(self,path,**kw):
        return {USERS:[self.user],ROLES:[self.role],ASSIGN:self.rows,'me':[self.user],'workflow_jobs':[],'workflow_nodes':[]}[path]
    def endpoint(self,n):return n
    def capability(self,*a,**kw):pass
    def post(self,path,payload):self.writes.append(payload);self.rows.append(payload)
    def detail(self,r,i):
        if self.deny:raise APIError('denied')
        return {'id':i}
    def related(self,w,k):return k

class RBAC(unittest.TestCase):
    def test_dry_run_and_idempotence(self):
        a=Fake();r=WorkflowRBAC(a,a)
        self.assertFalse(r.ensure(42,False,[]));self.assertEqual(a.writes,[])
        self.assertTrue(r.ensure(42,True,[]));self.assertTrue(r.ensure(42,True,[]))
        self.assertEqual(a.writes,[dict(user=7,role_definition=35,object_id='42')])
    def test_excess_permissions_rejected(self):
        a=Fake();a.role['permissions'].append('awx.execute_workflowjobtemplate')
        with self.assertRaises(APIError):WorkflowRBAC(a,a)
        self.assertFalse(a.writes)
    def test_reader_denied(self):
        a=Fake();r=WorkflowRBAC(a,a);a.deny=True
        with self.assertRaises(APIError):r.ensure(42,True,[])
    def test_wrong_reader(self):
        a=Fake();b=Fake();b.user['username']='admin'
        with self.assertRaises(APIError):WorkflowRBAC(a,b)
