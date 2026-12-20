"""Offline tests: fake controller and synthetic report fixtures, no connections."""
import copy
import datetime as dt
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'viko-tools'))
sys.path.insert(0,str(ROOT/'viko-recon/scripts'))
from crear_workflow_assessment import Builder,make_graph,RECON,CONSOL,PILOT
from aap_workflow_api import API,APIError


def node(platform,mode,aliases,label=None):
    return dict(template=RECON,platform=platform,access_mode=mode,limit=','.join(aliases),host_count=len(aliases),
                machine_credential_label=label,extra_vars={'vuln_access_mode':mode,'vuln_use_vault':True})


def plan_fixture():
    return {'nodes':[node('windows','password',[PILOT[0],'win2']),
                     node('windows','password',['win3']),node('linux','password',[PILOT[1]]),
                     node('linux','key',[PILOT[2]],'NATASA AWS CENTOS')],
            'excluded':['alibaba_viko_ecs_ansible'],'pending_key_mapping':[]}


class Fake:
    def __init__(self):
        self.rows={};self.rels={};self.writes=[];self.seq=100;self.options=[]
        self.add('organizations',id=1,name='VIKO')
        self.add('projects',id=2,name='Project',organization=1)
        self.add('inventories',id=3,name='Inventory',organization=1)
        for i,(name,kind) in enumerate([('Vault','vault'),('Machine','ssh'),('VIKO AAP Campaign Read','cloud')],10):
            self.add('credential_types',id=i,name=name,kind=kind)
        self.add('credentials',id=20,name='Vault',organization=1,credential_type=10)
        self.add('credentials',id=21,name='NATASA AWS CENTOS',organization=1,credential_type=11)
        self.add('credentials',id=22,name='Reader',organization=1,credential_type=12)
        self.add('execution_environments',id=5,name='VIKO - Consolidation EE',
                 organization=1,image='localhost/viko-ee-consolidacion:1.0.0',pull='never')
        jt=self.add('job_templates',id=30,name=RECON,project=2,inventory=3,playbook='viko-recon/reconocimiento_universal.yml',
                    ask_limit_on_launch=True,ask_variables_on_launch=True,ask_credential_on_launch=True,allow_simultaneous=True,
                    job_slice_count=1,job_type='run',forks=3,timeout=7200,execution_environment=4,extra_vars='{}')
        self.rels[self.related(jt,'credentials')]=[self.detail('credentials',20)]
        self.rels['inventories/3/hosts']=[{'id':i,'name':h,'enabled':True} for i,h in enumerate([PILOT[0],PILOT[1],PILOT[2],'win2','win3'],200)]
    def add(self,resource,**kw):
        self.rows.setdefault(resource,[]).append(kw);return kw
    def endpoint(self,name):return name
    def get(self,path):
        if path.endswith('/launch'):return {'can_start_without_user_input':True}
        raise AssertionError(path)
    def related(self,row,key):
        for resource,rows in self.rows.items():
            if any(x is row for x in rows):return resource+'/'+str(row['id'])+'/'+key
        raise AssertionError('unregistered object')
    def detail(self,resource,id):
        return next(x for x in self.rows[resource] if x['id']==id)
    def listing(self,path,**filters):
        seq=self.rows.get(path,self.rels.get(path,[]))
        return [r for r in seq if all(r.get(k)==v for k,v in filters.items())]
    def named(self,resource,name,optional=False,**filters):
        seq=self.listing(resource,name=name,**filters)
        if not seq and optional:return None
        if len(seq)!=1:raise APIError('name')
        return seq[0]
    def capability(self,path,method='POST',fields=()):
        self.options.append((path,fields))
    def post(self,path,payload):
        self.writes.append((path,copy.deepcopy(payload)))
        self.seq+=1
        if '/' not in path:return self.add(path,id=self.seq,**payload)
        if path.endswith('/workflow_nodes'):
            row=self.add('workflow_job_template_nodes',id=self.seq,**payload)
            self.rels.setdefault(path,[]).append(row);return row
        resource='credentials' if path.endswith('/credentials') else 'workflow_job_template_nodes'
        self.rels.setdefault(path,[]).append(self.detail(resource,payload['id']))
        return {}


class GraphTests(unittest.TestCase):
    def test_graph_always_three_roots_and_join(self):
        g,e=make_graph(plan_fixture())
        self.assertEqual(len(g),4);self.assertEqual(len(e),4)
        self.assertEqual(sum(b=='viko-consolidacion' for a,b in e),3)
        self.assertEqual(len({n['identifier'] for n in g}-{b for a,b in e}),3)
        p,pe=make_graph(plan_fixture(),True)
        self.assertEqual({n['limit'] for n in p},set(PILOT));self.assertEqual(len(pe),3)
    def test_full_25_195_synthetic(self):
        nodes=[]
        for platform,count in [('windows',111),('linux',44)]:
            for offset in range(0,count,20):
                nodes.append(node(platform,'password',[platform+str(i) for i in range(offset,min(offset+20,count))]))
        counts=[3,4,4,1,2,2,3,5,2,1,1,6,1,2,1,2]
        for i,count in enumerate(counts):
            nodes.append(node('linux','key',['key_%d_%d'%(i,j) for j in range(count)],'Machine %d'%i))
        graph,edges=make_graph({'nodes':nodes,'excluded':[],'pending_key_mapping':[]})
        self.assertEqual(len(graph),25)
        self.assertEqual(sum(len(n['limit'].split(',')) for n in graph),195)
        self.assertEqual(len(edges),25)
        self.assertEqual(sum(b=='viko-consolidacion' for _,b in edges),3)
        self.assertEqual(len({n['identifier'] for n in graph}-{b for _,b in edges}),3)
    def test_reject_invalid(self):
        for key,value in [('limit','alibaba_viko_ecs_ansible'),('host_count',99),('extra_vars',{'ansible_connection':'local'})]:
            bad=plan_fixture();bad['nodes'][0][key]=value
            with self.assertRaises(ValueError):make_graph(bad)
        bad=plan_fixture();bad['pending_key_mapping']=['missing']
        with self.assertRaises(ValueError):make_graph(bad)
    def test_api_dry_apply_idempotence_and_drift(self):
        f=Fake();g,e=make_graph(plan_fixture(),True)
        args=(g,e,'Workflow','VIKO','Project','Inventory','Vault','Reader')
        r=Builder(f).configure(*args);self.assertEqual(f.writes,[]);self.assertFalse(r['applied'])
        r=Builder(f,True).configure(*args);self.assertTrue(r['applied'])
        wf=f.detail('workflow_job_templates',r['id'])
        nodes=f.listing(f.related(wf,'workflow_nodes'));self.assertEqual(len(nodes),4)
        for x in nodes:
            got={r['id'] for r in f.listing(f.related(x,'credentials'))}
            if x['identifier']=='viko-consolidacion':self.assertTrue(x['all_parents_must_converge']);self.assertEqual(got,set())
            elif x['identifier'].startswith('viko-lin-key'):self.assertEqual(got,{21})
            else:self.assertEqual(got,set())
        recon=f.named('job_templates',RECON)
        consol=f.named('job_templates',CONSOL)
        self.assertEqual({r['id'] for r in f.listing(f.related(recon,'credentials'))},{20})
        self.assertEqual({r['id'] for r in f.listing(f.related(consol,'credentials'))},{22})
        count=len(f.writes);Builder(f,True).configure(*args);self.assertEqual(len(f.writes),count)
        nodes[0]['limit']='unexpected'
        with self.assertRaises(ValueError):Builder(f,True).configure(*args)
        self.assertEqual(len(f.writes),count)
    def test_consolidation_ee_independent(self):
        f=Fake();g,e=make_graph(plan_fixture(),True)
        Builder(f,True).configure(g,e,'Workflow','VIKO','Project','Inventory','Vault','Reader')
        self.assertEqual(f.named('job_templates',CONSOL)['execution_environment'],5)
        self.assertEqual(f.named('job_templates',RECON)['execution_environment'],4)

    def test_bad_consolidation_ee_no_writes(self):
        for key,value in [('organization',99),('image','wrong'),('pull','always'),('id',4),('name','missing')]:
            f=Fake();g,e=make_graph(plan_fixture(),True)
            f.rows['execution_environments'][0][key]=value
            with self.assertRaises((ValueError,APIError)):
                Builder(f,True).configure(g,e,'Workflow','VIKO','Project','Inventory','Vault','Reader')
            self.assertEqual(f.writes,[])

    def test_api_bad_credential_no_writes(self):
        f=Fake();f.detail('credential_types',11)['kind']='vault'
        g,e=make_graph(plan_fixture(),True)
        with self.assertRaises(ValueError):Builder(f,True).configure(g,e,'Workflow','VIKO','Project','Inventory','Vault','Reader')
        self.assertEqual(f.writes,[])
    def test_cross_origin_rejected(self):
        api=API.__new__(API);api.origin='https://controller.example';api.prefix='/api/controller/v2/'
        self.assertEqual(api.url('/api/v2/jobs/1/'),'https://controller.example/api/controller/v2/jobs/1/')
        for path in ['https://other.example/api/controller/v2/jobs/1/','/api/gateway/v1/tokens/','/api/controller/v2/%2e%2e/']:
            with self.assertRaises(APIError):api.url(path)


class UpdateTests(unittest.TestCase):
    def test_update_limits(self):
        f=Fake();g,e=make_graph(plan_fixture(),True)
        args=(g,e,'Workflow','VIKO','Project','Inventory','Vault','Reader')
        Builder(f,True).configure(*args)
        def request(method,path,payload):
            self.assertEqual(method,'PATCH')
            resource,id=path.strip('/').split('/')
            f.detail(resource,int(id)).update(copy.deepcopy(payload))
            f.writes.append((path,payload))
        f.request=request
        g=copy.deepcopy(g);g[0]['limit']+=',win2'
        args=(g,e,*args[2:]);count=len(f.writes)
        with self.assertRaises(ValueError):Builder(f,True).configure(*args)
        r=Builder(f,False,True).configure(*args)
        self.assertEqual(len(f.writes),count);self.assertEqual(len(r['actions']),3)
        Builder(f,True,True).configure(*args)
        self.assertEqual(len(f.writes),count+3)
        self.assertEqual(Builder(f,False,True).configure(*args)['actions'],[])

if __name__=='__main__':unittest.main()
