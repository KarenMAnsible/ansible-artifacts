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
from consolidar_campana import consolidate_campaign,discover,report_checked,missing_report
from aap_workflow_api import API,APIError
from consolidar_universal import FAMILIES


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


class CampaignTests(unittest.TestCase):
    def fixture(self):
        f=Fake();g,e=make_graph(plan_fixture(),True)
        w=f.add('workflow_jobs',id=500,type='workflow_job',status='running')
        wnodes=[dict(identifier=n['identifier'],workflow_job=500,unified_job_template=30,limit=n['limit'],job=600+i if i<2 else None) for i,n in enumerate(g)]
        wnodes.append(dict(identifier='viko-consolidacion',workflow_job=500,unified_job_template=31,job=650))
        f.rels[f.related(w,'workflow_nodes')]=wnodes
        for i,n in enumerate(g[:2]):
            f.add('jobs',id=600+i,job_template=30,inventory=3,limit=n['limit'],
                  status='successful' if i==0 else 'failed',started='2026-12-18T00:00:00Z',finished='2026-12-18T00:05:00Z')
        return f,g,wnodes
    def test_mixed_failure_no_history_logo_and_synthetic_excel(self):
        from openpyxl import load_workbook
        f,g,wnodes=self.fixture()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            def write(id,data):
                p=root/'jobs'/('job_'+str(id));p.mkdir(parents=True);(p/'reporte.json').write_text(json.dumps(data))
            report=missing_report([g[0]['limit']],600,'2026-12-18T00:02:00Z');report['hosts'][0]['collection_status']='recolectado'
            report['hosts'][0]['coverage']['file_search']='parcial'
            write(600,report)
            # Historical successful report has correct host but must never enter campaign.
            write(599,missing_report([g[1]['limit']],599,'2026-12-18T00:02:00Z'))
            # Wrong job identity at expected path is rejected.
            write(601,missing_report([g[1]['limit']],599,'2026-12-18T00:02:00Z'))
            m,out=consolidate_campaign(f,500,650,31,30,3,g,root,ROOT/'viko-recon/assets/viko_logo.png')
            self.assertEqual(m['expected_hosts'],3);self.assertEqual(m['status'],'CON_INCIDENCIAS')
            self.assertEqual([n['evidence'] for n in m['nodes']],['reporte_valido','reporte_invalido','job_ausente'])
            self.assertFalse((out.parent/'fuentes/job_599.json').exists())
            wb=load_workbook(out)
            self.assertEqual(wb.active.title,'Resumen corporativo')
            self.assertEqual(len(wb.active._images),1)
            self.assertIn('Campaña AAP',wb.sheetnames)
            rows=list(wb['Cobertura'].values);self.assertEqual(len(rows),16)
            self.assertEqual({r[0] for r in rows[1:]},set(PILOT))
            self.assertEqual(sum(r[6]=='no_evaluado' for r in rows[1:]),10)
            wb.close()
            with self.assertRaises(FileExistsError):consolidate_campaign(f,500,650,31,30,3,g,root,ROOT/'viko-recon/assets/viko_logo.png')
    def test_failed_job_valid_report_preserves_evidence(self):
        f,g,rows=self.fixture()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);job=f.detail('jobs',601)
            p=root/'jobs/job_601';p.mkdir(parents=True)
            data=missing_report([g[1]['limit']],601,'2026-12-18T00:02:00Z')
            data['hosts'][0]['collection_status']='recolectado'
            data['hosts'][0]['coverage']['file_search']='completa'
            raw=json.dumps(data).encode();(p/'reporte.json').write_bytes(raw)
            m,out=consolidate_campaign(f,500,650,31,30,3,g,root,ROOT/'viko-recon/assets/viko_logo.png')
            n=m['nodes'][1]
            self.assertEqual(n['job_status'],'failed');self.assertEqual(n['evidence'],'reporte_valido')
            self.assertEqual(n['partial_hosts'],0);self.assertEqual(n['missing'],[])
            self.assertEqual((out.parent/'fuentes/job_601.json').read_bytes(),raw)
            self.assertEqual(m['status'],'CON_INCIDENCIAS')
            data['generated_utc']='2026-12-17T00:02:00Z';(p/'reporte.json').write_text(json.dumps(data))
            self.assertEqual(report_checked(root,job,[g[1]['limit']])[1],'reporte_invalido')
    def test_wrong_workflow_wrong_job_and_active(self):
        f,g,rows=self.fixture()
        with self.assertRaises(ValueError):discover(f,500,999,31,30,3,g)
        f.detail('jobs',600)['status']='running'
        with self.assertRaises(ValueError):discover(f,500,650,31,30,3,g)
        f.detail('jobs',600)['status']='successful'
        rows[0]['workflow_job']=999
        with self.assertRaises(ValueError):discover(f,500,650,31,30,3,g)
    def test_missing_node_detected(self):
        f,g,rows=self.fixture();rows.pop(1)
        result=discover(f,500,650,31,30,3,g)
        self.assertEqual(result[1][2],'nodo_ausente')
    def test_playbook_local_and_no_launch(self):
        import yaml
        p=yaml.safe_load((ROOT/'viko-recon/consolidacion_universal.yml').read_text())[0]
        self.assertEqual(p['hosts'],'localhost');self.assertEqual(p['connection'],'local');self.assertFalse(p['gather_facts'])
        code=(ROOT/'viko-tools/crear_workflow_assessment.py').read_text()
        self.assertNotIn("'/launch/'",code)


if __name__=='__main__':unittest.main()
