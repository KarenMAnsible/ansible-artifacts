"""Scope regression: synthetic aliases, no server or Vault access."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'viko-tools'))
from assessment_scope import BLOCK, GROUPS, EXCLUDED, read_exceptions, validate_exceptions
from planificar_workflow_assessment import plan

POLICY = {'inactivos':['tag_dev', 'tag_pro', 'enable004'], 'sin_conectividad':['rackware'], 'migracion':['moving1']}
PERMANENT = ['alibaba_viko_ecs_ansible','ansible-viko','localhost','gcp_sin_definir_x','gcp_vikor_fer_sap2','gcp_viko_fer_sap2']
ALLOWED = ['bruluart_windows','bruluart_linux','bruluart_key','alibaba_other']
PLAYBOOKS = ['reconocimiento_universal.yml','assessment_sap_vault.yml','assessment_cve_2026_142748_windows.yml']


def inventory():
    g = {GROUPS[0]:{'hosts':dict.fromkeys([ALLOWED[0], 'enable004','tag_dev','tag_pro','pending','moving1','stale_inactive'],{})},
         GROUPS[1]:{'hosts':dict.fromkeys([ALLOWED[1],ALLOWED[3],'rackware'] + PERMANENT, {})},
         GROUPS[2]:{'hosts':dict.fromkeys([ALLOWED[2],'unmapped'],{})},
         'assessment_pendientes':{'hosts':{'pending':{}}},
         'assessment_inactivos':{'hosts':{'stale_inactive':{}}},
         'assessment_migracion':{'hosts':{'moving1':{}}}}
    return {'all':{'children':g}}


class Scope(unittest.TestCase):
    def test_plan_stale_inventory_and_bruluart(self):
        r=plan(inventory(),{'bruluart_key':'Machine A'},2,POLICY)
        self.assertEqual(set(a for n in r['nodes'] for a in n['limit'].split(',')),set(ALLOWED))
        self.assertEqual(r['pending_key_mapping'],['unmapped'])
        self.assertEqual(set(r['excluded']),set(PERMANENT+['tag_dev','tag_pro','enable004','rackware','moving1','pending','stale_inactive']))
        self.assertIn('yaml:inactivos',r['excluded_reasons']['enable004'])
        self.assertIn('permanente',r['excluded_reasons'][PERMANENT[0]])
        self.assertTrue(all(n['host_count']<=2 for n in r['nodes']))

    def test_after_regeneration_exclusions_are_still_reported(self):
        tree=inventory()
        g=tree['all']['children']
        g[GROUPS[0]]['hosts'].pop('enable004')
        g['assessment_inactivos']['hosts']['enable004']={}
        r=plan(tree,{},20,POLICY)
        self.assertEqual(r['excluded_reasons']['enable004'],['assessment_inactivos','yaml:inactivos'])

    def test_policy_rejects_malformed_and_unknown(self):
        for data in (None,[],{}, {'inactivos':'x','sin_conectividad':[]},
                     {'inactivos':['x','x'],'sin_conectividad':[]},
                     {'inactivos':['x'],'sin_conectividad':['x']},
                     {'inactivos':['x:*'],'sin_conectividad':[]},
                     {'inactivos':[123],'sin_conectividad':[]},
                     {'inactivos':[],'sin_conectividad':[],'typo':[]}):
            with self.subTest(data=data),self.assertRaises(ValueError):validate_exceptions(data)
        with self.assertRaises(ValueError):plan(inventory(),{},20,{'inactivos':['unknown'],'sin_conectividad':[]})

    def test_real_policy_schema(self):
        # Operational aliases may be re-enabled later without changing tests.
        d=validate_exceptions(read_exceptions())
        self.assertEqual(set(d),{'inactivos','sin_conectividad','migracion'})
        self.assertTrue(all(isinstance(v,set) for v in d.values()))

    def test_three_playbooks_guard_before_vault_or_remote(self):
        for name in PLAYBOOKS:
            p=ROOT/'viko-recon'/name
            play=yaml.safe_load(p.read_text())[0]
            self.assertFalse(play['gather_facts'])
            self.assertNotIn('brul',p.read_text().lower())
            self.assertTrue(play['pre_tasks'][0]['any_errors_fatal'])
            self.assertEqual(play['pre_tasks'][1]['ansible.builtin.import_tasks'],'tasks/assessment_scope.yml')
            self.assertEqual(play['pre_tasks'][1]['tags'],'always')
        sap=(ROOT/'viko-recon'/PLAYBOOKS[1]).read_text()
        self.assertIn('_viko_access.mode == sap_access_mode',sap)
        self.assertIn("_viko_access.mode != 'key' or _viko_access.family == 'linux'",sap)
        iis=(ROOT/'viko-recon'/PLAYBOOKS[2]).read_text()
        self.assertIn("_viko_access.family == 'windows'",iis)
        self.assertIn("_viko_access.mode == 'password'",iis)

    def test_direct_guard_policy_parity(self):
        guard=yaml.safe_load((ROOT/'viko-recon/tasks/assessment_scope.yml').read_text())[0]
        self.assertTrue(guard['any_errors_fatal'])
        self.assertTrue(guard['run_once'])
        self.assertEqual(guard['tags'],'always')
        self.assertIn('assessment_excepciones.yml',guard['vars']['_viko_scope_exceptions'])
        rules=guard['block'][-1]['ansible.builtin.assert']['that']
        expr=next(x for x in rules if "select('search'" in x)
        self.assertEqual(re.search(r"select\('search', '([^']+)'\)",expr).group(1),'(?i)'+BLOCK.pattern)
        for group in GROUPS+EXCLUDED:self.assertIn(group,str(rules))
        self.assertIn('intersect(_viko_scope_temporary)',str(rules))
        self.assertTrue(all('ansible.builtin.assert' in t for t in guard['block']))

    def test_direct_assertions_via_jinja(self):
        try:
            from jinja2 import Environment, StrictUndefined
        except ImportError:
            self.skipTest('Jinja2 no disponible')
        env=Environment(undefined=StrictUndefined)
        env.filters.update(difference=lambda a,b:list(set(a)-set(b)),
                           intersect=lambda a,b:list(set(a)&set(b)),
                           type_debug=lambda a:type(a).__name__)
        env.tests.update(search=lambda a,p:re.search(p,a) is not None,
                         match=lambda a,p:re.match(p,a) is not None)
        tasks=yaml.safe_load((ROOT/'viko-recon/tasks/assessment_scope.yml').read_text())[0]['block']
        groups={k:list(v['hosts']) for k,v in inventory()['all']['children'].items()}
        def accepted(hosts,policy=POLICY):
            ctx={'_viko_scope_exceptions':policy,'ansible_play_hosts_all':hosts,'groups':groups}
            for task in tasks:
                for item in task.get('loop',[None]):
                    ctx['item']=item
                    if task == tasks[-1]:
                        ctx['_viko_scope_temporary']=policy['inactivos']+policy['sin_conectividad']+policy.get('migracion',[])
                    for expr in task['ansible.builtin.assert']['that']:
                        if not env.compile_expression(expr)(**ctx):
                            return False
            return True
        for a in ALLOWED:self.assertTrue(accepted([a]),a)
        for a in PERMANENT+['enable004','tag_dev','tag_pro','rackware','moving1','pending','stale_inactive','unknown']:
            self.assertFalse(accepted([a]),a)
            self.assertFalse(accepted([ALLOWED[0],a]),a)
        self.assertFalse(accepted([]))
        self.assertFalse(accepted([ALLOWED[0]],{'inactivos':['x','x'],'sin_conectividad':[]}))
        self.assertFalse(accepted([ALLOWED[0]],{'inactivos':'x','sin_conectividad':[]}))
        self.assertFalse(accepted([ALLOWED[0]],{'inactivos':['bad:*'],'sin_conectividad':[]}))
        self.assertFalse(accepted([ALLOWED[0]],{'inactivos':[],'sin_conectividad':[],'typo':[]}))

    @unittest.skipUnless(os.environ.get('VIKO_RUN_ANSIBLE_SCOPE_TEST')=='1',
                         'Activar VIKO_RUN_ANSIBLE_SCOPE_TEST=1 para Ansible local')
    def test_ansible_local_guard(self):
        # Only local assert tasks, synthetic inventory, no imported Vault or collectors.
        exe=shutil.which('ansible-playbook')
        self.assertIsNotNone(exe,'ansible-playbook no disponible')
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);recon=root/'viko-recon';recon.mkdir();(recon/'tasks').mkdir()
            tools=root/'viko-tools';tools.mkdir()
            shutil.copy(ROOT/'viko-recon/tasks/assessment_scope.yml',recon/'tasks')
            policy=tools/'assessment_excepciones.yml';policy.write_text(yaml.safe_dump(POLICY))
            inv=root/'inventory.yml';tree=inventory()
            tree['all']['vars']={'ansible_connection':'local'}
            inv.write_text(yaml.safe_dump(tree))
            play=recon/'smoke.yml'
            play.write_text(yaml.safe_dump([{'hosts':'all','gather_facts':False,'strategy':'linear',
                'pre_tasks':[{'ansible.builtin.import_tasks':'tasks/assessment_scope.yml'}],
                'tasks':[{'name':'VIKO_SCOPE_ACCEPTED_SENTINEL','ansible.builtin.assert':{'that':['true']}}]}]))
            cfg=root/'ansible.cfg';cfg.write_text('[defaults]\nhost_key_checking = True\n')
            env=dict(os.environ,ANSIBLE_CONFIG=str(cfg))
            def run(limit):
                return subprocess.run([exe,'-i',str(inv),str(play),'--limit',limit],
                                      cwd=root,env=env,text=True,capture_output=True,timeout=90)
            for limit in ('bruluart_windows','bruluart_key','bruluart_linux'):
                p=run(limit);self.assertEqual(p.returncode,0,p.stdout+p.stderr)
                self.assertIn('VIKO_SCOPE_ACCEPTED_SENTINEL',p.stdout)
            for limit in ('enable004','rackware','alibaba_viko_ecs_ansible','pending','moving1','bruluart_windows,tag_dev'):
                p=run(limit);self.assertNotEqual(p.returncode,0,p.stdout+p.stderr)
                self.assertNotIn('VIKO_SCOPE_ACCEPTED_SENTINEL',p.stdout)
            policy.unlink()
            p=run('bruluart_windows');self.assertNotEqual(p.returncode,0)
            self.assertNotIn('VIKO_SCOPE_ACCEPTED_SENTINEL',p.stdout)

    def test_generator_simulation_and_apply_synthetic(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);tools=root/'viko-tools';tools.mkdir()
            for name in ['generar_grupos_assessment.py','assessment_scope.py']:
                shutil.copy(ROOT/'viko-tools'/name,tools/name)
            (tools/'assessment_excepciones.yml').write_text(yaml.safe_dump(POLICY))
            inv=root/'inventories/assessment/hosts.yml';inv.parent.mkdir(parents=True)
            tree=inventory()
            hosts=set(a for x in tree['all']['children'].values() for a in x['hosts'])
            tree['all']['children']['linux']={'hosts':{a:{'example_var':True} for a in hosts}}
            tree['all']['children']['monitoreo_ssh_temporal']={'hosts':{'bruluart_key':{}}}
            inv.write_text(yaml.safe_dump(tree));before=inv.read_bytes()
            vault={'viko_assessment_access':{a:{'status':'listo','family':'linux','mode':'password'} for a in hosts}}
            vault['viko_assessment_access']['bruluart_key']['mode']='key'
            cmd=[sys.executable,str(tools/'generar_grupos_assessment.py')]
            def run(extra):
                return subprocess.run(cmd+extra,input=yaml.safe_dump(vault),text=True,capture_output=True,check=True)
            self.assertIn('SIMULACION',run([]).stdout);self.assertEqual(inv.read_bytes(),before)
            run(['--aplicar'])
            g=yaml.safe_load(inv.read_text())['all']['children']
            self.assertEqual(set(g['assessment_inactivos']['hosts']),set(POLICY['inactivos']))
            self.assertEqual(set(g['assessment_sin_conectividad']['hosts']),{'rackware'})
            self.assertEqual(set(g['assessment_migracion']['hosts']),{'moving1'})
            self.assertIn('bruluart_key',g['assessment_linux_key']['hosts'])
            self.assertEqual(g['monitoreo_ssh_temporal'],tree['all']['children']['monitoreo_ssh_temporal'])
            self.assertEqual(g['linux'],tree['all']['children']['linux'])
            all_assigned=[a for k in GROUPS+EXCLUDED for a in g[k]['hosts']]
            self.assertEqual(len(all_assigned),len(hosts));self.assertEqual(set(all_assigned),hosts)
            # A legacy migration group must not silently disappear.
            (tools/'assessment_excepciones.yml').write_text(yaml.safe_dump({k:v for k,v in POLICY.items() if k!='migracion'}))
            p=subprocess.run(cmd,input=yaml.safe_dump(vault),text=True,capture_output=True)
            self.assertNotEqual(p.returncode,0);self.assertIn('trasladar assessment_migracion',p.stderr)


if __name__=='__main__':
    unittest.main()
