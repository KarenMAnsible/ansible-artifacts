import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'viko-remed/scripts'))
import php_autoplan_v3 as php
import publish_v3

RULES = json.loads((ROOT / 'viko-recon/scripts/rules.json').read_text())['rules']


class PHPTests(unittest.TestCase):
    def test_catalog_december(self):
        minimum, ids = php.catalog_policy(RULES)
        self.assertEqual(minimum, {'8.2':'8.2.37','8.3':'8.3.38','8.4':'8.4.29','8.5':'8.5.14','8.6':'8.6.1'})
        self.assertEqual(len(ids['8.6']), 15)
        self.assertEqual(len(ids['8.3']), 30)

    def test_old_catalog_fails(self):
        with self.assertRaises(ValueError):
            php.catalog_policy(RULES[:2])

    def planner(self, installed='8.2.35', branch='8.2'):
        name = 'php' + branch + '-cli'
        return php.Planner({'rules':RULES,'manager':'apt','os_family':'Debian','os_version':'12',
            'observations':[{'version_source':'php_cli_no_ini','path':'/usr/bin/php'+branch,'version':installed}],
            'packages':[{'key':name,'value':[{'version':installed+'-1'}]}], 'services':{}})

    def test_current_candidate_plan(self):
        p = self.planner()
        with patch.object(p,'owner',return_value='php8.2-cli'), patch.object(p,'candidate',return_value='8.2.37-1'), patch.object(p,'run',return_value=''):
            result = p.build()
        self.assertEqual(len(result['actions']),1)
        action = result['actions'][0]
        self.assertEqual(action['expected_output'],'8.2.37')
        self.assertIn('CVE-2026-151113',action['cves'])
        self.assertEqual(action['packages'],[{'name':'php8.2-cli','version':'8.2.37-1'}])

    def test_old_candidate_blocks(self):
        p = self.planner()
        with patch.object(p,'owner',return_value='php8.2-cli'), patch.object(p,'candidate',return_value='8.2.36-1'), patch.object(p,'run',return_value=''):
            result=p.build()
        self.assertFalse(result['actions'])
        self.assertTrue(result['blockers'])

    def test_prerelease_candidate_blocks(self):
        p = self.planner()
        with patch.object(p,'owner',return_value='php8.2-cli'), patch.object(p,'candidate',return_value='8.2.37~RC1'), patch.object(p,'run',return_value=''):
            self.assertTrue(p.build()['blockers'])

    def test_legacy_branch_blocks(self):
        result=self.planner('8.1.34','8.1').build()
        self.assertFalse(result['actions'])
        self.assertTrue(result['blockers'])

    def test_supported_version_not_forced(self):
        result=self.planner('8.2.37').build()
        self.assertFalse(result['actions'])
        self.assertFalse(result['blockers'])


class ScopeAndEvidenceTests(unittest.TestCase):
    def test_parse_and_defaults(self):
        p=ROOT/'viko-remed'
        play=yaml.safe_load((p/'remediacion_universal_v3.yml').read_text())[0]
        self.assertEqual(play['vars']['remed_mode'],'plan')
        self.assertFalse(play['vars']['remed_allow_reboot'])
        self.assertFalse(play['vars']['remed_allow_service_restart'])
        self.assertEqual(play['serial'],1)
        for f in (p/'tasks/v3').glob('*.yml'):
            self.assertIsInstance(yaml.safe_load(f.read_text()),list)

    def test_scope_before_connections(self):
        guard=(ROOT/'viko-remed/tasks/v3/guard.yml').read_text()
        for required in ['ansible_limit','ansible_play_hosts_all | length == 1','assessment_inactivos','assessment_migracion','alibaba_viko_ecs_ansible','remed_approved_plan_sha256','remed_approved_host']:
            self.assertIn(required,guard)
        play=(ROOT/'viko-remed/remediacion_universal_v3.yml').read_text()
        self.assertLess(play.index('tasks/v3/guard.yml'),play.index('vault_accesos.yml'))
        self.assertLess(play.index('_v3_digest == remed_approved_plan_sha256'),play.index('Ejecutar exclusivamente método'))

    def test_kb_plan_is_search_only(self):
        p=ROOT/'viko-remed/tasks/v3'
        plan=yaml.safe_load((p/'windows_plan.yml').read_text())
        apply=yaml.safe_load((p/'windows_apply.yml').read_text())
        self.assertEqual([t['ansible.windows.win_updates']['state'] for t in plan if 'ansible.windows.win_updates' in t],['searched'])
        self.assertEqual([t['ansible.windows.win_updates']['state'] for t in apply if 'ansible.windows.win_updates' in t],['installed','searched'])
        self.assertTrue(all(t['ansible.windows.win_updates']['accept_list']=='{{ remed_kbs }}' for t in apply if 'ansible.windows.win_updates' in t))

    def test_pinned_huawei_hash_before_removal(self):
        for platform in ['windows','linux']:
            p=ROOT/'viko-remed/huawei_cloudreset'/f'{platform}.yml'
            s=p.read_text()
            self.assertLess(s.index('Verificar también SHA256 aprobado'),s.index('Limpiar extracción temporal'))
            self.assertIn('when: huawei_cloudreset_expected_sha256 is defined',s)

    def test_artifact_fallback(self):
        import base64,io
        payload={'hosts':[{'host':'test_host','address':'192.0.2.1','family':'windows_update',
            'report_utc':'2026-12-17T20:00:00+00:00','mode':'plan','status':'plan_listo_para_revision',
            'plan_sha256':'a'*64,'plan':{'apply_supported':True}}]}
        with tempfile.TemporaryDirectory() as tmp:
            receipt=publish_v3.publish(payload,tmp,'','42')
            data=base64.b64decode(receipt['viko_remediacion_reportes_zip_base64'])
            self.assertEqual(hashlib.sha256(data).hexdigest(), receipt['viko_remediacion_reportes_sha256'])
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                self.assertEqual(json.loads(z.read('remediacion.json')),payload)
                txt=z.read(next(n for n in z.namelist() if n.endswith('.txt'))).decode('utf-8-sig')
                self.assertIn('VIKO | REMEDIACION UNIVERSAL V3',txt)
                self.assertIn('No acredita cierre de CVE',txt)

if __name__=='__main__':
    unittest.main()
