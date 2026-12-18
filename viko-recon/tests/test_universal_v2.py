import base64
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile
import yaml

from test_recon import config, jar
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from collect_linux import Collector
import report

ROOT = Path(__file__).resolve().parents[1]


def catalina(version='9.0.52'):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        z.writestr('org/apache/catalina/util/ServerInfo.properties', 'server.info=Apache Tomcat/' + version + '\nserver.number=9.0.52.0')
    return buf.getvalue()


def payload(obs, checks=('tomcat', 'java', 'log4j'), coverage='completado_en_rutas', host='example'):
    return {'checks': list(checks), 'hosts': [{'host': host, 'address': '192.0.2.1', 'customer': 'test',
            'raw': {'status': 'recolectado', 'platform': 'windows', 'observations': obs,
                    'processes': [{'pid': 123, 'name': 'java', 'executable': r'D:\SAP\bin\java.exe'}],
                    'coverage': {'file_search': coverage, 'limits': {'checks': list(checks)}}}}]}


class CollectorV2Tests(unittest.TestCase):
    def test_tomcat_inside_zip_hash_exact_bytes(self):
        child = catalina()
        outer = io.BytesIO()
        with zipfile.ZipFile(outer, 'w') as z:
            z.writestr('lib/catalina.jar', child)
        c = Collector(config(checks=['tomcat'], hash_components=True))
        c.archive(io.BytesIO(outer.getvalue()), '/usr/sap/app.war')
        self.assertEqual(len(c.observations), 1)
        o = c.observations[0]
        self.assertEqual((o['version'], o['version_source']), ('9.0.52', 'catalina_serverinfo'))
        self.assertEqual(o['sha256'], hashlib.sha256(child).hexdigest())
        self.assertTrue(o['path'].endswith('!lib/catalina.jar'))

    def test_legacy_selection_not_extended(self):
        c = Collector(config(checks=['log4j']))
        c.archive(io.BytesIO(catalina()), 'catalina.jar')
        self.assertEqual(c.observations, [])
        c.archive(io.BytesIO(jar()), 'log4j-core-2.14.1.jar')
        self.assertNotIn('sha256', c.observations[0])

    def test_hash_budget_does_not_drop_observation(self):
        c = Collector(config(checks=['tomcat'], hash_components=True, max_total_hash_mb=0))
        c.archive(io.BytesIO(catalina()), 'catalina.jar')
        self.assertEqual(c.observations[0]['sha256'], '')
        self.assertTrue(any(e['reason'] == 'presupuesto_hash_agotado' for e in c.errors))

    def test_unknown_tomcat_not_assumed_version(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as z:
            z.writestr('org/apache/catalina/util/ServerInfo.properties', 'server.info=Other Product/3.0')
        c = Collector(config(checks=['tomcat']))
        c.archive(io.BytesIO(buf.getvalue()), 'catalina.jar')
        self.assertEqual(c.observations[0]['version'], '')

    def test_java_release_metadata_no_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / 'sapjvm_8'
            binary = home / 'bin' / 'java'
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b'not executable')
            (home / 'release').write_text('JAVA_VERSION="1.8.0_311"\nIMPLEMENTOR="SAP SE"\nSECRET_KEY="NEVER_EXPORT"')
            c = Collector(config(checks=['java'], hash_components=True))
            c.file(str(binary))
            self.assertEqual(c.observations[0]['version'], '1.8.0_311')
            self.assertEqual(c.observations[0]['java_vendor'], 'SAP SE')
            self.assertNotIn('NEVER_EXPORT', json.dumps(c.observations))
            self.assertEqual(c.observations[0]['sha256'], hashlib.sha256(b'not executable').hexdigest())


class ReportV2Tests(unittest.TestCase):
    def test_owner_and_dedup_preserve_paths(self):
        sha = 'a'*64
        obs = [dict(component='log4j-core', version='2.14.1', version_source='maven_pom',
                    path=path, sha256=sha, hash_scope='archive_exact_bytes')
               for path in (r'D:\Program Files (x86)\SAP BusinessObjects\lib\log4j.jar',
                            r'C:\CloudResetPwdAgent\lib\log4j.jar')]
        r = report.build_report(payload(obs))
        self.assertEqual(len(r['components']), 2)
        self.assertEqual(len(r['component_groups']), 1)
        g = r['component_groups'][0]
        self.assertEqual(g['path_count'], 2)
        self.assertEqual(g['application_owner'], 'mixto_por_validar')
        self.assertEqual(set(g['owners']), {'SAP', 'Huawei CloudReset'})
        self.assertEqual(len([f for f in r['findings'] if f.get('cve') and f.get('path')]), 4)
        self.assertTrue(any('responsable SAP' in f.get('action','') for f in r['findings']))

    def test_unhashed_paths_not_content_dedup(self):
        obs = [dict(component='tomcat', path=p, version='9.0.52') for p in ('a.jar','b.jar')]
        r = report.build_report(payload(obs))
        self.assertEqual(len(r['component_groups']), 2)
        self.assertTrue(all(g['grouping'].startswith('sin_hash') for g in r['component_groups']))
        self.assertEqual(r['hosts'][0]['family_status']['tomcat'], 'requiere_validacion')
        self.assertTrue(r['hosts'][0]['review_required'])

    def test_java_process_and_absence_no_cve_claim(self):
        o = dict(component='java', path=r'd:\sap\bin\java.exe', version='1.8.0_311', java_vendor='SAP SE')
        r = report.build_report(payload([o], coverage='parcial'))
        self.assertEqual(r['components'][0]['observed_pids'], ['123'])
        self.assertEqual(r['hosts'][0]['family_status']['tomcat'], 'no_detectado_busqueda_parcial')
        self.assertEqual(r['hosts'][0]['family_status']['java'], 'requiere_validacion_proveedor')
        self.assertTrue(all(f['status'] == 'requiere_validacion_proveedor' for f in r['findings'] if f['family']=='java' and f.get('cve')))
        self.assertFalse(any(f['status']=='potencialmente_afectado' for f in r['findings']))
        with tempfile.TemporaryDirectory() as d:
            encoded = report.write_reports(r,d)
            with zipfile.ZipFile(io.BytesIO(base64.b64decode(encoded))) as z:
                self.assertIn(b'SAP SE', z.read('componentes.csv'))
                self.assertIn(b'1.8.0_311', z.read('componentes_unicos.csv'))
                self.assertIn(b'Inventario de componentes', z.read('resultados.txt'))

    def test_unknown_owner_avoids_false_sap_match(self):
        self.assertEqual(report.component_owner({'path': '/opt/saprouter-test/java'})[0], 'por_identificar')

    def test_failed_host_not_clean(self):
        r = report.build_report({'checks':['java','tomcat'], 'hosts':[{'host':'off','raw':{'status':'no_evaluado'}}]})
        self.assertEqual(r['hosts'][0]['family_status'], {'java':'no_evaluado','tomcat':'no_evaluado'})


class ConfigurationV2Tests(unittest.TestCase):
    def test_yaml_defaults_and_guard_before_remote(self):
        play = yaml.safe_load((ROOT/'reconocimiento_universal.yml').read_text())[0]
        self.assertFalse(play['gather_facts'])
        tasks = play['tasks']
        self.assertIn('vuln_access_mode', tasks[0]['when'])
        self.assertTrue(tasks[0]['any_errors_fatal'])
        self.assertIn('assessment_linux_key', str(tasks[0]))
        self.assertIn('tasks/vault_accesos.yml', str(tasks[1]))
        self.assertTrue(tasks[1]['any_errors_fatal'])
        self.assertTrue(tasks[1]['block'][1]['no_log'])
        self.assertIn('vuln_use_vault', str(tasks[1]))
        self.assertIn('tomcat', yaml.safe_load((ROOT/'vars/defaults.yml').read_text())['vuln_defaults_checks'])
        self.assertIn('tasks/assessment_scope.yml', str(play['pre_tasks']))

    def test_windows_static_safety_contract(self):
        code = (ROOT/'scripts/collect_windows.ps1').read_text()
        self.assertIn('[IO.DriveType]::Fixed', code)
        self.assertIn('System Volume Information', code)
        self.assertIn('ReparsePoint', code)
        self.assertLess(code.rindex('    Discover-FixedDrives'), code.rindex('    Walk-Roots'))
        self.assertIn('catalina/util/ServerInfo.properties', code)
        self.assertIn('Get-StreamHash $Stream $Path', code)
        self.assertNotIn('Invoke-Bounded $javaCommand', code)
        self.assertIn('Queue[string]', code)
