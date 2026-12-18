"""Regresiones de actualización de catálogo, sin conexiones de red."""
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import report
import report_iis
import collect_linux
import consolidar_php
from test_recon import config, jar


def rule(cve):
    return next(r for r in report.RULESET['rules'] if r['cve'] == cve)


def state(cve, version, source='maven_pom'):
    return report.classify({'component':rule(cve)['component'], 'version':version,
                            'version_source':source}, rule(cve), [])[0]


class CatalogTests(unittest.TestCase):
    def test_unique_and_verified_counts(self):
        rules = [r for r in report.RULESET['rules'] if r['family'] in ('php','log4j','struts')]
        self.assertEqual(len(rules),49)
        self.assertEqual(len(set(r['cve'] for r in rules)),49)
        self.assertEqual(sum(r['family']=='php' for r in rules),30)
        self.assertEqual(sum(r['family']=='struts' for r in rules),17)
        self.assertEqual(sum(r.get('release')=='2026-12-17' for r in rules),15)
        for r in rules:
            for spec in r.get('ranges', []) + r.get('older_ranges', []):
                self.assertTrue(all(report.version_key(v) for v in spec.values()))
    def test_all_dec_boundaries(self):
        for r in report.RULESET['rules']:
            if r.get('release') != '2026-12-17': continue
            for prior, fixed in [('8.2.36','8.2.37'), ('8.3.37','8.3.38'), ('8.4.28','8.4.29'), ('8.5.13','8.5.14'), ('8.6.0','8.6.1')]:
                self.assertEqual(state(r['cve'], prior), 'potencialmente_afectado')
                self.assertEqual(state(r['cve'], fixed), 'fuera_rango_version')
                self.assertEqual(state(r['cve'], prior, 'package_db'), 'requiere_validacion_proveedor')
    def test_november_boundaries(self):
        self.assertEqual(state('CVE-2026-129496','8.3.36'), 'potencialmente_afectado')
        self.assertEqual(state('CVE-2026-129496','8.3.37'), 'fuera_rango_version')
        self.assertEqual(state('CVE-2026-129291','8.2.6'), 'fuera_rango_version')
        self.assertEqual(state('CVE-2026-129291','8.2.7'), 'potencialmente_afectado')
        self.assertEqual(state('CVE-2026-127960','8.3.17'), 'fuera_rango_version')
        self.assertEqual(state('CVE-2026-127960','8.3.18'), 'potencialmente_afectado')
        self.assertEqual(state('CVE-2026-129481','8.2.35'), 'fuera_rango_version')
    def test_struts_branch_and_plugin_ranges(self):
        for cve, v, expected in [('CVE-2026-133649','6.9.0',True),('CVE-2026-133649','6.10.0',False),
            ('CVE-2026-133636','2.5.33',False),('CVE-2026-133636','6.12.0',True),
            ('CVE-2026-133636','6.13.0',False),('CVE-2026-133644','6.13.0',True),
            ('CVE-2026-133644','7.5.0',False),('CVE-2026-133640','2.5.10.1',False),
            ('CVE-2026-133640','2.5.12',True),('CVE-2026-133637','7.4.0',True)]:
            self.assertEqual(state(cve,v)=='potencialmente_afectado',expected)
        self.assertEqual(state('CVE-2026-133644','6.13.1'), 'requiere_validacion')
        self.assertEqual(state('CVE-2026-133637','6.12.0','filename'), 'requiere_validacion')
    def test_plugin_collector_and_family_filter(self):
        collector = collect_linux.Collector(config(checks=['struts']))
        outer=io.BytesIO()
        with zipfile.ZipFile(outer,'w') as z:
            for artifact in ('struts2-rest-plugin','struts2-bean-validation-plugin','struts2-javatemplates-plugin'):
                z.writestr('lib/'+artifact+'.jar',jar(artifact=artifact,group='org.apache.struts',version='6.11.0'))
            z.writestr('lib/log4j.jar',jar())
        collector.archive(io.BytesIO(outer.getvalue()),'/fixture/app.war')
        self.assertEqual({o['component'] for o in collector.observations},
                         {'struts2-rest-plugin','struts2-bean-validation-plugin','struts2-javatemplates-plugin'})
        payload={'checks':['struts'],'hosts':[{'host':'fixture','raw':{'status':'recolectado','observations':collector.observations}}]}
        findings=report.build_report(payload)['findings']
        self.assertEqual(next(f for f in findings if f['cve']=='CVE-2026-133637')['component'],'struts2-bean-validation-plugin')
        self.assertEqual(next(f for f in findings if f['cve']=='CVE-2026-133637')['status'],'potencialmente_afectado')
    def test_old_catalog_cannot_be_reported_as_current(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'reporte.json'
            p.write_text(json.dumps({'schema_version':2,'rules_reviewed_on':'2026-10-23','checks':['php'],'hosts':[],'findings':[]}))
            with self.assertRaisesRegex(ValueError,'Catálogo histórico'):
                consolidar_php.merge([p])
    def test_old_ubuntu_evidence_not_extended(self):
        o={'component':'php','version':'8.3.6','version_source':'package_db','package':'php8.3-fpm','package_version':'8.3.6-0ubuntu0.24.04.13',
           'provenance':{'provider':'ubuntu_declarado','origin_hosts':['security.ubuntu.com'],'source_package':'php8.3','source_version':'8.3.6-0ubuntu0.24.04.13'}}
        system={'ID':'ubuntu','VERSION_ID':'24.04'}
        self.assertIsNotNone(report.official_package_match(o,rule('CVE-2026-109618'),system))
        self.assertIsNone(report.official_package_match(o,rule('CVE-2026-151113'),system))
        false_evidence={'component':'php','package':o['package'],'installed_version':o['package_version'],'status':'fixed','cves':['CVE-2026-151113'],'advisory':'https://ubuntu.com/security/notices/USN-8948-1'}
        self.assertEqual(report.classify(o,rule('CVE-2026-151113'),[false_evidence])[0],'requiere_validacion_proveedor')


class IISTests(unittest.TestCase):
    def fixture(self, **kw):
        base={'status':'recolectado','os_build':'20348','os_ubr':6016,'product_type':3,'hotfixes':['KB5133464'],'iis_detectado':True,
              'iis_express_detectado':False,'aspnet_clasico_detectado_por_caracteristica':True,'features_consultadas':True}
        base.update(kw)
        return report_iis.assess(base)
    def test_independent_cves(self):
        rows=self.fixture()
        self.assertEqual([r['status'] for r in rows],['requiere_validacion_prioritaria','requiere_validacion_prioritaria','evidencia_actualizacion_requiere_validacion'])
        rows=self.fixture(os_ubr=6019,hotfixes=['KB5143584'])
        self.assertEqual(rows[0]['status'],'requiere_validacion_prioritaria')
        self.assertEqual(rows[1]['kb_observed'],['KB5143584'])
        self.assertNotIn('corregido',[r['status'] for r in rows])
    def test_http_independent_of_iis(self):
        rows=self.fixture(iis_detectado=False,aspnet_clasico_detectado_por_caracteristica=False)
        self.assertEqual(rows[1]['status'],'no_detectado_en_alcance')
        self.assertEqual(rows[2]['status'],'evidencia_actualizacion_requiere_validacion')
    def test_unsupported_or_failed(self):
        rows=self.fixture(os_build=14393,os_ubr=9784)
        self.assertEqual(rows[2]['status'],'requiere_validacion')
        self.assertTrue(all(r['status']=='no_evaluado' for r in report_iis.assess({'status':'no_evaluado'})))
    def test_partial_build_and_disputed_absence(self):
        rows=self.fixture(os_ubr=None,iis_detectado=False,features_consultadas=False)
        self.assertTrue(all(r['status']!='no_detectado_en_alcance' for r in rows))
if __name__ == '__main__': unittest.main()
