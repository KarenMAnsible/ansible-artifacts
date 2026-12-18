import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from test_recon import config
from test_universal_v2 import payload
import report
from collect_linux import Collector
from consolidar_universal import consolidate, write_excel
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'viko-tools'))
from planificar_workflow_assessment import plan


def rule(cve):
    return next(r for r in report.RULESET['rules'] if r['cve']=='CVE-2026-'+cve)


class Catalog(unittest.TestCase):
    def test_all_tomcat_boundaries(self):
        items=[r for r in report.RULESET['rules'] if r['family']=='tomcat']
        self.assertEqual(len(items),18)
        self.assertEqual(len(set(r['cve'] for r in report.RULESET['rules'])),80)
        for r in items:
            for spec in r['tomcat_ranges'].values():
                for key,expected in [('min','potencialmente_afectado'),('max_inclusive','potencialmente_afectado'),('fixed_release','fuera_rango_version')]:
                    self.assertEqual(report.classify({'version':spec[key],'version_source':'catalina_serverinfo'},r,[])[0],expected,(r['cve'],spec,key))
    def test_narrow_ranges(self):
        for v,expected in [('9.0.123','fuera_rango_version'),('9.0.124','potencialmente_afectado'),('9.0.125','fuera_rango_version'),('8.5.99','requiere_validacion_proveedor')]:
            self.assertEqual(report.classify({'version':v,'version_source':'catalina_serverinfo'},rule('133325'),[])[0],expected)
        self.assertEqual(report.classify({'version':'9.0.124','version_source':'filename'},rule('133325'),[])[0],'requiere_validacion')
        self.assertEqual(report.classify({'version':'9.0.0-M13','version_source':'catalina_serverinfo'},rule('137918'),[])[0],'fuera_rango_version')
    def test_java_exact_not_other_vendor(self):
        o={'version':'1.8.0_511-b33','java_vendor':'Oracle Corporation','version_source':'java_release_metadata'}
        self.assertEqual(report.classify(o,rule('114939'),[])[0],'potencialmente_afectado')
        for change in ({'java_vendor':'SAP SE'},{'path':'/usr/sap/jvm/bin/java'},{'path':'/CloudResetPwdAgent/jre/bin/java'},{'java_variant':'graalvm'},{'version_source':'windows_product_version'},{'version':'1.8.0_511-b34'},{'version':'1.8.0_311'}):
            self.assertEqual(report.classify(dict(o,**change),rule('114939'),[])[0],'requiere_validacion_proveedor')
        self.assertEqual(report.java_key('8u511-perf-b32'),report.java_key('1.8.0_511-b32-perf'))
    def test_sap_hint_not_version(self):
        with tempfile.TemporaryDirectory() as d:
            home=Path(d)/'sapjvm_6.1.059';binary=home/'bin/java';binary.parent.mkdir(parents=True);binary.write_bytes(b'x')
            c=Collector(config(checks=['java']))
            c.java_binary(str(binary))
            o=c.observations[0];self.assertEqual(o['java_version_hint'],'6.1.059');self.assertEqual(o['version'],'')
            (home/'release').write_text('JAVA_VERSION="1.6.0_45"\nJAVA_RUNTIME_VERSION="1.6.0_45-b12"\nIMPLEMENTOR="SAP SE"')
            c=Collector(config(checks=['java']));c.java_binary(str(binary))
            self.assertEqual(c.observations[0]['java_runtime_version'],'1.6.0_45-b12')
    def test_huawei_marker_not_java(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'version').write_text('2.3.4')
            c=Collector(config());x=c.huawei_inventory([{'name':'cloudResetPwdAgent','state':'inactive'}],[d])
            self.assertEqual(x['agents'][0]['version'],'2.3.4')
            self.assertEqual(x['services'][0]['state'],'inactive')
            (p/'version').write_text('not a version')
            self.assertEqual(c.huawei_inventory([], [d])['agents'][0]['version'],'')
    def test_budget_and_rows(self):
        p=payload([{'component':'tomcat','version':'9.0.52','version_source':'catalina_serverinfo','path':'/usr/sap/catalina.jar'}],checks=('tomcat',),coverage='parcial')
        p['job_id']=42;p['hosts'][0]['scan_request']={'scan_seconds':600,'task_timeout':720}
        p['hosts'][0]['raw']['coverage']['limits']['scan_seconds']=180
        r=report.build_report(p)
        self.assertEqual(r['hosts'][0]['family_status']['tomcat'],'potencialmente_afectado')
        txt=report.render_text(r).decode()
        self.assertIn('Presupuesto solicitado (s): 600',txt);self.assertIn('Presupuesto recibido por recolector (s): 180',txt)
        self.assertEqual(r['job_id'],42)


class Consolidation(unittest.TestCase):
    def test_new_failure_wins_and_excel(self):
        import openpyxl
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); paths=[]
            for i,available in enumerate((True,False)):
                p=payload([],checks=('tomcat',))
                if not available:p['hosts'][0]['raw']={'status':'no_evaluado'}
                p['hosts'][0]['customer']='=1+1'
                r=report.build_report(p);r['generated_utc']='2026-12-18T1%d:00:00+00:00'%i
                f=root/('r%d.json'%i);f.write_text(json.dumps(r));paths.append(f)
            selected,hist,_=consolidate(paths+[paths[0]])
            self.assertEqual(len(hist),2);self.assertEqual(selected[('example','tomcat')]['state'],'no_evaluado')
            out=root/'out.xlsx';self.assertEqual(write_excel(paths,out),1)
            wb=openpyxl.load_workbook(out);self.assertEqual(wb['Cobertura']['B2'].data_type,'s');self.assertEqual(wb['Cobertura']['B2'].value,'=1+1');wb.close()
    def test_separate_sap_iis(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p=root/'sap.json';q=root/'iis.json'
            p.write_text(json.dumps({'schema_version':1,'catalog':{},'hosts':[{'metadata':{'alias':'x','fecha_utc':'2026-12-18T10:00:00Z'},'raw':{'status':'parcial'},'correlation':[]}]}))
            q.write_text(json.dumps({'schema_version':1,'host':'x','observations':{'fecha_utc':'2026-12-18T10:00:00Z','status':'no_evaluado'},'findings':[]}))
            rows,_,_=consolidate([p,q]); self.assertEqual(set(rows),{('x','sap'),('x','iis')})
    def test_plan_excludes_unknown_keys_and_allows_bruluart(self):
        groups={'all':{'children':{'assessment_windows_password':{'hosts':{'win':{},'bruluart_host':{}}},'assessment_linux_password':{'hosts':{'lin':{}}},'assessment_linux_key':{'hosts':{'key1':{},'key2':{}}}}}}
        result=plan(groups,{'key1':'Machine A'},20,{'inactivos':[],'sin_conectividad':[]})
        self.assertEqual(result['pending_key_mapping'],['key2']);self.assertEqual(result['excluded'],[])
        self.assertEqual(sum(n['host_count'] for n in result['nodes']),4)
        self.assertTrue(all(n['host_count']<=20 for n in result['nodes']))
