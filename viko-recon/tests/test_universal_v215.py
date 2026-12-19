import unittest, subprocess, sys, json, base64
from pathlib import Path
S=Path(__file__).resolve().parents[1]/'scripts'
def enc(s): return base64.b64encode(s.encode()).decode()
def run(script,data): return json.loads(subprocess.check_output([sys.executable,str(S/script)],input=json.dumps(data).encode()))
class LegacyTests(unittest.TestCase):
 def test_packages_partial(self):
  r=run('parse_linux_legacy.py',{'config':{'checks':['php','java','log4j']},'stdout':'VIKO_LEGACY\tPACKAGE\t'+enc('php-cli')+'\t'+enc('8.2.1'),'rc':0})
  self.assertEqual(r['coverage']['families']['php']['status'],'parcial'); self.assertEqual(r['coverage']['families']['log4j']['status'],'no_evaluado'); self.assertEqual(r['observations'][0]['version'],'')
 def test_sap_partial(self):
  r=run('parse_sap_linux_legacy.py',{'stdout':'VIKO_SAP_LEGACY\tFILE\t'+enc('/usr/sap/ABC/exe/icman'),'rc':124})
  self.assertEqual(r['status'],'parcial'); self.assertEqual(r['observations'][0]['version_text'],'')
 def test_sap_unreachable(self):
  self.assertEqual(run('parse_sap_linux_legacy.py',{'unreachable':True})['status'],'no_evaluado')
 def test_empty(self):
  self.assertEqual(run('parse_linux_legacy.py',{'config':{'checks':['php']},'rc':5})['status'],'no_evaluado')

 def test_hana_path_not_verified(self):
  r=run('parse_sap_linux_legacy.py',{'stdout':'VIKO_SAP_LEGACY\tFILE\t'+enc('/hana/shared/NDB/exe/HDB_2.00.056.00.1624618329_abcd/hdbindexserver'),'rc':0})
  o=r['observations'][0]; self.assertEqual(o['version_text'],'2.00.056.00.1624618329'); self.assertEqual(o['source'],'ruta_instalacion_no_verificada')
  sys.path.insert(0,str(S)); import report_sap
  self.assertEqual(report_sap.release_info(o,'hana'),('',''))
 def test_runtime_cli(self):
  r=run('parse_linux_legacy.py',{'config':{'checks':['php','java']},'stdout':'VIKO_LEGACY\tPHP_RUNTIME\t'+enc('/usr/bin/php')+'\t'+enc('8.2.1'),'rc':0})
  self.assertEqual(r['observations'][0]['version'],'8.2.1'); self.assertEqual(r['coverage']['families']['java']['status'],'no_evaluado')
 def test_no_evaluado_correlation(self):
  sys.path.insert(0,str(S)); import report
  r=report.build_report({'checks':['php'],'hosts':[{'host':'test','raw':{'status':'recolectado','coverage':{'file_search':'parcial','families':{'php':{'status':'no_evaluado'}}},'observations':[]}}]})
  self.assertTrue(r['findings']); self.assertEqual({x['status'] for x in r['findings']},{'no_evaluado'})
 def test_archive_metadata(self):
  lines=['VIKO_LEGACY\t'+kind+'\t'+enc(path)+'\t'+enc(version) for kind,path,version in [('STRUTS','/opt/struts.jar','2.5.33'),('TOMCAT','/opt/catalina.jar','9.0.98.0')]]
  r=run('parse_linux_legacy.py',{'config':{'checks':['struts','tomcat']},'stdout':'\n'.join(lines),'rc':0})
  self.assertEqual([(o['version'],o['version_source']) for o in r['observations']],[('2.5.33','maven_pom'),('9.0.98.0','catalina_serverinfo')])
 def test_sap_version_query(self):
  r=run('parse_sap_linux_legacy.py',{'stdout':'VIKO_SAP_LEGACY\tVERSION\t'+enc('ABC|00|/usr/sap/ABC/D00/exe/disp+work, 7.53 patch level 300'),'rc':0})
  sys.path.insert(0,str(S)); import report_sap
  self.assertEqual(report_sap.release_info(r['observations'][0],'kernel'),('7.53','300'))
