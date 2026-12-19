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
