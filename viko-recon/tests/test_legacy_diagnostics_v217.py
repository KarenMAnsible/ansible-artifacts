import base64,json,subprocess,sys,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class LegacyDiagnostics(unittest.TestCase):
    def test_missing_archive_tool_preserves_runtime(self):
        enc=lambda s:base64.b64encode(s.encode()).decode()
        data={'config':{'checks':['php','log4j']},'rc':5,'stdout':'VIKO_LEGACY\tPHP_RUNTIME\t'+enc('/usr/bin/php')+'\t'+enc('8.2.1')+'\nVIKO_MISSING:unzip'}
        r=json.loads(subprocess.check_output([sys.executable,str(ROOT/'scripts/parse_linux_legacy.py')],input=json.dumps(data).encode()))
        self.assertEqual(r['status'],'recolectado')
        self.assertEqual(r['coverage']['families']['log4j']['status'],'no_evaluado')
        self.assertEqual(r['coverage']['families']['php']['status'],'parcial')
        self.assertIn('herramienta_no_disponible_unzip',[e['reason'] for e in r['coverage']['errors']])
