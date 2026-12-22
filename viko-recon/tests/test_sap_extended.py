import sys, unittest, tempfile, subprocess, zipfile, io, json, pathlib, ast
S=pathlib.Path(__file__).resolve().parents[1]/'scripts'
sys.path.insert(0,str(S))
import sap_b1_correlation as b1
import parse_sap_linux_legacy as legacy
class Extended(unittest.TestCase):
 def test_cloud(self):
  x=b1.correlate({'observations':[{'name':'sap_b1','source':'registro_producto','version_text':'CLD PL 21'}]})
  self.assertEqual(x['baseline']['java'],['21.0.6']); self.assertEqual(x['estado'],'requiere_validacion_sap')
 def test_nested(self):
  with tempfile.TemporaryDirectory() as d:
   inner=io.BytesIO()
   with zipfile.ZipFile(inner,'w') as z: z.writestr('org/apache/logging/log4j/core/lookup/JndiLookup.class',b'x')
   with zipfile.ZipFile(pathlib.Path(d)/'test.war','w') as z: z.writestr('WEB-INF/lib/log4j-core-2.8.2.jar',inner.getvalue())
   p=subprocess.run(['bash',str(S/'collect_sap_linux_legacy.sh'),'false',d],stdout=subprocess.PIPE,timeout=30)
   result=legacy.parse({'stdout':p.stdout.decode(),'rc':p.returncode})
   self.assertTrue(any('test.war!WEB-INF/lib/log4j-core' in o['path'] and o['version_text']=='JndiLookup=SI' for o in result['observations']))
 def test_python36_grammar(self):
  ast.parse((S/'collect_sap_linux.py').read_text(),feature_version=(3,6))
