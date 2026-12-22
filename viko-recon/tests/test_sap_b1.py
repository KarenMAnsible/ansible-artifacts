import unittest,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from sap_b1_correlation import correlate
class Tests(unittest.TestCase):
 def test_affected(self):
  x=correlate({'observations':[{'name':'sap_b1','source':'registro_producto','version_text':'FP 2011'}]})
  self.assertEqual(x['estado'],'version_coincidente_validar_parche'); self.assertTrue(x['intervencion_restringida'])
 def test_newer(self):
  x=correlate({'observations':[{'name':'sap_b1','source':'registro_producto','version_text':'FP2202'}]})
  self.assertEqual(x['estado'],'fuera_rango_nota_validar_componentes')
 def test_no_access(self):
  self.assertEqual(correlate({'status':'no_evaluado'})['estado'],'no_evaluado')
 def test_unknown(self):
  self.assertEqual(correlate({'observations':[{'name':'sap_b1','source':'registro_producto','version_text':'10.0.123'}]})['estado'],'requiere_validacion_sap')
