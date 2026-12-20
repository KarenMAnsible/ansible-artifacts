import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from reconsolidar_campana import recover
from consolidar_universal import FAMILIES

class RecoveryTests(unittest.TestCase):
    def test_recover_and_reject_duplicate(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'job_1.json'
            p.write_text(json.dumps(dict(schema_version=2,job_id=1,checks=list(FAMILIES),generated_utc='2026-12-19T00:00:00Z',hosts=[dict(host='test',collection_status='no_evaluado')],findings=[],components=[])))
            with patch('reconsolidar_campana.write_excel',return_value=5) as writer:
                self.assertEqual(recover([p],Path(tmp)/'out.xlsx',None),5)
                writer.assert_called_once()
                with self.assertRaises(ValueError):recover([p,p],Path(tmp)/'out.xlsx',None)
    def test_reject_wrong_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'bad.json';p.write_text('{}')
            with self.assertRaises(ValueError):recover([p],Path(tmp)/'out.xlsx',None)
