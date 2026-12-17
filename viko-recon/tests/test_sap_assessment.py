import csv
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("report_sap",ROOT/"scripts/report_sap.py")
report=importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)

def obs(name,version="",source="sapcontrol_GetVersionInfo",sid="PRD"):
    return {"name":name,"path":"/usr/sap/PRD/D00/exe/"+name,
            "version_text":version,"source":source,"sid":sid,"instance":"00"}

def raw(*evidence,status="evaluado_alcance_os"):
    return {"platform":"linux","status":status,"reason":"test","observations":list(evidence),"errors":[]}

def rule(note):
    return next(r for r in report.RULESET["rules"] if r["note"]==note)

class Tests(unittest.TestCase):
    def test_catalog(self):
        self.assertEqual(len(report.RULESET["rules"]),11)
        cves=[c for r in report.RULESET["rules"] for c in r["cves"]]
        self.assertEqual(len(cves),12)
        self.assertEqual(len(set(cves)),12)
        self.assertIn("CVE-2026-120014",cves)
    def test_icm_match(self):
        r=report.classify(rule("3778530"),raw(obs("icman","753, patch 100, changelist 123")))
        self.assertEqual(r[0],"version_coincidente_validar_parche")
        self.assertIn("7.53 / PL-revision 100",r[2])
    def test_patch_high_not_mitigated(self):
        r=report.classify(rule("3778530"),raw(obs("icman","753, patch 9999")))
        self.assertEqual(r[0],"version_coincidente_validar_parche")
    def test_sap_basis_not_kernel(self):
        self.assertEqual(report.classify(rule("3849308"),raw(obs("disp+work","750, patch 1")))[0],"requiere_validacion_sap")
    def test_windows_fileinfo_not_branch(self):
        self.assertEqual(report.classify(rule("3778530"),raw(obs("icman","753.100.0.0","archivo_version")))[0],"requiere_validacion_sap")
    def test_router_not_gateway(self):
        self.assertEqual(report.classify(rule("3798345"),raw(obs("saprouter","753, patch 1")))[0],"no_detectado_en_alcance_os")
    def test_no_access(self):
        self.assertEqual(report.classify(rule("3778530"),raw(status="no_evaluado"))[0],"no_evaluado")
    def test_partial(self):
        self.assertEqual(report.classify(rule("3778530"),raw(status="parcial"))[0],"no_detectado_alcance_parcial")
    def test_no_match_not_out_of_scope(self):
        self.assertEqual(report.classify(rule("3778530"),raw(obs("icman","999, patch 1")))[0],"requiere_validacion_sap")
    def test_hana(self):
        self.assertEqual(report.classify(rule("3804938"),raw(obs("hdbindexserver","2.00.081.00, build")))[0],"version_coincidente_validar_parche")
    def test_related_component(self):
        self.assertEqual(report.classify(rule("3778556"),raw(obs("hdbindexserver","2.00.081.00")))[0],"requiere_validacion_sap")
    def test_export_and_coverage(self):
        hosts=[{"host":"a","customer":"=1+1","raw":raw(obs("icman","753, patch 50"))},
               {"host":"b","raw":raw(status="no_evaluado")},
               {"host":"c","raw":raw(status="parcial")}]
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            result=report.generate({"hosts":hosts},p,"42")
            self.assertEqual(result["objetivos"],3)
            self.assertEqual(result["no_evaluados"],1)
            self.assertEqual(result["parciales"],1)
            self.assertEqual(result["correlaciones_cve"],36)
            self.assertEqual(len(list((p/"por_servidor").glob("*.txt"))),3)
            with (p/"hallazgos.csv").open(encoding="utf-8-sig") as f:
                rows=list(csv.DictReader(f))
            self.assertEqual(len(rows),36)
            self.assertEqual(rows[0]["cliente"],"'=1+1")
            self.assertEqual(sum(x["estado"]=="no_evaluado" for x in rows),12)
            self.assertEqual(len(json.loads((p/"resultados.json").read_text())["hosts"]),3)
    def test_repeated_version_observations(self):
        r=report.classify(rule("3804858"),raw(obs("icman","793, patch 20"),obs("icman","793, patch 20")))
        self.assertEqual(r[2],["7.93 / PL-revision 20"])

if __name__=="__main__":
    unittest.main()
