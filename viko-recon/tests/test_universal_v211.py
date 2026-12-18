"""Offline regression: report fields, unchanged classification and source safety.
PowerShell behavioural fixtures are in test_windows_v211.ps1, run on Windows.
"""
import json
import tempfile
import unittest
from pathlib import Path
from test_universal_v2 import payload, ROOT, report
from test_universal_v21 import consolidate, write_excel

CODE=(ROOT/'scripts/collect_windows.ps1').read_text()

class V211(unittest.TestCase):
    def test_catalog_preserved(self):
        self.assertEqual(len(report.RULESET['rules']),80)
        self.assertEqual(len({r['cve'] for r in report.RULESET['rules']}),80)

    def test_exact_reservation_before_io_and_nested_read(self):
        reserve=CODE.split('function Reserve-Archive',1)[1].split('function Inspect-Archive(',1)[0]
        self.assertLess(reserve.index(' -ge [int]$config.max_archives'), reserve.index('$script:ArchiveCount++'))
        self.assertIn('archives_admitted -ge $script:CurrentDrive.archive_quota',reserve)
        nested=CODE.split("$child=$Path+'!'+$entry.FullName",1)[1]
        self.assertLess(nested.index('Reserve-Archive $child $true'),nested.index('$bytes=Read-ZipEntry'))
        outer=CODE.split('function Inspect-ArchiveFile',1)[1].split('function Test-Excluded',1)[0]
        self.assertLess(outer.index('Reserve-Archive'),outer.index('[IO.File]::Open'))
        self.assertIn('archives_seen=$script:ArchiveSeen; archives_admitted=$script:ArchiveCount',CODE)

    def test_incremental_round_robin_and_dedup_contract(self):
        self.assertIn('DirectorySeen.Add($normalized',CODE)
        self.assertIn('EnumerateFileSystemInfos().GetEnumerator()',CODE)
        self.assertIn('for ($i=0;$i -lt 64;$i++)',CODE)
        self.assertIn('foreach ($state in $pending)',CODE)
        self.assertIn('if ($state.iter) {$state.iter.Dispose()',CODE)
        self.assertIn("Set-BudgetReason 'archivos'",CODE)
        self.assertIn("Add-Exclusion $child.FullName 'exclusion_configurada'",CODE)
        self.assertIn("Add-Problem $child.FullName 'destino_reparse_no_inspeccionado'",CODE)
        self.assertNotIn('Get-ChildItem -Recurse',CODE)

    def test_evidence_does_not_turn_sap_or_huawei_into_oracle(self):
        o={'component':'java','version':'1.8.0_311','version_source':'java_release_metadata',
           'path':r'D:\usr\sap\MPP\sapjvm_6.1.129\bin\java.exe','java_vendor':'SAP SE',
           'java_variant':'sapjvm','java_version_hint':'6.1.129','java_sap_build':'6.1.129',
           'java_sap_build_source':'release_SAP_JVM_VERSION','java_sap_dll_product_version':'6.1.129',
           'installation_context':'ruta_de_producto_uso_no_confirmado'}
        r=report.build_report(payload([o],checks=('java',),coverage='parcial'))
        self.assertTrue(r['findings'])
        self.assertTrue(all(f['status']=='requiere_validacion_proveedor' for f in r['findings'] if f['cve']))
        self.assertTrue(all(f['java_sap_build']=='6.1.129' for f in r['findings']))
        self.assertEqual(r['components'][0]['installation_context'],o['installation_context'])
        self.assertIn('java_sap_build: 6.1.129',report.render_text(r).decode())

    def test_partial_budget_and_volume_fields_in_txt_csv_excel(self):
        import openpyxl
        p=payload([],checks=('log4j','tomcat'),coverage='parcial')
        cov=p['hosts'][0]['raw']['coverage']
        cov.update(files_seen=200000,archives_seen=7186,archives_admitted=6000,
                   archives_opened=5900,archives_omitted_budget=1186,
                   budget_exhausted=True,budget_reasons={'archivos':1,'comprimidos':1186},
                   problem_reasons={'limite_archivos_comprimidos':1186},
                   exclusions_count=2,exclusion_examples=[{'location':'C:/Windows','reason':'exclusion_configurada'}],
                   drive_telemetry=[{'drive':'D:','files_seen':123,'archive_quota':1500,
                                     'archives_admitted':1500,'pending_dirs':2,'status':'parcial'}])
        r=report.build_report(p)
        self.assertEqual(r['hosts'][0]['family_status']['log4j'],'no_detectado_busqueda_parcial')
        txt=report.render_text(r).decode()
        self.assertIn('Comprimidos candidatos / admitidos / abiertos / omitidos por cuota: [7186, 6000, 5900, 1186]',txt)
        self.assertIn('Telemetría por volumen:',txt)
        with tempfile.TemporaryDirectory() as d:
            d=Path(d);report.write_reports(r,d)
            self.assertIn('archives_admitted',(d/'resumen.csv').read_text(encoding='utf-8-sig'))
            out=d/'resumen.xlsx';write_excel([d/'reporte.json'],out)
            wb=openpyxl.load_workbook(out)
            self.assertEqual(wb['Volumenes'].max_row,2)
            self.assertIn('budget_reasons',[c.value for c in wb['Cobertura'][1]])
            self.assertEqual(wb['Volumenes'].cell(2,9).value,'D:')
            wb.close()

    def test_legacy_report_has_no_fabricated_counter(self):
        r=report.build_report(payload([],checks=('log4j',)))
        self.assertNotIn('Comprimidos candidatos / admitidos',report.render_text(r).decode())

if __name__=='__main__': unittest.main()
