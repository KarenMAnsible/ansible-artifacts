"""Offline tests of corporate projection, not a new CVE classification."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from test_universal_v2 import payload, report
from consolidar_universal import corporate_rows, write_excel

BASE=dict(alias='host-a',family='php',customer='Client',address='192.0.2.1',
          job=1,date='2026-12-18T00:00:00Z',collection='recolectado',
          coverage='completo',state='no_detectado_en_rutas_revisadas')

def row(status,**kwargs):
    f=dict(alias='host-a',family='php',cve='CVE-2026-109618',version='7.4.33',
           status=status,estados_observados=[status],contextos_observados=[],
           responsables_sugeridos=['Responsable de aplicación + Seguridad'])
    f.update(kwargs)
    return f

def view(s=None,f=None):
    s=BASE if s is None else s
    return corporate_rows({(s['alias'],s['family']):s},f or [],[])

class Corporate(unittest.TestCase):
    def test_no_absolute_negative(self):
        neg=row('no_detectado_en_rutas_revisadas')
        full=view(f=[neg])[0];self.assertEqual(full['label'],'No detectado en alcance')
        self.assertEqual(full['tone'],'green')
        partial=view(dict(BASE,coverage='parcial'),[neg])[0]
        self.assertEqual(partial['label'],'No detectado (búsqueda parcial)')
        self.assertEqual(partial['tone'],'amber')
        for r in view(f=[neg])[1:]:
            self.assertEqual(r['label'],'Sin reporte de esta familia')
            self.assertEqual(r['tone'],'gray')

    def test_unknown_and_failed_not_negative(self):
        for s,f in [(dict(BASE,collection='no_evaluado'),[row('fuera_rango_version')]),
                    (dict(BASE,state='no_evaluado'),[row('no_evaluado')])]:
            self.assertEqual(view(s,f)[0]['label'],'No evaluado')
        self.assertEqual(view(f=[])[0]['tone'],'amber')
        for s in ['requiere_validacion_proveedor','estado_nuevo','backport_identificado_validacion_pendiente']:
            self.assertEqual(view(f=[row(s)])[0]['tone'],'amber')

    def test_conflicting_potential_and_backup_not_hidden(self):
        f=row('estados_en_conflicto',estados_observados=['potencialmente_afectado','fuera_rango_version'],
              runtime_observado=True,contextos_observados=['posible_respaldo'])
        x=view(dict(BASE,coverage='parcial'),[f,f])[0]
        self.assertEqual(x['tone'],'red')
        self.assertEqual(len(x['matched_cves']),1)
        self.assertEqual(x['runtime'],2);self.assertEqual(x['copies'],2)
        self.assertIn('Validar copias',x['action'])
        self.assertIn('Priorizar runtime',x['action'])

    def test_separate_sap_iis(self):
        sap=dict(BASE,family='sap',state='consultar_correlacion_sap',collection='evaluado_alcance_os',coverage='evaluado_alcance_os')
        iis=dict(BASE,family='iis',state='consultar_correlacion_iis',coverage='consulta_acotada')
        results=corporate_rows({('host-a','sap'):sap,('host-a','iis'):iis},
            [row('version_coincidente_validar_parche',family='sap'),
             row('evidencia_actualizacion_requiere_validacion',family='iis')],[])
        by={r['family']:r for r in results}
        self.assertEqual(by['sap']['label'],'Coincidencia SAP; validar parche')
        self.assertEqual(by['iis']['tone'],'amber')
        self.assertEqual(by['php']['tone'],'gray')

    def test_workbook_first_and_detail(self):
        import openpyxl
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'report.json';out=Path(d)/'out.xlsx'
            q=payload([{'component':'php','version':'7.4.33','version_source':'observed_executable',
                        'path':'C:/php/php.exe','runtime_state':'proceso_php_observado'}],checks=('php',))
            r=report.build_report(q);p.write_text(json.dumps(r))
            write_excel([p],out)
            w=openpyxl.load_workbook(out)
            self.assertEqual(w.active.title,'Resumen corporativo')
            self.assertEqual(len(w.sheetnames),14)
            self.assertEqual(w['Resumen corporativo']['B13'].value,'PHP')
            self.assertEqual(w['Resumen corporativo']['C13'].value,'Afectación potencial')
            self.assertTrue(w['Resumen corporativo']['B13'].hyperlink.location.startswith("'Hallazgos'!A"))
            self.assertEqual(w['Resumen corporativo']['C14'].value,'Sin reporte de esta familia')
            self.assertEqual(w['Resumen ejecutivo']['A5'].value,'Indicador')
            w.close()

    @unittest.skipUnless(os.environ.get('VIKO_V213_REFERENCE_XLSX'),'Excel V2.1.2 de referencia no suministrado')
    def test_real_reference_projection(self):
        import openpyxl
        w=openpyxl.load_workbook(os.environ['VIKO_V213_REFERENCE_XLSX'],read_only=True)
        def rows(name):
            seq=iter(w[name].values); keys=next(seq)
            return [dict(zip(keys,r)) for r in seq]
        def decode(r,keys):
            for k in keys:
                if isinstance(r.get(k),str) and r[k].startswith('['):r[k]=json.loads(r[k])
            return r
        try:
            coverage=rows('Cobertura'); findings=[decode(f,['estados_observados','contextos_observados','responsables_sugeridos','version']) for f in rows('Hallazgos')]
            result=corporate_rows({(r['alias'],r['family']):r for r in coverage},findings,rows('Componentes'))
            self.assertEqual(len(result),10)
            self.assertEqual(sum(len(r['matched_cves']) for r in result),29)
            self.assertEqual(sum(r['tone']=='red' for r in result),2)
            self.assertEqual(sum(r['tone']=='green' for r in result),0)
            self.assertEqual(sum(r['partial'] for r in result),10)
            self.assertEqual(sum(r['runtime'] for r in result),27)
            self.assertEqual(sum(r['copies'] for r in result),8)
        finally:w.close()

if __name__=='__main__':unittest.main()
