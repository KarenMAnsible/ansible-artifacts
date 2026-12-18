"""V2.1.2 offline consolidation regression. No access to live servers."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from test_universal_v2 import ROOT, payload, report
from consolidar_universal import (context, decorate, deduplicate, executive,
                                  finding_key, unique_components, write_excel, consolidate)

HASH='a'*64
BASE=dict(alias='a',family='php',component='php',cve='CVE-2026-109618',
          version='7.4.33',path=r'C:\php\php-cgi.exe',status='potencialmente_afectado',
          source='https://example.invalid/advisory',sha256=HASH,source_sha256='job')


class V212(unittest.TestCase):
    def test_dedup_conflicts_and_sources(self):
        a=dict(BASE,row_id='H1',version_source='metadata',note='one')
        b=dict(BASE,row_id='H2',version_source='runtime',note='two',
               status='fuera_rango_version',sha256='b'*64,source='other')
        rows=[a,b,dict(a,row_id='H3',alias='b'),dict(a,row_id='H4',version='8.2')]
        decorate(rows,[],{})
        out=deduplicate(rows);self.assertEqual(len(out),3)
        row=out[0]
        self.assertEqual(row['filas_origen'],['H1','H2'])
        self.assertEqual(set(row['metodos_version']),{'metadata','runtime'})
        self.assertEqual(set(row['note']),{'one','two'})
        self.assertTrue(row['conflicto_estado']);self.assertTrue(row['conflicto_hash'])
        self.assertEqual(row['status'],'estados_en_conflicto')
        self.assertIn('potencialmente_afectado',row['estados_observados'])

    def test_paths(self):
        self.assertEqual(finding_key(BASE),finding_key(dict(BASE,path='c:/PHP/PHP-CGI.EXE')))
        for a,b in [('/opt/A','/opt/a'),('C:/A.zip!A.jar','c:/a.zip!a.jar')]:
            self.assertNotEqual(finding_key(dict(BASE,path=a)),finding_key(dict(BASE,path=b)))
        for k in ('alias','family','component','cve','version'):
            self.assertNotEqual(finding_key(BASE),finding_key(dict(BASE,**{k:'other'})))

    def test_context_never_infers_loaded_jar(self):
        row=dict(BASE,path=r'C:\VIKO_Backup\CloudResetPwdAgent\x.jar',
                 application_owner='Huawei CloudReset')
        result=context(row)
        self.assertEqual(result['contexto'],'posible_respaldo')
        self.assertFalse(result['runtime_observado'])
        self.assertIn('Infraestructura',result['responsables_sugeridos'])
        self.assertEqual(context(dict(row,path='D:/sapinst_instdir/java.exe'))['contexto'],'posible_instalador')
        self.assertFalse(context(dict(row,path='C:/a.zip!java.exe',observed_pids=['12']))['runtime_observado'])
        self.assertEqual(context(dict(row,path='C:/CloudResetPwdAgent/x.jar'),
                                 agents=[{'path':'C:/CloudResetPwdAgent','registered_service_path':True}])['contexto'],
                         'ruta_servicio_registrado_uso_no_confirmado')
        self.assertFalse(context(dict(row,path='C:/CloudResetPwdAgent/x.jar'),
                                 agents=[{'path':'C:/CloudResetPwdAgent','registered_service_path':True}])['runtime_observado'])

    def test_runtime_correlation_and_hash_scope(self):
        c=dict(BASE,cve='',row_id='C1',observed_pids=['12'],hash_scope='file')
        f=dict(BASE,row_id='H1')
        decorate([c],[],{});decorate([f],[c],{})
        self.assertTrue(f['runtime_observado'])
        for change in ({'sha256':'b'*64},{'source_sha256':'old'},{'alias':'b'}):
            other=dict(BASE,row_id='H2',**change)
            decorate([other],[c],{});self.assertFalse(other['runtime_observado'])
        copies=[c,dict(c,row_id='C2',path='C:/backup/a.exe'),
                dict(c,row_id='C3',hash_scope='archive'),dict(c,row_id='C4',alias='b'),
                dict(c,row_id='C5',sha256=''),dict(c,row_id='C6',sha256='')]
        decorate(copies,[],{})
        groups=unique_components(copies)
        self.assertEqual(len(groups),5)
        self.assertEqual(groups[0]['rutas_unicas'],2)
        self.assertEqual(groups[0]['observaciones'],2)
        self.assertEqual(sum(g['agrupacion']=='sin_hash' for g in groups),2)

    def test_latest_family_and_counts(self):
        rows=[dict(BASE,row_id='H1'),dict(BASE,row_id='H2'),dict(BASE,row_id='H3',cve=''),
              dict(BASE,row_id='H4',path='C:/backup/php.exe')]
        decorate(rows,[],{});out=deduplicate(rows)
        scope=[dict(alias='a',family='php',customer='x',address='a',coverage='parcial',collection='recolectado')]
        summary,servers=executive(scope,out,rows,[],[])
        total=summary[0]
        self.assertEqual((total['filas_originales'],total['filas_unicas'],total['cve_servidor_potencial']), (4,3,1))
        self.assertEqual(total['filas_potenciales_copias'],1)
        self.assertEqual(total['filas_informativas'],1)
        self.assertEqual(len(servers),1)

    @unittest.skipUnless(os.environ.get('VIKO_V212_REFERENCE_XLSX'), 'Excel del piloto no suministrado')
    def test_reference_pilot_excel(self):
        # This is a projection of the real V2.1.1 columns, not regenerated source JSON.
        import openpyxl
        w=openpyxl.load_workbook(os.environ['VIKO_V212_REFERENCE_XLSX'],read_only=True)
        def read(name):
            rows=iter(w[name].values);heads=next(rows)
            return [dict(zip(heads,row)) for row in rows]
        try:
            scope=read('Cobertura');raw=read('Hallazgos');components=read('Componentes')
            self.assertEqual((len(scope),len(raw),len(components)),(10,590,41))
            for prefix,items in [('H',raw),('C',components)]:
                for n,item in enumerate(items,1):item['row_id']=prefix+str(n)
            selected={(i['alias'],i['family']):i for i in scope}
            decorate(components,[],selected);decorate(raw,components,selected)
            findings=deduplicate(raw);groups=unique_components(components)
            summary,servers=executive(scope,findings,raw,components,groups)
            total=summary[0]
            self.assertEqual((len(findings),len(servers),total['filas_cve'],total['filas_informativas']),
                             (530,2,499,31))
            self.assertEqual((total['cve_distintos'],total['cve_servidor_potencial'],
                              total['filas_potenciales'],total['cobertura_incompleta']),(80,29,66,10))
            self.assertEqual(sum(i['n_evidencias'] for i in findings),590)
            self.assertEqual((len(groups),total['grupos_con_hash']),(23,20))
        finally:w.close()

    def test_workbook_logo_and_no_overwrite(self):
        from PIL import Image
        import openpyxl
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p=root/'r.json';out=root/'out.xlsx';logo=root/'logo.png'
            q=payload([{'component':'php','version':'7.4.33','version_source':'observed_executable',
                         'path':BASE['path'],'runtime_state':'proceso_php_observado'}],checks=('php',))
            r=report.build_report(q)
            r['findings'].append(dict(r['findings'][0],note='=1+1',version_source='other'))
            p.write_text(json.dumps(r));Image.new('RGB',(100,40),'navy').save(logo)
            self.assertEqual(write_excel([p,p],out,logo),1)
            w=openpyxl.load_workbook(out)
            self.assertEqual(w.active.title,'Resumen corporativo')
            self.assertEqual(len(w.active._images),1)
            self.assertEqual(len(w['Resumen ejecutivo']._images),1)
            self.assertEqual(w['Resumen ejecutivo']['A5'].value,'Indicador')
            self.assertEqual(w['Hallazgos originales'].max_row,w['Hallazgos'].max_row+1)
            headers=[x.value for x in w['Hallazgos originales'][1]]
            note=w['Hallazgos originales'].cell(w['Hallazgos originales'].max_row,headers.index('note')+1)
            self.assertEqual(note.value,'=1+1');self.assertEqual(note.data_type,'s')
            w.close()
            before=out.read_bytes()
            with self.assertRaises(FileExistsError):write_excel([p],out)
            self.assertEqual(before,out.read_bytes())

if __name__=='__main__': unittest.main()
