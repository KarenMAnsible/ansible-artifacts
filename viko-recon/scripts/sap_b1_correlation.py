import json,re
from pathlib import Path
BASE=json.loads(Path(__file__).with_name('sap_b1_baseline.json').read_text())['baseline']
CLOUD=json.loads(Path(__file__).with_name('sap_b1_baseline.json').read_text())['cloud_baseline']
CVES=('CVE-2021-44228','CVE-2021-45046','CVE-2021-45105')
def correlate(raw):
    obs=raw.get('observations',[])
    products=[o for o in obs if o.get('name')=='sap_b1']
    releases=set()
    for o in products:
        if o.get('source')!='registro_producto': continue
        text=(o.get('path','')+' '+o.get('version_text','')).upper()
        cloud=re.search(r'\bCLD\s+PL\s*(\d+)(?:\s+HF\s*(\d+))?\b',text)
        if cloud:
            releases.add('CLD PL'+cloud.group(1)+(' HF'+cloud.group(2) if cloud.group(2) else '')); continue
        m=re.search(r'\b(?:FP|SP)\s*\d{4}(?:\s*(?:HF|SECPATCH)\s*\d+)?\b',text)
        if m: releases.add(re.sub(r'(?<=FP|SP)\s+','',m.group()).replace('SECPATCH ','SECPATCH').replace('HF ','HF'))
        elif re.search(r'\b10\.0\s+PL\s*02\b',text): releases.add('PL02')
        elif re.search(r'\b9\.3\s+PL\s*\d+\b',text): releases.add(re.search(r'9\.3\s+PL\s*\d+',text).group())
    archives=[o for o in obs if o.get('name')=='log4j_core' and re.search(r'sap[ _-]*business[ _-]*one|integrationserver',o.get('path',''),re.I)]
    release=next(iter(releases)) if len(releases)==1 else ''
    affected=release in ('PL02','FP2008','FP2011','FP2102','FP2105','FP2108') or bool(re.fullmatch(r'9\.3 PL(?:0?[7-9]|[1-9]\d)',release))
    state='no_evaluado' if raw.get('status')=='no_evaluado' else 'requiere_validacion_sap' if products or archives else 'no_detectado_alcance_parcial' if raw.get('status')=='parcial' else 'no_detectado_en_alcance_os'
    if affected and state!='no_evaluado': state='version_coincidente_validar_parche'
    if release in BASE and not affected and state!='no_evaluado': state='fuera_rango_nota_validar_componentes'
    return {'release':release,'releases':sorted(releases),'baseline':CLOUD.get(release,BASE.get(release,{})),'intervencion_restringida':release in ('FP2011','FP2202'),'estado':state,'archivos':archives,'nota':'3131740','workaround':'3131789 solo CVE-2021-44228; ausencia de clase no confirma mitigacion activa','cves':list(CVES)}
