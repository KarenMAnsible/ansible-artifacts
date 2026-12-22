import base64, json, sys, os, re

def parse(data):
    obs, roots, limits = [], [], []
    for line in data.get('stdout','').splitlines():
        fields = line.split('\t')
        if len(fields)!=3 or fields[0]!='VIKO_SAP_LEGACY': continue
        try: value=base64.b64decode(fields[2],validate=True).decode('utf-8','replace')
        except (ValueError, UnicodeError): continue
        kind=fields[1]
        if kind=='LIMIT': limits.append(value[:500])
        elif kind=='ROOT': roots.append({'path':value,'status':'encontrado'})
        elif kind == 'VERSION' and len(obs)<1500:
            parts=value.split('|',2)
            if len(parts)!=3 or ',' not in parts[2]: continue
            sid,nr,line=parts
            path,version=line.split(',',1); path=path.strip(); name=os.path.basename(path).lower()
            if not re.fullmatch(r'[A-Z][A-Z0-9]{2}',sid) or not re.fullmatch(r'[0-9]{2}',nr): continue
            if name not in ('disp+work','icman','gwrd','sapwebdisp','sapftp','sapxpg','saprouter','sapstartsrv','hdbindexserver','hdbnameserver','hdbdaemon'): continue
            item=dict(name=name,path=path,source='sapcontrol_GetVersionInfo',version_text=version.strip()[:300],sid=sid,instance=nr)
            if item not in obs: obs.append(item)
        elif kind in ('METAV','ZIPV','PROFILE') and len(obs)<1500:
            path,sep,version=value.partition('\n')
            if not sep: continue
            item=dict(name='log4j_core' if kind=='ZIPV' else 'sap_java_profile' if kind=='PROFILE' else 'java_metadata',path=path,source='zip_inspeccion' if kind=='ZIPV' else 'perfil_instancia' if kind=='PROFILE' else 'metadata_archivo',version_text=version[:300],sid='',instance='')
            if item not in obs: obs.append(item)
        elif kind in ('JAVA','META','ARCHIVE') and len(obs)<1500:
            item=dict(name={'JAVA':'java_runtime','META':'java_metadata','ARCHIVE':'java_archive'}[kind],path=value,source='shell_inventario_sin_inspeccion',version_text='',sid='',instance='')
            if item not in obs: obs.append(item)
        elif kind in ('PROCESS','FILE') and len(obs)<1500:
            item=dict(name=os.path.basename(value),path=value if kind=='FILE' else '',source='archivo' if kind=='FILE' else 'proceso',version_text='',sid='',instance='')
            if kind == 'FILE' and item['name'] in ('hdbindexserver','hdbnameserver','hdbdaemon'):
                m = re.search(r'/HDB_(\d+\.\d{2}\.\d{3}\.\d{2}\.\d+)(?:_[a-fA-F0-9]+)?/', value)
                if m:
                    item['version_text'] = m.group(1)
                    item['source'] = 'ruta_instalacion_no_verificada'
            if item not in obs: obs.append(item)
    ok=bool(obs or roots) and not data.get('unreachable',False)
    return dict(platform='linux',status='parcial' if ok else 'no_evaluado',reason='Shell RAW: inventario limitado, versiones de ruta no verificadas; sin nivel de parche confirmado',observations=obs if ok else [],roots=roots,errors=['cobertura_shell_limitada','codigo_salida_'+str(data.get('rc',-1))]+limits[:200])
if __name__=='__main__': print(json.dumps(parse(json.load(sys.stdin))))
