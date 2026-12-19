import base64, json, sys, os

def parse(data):
    obs, roots = [], []
    for line in data.get('stdout','').splitlines():
        fields = line.split('\t')
        if len(fields)!=3 or fields[0]!='VIKO_SAP_LEGACY': continue
        try: value=base64.b64decode(fields[2],validate=True).decode('utf-8','replace')
        except (ValueError, UnicodeError): continue
        kind=fields[1]
        if kind=='ROOT': roots.append({'path':value,'status':'encontrado'})
        elif kind in ('PROCESS','FILE') and len(obs)<1500:
            item=dict(name=os.path.basename(value),path=value if kind=='FILE' else '',source='archivo' if kind=='FILE' else 'proceso',version_text='',sid='',instance='')
            if item not in obs: obs.append(item)
    ok=bool(obs or roots) and not data.get('unreachable',False)
    return dict(platform='linux',status='parcial' if ok else 'no_evaluado',reason='Shell RAW: inventario limitado, sin versiones ni nivel de parche',observations=obs if ok else [],roots=roots,errors=['cobertura_shell_limitada','codigo_salida_'+str(data.get('rc',-1))])
if __name__=='__main__': print(json.dumps(parse(json.load(sys.stdin))))
