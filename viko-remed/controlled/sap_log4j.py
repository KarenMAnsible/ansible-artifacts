#!/usr/bin/env python3
"""Narrow offline B1 workaround: approved standalone log4j-core.jar only."""
import base64, json, sys, os, stat, hashlib, zipfile, tempfile, shutil, fcntl, subprocess, re
from pathlib import Path
ENTRY='org/apache/logging/log4j/core/lookup/JndiLookup.class'
def sha(p):
    h=hashlib.sha256()
    with open(str(p),'rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
    return h.hexdigest()
def transform(src,dst):
    with zipfile.ZipFile(str(src)) as a:
        infos=a.infolist(); names=[i.filename for i in infos]
        if len(names)!=len(set(names)) or sum(i.file_size for i in infos)>256*1024*1024: raise ValueError('ARCHIVO_NO_ADMITIDO')
        if any(re.match(r'META-INF/[^/]+\.(SF|RSA|DSA|EC)$',n,re.I) for n in names): raise ValueError('JAR_FIRMADO')
        if ENTRY not in names: raise ValueError('ENTRADA_NO_PRESENTE')
        with zipfile.ZipFile(str(dst),'w') as b:
            b.comment=a.comment
            for i in infos:
                if i.filename!=ENTRY: b.writestr(i,a.read(i))
    with zipfile.ZipFile(str(dst)) as b:
        if ENTRY in b.namelist() or b.testzip(): raise ValueError('VERIFICACION_FALLIDA')
def main(a):
    print('REINICIO_SO_PREVIO='+('SI' if os.path.exists('/run/reboot-required') else 'NO_DETERMINADO'))
    print('REINICIO_SO_REQUERIDO_POR_CAMBIO=NO')
    print('REINICIO_SERVICIO_EJECUTADO=NO')
    if not a:
        print('ESTADO=BLOQUEADO_SIN_AUTORIZACION\nCAMBIO=NO\nREINICIO_SERVICIO_REQUERIDO=NO_APLICA'); return 0
    if not all(a.get(k) for k in ('ticket','snapshot','sap_approval','maintenance_window','unit','path','sha256')) or a.get('note')!='3131789' or a.get('fp') not in ('FP2105','FP2108') or a.get('component')!='B1i' or a.get('offline_confirmed') is not True: raise ValueError('AUTORIZACION_INCOMPLETA')
    path=Path(a['path']); unit=a['unit']
    if not path.is_absolute() or path.resolve()!=path or not str(path).startswith('/usr/sap/') or not str(path).endswith('/B1iXcellerator/WEB-INF/lib/log4j-core.jar') or not re.fullmatch(r'[A-Za-z0-9_.@-]+\.service',unit): raise ValueError('RUTA_O_UNIDAD_NO_ADMITIDA')
    def offline():
        state=subprocess.check_output(['systemctl','show','-p','ActiveState','-p','LoadState',unit],universal_newlines=True,timeout=15).splitlines()
        if 'ActiveState=inactive' not in state or 'LoadState=loaded' not in state: raise ValueError('SERVICIO_NO_DETENIDO')
    offline(); st=path.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_size>128*1024*1024: raise ValueError('ARCHIVO_NO_ADMITIDO')
    original=sha(path); print('SHA256_ANTES='+original)
    if original!=a['sha256']: raise ValueError('HASH_NO_AUTORIZADO')
    # Preserve metadata and retain original in a private backup directory outside SAP tree.
    root=Path('/var/lib/viko/sap-backups'); root.mkdir(mode=0o700,parents=True,exist_ok=True)
    if root.is_symlink() or root.stat().st_uid!=0 or root.stat().st_mode & 0o077: raise ValueError('BACKUP_INSEGURO')
    backup=Path(tempfile.mkdtemp(prefix='log4j-',dir=str(root)))/path.name
    shutil.copy2(str(path),str(backup)); os.chown(str(backup),st.st_uid,st.st_gid)
    if sha(backup)!=original: raise ValueError('BACKUP_INVALIDO')
    fd,tmp=tempfile.mkstemp(prefix='.viko-',dir=str(path.parent)); os.close(fd)
    try:
        transform(backup,tmp); shutil.copystat(str(path),tmp); os.chown(tmp,st.st_uid,st.st_gid)
        offline()
        if sha(path)!=original: raise ValueError('ARCHIVO_CAMBIO_DURANTE_OPERACION')
        os.replace(tmp,str(path)); print('CAMBIO=SI\nBACKUP='+str(backup)); print('SHA256_DESPUES='+sha(path)); print('ESTADO=MITIGACION_TEMPORAL_PENDIENTE_VALIDACION\nREINICIO_SERVICIO_REQUERIDO=SI\nCVE_ALCANCE=CVE-2021-44228')
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
    return 0
if __name__=='__main__':
    try:
        with open('/run/lock/viko-remediation.lock','a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            sys.exit(main(json.loads(base64.b64decode(sys.argv[1]).decode())))
    except Exception as e:
        print('ESTADO=ERROR_O_BLOQUEO\nREINICIO_SERVICIO_REQUERIDO=NO_DETERMINADO\nDETALLE='+str(e)); sys.exit(1)
