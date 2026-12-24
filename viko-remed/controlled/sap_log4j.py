import os, sys, io, zipfile, hashlib, json, base64, stat, tempfile, shutil, fcntl, subprocess
from pathlib import Path
ENTRY='org/apache/logging/log4j/core/lookup/JndiLookup.class'
MEMBER='WEB-INF/lib/log4j-core-2.7.jar'
TARGET=Path('/usr/sap/SAPBusinessOne/ServerTools/ExtensionManager/webapps/ExtensionManager.war')
ORIGINAL='0019e0e621c411b9a0d7598d51f55cb7951212e4a45097347c5a170e8c21e6d4'
BACKUP=Path('/var/lib/viko/sap-airquality-extension-0019e0e6')
def digest(data): return hashlib.sha256(data).hexdigest()
def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def archive(data):
    z=zipfile.ZipFile(io.BytesIO(data)); names=z.namelist()
    require(len(names)==len(set(names)) and sum(i.file_size for i in z.infolist())<=256*1024**2,'ZIP duplicado o demasiado grande')
    require(not any(n.upper().startswith('META-INF/') and n.upper().endswith(('.SF','.RSA','.DSA','.EC')) for n in names),'ZIP firmado')
    require(z.testzip() is None,'ZIP corrupto'); return z
def rewrite(data,member,replacement):
    out=io.BytesIO()
    with archive(data) as z, zipfile.ZipFile(out,'w') as w:
        require(member in z.namelist(),'Entrada no localizada')
        w.comment=z.comment
        for i in z.infolist():
            if i.filename==member:
                if replacement is not None: w.writestr(i,replacement)
            else: w.writestr(i,z.read(i))
    result=out.getvalue()
    with archive(data) as a, archive(result) as b:
        require(set(b.namelist())==set(a.namelist())-({member} if replacement is None else set()),'Inventario ZIP alterado')
        require(all(a.read(n)==b.read(n) for n in a.namelist() if n!=member),'Contenido ajeno alterado')
    return result
def transform(data):
    with archive(data) as z: jar=z.read(MEMBER)
    with archive(jar) as j: present=ENTRY in j.namelist()
    if not present: return data,False
    result=rewrite(data,MEMBER,rewrite(jar,ENTRY,None))
    with archive(result) as z, archive(z.read(MEMBER)) as j: require(ENTRY not in j.namelist(),'Clase residual')
    return result,True
def read_safe(p):
    s=p.lstat(); require(p.resolve()==p and stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=128*1024**2,'Ruta o archivo inseguro')
    return p.read_bytes(),s
def offline():
    state=subprocess.check_output(['systemctl','show','sapb1servertools.service','-p','ActiveState','-p','LoadState']).decode()
    require('ActiveState=inactive' in state.splitlines() and 'LoadState=loaded' in state.splitlines(),'Server Tools no detenido')
    for p in Path('/proc').iterdir():
        if not p.name.isdigit(): continue
        try: comm=(p/'comm').read_text().strip()
        except (FileNotFoundError,ProcessLookupError): continue
        require(comm not in ('java','javaw','jsvc','tomcat'),'Proceso Java/Tomcat activo: '+p.name)
def replace(p,data,s,expected):
    require(not os.listxattr(str(p)),'Atributos extendidos presentes: revisar manualmente')
    fd,tmp=tempfile.mkstemp(dir=str(p.parent)); os.close(fd)
    try:
        with open(tmp,'wb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
        os.chown(tmp,s.st_uid,s.st_gid); os.chmod(tmp,stat.S_IMODE(s.st_mode))
        offline(); require(digest(read_safe(p)[0])==expected,'Archivo cambiado concurrentemente')
        os.replace(tmp,str(p)); require(digest(read_safe(p)[0])==digest(data),'Hash posterior incorrecto')
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def main(cfg):
    action=cfg.get('action','audit'); require(action in ('audit','mitigate','restore'),'Accion invalida')
    data,s=read_safe(TARGET); h=digest(data); print('SHA256_ANTES='+h)
    print('PROPIETARIO={}:{} MODO={:o}'.format(s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode)))
    result,present=transform(data); print('JNDILOOKUP_PRESENTE='+('SI' if present else 'NO'))
    if action=='audit':
        print('SHA256_CANDIDATO='+digest(result)); print('ESTADO=AUDITORIA_SIN_CAMBIOS'); return
    require(all(cfg.get(k) is True for k in ('snapshot','hana_backup','basis_approved','window_approved')) and cfg.get('fp')=='FP2011' and cfg.get('ticket'),'Autorizaciones incompletas')
    offline()
    if not BACKUP.exists():
        require(action=='mitigate' and h==ORIGINAL and present,'Original no autorizado')
        BACKUP.mkdir(mode=0o700)
        with open(str(BACKUP/'original.war'),'xb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
        os.chmod(str(BACKUP/'original.war'),0o600)
    require(BACKUP.resolve()==BACKUP and BACKUP.stat().st_uid==0 and stat.S_IMODE(BACKUP.stat().st_mode)==0o700,'Backup inseguro')
    original,_=read_safe(BACKUP/'original.war'); require(digest(original)==ORIGINAL,'Backup no coincide')
    mitigated,was=transform(original); require(was,'Original sin clase')
    require(h in (ORIGINAL,digest(mitigated)),'Hash actual no autorizado')
    desired=mitigated if action=='mitigate' else original
    if data!=desired:
        replace(TARGET,desired,s,h); print('CAMBIO=SI')
    else: print('CAMBIO=NO')
    print('SHA256_DESPUES='+digest(read_safe(TARGET)[0])); print('BACKUP='+str(BACKUP/'original.war'))
    print('ESTADO='+('MITIGACION_PENDIENTE_VALIDACION_FUNCIONAL' if action=='mitigate' else 'ORIGINAL_RESTAURADO'))
    print('REINICIO_SERVICIO_REQUERIDO=SI; COORDINAR_BASIS')
if __name__=='__main__':
    try:
        with open('/run/lock/viko-remediation.lock','a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB); main(json.loads(base64.b64decode(sys.argv[1]).decode()))
    except Exception as e:
        print('ESTADO=ERROR_O_BLOQUEO'); print('DETALLE='+str(e)); sys.exit(1)
    finally: print('REINICIO_SO_EJECUTADO=NO\nREINICIO_SERVICIO_EJECUTADO=NO')
