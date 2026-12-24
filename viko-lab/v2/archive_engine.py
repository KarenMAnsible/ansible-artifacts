"""Offline archive transformer. Never modifies input or deploys to SAP."""
import io, zipfile, re, hashlib, stat
TARGET='org/apache/logging/log4j/core/lookup/JndiLookup.class'
MAX=128*1024*1024

def digest(b): return hashlib.sha256(b).hexdigest()

def transform(data, kind):
    if len(data)>MAX: raise ValueError('archive too large')
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        infos=z.infolist(); names=z.namelist()
        if len(names)!=len(set(names)) or sum(i.file_size for i in infos)>MAX: raise ValueError('ambiguous or oversized archive')
        if any(i.flag_bits&1 or stat.S_ISLNK(i.external_attr>>16) for i in infos): raise ValueError('encrypted or symlink entry')
        if z.testzip() is not None: raise ValueError('CRC failure')
        changes={}; removed=0
        if kind=='jar':
            removed=names.count(TARGET)
            if removed: changes[TARGET]=None
        elif kind=='war':
            for n in names:
                if re.fullmatch(r'WEB-INF/lib/log4j-core(?:-[0-9][A-Za-z0-9.\-]*)?\.jar',n):
                    new,count=transform(z.read(n),'jar'); removed+=count
                    if count: changes[n]=new
        else: raise ValueError('unsupported kind')
        if not changes: return data,0
        if any(re.match(r'META-INF/[^/]+\.(SF|RSA|DSA|EC)$',n,re.I) for n in names): raise ValueError('signed archive; blocked')
        out=io.BytesIO()
        with zipfile.ZipFile(out,'w') as w:
            w.comment=z.comment
            for i in infos:
                b=changes[i.filename] if i.filename in changes else z.read(i.filename)
                if b is not None: w.writestr(i,b)
        result=out.getvalue()
    with zipfile.ZipFile(io.BytesIO(result)) as z:
        if z.testzip() is not None: raise ValueError('candidate CRC failure')
    return result,removed
