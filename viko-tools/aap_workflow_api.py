"""Small TLS-verifying AAP gateway API client. Never logs tokens or response bodies."""
import json
import os
import ssl
from urllib.parse import urlsplit, urljoin, urlencode
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler
from urllib.error import HTTPError, URLError


class APIError(RuntimeError):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class API:
    def __init__(self, base, token, ca=None):
        u=urlsplit(base)
        if u.scheme!='https' or not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in ('','/'):
            raise APIError('Usar URL HTTPS del gateway, sin ruta, credenciales ni query')
        if not isinstance(token,str) or not token.strip() or any(x.isspace() for x in token):
            raise APIError('Token AAP no disponible o inválido')
        self.origin='https://'+u.netloc
        self.token=token
        self.prefix='/api/controller/v2/'
        self.opener=build_opener(HTTPSHandler(context=ssl.create_default_context(cafile=ca)),NoRedirect())
        self.root=self.get(self.prefix)

    def url(self,path):
        u=urlsplit(urljoin(self.origin+'/',path))
        if u.scheme!='https' or u.netloc!=urlsplit(self.origin).netloc or u.fragment:
            raise APIError('Enlace API externo rechazado')
        p=u.path
        # Controller may return its own legacy paths behind the gateway.
        if p.startswith('/api/v2/'):
            p=self.prefix+p[len('/api/v2/'):]
        if not (p.startswith(self.prefix) or p in ('/api/gateway/v1/users/', '/api/gateway/v1/role_definitions/', '/api/gateway/v1/role_user_assignments/')) or '..' in p.split('/') or '%' in p:
            raise APIError('Ruta fuera de Controller v2')
        return self.origin+p+('?' + u.query if u.query else '')

    def request(self,method,path,data=None):
        url=self.url(path)
        req=Request(url,data=None if data is None else json.dumps(data).encode(),
                    headers={'Authorization':'Bearer '+self.token,'Accept':'application/json',
                             'Content-Type':'application/json'},method=method)
        try:
            with self.opener.open(req,timeout=45) as r:
                raw=r.read(32*1024*1024+1)
                if len(raw)>32*1024*1024:raise APIError('Respuesta API demasiado grande')
                return (json.loads(raw) if raw else {}),r.headers.get('Allow','')
        except HTTPError as e:
            raise APIError('API HTTP %s %s %s'%(e.code,method,urlsplit(url).path)) from None
        except (URLError,TimeoutError,ValueError,OSError):
            raise APIError('Error de transporte/JSON en '+method+' '+urlsplit(url).path) from None

    def get(self,path):
        return self.request('GET',path)[0]

    def post(self,path,data):
        return self.request('POST',path,data)[0]

    def capability(self,path,method='POST',fields=()):
        meta,allow=self.request('OPTIONS',path)
        actions=meta.get('actions',{})
        allowed={x.strip().upper() for x in allow.split(',')}
        schema=actions.get(method,{})
        # AAP 2.6 / DRF: PATCH may be advertised in Allow
        # while writable field metadata is exposed under PUT.
        if method=='PATCH' and method in allowed and 'PATCH' not in actions:
            schema=actions.get('PUT',{})
        if method not in allowed or (fields and not set(fields)<=set(schema)):
            raise APIError('Capacidad no confirmada por OPTIONS: '+method+' '+urlsplit(path).path+
                           (' campos '+','.join(fields) if fields else ''))

    def endpoint(self,name):
        path=self.root.get(name)
        if name=='inventories' and not isinstance(path,str):
            path=self.root.get('inventory')
        if not isinstance(path,str):raise APIError('Controller no anuncia recurso '+name)
        self.url(path)
        return path

    def related(self,obj,key):
        p=obj.get('related',{}).get(key)
        if not isinstance(p,str):raise APIError('Controller no anuncia relación '+key)
        self.url(p)
        return p

    def detail(self,resource,id):
        if type(id) is not int or id<=0:raise APIError('ID API inválido')
        result=self.get(self.endpoint(resource).rstrip('/')+'/'+str(id)+'/')
        if result.get('id')!=id:raise APIError('ID de respuesta no coincide')
        return result

    def listing(self,path,**params):
        if params:
            path+=('&' if '?' in path else '?')+urlencode(params)
        seen=set(); result=[]; total=None
        while path:
            key=self.url(path)
            if key in seen or len(seen)>=1000:raise APIError('Paginación API inválida')
            seen.add(key); page=self.get(path)
            if not isinstance(page.get('results'),list) or 'next' not in page:
                raise APIError('Respuesta no paginada')
            if type(page.get('count')) is not int:raise APIError('Paginación sin conteo')
            if total is None:total=page['count']
            if page['count']!=total:raise APIError('Colección cambió durante paginación; repetir')
            result.extend(page['results']);path=page['next']
        if len(result)!=total or len({r.get('id') for r in result})!=len(result):raise APIError('Paginación incompleta o duplicada')
        return result

    def named(self,resource,name,optional=False,**filters):
        rows=[r for r in self.listing(self.endpoint(resource),name=name,**filters)
              if r.get('name')==name]
        if not rows and optional:return None
        if len(rows)!=1:raise APIError('Nombre ausente o ambiguo: '+resource+' / '+name)
        if type(rows[0].get('id')) is not int or rows[0]['id']<=0:raise APIError('ID de recurso inválido')
        return rows[0]


def env_api():
    return API(os.environ.get('VIKO_AAP_URL',''),os.environ.get('VIKO_AAP_TOKEN',''),
               os.environ.get('VIKO_AAP_CA_FILE') or None)
