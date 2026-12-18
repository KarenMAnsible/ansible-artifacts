#!/usr/bin/env python3
"""Offline plan from credential-free AAP inventory and explicit alias-to-Machine label mapping."""
import argparse
import json
import re
from pathlib import Path
import yaml

from assessment_scope import BLOCK, GROUPS, EXCLUDED, read_exceptions, validate_exceptions


def group_members(tree):
    result={}
    def walk(name,node):
        node=node or {}
        hosts=set((node.get('hosts') or {}).keys())
        for key,value in (node.get('children') or {}).items():
            hosts.update(walk(key,value))
        result.setdefault(name,set()).update(hosts)
        return hosts
    for name,node in tree.items():walk(name,node)
    return result


def plan(tree,key_labels,size=20,exceptions=None):
    if not 1<=size<=20:raise ValueError('Máximo 20 por nodo')
    g=group_members(tree)
    if any(k not in g for k in GROUPS):raise ValueError('Grupos assessment incompletos')
    eligible=set().union(*(g[k] for k in GROUPS))
    if any(sum(a in g[k] for k in GROUPS)!=1 for a in eligible):raise ValueError('Grupos de acceso superpuestos')
    policy=validate_exceptions(read_exceptions() if exceptions is None else exceptions)
    all_hosts=set().union(*g.values())
    temporary=set().union(*policy.values())
    if temporary-all_hosts:
        raise ValueError('Excepciones fuera del inventario')
    blocked=set().union(*(g.get(k,set()) for k in EXCLUDED),temporary)
    omitted=sorted(a for a in all_hosts if a in blocked or BLOCK.search(a))
    reasons={a: ([k for k in EXCLUDED if a in g.get(k,set())]
                 + ['yaml:'+k for k,v in policy.items() if a in v]
                 + (['permanente'] if BLOCK.search(a) else [])) for a in omitted}
    batches={};pending=[]
    for mode in GROUPS:
        for alias in sorted(g[mode]-set(omitted)):
            if mode=='assessment_linux_key':
                label=key_labels.get(alias)
                if not isinstance(label,str) or not label.strip():
                    pending.append(alias);continue
                key=('key',label,'linux')
            else:
                key=('password','','windows' if 'windows' in mode else 'linux')
            batches.setdefault(key,[]).append(alias)
    nodes=[]
    for (mode,label,platform), aliases in sorted(batches.items()):
        for i in range(0,len(aliases),size):
            seq=aliases[i:i+size]
            if any(not re.fullmatch(r'[A-Za-z0-9_.-]+',a) for a in seq):raise ValueError('Alias no válido para Limit')
            nodes.append({'template':'VIKO - Assessment Universal','access_mode':mode,'platform':platform,
                          'machine_credential_label':label or None,'limit':','.join(seq),'host_count':len(seq),
                          'extra_vars':{'vuln_access_mode':mode,'vuln_use_vault':True}})
    return {'nodes':nodes,'pending_key_mapping':pending,'excluded':omitted,'excluded_reasons':reasons,
            'note':'Plan offline; validar credencial Machine y usuario por alias en AAP; no se crea ni ejecuta workflow.'}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--inventory',required=True,type=Path)
    p.add_argument('--key-labels',required=True,type=Path,help='JSON objeto alias: nombre credencial Machine, sin llaves')
    p.add_argument('--batch-size',type=int,default=20)
    a=p.parse_args()
    mapping=json.loads(a.key_labels.read_text())
    if not isinstance(mapping,dict):raise ValueError('Se requiere objeto JSON')
    print(json.dumps(plan(yaml.safe_load(a.inventory.read_text()),mapping,a.batch_size),ensure_ascii=False,indent=2))
