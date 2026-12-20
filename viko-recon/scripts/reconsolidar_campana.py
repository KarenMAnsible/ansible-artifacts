#!/usr/bin/env python3
"""Offline recovery from explicit validated report copies; no API or remote hosts."""
import argparse
from pathlib import Path
from consolidar_universal import read_report, write_excel, FAMILIES, records


def recover(paths, out, logo):
    seen=set(); jobs=set()
    for path in paths:
        data,_=read_report(path)
        if data.get('schema_version')!=2 or set(data.get('checks',[]))!=set(FAMILIES):
            raise ValueError('Formato o familias incorrectas: '+path.name)
        jid=str(data['job_id'])
        aliases=[h['host'] for h in data['hosts']]
        if not aliases or len(set(aliases))!=len(aliases) or seen.intersection(aliases) or jid in jobs:
            raise ValueError('Job o alias duplicado: '+path.name)
        if {(r['alias'],r['family']) for r in records(data)}!={(a,f) for a in aliases for f in FAMILIES}:
            raise ValueError('Cobertura de filas incompleta: '+path.name)
        seen.update(aliases);jobs.add(jid)
    print('Fuentes verificadas: %d; aliases: %d'%(len(jobs),len(seen)),flush=True)
    return write_excel(paths,out,logo=logo)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('reports',nargs='+',type=Path)
    p.add_argument('--out',required=True,type=Path)
    p.add_argument('--logo',required=True,type=Path)
    a=p.parse_args();recover(a.reports,a.out,a.logo)
