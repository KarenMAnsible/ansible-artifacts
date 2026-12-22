#!/usr/bin/env python3
"""Evaluate published SAP releases conservatively and produce per-job evidence."""
import argparse
import csv
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import sys

RULES_PATH = Path(__file__).with_name("sap_rules.json")
RULESET = json.loads(RULES_PATH.read_text(encoding="utf-8"))

JVM_MAP = json.loads(Path(__file__).with_name("sap_jvm_mapping.json").read_text(encoding="utf-8"))["mapping"]
def enrich_java(obs):
    if obs.get("name") not in ("java_runtime", "java_metadata"): return
    text=obs.get("version_text", "")
    match=re.search(r"\b[45678]\.1\.\d{3}\b", text)
    if match and match.group() in JVM_MAP:
        obs["version_text"] = text + " | Oracle equivalente: " + JVM_MAP[match.group()]["oracle"] + " | SAP Note " + JVM_MAP[match.group()]["note"]

def release_info(obs, kind):
    # Do not interpret Windows file version as an SAP release or infer SAP_BASIS
    # from the kernel. GetVersionInfo must name the exact relevant executable.
    if obs.get("source") != "sapcontrol_GetVersionInfo":
        return "", ""
    version = str(obs.get("version_text", "")).strip()
    patch = re.search(r"\bpatch\s*(?:level\s*)?(\d+)", version, re.I)
    if kind == "kernel":
        m = re.match(r"^(\d{1,2})\.(\d{2})(?:[ _-]?EXT)?(?=\s|,|$)", version, re.I)
        if m:
            branch = m.group(1) + "." + m.group(2)
            token = version[:m.end()]
        else:
            m = re.match(r"^(\d{3})(?:[ _-]?EXT)?(?=\s|,|$)", version, re.I)
            if not m:
                return "", patch.group(1) if patch else ""
            branch = m.group(1)[0] + "." + m.group(1)[1:]
            token = m.group(0)
        if "EXT" in token.upper():
            branch += "EXT"
        return branch, patch.group(1) if patch else ""
    if kind == "hana":
        m = re.match(r"^(\d+)\.(\d{2})(?:\.(\d+))?(?=\.|,|\s|$)", version)
        if m:
            return m.group(1) + "." + m.group(2), m.group(3) or ""
    return "", ""

def classify(rule, raw):
    if raw.get("status") == "no_evaluado":
        return "no_evaluado", [], []
    observations = raw.get("observations", [])
    direct = []
    related = []
    branches = set()
    matches = False
    for obs in observations:
        name = obs.get("name")
        if name in rule["direct"]:
            criteria = rule["direct"][name]
            branch, patch = release_info(obs, criteria["kind"])
            direct.append(obs)
            if branch:
                branches.add(branch + ((" / PL-revision " + patch) if patch else ""))
            if branch and branch in criteria["releases"]:
                matches = True
        elif name in rule["related"]:
            related.append(obs)
    if matches:
        return "version_coincidente_validar_parche", direct+related, sorted(branches)
    if direct or related:
        # Unmatched versions, generic component hints and mixed instances are
        # not enough to rule out impact or proclaim remediation.
        return "requiere_validacion_sap", direct+related, sorted(branches)
    return ("no_detectado_alcance_parcial" if raw.get("status") == "parcial"
            else "no_detectado_en_alcance_os"), [], []

def csv_safe(value):
    if isinstance(value, (int, float)):
        return value
    value = str(value or "")
    return "'" + value if value.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")) else value

def atomic_text(path, content):
    temp = path.with_name(path.name + ".tmp")
    with open(temp, "w", encoding="utf-8", newline="") as f:
        f.write(content)
    os.chmod(temp, 0o600)
    os.replace(temp, path)

def write_csv(path, fields, rows):
    tmp=path.with_name(path.name+".tmp")
    with open(tmp, "w", encoding="utf-8-sig", newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore")
        w.writeheader()
        for row in rows:
            w.writerow({k:csv_safe(v) for k,v in row.items()})
    os.chmod(tmp,0o600)
    os.replace(tmp,path)

def generate(payload, out, job):
    out = Path(out)
    if not out.is_dir():
        raise ValueError("Directorio de job no preparado")
    txtdir=out/"por_servidor"
    txtdir.mkdir(mode=0o700,exist_ok=True)
    stamp=dt.datetime.now(dt.timezone.utc).isoformat()
    summaries=[]; findings=[]; components=[]; records=[]; b1rows=[]
    import importlib.util
    spec=importlib.util.spec_from_file_location("sap_b1_correlation",Path(__file__).with_name("sap_b1_correlation.py"))
    b1=importlib.util.module_from_spec(spec); spec.loader.exec_module(b1)
    rules=RULESET["rules"]
    for host in payload["hosts"]:
        raw=host["raw"]
        alias=str(host["host"])
        safe=re.sub(r"[^A-Za-z0-9_.-]", "_", alias)[:120]
        digest=hashlib.sha256(alias.encode()).hexdigest()[:8]
        filename="SAP_{}_{}_job{}.txt".format(safe,digest,job)
        relative="por_servidor/"+filename
        base={"job":job,"fecha_utc":stamp,"cliente":host.get("customer","SIN_ASIGNAR"),
              "nube":host.get("cloud","SIN_ASIGNAR"),"alias":alias,
              "ip":host.get("address","N/D"),"plataforma":raw.get("platform","desconocido"),
              "cobertura":raw.get("status","no_evaluado"),"evidencia_txt":relative}
        rows=[]
        all_obs=raw.get("observations", [])
        for obs in all_obs:
            enrich_java(obs)
            kind="hana" if obs.get("name","").startswith("hdb") else "kernel"
            branch,patch=release_info(obs,kind)
            components.append(dict(base,componente=obs.get("name",""),sid=obs.get("sid",""),
                                   instancia=obs.get("instance",""),ruta=obs.get("path",""),
                                   fuente_version=obs.get("source",""),version_observada=obs.get("version_text",""),
                                   release_identificado=branch,patch_revision_observada=patch))
        for rule in rules:
            state,evidence,branches=classify(rule,raw)
            evidence_text=" | ".join(sorted(set(
                "{} [{}:{}] {}".format(e.get("name",""), e.get("sid",""),e.get("instance",""),e.get("path","") or e.get("source",""))
                for e in evidence)))
            for cve in rule["cves"]:
                row=dict(base,nota_sap=rule["note"],cve=cve,cvss_nota=rule["cvss_note"],
                         producto=rule["product"],estado=state,version_observada="; ".join(branches),
                         versiones_publicadas=json.dumps(rule["published_versions"],ensure_ascii=False),
                         evidencia_componentes=evidence_text[:24000],accion=rule["action"],
                         fuente=rule["source"],url_nota=rule["note_url"])
                rows.append(row); findings.append(row)
        extra=b1.correlate(raw)
        for cve in extra["cves"]:
            b1rows.append(dict(base,cve=cve,nota_sap="3131740",estado=extra["estado"],release=extra["release"],detalle=json.dumps(extra,ensure_ascii=False)))
        reason=raw.get("reason","")
        errors=raw.get("errors",[])
        summaries.append(dict(base,motivo=reason,observaciones=len(all_obs),errores=len(errors),
                              coincidencias=sum(r["estado"]=="version_coincidente_validar_parche" for r in rows),
                              requieren_validacion=sum(r["estado"]=="requiere_validacion_sap" for r in rows)))
        body=["VIKO | ASSESSMENT SAP (SOLO LECTURA)", "Fecha UTC de reporte: "+stamp,
              "Job AAP: "+str(job), "Alias: "+alias, "IP: "+str(base["ip"]),
              "Cliente: "+str(base["cliente"]), "Nube: "+str(base["nube"]),
              "Plataforma: "+base["plataforma"], "Cobertura OS: "+base["cobertura"],
              "Motivo: "+reason, "", "Alcance: "+RULESET["scope"],
              "Las coincidencias de release NO confirman vulnerabilidad ni ausencia de parche.",
              "", "RAICES CONSULTADAS", json.dumps(raw.get("roots",[]),indent=2,ensure_ascii=False),
              "", "OBSERVACIONES DE COMPONENTES",json.dumps(all_obs,indent=2,ensure_ascii=False),
              "", "LIMITACIONES / ERRORES",json.dumps(errors,indent=2,ensure_ascii=False),
              "", "CORRELACION NOTAS SAP"]
        for row in rows:
            body += ["", "{} | Nota {} | CVSS nota {} | {}".format(row["cve"],row["nota_sap"],row["cvss_nota"],row["producto"]),
                     "Estado: "+row["estado"],"Version(es): "+row["version_observada"],
                     "Evidencia: "+row["evidencia_componentes"],"Versiones publicadas: "+row["versiones_publicadas"],
                     "Accion: "+row["accion"],"Fuente: "+row["fuente"],"Nota: "+row["url_nota"]]
        body += ["", "SAP B1 / LOG4J - NOTAS 3131740, 3131789, 3600728", json.dumps(extra,ensure_ascii=False,indent=2)]
        atomic_text(txtdir/filename,"\n".join(body)+"\n")
        records.append({"metadata":base,"raw":raw,"correlation":rows,"sap_b1":extra})
    basefields=["job","fecha_utc","cliente","nube","alias","ip","plataforma","cobertura","evidencia_txt"]
    write_csv(out/"hallazgos_sap_b1.csv",basefields+["cve","nota_sap","estado","release","detalle"],b1rows)
    write_csv(out/"resumen.csv",basefields+["motivo","observaciones","errores","coincidencias","requieren_validacion"],summaries)
    write_csv(out/"hallazgos.csv",basefields+["nota_sap","cve","cvss_nota","producto","estado","version_observada","versiones_publicadas","evidencia_componentes","accion","fuente","url_nota"],findings)
    write_csv(out/"componentes.csv",basefields+["componente","sid","instancia","ruta","fuente_version","version_observada","release_identificado","patch_revision_observada"],components)
    atomic_text(out/"resultados.json",json.dumps({"schema_version":1,"catalog":RULESET,"hosts":records},ensure_ascii=False,indent=2)+"\n")
    return {"job":job,"directorio":str(out),"objetivos":len(summaries),
            "evaluados_alcance_os":sum(r["cobertura"]=="evaluado_alcance_os" for r in summaries),
            "parciales":sum(r["cobertura"]=="parcial" for r in summaries),
            "no_evaluados":sum(r["cobertura"]=="no_evaluado" for r in summaries),
            "servidores_con_coincidencia":sum(r["coincidencias"]>0 for r in summaries),
            "correlaciones_cve":len(findings),"coincidencias_version":sum(r["coincidencias"] for r in summaries),
            "txt":len(records),"catalogo_notas":len(rules),
            "catalogo_cve":sum(len(r["cves"]) for r in rules)}

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--out",required=True)
    parser.add_argument("--job",required=True)
    args=parser.parse_args()
    if not re.fullmatch(r"[0-9]+",args.job):
        parser.error("ID de job no numerico")
    os.umask(0o077)
    print(json.dumps(generate(json.load(sys.stdin),args.out,args.job),ensure_ascii=True))
