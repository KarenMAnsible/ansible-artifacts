#!/usr/bin/env python3
"""Bounded SAP OS inventory. No config contents, database queries or changes."""
import base64
import collections
import json
import os
import re
import subprocess
import sys
import time
import zipfile
import io

NAMES = {
    "disp+work", "icman", "gwrd", "sapwebdisp", "sapftp", "sapxpg",
    "saprouter", "sapstartsrv", "sapcontrol", "hdbindexserver", "hdbnameserver",
    "hdbdaemon", "hdb", "jstart", "jcontrol", "xscontroller", "xsuaaserver",
    "cms", "webiserver", "wiqt", "sap_bobj"
}
SKIP = {"data", "log", "logs", "trace", "work", "backup", "backups", "global", "tmp", "temp", "trans"}
DEFAULT_ROOTS = ["/usr/sap", "/sapmnt", "/hana/shared", "/opt/sap", "/opt/SAP", "/opt/sapbusinessobjects"]
PRODUCT_DIRS = {"sapbusinessone":"sap_b1", "sap business one":"sap_b1", "sapbusinessoneservertools":"sap_b1", "sap businessobjects":"businessobjects_product", "sapbusinessobjects":"businessobjects_product"}
INSTANCE = re.compile(r"^([A-Z][A-Z0-9]{2})/(?:D|DVEBMGS|ASCS|SCS|J|JC|HDB|W|WDP|ERS)([0-9]{2})$", re.I)

def collect(config):
    start = time.monotonic()
    budget = max(30, min(180, int(config.get("seconds", 120))))
    deadline = start + budget
    errors, obs, checked = [], [], []
    seen = set()
    def issue(s):
        if s not in errors and len(errors) < 50:
            errors.append(s)
    def add(name, path, source, version="", sid="", instance=""):
        key = (name, path, source, version, sid, instance)
        if key in seen:
            return
        if len(obs) >= 1500:
            issue("limite_observaciones")
            return
        seen.add(key)
        obs.append(dict(name=name, path=path, source=source, version_text=version[:300],
                        sid=sid, instance=instance))
    def run(argv, seconds=8):
        remaining = deadline - time.monotonic()
        if remaining < 1:
            issue("limite_tiempo")
            return None
        try:
            proc = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  timeout=min(seconds, remaining), universal_newlines=False)
            proc.stdout = proc.stdout.decode("utf-8", "replace")
            return proc if proc.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired):
            return None

    proc = run(["ps", "-eo", "comm="], 5)
    if proc is None:
        issue("procesos_no_consultados")
    else:
        for p in proc.stdout.splitlines():
            p = p.strip().lower()
            if p in NAMES and p not in {"sapcontrol", "hdb", "cms"}:
                add(p, "", "proceso")

    # All custom roots must be explicit absolute paths, never the filesystem root.
    roots = list(DEFAULT_ROOTS)
    for root in config.get("extra_roots", []):
        if isinstance(root, str) and os.path.isabs(root) and os.path.normpath(root) != "/":
            roots.append(os.path.normpath(root))
        else:
            issue("raiz_adicional_invalida")
    roots = list(dict.fromkeys(roots))[:20]

    # Identify standard instances and executable dirs without scanning HANA data.
    instances = []
    try:
        for sid in sorted(os.listdir("/usr/sap"))[:100]:
            if not re.match(r"^[A-Z][A-Z0-9]{2}$", sid, re.I):
                continue
            sid_dir = os.path.join("/usr/sap", sid)
            try:
                children = sorted(os.listdir(sid_dir))[:100]
            except OSError:
                issue("instancias_no_consultadas:" + sid)
                continue
            for child in children:
                match = INSTANCE.match(sid + "/" + child)
                if match:
                    nr = match.group(2)
                    instances.append((sid, nr, os.path.join(sid_dir, child, "exe")))
                    add("sap_instance", os.path.join(sid_dir,child), "directorio_instancia", sid=sid, instance=nr)
                    for name in NAMES:
                        path = os.path.join(sid_dir, child, "exe", name)
                        if os.path.isfile(path):
                            add(name, path, "archivo", sid=sid, instance=nr)
    except FileNotFoundError:
        pass
    except OSError:
        issue("instancias_no_consultadas:/usr/sap")

    # Query only manufacturer executable at standard installation paths. No credentials.
    if config.get("query_versions", True):
        for sid, nr, exedir in instances[:20]:
            possible = [os.path.join(exedir, "sapcontrol"), "/usr/sap/hostctrl/exe/sapcontrol",
                        "/usr/sap/{}/SYS/exe/run/sapcontrol".format(sid)]
            executable = next((p for p in possible if os.path.isfile(p) and os.access(p, os.X_OK)), "")
            if not executable:
                issue("sapcontrol_no_disponible:" + sid + ":" + nr)
                continue
            proc = run([executable, "-nr", nr, "-function", "GetVersionInfo"], 10)
            if proc is None or not any(x.strip() == "OK" for x in proc.stdout.splitlines()):
                issue("GetVersionInfo_no_disponible:" + sid + ":" + nr)
                continue
            found_version = False
            for line in proc.stdout.splitlines()[:500]:
                if "," not in line:
                    continue
                path, value = line.split(",", 1)
                path = path.strip()
                name = os.path.basename(path).lower()
                if name in NAMES:
                    add(name, path, "sapcontrol_GetVersionInfo", value.strip(), sid, nr)
                    found_version = True
            if not found_version:
                issue("GetVersionInfo_sin_versiones_reconocidas:" + sid + ":" + nr)
        if len(instances) > 20:
            issue("limite_instancias")
    else:
        issue("consulta_versiones_desactivada")

    queue = collections.deque()
    for root in roots:
        try:
            os.stat(root)
            if os.path.isdir(root):
                checked.append({"path": root, "status": "encontrado"})
                queue.append((root, 0))
            else:
                checked.append({"path": root, "status": "no_directorio"})
        except FileNotFoundError:
            checked.append({"path": root, "status": "no_encontrado"})
        except OSError:
            checked.append({"path": root, "status": "inaccesible"})
            issue("raiz_inaccesible:" + root)
    archives = 0
    def archive(path):
        nonlocal archives
        archives += 1
        if archives > 100:
            issue("limite_archivos_java")
            return
        def inspect(z, label):
            names = z.namelist()
            if len(names) > 30000:
                issue("limite_entradas_zip")
                return
            if "log4j-core" in os.path.basename(label).lower():
                add("log4j_core", label, "zip_inspeccion", "JndiLookup=" + ("SI" if "org/apache/logging/log4j/core/lookup/JndiLookup.class" in names else "NO"))
            for item in z.infolist():
                if time.monotonic() >= deadline:
                    issue("limite_tiempo_zip"); break
                if re.search(r"(?:^|/)log4j-core[^/]*\.jar$", item.filename, re.I):
                    if item.file_size > 32*1024*1024:
                        issue("jar_anidado_grande"); continue
                    with zipfile.ZipFile(io.BytesIO(z.read(item))) as nested:
                        add("log4j_core", label+"!"+item.filename, "zip_inspeccion", "JndiLookup=" + ("SI" if "org/apache/logging/log4j/core/lookup/JndiLookup.class" in nested.namelist() else "NO"))
        try:
            if os.path.getsize(path)>256*1024*1024:
                issue("archivo_java_grande"); return
            with zipfile.ZipFile(path) as z: inspect(z,path)
        except (OSError, ValueError, RuntimeError, zipfile.BadZipFile):
            issue("archivo_java_no_inspeccionado")
    entries = 0
    while queue:
        if time.monotonic() >= deadline or entries >= 12000:
            issue("limite_tiempo_o_entradas")
            break
        directory, depth = queue.popleft()
        try:
            with os.scandir(directory) as listing:
                for entry in listing:
                    entries += 1
                    if entries >= 12000 or time.monotonic() >= deadline:
                        issue("limite_tiempo_o_entradas")
                        break
                    name = entry.name.lower()
                    try:
                        if entry.is_file(follow_symlinks=False) and (name.endswith(".war") or (name.startswith("log4j-core") and name.endswith(".jar"))):
                            archive(entry.path)
                        elif entry.is_file(follow_symlinks=False) and name == "java":
                            add("java_runtime", entry.path, "archivo")
                        elif entry.is_file(follow_symlinks=False) and name in ("release", "release-notes"):
                            with open(entry.path, "rb") as f: text = f.read(16384).decode("utf-8", "replace")
                            for line in text.splitlines():
                                if re.match(r'^(JAVA_VERSION|IMPLEMENTOR|SAPJVM_VERSION)=|^Apache Tomcat Version', line.strip(), re.I):
                                    add("java_metadata" if name == "release" else "tomcat", entry.path, "metadata_archivo", line.strip())
                        elif name in NAMES and entry.is_file():
                            add(name, entry.path, "archivo")
                        elif entry.is_dir(follow_symlinks=False):
                            if name in PRODUCT_DIRS:
                                add(PRODUCT_DIRS[name], entry.path, "indicio_directorio_producto")
                            if depth < 5 and name not in SKIP:
                                queue.append((entry.path, depth+1))
                    except OSError:
                        issue("entrada_inaccesible")
        except OSError:
            issue("directorio_inaccesible:" + directory)
    return dict(platform="linux", status="parcial" if errors else "evaluado_alcance_os",
                reason="Inventario OS acotado; nivel de parche y componentes ABAP requieren contraste SAP",
                observations=obs, errors=errors, roots=checked)

if __name__ == "__main__":
    config = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))
    print("VIKO_SAP_JSON:" + json.dumps(collect(config), ensure_ascii=True, separators=(",", ":")))
