import sys
import json
import base64
import datetime
import re

data = json.load(sys.stdin)
config = data["config"]
rc = data.get("rc", -1)
observations = []
errors = []
completed = []
absent = []
scanned = set()
seen = set()
system = {"ip_addresses": []}
exhausted = rc in (124, 137)

def decode(value):
    return base64.b64decode(value).decode("utf-8", "replace")

for line in data.get("stdout", "").splitlines():
    fields = line.split("\t")

    if len(fields) != 4 or fields[0] != "VIKO_LEGACY":
        continue

    try:
        kind = fields[1]
        path = decode(fields[2])
        value = decode(fields[3])
    except (ValueError, UnicodeError):
        continue

    if kind == "HOST":
        system["hostname"] = path
    elif kind == "COMPLETED":
        completed.append(path)
    elif kind == "ABSENT":
        absent.append(path)
    elif kind == "SCANNED":
        scanned.add(path)
    elif kind in ("ERROR", "LIMIT"):
        errors.append({"location": path, "reason": value})
        if kind == "LIMIT":
            exhausted = True
    elif kind in ("CORE", "LOG4J1"):
        component = "log4j-core" if kind == "CORE" else "log4j1"
        key = (component, path)

        if key in seen:
            continue

        seen.add(key)
        jndi, _, version = value.partition("|")

        if not re.fullmatch(r"[0-9][A-Za-z0-9._+-]{0,79}", version):
            version = ""

        if len(observations) >= int(config.get("max_observations", 2000)):
            errors.append({"location": path, "reason": "limite_componentes"})
            continue

        observations.append({
            "component": component,
            "path": path,
            "version": version,
            "version_source": "maven_pom" if version else "embedded_classes",
            "jndi_lookup": jndi == "yes" if kind == "CORE" else None
        })

if rc != 0:
    errors.append({"location": "legacy", "reason": "codigo_salida_" + str(rc)})

collected = bool(scanned or completed or observations) and not data.get("unreachable", False)
coverage = "parcial" if collected else "no_evaluado"

result = {
    "schema_version": 1,
    "collector_version": "1.7-legacy",
    "status": "recolectado" if collected else "no_evaluado",
    "reason": "" if collected else "Recolector alternativo sin evidencia",
    "platform": "linux",
    "system": system,
    "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "observations": observations,
    "services": [],
    "processes": [],
    "trend_local": {},
    "containers": [],
    "coverage": {
        "file_search": coverage,
        "families": {
            "log4j": {
                "status": coverage,
                "sources": ["Shell RAW y metadatos ZIP"]
            }
        },
        "roots_requested": config.get("linux_roots", []),
        "roots_completed": completed,
        "roots_absent": absent,
        "excluded": config.get("linux_excludes", []),
        "files_seen": len(scanned),
        "archives_seen": len(scanned),
        "errors_count": len(errors),
        "errors": errors[:100],
        "budget_exhausted": exhausted,
        "limits": config,
        "limitations": [
            "Recolector alternativo sin Python.",
            "Contenido anidado no inspeccionado recursivamente.",
            "Solo archivos comprimidos en rutas configuradas.",
            "No se recorren otros montajes ni enlaces simbolicos."
        ]
    }
}

print(json.dumps(result, ensure_ascii=True))
