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
    if re.fullmatch(r"VIKO_MISSING:(find|unzip|timeout|base64|head|grep|awk|tr|stat|bash)", line):
        errors.append({"location": "legacy", "reason": "herramienta_no_disponible_" + line.split(":", 1)[1]})
        continue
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
    elif kind in ("PHP_RUNTIME", "JAVA_RUNTIME"):
        family = "php" if kind == "PHP_RUNTIME" else "java"
        if family in config.get("checks", ["log4j"]) and len(observations) < int(config.get("max_observations", 2000)):
            observations.append({"component": family, "path": path,
                                 "version": value if family == "php" and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value) else "",
                                 "version_source": "runtime_cli" if family == "php" else "runtime_version_hint",
                                 "java_version_hint": value if family == "java" else ""})
    elif kind in ("STRUTS", "TOMCAT", "PACKAGE"):
        component = {"STRUTS": "struts2-core", "TOMCAT": "tomcat"}.get(kind)
        if kind == "PACKAGE":
            component = "php" if path.startswith("php") else "java"
        family = "struts" if component == "struts2-core" else component
        if family in config.get("checks", ["log4j"]) and len(observations) < int(config.get("max_observations", 2000)):
            observations.append({"component": component, "path": "package:" + path if kind == "PACKAGE" else path,
                                 "version": value if kind != "PACKAGE" and re.fullmatch(r"[0-9][A-Za-z0-9._+-]{0,79}", value) else "", "version_source": "package_db" if kind == "PACKAGE" else ("maven_pom" if kind == "STRUTS" else "catalina_serverinfo") if re.fullmatch(r"[0-9][A-Za-z0-9._+-]{0,79}", value) else "embedded_classes",
                                 "package_version": value if kind == "PACKAGE" else "", "package": path if kind == "PACKAGE" else ""})
    elif kind in ("CORE", "LOG4J1"):
        if "log4j" not in config.get("checks", ["log4j"]):
            continue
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
if data.get("unreachable", False):
    observations = []

result = {
    "schema_version": 1,
    "collector_version": "1.8-legacy",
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
            family: {
                "status": ("parcial" if (scanned or completed) and collected else "no_evaluado") if family in ("log4j", "struts", "tomcat") else ("parcial" if any(o["component"] == family for o in observations) else "no_evaluado"),
                "sources": ["Shell RAW; evidencia limitada"]
            } for family in config.get("checks", ["log4j"])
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
            "Archivos comprimidos y paquetes seleccionados; versiones de paquetes no equivalen a versiones upstream.",
            "No se recorren otros montajes ni enlaces simbolicos."
        ]
    }
}

print(json.dumps(result, ensure_ascii=True))
