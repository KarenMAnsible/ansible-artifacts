import argparse
import sys
import os
import tempfile
from pathlib import Path
from collections import Counter

import yaml
from assessment_scope import validate_exceptions, read_exceptions

ROOT = Path(__file__).resolve().parents[1]
INV = ROOT / "inventories/assessment/hosts.yml"
EXC = ROOT / "viko-tools/assessment_excepciones.yml"

class Loader(yaml.SafeLoader):
    pass

for tag in ("!unsafe", "!vault"):
    Loader.add_constructor(
        tag, lambda l, n: l.construct_scalar(n)
    )

parser = argparse.ArgumentParser()
parser.add_argument("--aplicar", action="store_true")
args = parser.parse_args()

vault = yaml.load(sys.stdin, Loader=Loader)
vault = vault["viko_assessment_access"]

data = yaml.safe_load(INV.read_text())
exception_data = read_exceptions(EXC)
exceptions = validate_exceptions(exception_data)

children = data["all"]["children"]

def get_hosts(groups):
    result = set()
    for content in groups.values():
        content = content or {}
        result.update(content.get("hosts") or {})
        result.update(get_hosts(
            content.get("children") or {}
        ))
    return result

names = [
    "assessment_linux_password",
    "assessment_windows_password",
    "assessment_linux_key",
    "assessment_pendientes",
    "assessment_inactivos",
    "assessment_sin_conectividad",
    "assessment_migracion",
]

base = {
    k: v for k, v in children.items()
    if k not in names
}

hosts = get_hosts(base)
groups = {name: [] for name in names}

inactive = exceptions["inactivos"]
offline = exceptions["sin_conectividad"]
migration = exceptions["migracion"]

# Fail closed for existing manual migration group until its aliases are
# explicitly transferred to the central policy (or removed deliberately).
previous_migration = get_hosts({"assessment_migracion": children.get("assessment_migracion", {})})
if previous_migration - migration and "migracion" not in exception_data:
    sys.exit("ERROR: trasladar assessment_migracion a la lista migracion antes de regenerar")

if (inactive | offline | migration) - hosts:
    sys.exit("ERROR: excepciones fuera del inventario")

if hosts - set(vault):
    sys.exit("ERROR: servidores sin registro Vault")

for host in sorted(hosts):
    r = vault[host]

    if host in inactive:
        group = "assessment_inactivos"
    elif host in offline:
        group = "assessment_sin_conectividad"
    elif host in migration:
        group = "assessment_migracion"
    elif r.get("status") != "listo":
        group = "assessment_pendientes"
    else:
        group = "assessment_{}_{}".format(
            r.get("family"), r.get("mode")
        )
        if group not in groups:
            group = "assessment_pendientes"

    groups[group].append(host)

assigned = Counter(
    h for members in groups.values()
    for h in members
)

if set(assigned) != hosts:
    sys.exit("ERROR: cobertura incompleta")

if any(n != 1 for n in assigned.values()):
    sys.exit("ERROR: asignaciones duplicadas")

print("===== GRUPOS GENERADOS =====")

for name, members in groups.items():
    print(f"{name}: {len(members)}")
    children[name] = {
        "hosts": {h: {} for h in members}
    }

print("Total inventario:", len(hosts))
print("Total clasificado:", len(assigned))
print("Solo en Vault:", len(set(vault) - hosts))

if args.aplicar:
    output = yaml.safe_dump(
        data, sort_keys=False, allow_unicode=True
    )
    if yaml.safe_load(output) != data:
        sys.exit("ERROR: validacion YAML")

    fd, path = tempfile.mkstemp(
        dir=INV.parent, suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w") as f:
            f.write(output)
        os.chmod(path, INV.stat().st_mode & 0o777)
        os.replace(path, INV)
    finally:
        if os.path.exists(path):
            os.unlink(path)

    print("INVENTARIO ACTUALIZADO")
else:
    print("SIMULACION: sin cambios")
