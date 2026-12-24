#!/usr/bin/env python3

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "viko-tools"))

from aap_workflow_api import env_api

api = env_api()

ORG = 2
EE = 2
SCM_CREDENTIAL = None

def ensure(resource, name, payload, filters=None):
    path = api.endpoint(resource)

    obj = api.named(
        resource,
        name,
        optional=True,
        **(filters or {})
    )

    if obj:
        print(f"EXISTENTE: {name} | ID={obj['id']}")

        differences = []

        for key, expected in payload.items():
            actual = obj.get(key)

            if actual != expected:
                differences.append(key)

        if differences:
            raise RuntimeError(
                f"Configuracion diferente en {name}: "
                + ", ".join(differences)
            )

        return obj

    api.capability(
        path,
        method="POST",
        fields=tuple(payload.keys())
    )

    obj = api.post(path, payload)

    print(f"CREADO: {name} | ID={obj['id']}")

    return obj


print("=== VIKO CLOUD POWER MANAGEMENT ===")

source = api.detail("projects", 17)

if (
    source.get("organization") != ORG
    or source.get("scm_type") != "git"
    or source.get("credential") != SCM_CREDENTIAL
    or source.get("scm_branch") not in ("", "main")
):
    raise RuntimeError("Proyecto fuente no coincide")

scm_url = source.get("scm_url")

if scm_url != "https://github.com/KarenMAnsible/ansible-artifacts.git":
    raise RuntimeError("URL SCM no disponible")

project = ensure(
    "projects",
    "VIKO - Cloud Power Management",
    {
        "name": "VIKO - Cloud Power Management",
        "organization": ORG,
        "scm_type": "git",
        "scm_url": scm_url,
        "scm_branch": "main",
        "credential": SCM_CREDENTIAL,
        "default_environment": EE
    },
    {"organization": ORG}
)

inventory = ensure(
    "inventories",
    "VIKO - Cloud Operations",
    {
        "name": "VIKO - Cloud Operations",
        "organization": ORG
    },
    {"organization": ORG}
)

host = ensure(
    "hosts",
    "localhost",
    {
        "name": "localhost",
        "inventory": inventory["id"],
        "enabled": True
    },
    {"inventory": inventory["id"]}
)

print("\n=== RECURSOS ===")
print("Proyecto:", project["id"])
print("Inventario:", inventory["id"])
print("Host localhost:", host["id"])
print("Execution Environment:", EE)

print("\n=== FIN ===")
