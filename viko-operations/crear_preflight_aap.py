#!/usr/bin/env python3

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "viko-tools"))

from aap_workflow_api import env_api

api = env_api()

PROJECT = 48
INVENTORY = 6
EE = 2

NAME = "VIKO - Cloud Preflight"
PLAYBOOK = "viko-operations/cloud_preflight.yml"

project = api.detail("projects", PROJECT)

print("=== PROYECTO ===")
print("Nombre:", project["name"])
print("Estado:", project["status"])
print("Revision:", project.get("scm_revision"))

if project["status"] != "successful":
    raise RuntimeError(
        "Proyecto pendiente de sincronizacion"
    )

playbooks = api.get(
    api.related(project, "playbooks")
)

if PLAYBOOK not in playbooks:
    raise RuntimeError(
        "Playbook no disponible en el proyecto"
    )

payload = {
    "name": NAME,
    "description": "Diagnostico de dependencias AWS y Azure",
    "job_type": "run",
    "inventory": INVENTORY,
    "project": PROJECT,
    "playbook": PLAYBOOK,
    "execution_environment": EE,
    "forks": 1,
    "timeout": 300,
    "allow_simultaneous": False,
    "ask_variables_on_launch": False,
    "ask_inventory_on_launch": False,
    "ask_credential_on_launch": False,
    "ask_limit_on_launch": False,
    "survey_enabled": False
}

template = api.named(
    "job_templates",
    NAME,
    optional=True,
    organization=2
)

if template:
    template = api.detail(
        "job_templates", template["id"]
    )

    differences = [
        key for key, value in payload.items()
        if template.get(key) != value
    ]

    if differences:
        raise RuntimeError(
            "Configuracion diferente: "
            + ", ".join(differences)
        )

    print("PLANTILLA EXISTENTE")
else:
    path = api.endpoint("job_templates")

    api.capability(
        path,
        method="POST",
        fields=tuple(payload.keys())
    )

    template = api.post(path, payload)
    print("PLANTILLA CREADA")

print("Nombre:", template["name"])
print("ID:", template["id"])

print("\n=== FIN ===")
