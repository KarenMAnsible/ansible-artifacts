#!/usr/bin/env python3

import sys
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT / "viko-tools"))

from aap_workflow_api import env_api

api = env_api()

PROJECT = 48
INVENTORY = 6
EE = 2
LARK = 30

templates = [
    {
        "name": "VIKO - AWS Power Management",
        "description": (
            "Gestion controlada AWS. "
            "Modo consulta exclusivamente."
        ),
        "playbook": "viko-operations/aws-power/aws_power.yml"
    },
    {
        "name": "VIKO - Azure Power Management",
        "description": (
            "Gestion controlada Azure. "
            "Modo consulta exclusivamente."
        ),
        "playbook": "viko-operations/azure-power/azure_power.yml"
    }
]

project = api.detail("projects", PROJECT)

if project["status"] != "successful":
    raise SystemExit(
        "Proyecto no sincronizado correctamente"
    )

revision = project.get("scm_revision", "")

expected_revision = subprocess.check_output(
    ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
    text=True
).strip()

if revision != expected_revision:
    raise SystemExit(
        f"Revision pendiente de verificar: {revision}"
    )

playbooks = api.get(
    api.related(project, "playbooks")
)

if not isinstance(playbooks, list):
    raise SystemExit(
        "Respuesta inesperada en lista de playbooks"
    )

for definition in templates:

    if definition["playbook"] not in playbooks:
        raise SystemExit(
            f"Playbook no localizado: {definition['playbook']}"
        )

print("Proyecto y playbooks verificados")
print("Revision:", revision)

for definition in templates:

    payload = {
        **definition,
        "job_type": "run",
        "inventory": INVENTORY,
        "project": PROJECT,
        "execution_environment": EE,
        "forks": 1,
        "timeout": 900,
        "allow_simultaneous": False,
        "ask_variables_on_launch": False,
        "ask_inventory_on_launch": False,
        "ask_credential_on_launch": False,
        "ask_limit_on_launch": False,
        "survey_enabled": False
    }

    template = api.named(
        "job_templates",
        definition["name"],
        optional=True
    )

    if template is None:

        path = api.endpoint("job_templates")

        api.capability(
            path,
            method="POST",
            fields=tuple(payload.keys())
        )

        template = api.post(path, payload)

        print("Plantilla creada:", definition["name"])

    else:

        print("Plantilla existente:", definition["name"])

    template = api.detail(
        "job_templates",
        template["id"]
    )

    differences = {
        key: {
            "expected": value,
            "actual": template.get(key)
        }
        for key, value in payload.items()
        if template.get(key) != value
    }

    if differences:
        raise SystemExit(
            f"Configuracion diferente: {differences}"
        )

    if template.get("extra_vars", "").strip() not in (
        "", "{}", "---"
    ):
        raise SystemExit(
            "Plantilla contiene variables adicionales"
        )

    credential_path = api.related(
        template, "credentials"
    )

    credentials = api.listing(credential_path)

    current_ids = {
        credential["id"]
        for credential in credentials
    }

    unexpected = current_ids - {LARK}

    if unexpected:
        raise SystemExit(
            f"Credenciales inesperadas: {unexpected}"
        )

    if LARK not in current_ids:

        api.capability(
            credential_path,
            method="POST"
        )

        api.post(
            credential_path,
            {"id": LARK}
        )

    credentials = api.listing(credential_path)

    if {c["id"] for c in credentials} != {LARK}:
        raise SystemExit(
            "No se pudo verificar la credencial Lark"
        )

    print("-----------------------------------")
    print("Plantilla:", template["name"])
    print("ID:", template["id"])
    print("Playbook:", template["playbook"])
    print("Inventario:", template["inventory"])
    print("Proyecto:", template["project"])
    print("Forks:", template["forks"])
    print("Timeout:", template["timeout"])
    print("Survey:", template["survey_enabled"])
    print("Simultaneos:", template["allow_simultaneous"])
    print("Credencial Lark: verificada")
    print("Modo: consulta")
    print("-----------------------------------")

print("APROVISIONAMIENTO COMPLETADO")
