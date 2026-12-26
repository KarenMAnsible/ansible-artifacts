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
ORGANIZATION = 2

LARK_AWS = 30
AZURE_AGROINDUS = 31
LARK_AZURE = 32

credential_definitions = {
    LARK_AWS: (
        "Lark - AWS Power Management", 33
    ),
    AZURE_AGROINDUS: (
        "Azure - Cloud Power AGROINDUS", 10
    ),
    LARK_AZURE: (
        "Lark - Azure Power Management", 33
    )
}

templates = [
    {
        "name": "VIKO - AWS Power Management",
        "description": (
            "Gestion controlada AWS. "
            "Modo consulta exclusivamente."
        ),
        "playbook": "viko-operations/aws-power/aws_power.yml",
        "timeout": 900,
        "credential_ids": {LARK_AWS}
    },
    {
        "name": "VIKO - Azure Power Management",
        "description": (
            "Gestion controlada Azure. "
            "Modo consulta exclusivamente."
        ),
        "playbook": "viko-operations/azure-power/azure_power.yml",
        "timeout": 900,
        "credential_ids": {
            AZURE_AGROINDUS,
            LARK_AZURE
        }
    },
    {
        "name": "VIKO - Azure Auth Preflight",
        "description": (
            "Validacion segura de autenticacion Azure AGROINDUS"
        ),
        "playbook": (
            "viko-operations/azure-power/azure_auth_preflight.yml"
        ),
        "timeout": 300,
        "credential_ids": {AZURE_AGROINDUS}
    }
]

# Validar identidades antes de modificar recursos.

for cid, (name, ctype) in credential_definitions.items():

    credential = api.detail("credentials", cid)

    if (
        credential["name"] != name
        or credential["credential_type"] != ctype
        or credential["organization"] != ORGANIZATION
    ):
        raise SystemExit(
            f"Credencial inesperada: {cid}"
        )

print("Credenciales verificadas")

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

    expected_ids = definition["credential_ids"]

    payload = {
        key: value
        for key, value in definition.items()
        if key != "credential_ids"
    }

    payload.update({
        "job_type": "run",
        "inventory": INVENTORY,
        "project": PROJECT,
        "execution_environment": EE,
        "forks": 1,
        "allow_simultaneous": False,
        "ask_variables_on_launch": False,
        "ask_inventory_on_launch": False,
        "ask_credential_on_launch": False,
        "ask_limit_on_launch": False,
        "survey_enabled": False
    })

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

    if (template.get("extra_vars") or "").strip() not in (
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

    unexpected = current_ids - expected_ids

    if unexpected:
        raise SystemExit(
            f"Credenciales inesperadas: {unexpected}"
        )

    missing = expected_ids - current_ids

    if missing:

        api.capability(
            credential_path,
            method="POST"
        )

        for cid in sorted(missing):

            api.post(
                credential_path,
                {"id": cid}
            )

    credentials = api.listing(credential_path)

    if {c["id"] for c in credentials} != expected_ids:
        raise SystemExit(
            "No se pudieron verificar las credenciales"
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

    for c in credentials:
        print("Credencial:", c["id"], c["name"])

    print("Modo configurado: consulta o diagnostico")
    print("-----------------------------------")

print("APROVISIONAMIENTO COMPLETADO")
