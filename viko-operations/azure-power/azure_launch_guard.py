#!/usr/bin/env python3

from pathlib import Path
import sys

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "common")
)

from power_guard import require


def valid_id(value):

    return (
        str(value).isascii()
        and str(value).isdigit()
        and int(value) > 0
    )


def resolve_action(policy, global_policy, metadata):

    require(
        policy.get("default_action") == "validate",
        "Operacion predeterminada insegura"
    )

    require(
        valid_id(metadata.get("job_id")),
        "Job AAP no identificado"
    )

    require(
        valid_id(policy.get("allowed_job_template_id")),
        "Plantilla autorizada no configurada"
    )

    require(
        str(metadata.get("job_template_id"))
        == str(policy["allowed_job_template_id"]),
        "Plantilla AAP no autorizada"
    )

    launch_type = metadata.get("launch_type")

    require(
        launch_type in ("manual", "scheduled"),
        "Origen de ejecucion no autorizado"
    )

    if launch_type == "manual":

        require(
            metadata.get("schedule_id")
            in (None, "", "UNDEFINED"),
            "Metadatos manuales inconsistentes"
        )

        return "validate"

    require(
        policy.get("require_scheduled_launch") is True,
        "Control de programacion deshabilitado"
    )

    require(
        policy.get("require_global_production_enabled") is True,
        "Control global de produccion deshabilitado"
    )

    require(
        policy.get("production_enabled") is True,
        "Produccion Azure deshabilitada"
    )

    require(
        global_policy.get("production_enabled") is True,
        "Produccion global deshabilitada"
    )

    require(
        valid_id(policy.get("allowed_schedule_id")),
        "Programacion autorizada no configurada"
    )

    require(
        str(metadata.get("schedule_id"))
        == str(policy["allowed_schedule_id"]),
        "Programacion AAP no autorizada"
    )

    require(
        "start" in policy.get("allowed_operations", []),
        "Encendido no autorizado"
    )

    return "start"
