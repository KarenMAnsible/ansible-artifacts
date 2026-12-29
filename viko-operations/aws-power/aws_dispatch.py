#!/usr/bin/env python3

import json
import sys

from aws_launch_guard import resolve_action
from aws_engine import execute
from power_guard import require, PowerBlocked

def dispatch(data):

    policy = data["policy"]
    global_policy = data["global_policy"]
    target = data["target"]
    metadata = data["launch_metadata"]

    action = resolve_action(
        policy,
        global_policy,
        metadata
    )

    require(
        target.get("account_id")
        == policy["allowed_account_id"],
        "Cuenta AWS fuera del alcance"
    )

    require(
        target.get("region")
        == policy["allowed_region"],
        "Region AWS fuera del alcance"
    )

    require(
        target.get("instance_id")
        in policy["allowed_instances"],
        "Instancia AWS fuera del alcance"
    )

    require(
        target.get("timezone")
        == policy["timezone"],
        "Zona horaria incorrecta"
    )

    require(
        target.get("shutdown_time")
        == policy["shutdown_time"],
        "Horario de apagado incorrecto"
    )

    require(
        target.get("automatic_start") is False,
        "Encendido automatico prohibido"
    )

    require(
        target.get("force_stop") is False,
        "Apagado forzado prohibido"
    )

    if action == "stop":
        require(
            target.get("enabled") is True,
            "Instancia AWS deshabilitada"
        )
        require(
            target.get("automatic_stop") is True,
            "Apagado automatico no autorizado"
        )
        require(
            bool(str(target.get("authorization_ref") or "").strip()),
            "Autorizacion AWS no registrada"
        )
        require(
            target.get("schedule_days") == [1, 2, 3, 4, 5, 6, 7],
            "Calendario AWS incorrecto"
        )
        require(
            policy.get("shutdown_grace_minutes") == 1,
            "Ventana AWS incorrecta"
        )

    result = execute(
        global_policy,
        target,
        action
    )

    result.setdefault("request_status", "not_sent")

    return result

if __name__ == "__main__":

    try:
        result = dispatch(json.load(sys.stdin))
        print(json.dumps(result))
        sys.exit(
            1 if result["status"] in ("error", "timeout", "blocked")
            else 0
        )

    except Exception as exc:

        print(json.dumps({
            "provider": "aws",
            "status": "error",
            "error_type": type(exc).__name__,
            "request_status": "not_sent",
            "message": (
                str(exc)
                if isinstance(exc, PowerBlocked)
                else "Error durante validacion AWS"
            )
        }))

        sys.exit(1)
