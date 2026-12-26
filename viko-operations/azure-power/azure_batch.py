#!/usr/bin/env python3

import json
import sys

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from azure_engine import execute
# Resolver dependencias comunes de forma independiente.
import sys
from pathlib import Path

COMMON_DIR = Path(__file__).resolve().parents[1] / "common"

if str(COMMON_DIR) not in sys.path:
    sys.path.insert(0, str(COMMON_DIR))

from power_guard import require, PowerBlocked
from azure_launch_guard import resolve_action


def validate_batch(
    policy, targets, action,
    global_policy=None, metadata=None
):

    require(
        action in ("validate", "start"),
        "Operacion Azure no permitida"
    )

    if action == "start":

        require(
            isinstance(global_policy, dict)
            and isinstance(metadata, dict),
            "Contexto AAP obligatorio para encendido"
        )

        require(
            resolve_action(
                policy, global_policy, metadata
            ) == "start",
            "Encendido no autorizado"
        )

        require(
            bool(targets),
            "No existen servidores autorizados"
        )

        require(
            policy.get("require_authorization") is True,
            "Control de autorizacion deshabilitado"
        )

        require(
            policy.get("require_exact_resource_id") is True,
            "Control de recurso deshabilitado"
        )

    require(
        len(targets) <= policy["max_targets_per_job"] <= 2,
        "Limite de servidores excedido"
    )

    require(
        1 <= policy["max_parallel_operations"] <= 2,
        "Concurrencia no permitida"
    )

    seen = set()

    for target in targets:

        require(
            target.get("enabled") is True,
            "Servidor deshabilitado"
        )

        require(
            target.get("subscription_id")
            == policy["allowed_subscription_id"],
            "Suscripcion fuera del alcance"
        )

        require(
            target.get("tenant_id")
            == policy["allowed_tenant_id"],
            "Tenant fuera del alcance"
        )

        require(
            target.get("resource_group", "").lower()
            == policy["allowed_resource_group"].lower(),
            "Resource group fuera del alcance"
        )

        if action == "start":

            require(
                isinstance(
                    target.get("authorization_ref"), str
                )
                and bool(
                    target["authorization_ref"].strip()
                ),
                "Servidor sin referencia de autorizacion"
            )

            require(
                target.get("automatic_start") is True,
                "Encendido automatico no autorizado"
            )

            require(
                target.get("automatic_stop") is False,
                "Apagado automatico no permitido"
            )

            require(
                target.get("force_stop") is False,
                "Operacion forzada no permitida"
            )

        vm_name = target.get("vm_name")

        require(
            vm_name in policy["allowed_virtual_machines"],
            "Maquina virtual fuera del alcance"
        )

        require(
            vm_name not in seen,
            "Maquina virtual duplicada"
        )

        seen.add(vm_name)


def result_is_success(action, result):

    status = result.get("status")

    if action == "validate":

        return status == "validated"

    if action == "start":

        return (
            status in ("successful", "already_in_state")
            and result.get("final_state") == "running"
        )

    return False


def safe_execute(policy, target, action):

    try:

        return execute(policy, target, action)

    except Exception as exc:

        return {
            "provider": "azure",
            "target": target.get("name", "No identificado"),
            "vm_name": target.get("vm_name"),
            "action": action,
            "initial_state": "unknown",
            "final_state": "unknown",
            "changed": (
                False if action == "validate" else None
            ),
            "request_status": (
                "not_sent"
                if action == "validate"
                else "unknown"
            ),
            "status": (
                "blocked"
                if isinstance(exc, PowerBlocked)
                else "error"
            ),
            "error_type": type(exc).__name__,
            "message": (
                "Operacion Azure bloqueada"
                if isinstance(exc, PowerBlocked)
                else "Error durante la operacion Azure"
            ),
            "timestamp": datetime.now(timezone.utc).isoformat()
        }


def execute_batch(
    policy, targets, action="validate",
    global_policy=None, metadata=None
):

    validate_batch(
        policy, targets, action,
        global_policy, metadata
    )

    if not targets:
        return []

    results = [None] * len(targets)

    workers = min(
        policy["max_parallel_operations"],
        len(targets)
    )

    with ThreadPoolExecutor(max_workers=workers) as executor:

        futures = {
            executor.submit(
                safe_execute,
                policy,
                target,
                action
            ): index
            for index, target in enumerate(targets)
        }

        for future in as_completed(futures):

            index = futures[future]

            results[index] = future.result()

    return results


def execute_from_aap(policy, global_policy, targets, metadata):

    action = resolve_action(
        policy,
        global_policy,
        metadata
    )

    if action == "validate":

        return execute_batch(
            policy, targets, action
        )

    return execute_batch(
        policy, targets, action,
        global_policy, metadata
    )


def run_payload(data):

    action = "unknown"

    try:

        require(
            "action" not in data,
            "Operacion directa no permitida"
        )

        policy = data["policy"]
        global_policy = data["global_policy"]
        metadata = data["launch_metadata"]

        action = resolve_action(
            policy, global_policy, metadata
        )

        results = execute_from_aap(
            policy,
            global_policy,
            data["targets"],
            metadata
        )

        successful = all(
            result_is_success(action, result)
            for result in results
        )

        return {
            "provider": "azure",
            "action": action,
            "status": "completed",
            "results": results
        }, (0 if successful else 1)

    except PowerBlocked as exc:

        return {
            "provider": "azure",
            "action": action,
            "status": "blocked",
            "message": str(exc),
            "results": []
        }, 1

    except Exception as exc:

        return {
            "provider": "azure",
            "action": action,
            "status": "error",
            "error_type": type(exc).__name__,
            "message": "Error general del coordinador Azure",
            "results": []
        }, 1


if __name__ == "__main__":

    try:

        response, rc = run_payload(
            json.load(sys.stdin)
        )

    except Exception:

        response = {
            "provider": "azure",
            "action": "unknown",
            "status": "error",
            "message": "Entrada JSON invalida",
            "results": []
        }

        rc = 1

    print(json.dumps(response))

    sys.exit(rc)
