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

from power_guard import require
from azure_launch_guard import resolve_action


def validate_batch(policy, targets, action):

    require(
        action == "validate",
        "Motor concurrente limitado a consultas"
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
            "changed": False,
            "status": "error",
            "error_type": type(exc).__name__,
            "message": "Error durante la consulta Azure",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }


def execute_batch(policy, targets, action="validate"):

    validate_batch(policy, targets, action)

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

    require(
        action == "validate",
        "Encendido pendiente de integracion"
    )

    return execute_batch(policy, targets, action)


if __name__ == "__main__":

    try:

        data = json.load(sys.stdin)

        require(
            "action" not in data,
            "Operacion directa no permitida"
        )

        results = execute_from_aap(
            data["policy"],
            data["global_policy"],
            data["targets"],
            data["launch_metadata"]
        )

        print(json.dumps({
            "provider": "azure",
            "results": results
        }))

        sys.exit(
            1 if any(
                r["status"] != "validated"
                for r in results
            ) else 0
        )

    except Exception as exc:

        print(json.dumps({
            "provider": "azure",
            "status": "error",
            "error_type": type(exc).__name__,
            "message": "Lote Azure bloqueado o invalido",
            "results": []
        }))

        sys.exit(1)
