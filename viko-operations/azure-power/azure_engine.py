#!/usr/bin/env python3

import os
import sys
import json
import time

from pathlib import Path
from datetime import datetime, timezone

from azure.identity import ClientSecretCredential
from azure.mgmt.compute import ComputeManagementClient

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "common")
)

from power_guard import validate_operation, require


def vm_state(client, resource_group, vm_name):

    view = client.virtual_machines.instance_view(
        resource_group,
        vm_name
    )

    states = [
        item.code.split("/", 1)[1]
        for item in (view.statuses or [])
        if item.code
        and item.code.startswith("PowerState/")
    ]

    require(
        len(states) == 1,
        "Estado de VM no identificado"
    )

    return states[0]


def execute(policy, target, action="validate"):

    require(
        action in ("validate", "start"),
        "Azure solo permite consulta y encendido"
    )

    subscription = os.environ.get(
        "AZURE_SUBSCRIPTION_ID"
    )

    tenant = os.environ.get("AZURE_TENANT")
    client_id = os.environ.get("AZURE_CLIENT_ID")
    secret = os.environ.get("AZURE_SECRET")

    require(
        all((subscription, tenant, client_id, secret)),
        "Credencial Azure incompleta"
    )

    expected_tenant = target.get("tenant_id")

    require(
        expected_tenant
        and expected_tenant.lower() == tenant.lower(),
        "Tenant incorrecto o no configurado"
    )

    resource_group = target.get("resource_group")
    vm_name = target.get("vm_name")

    require(resource_group, "Resource group no configurado")
    require(vm_name, "Nombre de VM no configurado")

    validate_operation(
        policy,
        target,
        "azure",
        action,
        subscription
    )

    credential = ClientSecretCredential(
        tenant_id=tenant,
        client_id=client_id,
        client_secret=secret
    )

    client = ComputeManagementClient(
        credential,
        subscription,
        connection_timeout=10,
        read_timeout=20,
        retry_total=1
    )

    vm = client.virtual_machines.get(
        resource_group,
        vm_name
    )

    expected_id = (
        f"/subscriptions/{subscription}"
        f"/resourceGroups/{resource_group}"
        f"/providers/Microsoft.Compute"
        f"/virtualMachines/{vm_name}"
    )

    require(
        vm.id and vm.id.lower() == expected_id.lower(),
        "Resource ID incorrecto"
    )

    initial = vm_state(
        client,
        resource_group,
        vm_name
    )

    result = {
        "provider": "azure",
        "target": target["name"],
        "tenant_id": tenant,
        "subscription_id": subscription,
        "resource_group": resource_group,
        "vm_name": vm_name,
        "action": action,
        "initial_state": initial,
        "final_state": initial,
        "changed": False,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat()
    }

    if action == "validate":
        result["status"] = "validated"
        return result

    if initial == "running":
        result["status"] = "already_in_state"
        return result

    require(
        initial in ("stopped", "deallocated", "starting"),
        f"Estado inicial no permitido: {initial}"
    )

    deadline = (
        time.monotonic()
        + policy["operation_timeout_seconds"]
    )

    if initial in ("stopped", "deallocated"):

        validate_operation(
            policy,
            target,
            "azure",
            action,
            subscription
        )

        poller = client.virtual_machines.begin_start(
            resource_group,
            vm_name
        )

        result["changed"] = True

        remaining = max(
            0, deadline - time.monotonic()
        )

        poller.wait(timeout=remaining)

        if not poller.done():
            result["status"] = "timeout"
            return result

        poller.result()

    while time.monotonic() < deadline:

        state = vm_state(
            client,
            resource_group,
            vm_name
        )

        result["final_state"] = state

        if state == "running":
            result["status"] = "successful"
            return result

        require(
            state in ("starting", "stopped", "deallocated"),
            f"Estado inesperado: {state}"
        )

        time.sleep(
            policy["polling_interval_seconds"]
        )

    result["status"] = "timeout"
    return result


if __name__ == "__main__":

    try:
        data = json.load(sys.stdin)

        result = execute(
            data["policy"],
            data["target"],
            data.get("action", "validate")
        )

        print(json.dumps(result))

        sys.exit(
            1 if result["status"] == "timeout" else 0
        )

    except Exception as exc:

        print(json.dumps({
            "provider": "azure",
            "status": "error",
            "error_type": type(exc).__name__,
            "message": (
                str(exc)
                if type(exc).__name__ == "PowerBlocked"
                else "Error durante la operacion Azure"
            )
        }))

        sys.exit(1)
