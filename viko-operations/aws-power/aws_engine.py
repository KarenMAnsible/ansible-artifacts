#!/usr/bin/env python3

import sys
import json
import time
from pathlib import Path
from datetime import datetime, timezone

import boto3
from botocore.config import Config

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "common")
)

from power_guard import validate_operation, require


def instance_state(client, instance_id):

    response = client.describe_instances(
        InstanceIds=[instance_id]
    )

    instances = [
        instance
        for reservation in response["Reservations"]
        for instance in reservation["Instances"]
    ]

    require(
        len(instances) == 1,
        "Identificacion de instancia ambigua"
    )

    instance = instances[0]

    require(
        instance["InstanceId"] == instance_id,
        "Instance ID incorrecto"
    )

    return instance["State"]["Name"]


def execute(policy, target, action="validate"):

    require(
        action in ("validate", "stop"),
        "AWS solo permite consulta y apagado"
    )

    region = target.get("region")
    instance_id = target.get("instance_id")

    require(region, "Region no configurada")
    require(instance_id, "Instance ID no configurado")

    config = Config(
        connect_timeout=10,
        read_timeout=20,
        retries={"total_max_attempts": 2}
    )

    session = boto3.Session(region_name=region)

    sts = session.client("sts", config=config)
    ec2 = session.client("ec2", config=config)

    account = sts.get_caller_identity()["Account"]

    validate_operation(
        policy,
        target,
        "aws",
        action,
        account
    )

    initial = instance_state(ec2, instance_id)

    result = {
        "provider": "aws",
        "target": target["name"],
        "account_id": account,
        "region": region,
        "instance_id": instance_id,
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

    if initial == "stopped":
        result["status"] = "already_in_state"
        return result

    require(
        initial in ("running", "stopping"),
        f"Estado inicial no permitido: {initial}"
    )

    if initial == "running":

        validate_operation(
            policy,
            target,
            "aws",
            action,
            account
        )

        ec2.stop_instances(
            InstanceIds=[instance_id],
            Force=False,
            Hibernate=False
        )

        result["changed"] = True

    deadline = (
        time.monotonic()
        + policy["operation_timeout_seconds"]
    )

    while time.monotonic() < deadline:

        state = instance_state(ec2, instance_id)

        result["final_state"] = state

        if state == "stopped":
            result["status"] = "successful"
            return result

        require(
            state in ("running", "stopping"),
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
            "provider": "aws",
            "status": "error",
            "error_type": type(exc).__name__,
            "message": (
                str(exc)
                if type(exc).__name__ == "PowerBlocked"
                else "Error durante la operacion AWS"
            )
        }))

        sys.exit(1)

