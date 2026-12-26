#!/usr/bin/env python3

import json
import sys
from collections import Counter


SUCCESS_STATES = {
    "validate": {"validated"},
    "start": {"successful", "already_in_state"},
    "stop": {"successful", "already_in_state"}
}

FAILURE_STATES = {
    "blocked",
    "timeout",
    "error"
}


def summarize(action, expected_targets, results):

    if action not in SUCCESS_STATES:
        raise ValueError("Operacion desconocida")

    if not isinstance(expected_targets, list):
        raise ValueError("Objetivos invalidos")

    if not isinstance(results, list):
        raise ValueError("Resultados invalidos")

    if any(
        not isinstance(name, str) or not name.strip()
        for name in expected_targets
    ):
        raise ValueError("Nombre de objetivo invalido")

    if len(set(expected_targets)) != len(expected_targets):
        raise ValueError("Objetivos duplicados")

    allowed_success = SUCCESS_STATES[action]

    summary = {
        "action": action,
        "targets": len(expected_targets),
        "successful_targets": 0,
        "failed_targets": 0,
        "status": "error",
        "counts": {},
        "results": []
    }

    if not expected_targets and not results:

        summary["status"] = (
            "no_targets"
            if action == "validate"
            else "blocked"
        )

        summary["message"] = (
            "No existen servidores habilitados"
        )

        return summary

    if any(not isinstance(r, dict) for r in results):
        summary["message"] = "Respuesta individual invalida"
        return summary

    names = [r.get("target") for r in results]

    if any(not isinstance(name, str) for name in names):
        summary["message"] = "Resultado sin servidor identificado"
        return summary

    integrity_error = (
        Counter(names) != Counter(expected_targets)
    )

    if integrity_error:

        summary["message"] = (
            "Resultados faltantes, duplicados "
            "o fuera del alcance"
        )

        summary["integrity_error"] = True

        summary["missing_targets"] = [
            name for name in expected_targets
            if name not in names
        ]

        summary["duplicate_targets"] = [
            name for name, count in Counter(names).items()
            if count > 1
        ]

        summary["unexpected_targets"] = [
            name for name in names
            if name not in expected_targets
        ]

        summary["unverified_results"] = results

        results = [
            result for result in results
            if result["target"] in expected_targets
            and names.count(result["target"]) == 1
        ]

        verified_names = {
            result["target"] for result in results
        }

        results += [
            {
                "target": name,
                "status": "error",
                "initial_state": "unknown",
                "final_state": "unknown",
                "changed": None,
                "message": "Resultado faltante o ambiguo"
            }
            for name in expected_targets
            if name not in verified_names
        ]

    normalized = []

    for original in results:

        result = dict(original)

        status = result.get("status")

        if (
            not isinstance(status, str)
            or status not in allowed_success | FAILURE_STATES
        ):
            result["status"] = "error"
            result["message"] = "Estado incompatible con la operacion"

        if (
            action in ("start", "stop")
            and result["status"] in allowed_success
        ):

            final_state = result.get("final_state")

            expected_states = (
                {"running"}
                if action == "start"
                else {"stopped", "deallocated"}
            )

            if final_state not in expected_states:

                result["status"] = "error"
                result["message"] = (
                    "Estado final no confirma la operacion"
                )

        normalized.append(result)

    counts = Counter(
        r["status"] for r in normalized
    )

    successes = sum(
        counts.get(status, 0)
        for status in allowed_success
    )

    failures = len(normalized) - successes

    summary.update({
        "successful_targets": successes,
        "failed_targets": failures,
        "counts": dict(counts),
        "results": normalized
    })

    if failures == 0:

        if action == "validate":
            summary["status"] = "validated"

        elif counts.get("already_in_state") == len(normalized):
            summary["status"] = "already_in_state"

        else:
            summary["status"] = "successful"

    elif successes > 0:
        summary["status"] = "partial"

    elif len(counts) == 1:
        summary["status"] = next(iter(counts))

    else:
        summary["status"] = "error"

    if integrity_error:
        summary["status"] = "error"

    return summary


if __name__ == "__main__":

    try:

        data = json.load(sys.stdin)

        summary = summarize(
            data["action"],
            data["expected_targets"],
            data["results"]
        )

        print(json.dumps(summary))

        sys.exit(
            0 if summary["status"] in (
                "validated",
                "successful",
                "already_in_state",
                "no_targets"
            ) else 1
        )

    except Exception as exc:

        print(json.dumps({
            "status": "error",
            "error_type": type(exc).__name__,
            "message": "Error al consolidar resultados Cloud"
        }))

        sys.exit(1)
