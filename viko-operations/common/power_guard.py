#!/usr/bin/env python3

from datetime import datetime
from zoneinfo import ZoneInfo


class PowerBlocked(Exception):
    pass


def require(condition, message):
    if not condition:
        raise PowerBlocked(message)


def validate_operation(
    policy,
    target,
    provider,
    action,
    actual_account,
    now=None
):
    require(
        provider in ("aws", "azure"),
        "Proveedor no permitido"
    )

    require(
        action in ("validate", "start", "stop"),
        "Operacion no permitida"
    )

    account_key = (
        "account_id" if provider == "aws"
        else "subscription_id"
    )

    expected = target.get(account_key)

    require(
        bool(expected),
        "Cuenta o suscripcion no configurada"
    )

    require(
        str(expected).lower() == str(actual_account).lower(),
        "Cuenta o suscripcion incorrecta"
    )

    if action == "validate":
        return

    require(
        policy.get("production_enabled") is True,
        "Operaciones de produccion deshabilitadas"
    )

    require(
        target.get("enabled") is True,
        "Servidor deshabilitado"
    )

    require(
        target.get("authorization_ref"),
        "Autorizacion no registrada"
    )

    require(
        (provider, action) in (
            ("aws", "stop"),
            ("azure", "start")
        ),
        "Operacion no autorizada para este proveedor"
    )

    require(
        target.get(f"automatic_{action}") is True,
        "Operacion automatica deshabilitada"
    )

    require(
        not target.get("force_stop", False),
        "Apagado forzado prohibido"
    )

    timezone = (
        target.get("timezone")
        or policy.get("timezone")
    )

    require(timezone, "Zona horaria no configurada")

    tz = ZoneInfo(timezone)

    current = (
        datetime.now(tz)
        if now is None
        else now.astimezone(tz)
    )

    days = target.get("schedule_days", [])

    require(
        current.isoweekday() in days,
        "Dia no autorizado"
    )

    time_key = (
        "shutdown_time"
        if action == "stop"
        else "startup_time"
    )

    if provider == "azure" and action == "start":

        require(
            timezone == "America/Mexico_City",
            "Zona horaria Azure no autorizada"
        )

        require(
            target.get(time_key) == "08:25",
            "Horario Azure no autorizado"
        )

        grace = policy.get("startup_grace_minutes", 1)

        require(
            type(grace) is int and 1 <= grace <= 5,
            "Tolerancia de horario invalida"
        )

        require(
            current.isoweekday() in (1, 2, 3, 4, 5),
            "Dia Azure no autorizado"
        )

        scheduled = current.replace(
            hour=8,
            minute=25,
            second=0,
            microsecond=0
        )

        elapsed = (current - scheduled).total_seconds()

        require(
            0 <= elapsed < grace * 60,
            "Fuera del horario autorizado"
        )

    else:

        require(
            current.strftime("%H:%M") == target.get(time_key),
            "Fuera del horario autorizado"
        )

