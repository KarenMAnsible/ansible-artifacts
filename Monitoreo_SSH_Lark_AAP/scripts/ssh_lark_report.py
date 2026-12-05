#!/usr/bin/env python3
"""Resume eventos SSH de journalctl y publica el resultado en un bot de Lark."""

import base64
import collections
import datetime
import hashlib
import hmac
import ipaddress
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request


IP = re.compile(r"\bfrom\s+(\S+)|\brhost=(\S+)")
EVENT = re.compile(r"\bsshd(?:\[\d+\])?:\s+(.*)$", re.I)
FAIL = re.compile(r"\bFailed (?:password|publickey|keyboard-interactive)\b|maximum authentication attempts exceeded", re.I)
SUCCESS = re.compile(r"\bAccepted (?:password|publickey|keyboard-interactive(?:/pam)?)\b", re.I)
INVALID = re.compile(r"\bInvalid user\b", re.I)
STAMP = re.compile(r"^(\S+)\s+")


def valid_ip(raw):
    if not raw:
        return None
    try:
        return str(ipaddress.ip_address(raw.strip("[](),")))
    except ValueError:
        return None


def extract_ip(message):
    found = IP.search(message)
    return valid_ip((found.group(1) or found.group(2)) if found else None)


def listed_source(line, sources):
    """Detecta una IP completa en salidas de who/last, sin coincidencias parciales."""
    return any(valid_ip(word) in sources for word in line.split())


def summarize(payload):
    host = payload["host"]
    hours = int(payload["hours"])
    authorized = {valid_ip(ip) for ip in payload.get("authorized_sources", [])}
    authorized.discard(None)
    failed = collections.Counter()
    accepted = collections.Counter()
    invalid = collections.Counter()
    first = {}
    last = {}
    rows = 0
    for line in payload["journal"].splitlines():
        hit = EVENT.search(line)
        if not hit:
            continue
        rows += 1
        message = hit.group(1)
        ip = extract_ip(message)
        if not ip:
            continue
        timestamp = STAMP.match(line)
        timestamp = timestamp.group(1) if timestamp else "sin fecha"
        if FAIL.search(message):
            failed[ip] += 1
        elif SUCCESS.search(message):
            accepted[ip] += 1
        elif INVALID.search(message):
            invalid[ip] += 1
        else:
            continue
        first.setdefault(ip, timestamp)
        last[ip] = timestamp

    lines = [
        "VIKO SSH | Revisión temporal",
        "Servidor: {} | Últimas {} h | Hora del reporte: {} UTC".format(
            host, hours, datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M")
        ),
    ]
    if payload.get("job_id"):
        lines.append("AAP job: {}".format(payload["job_id"]))
    if rows == 0:
        lines.append("ATENCIÓN: journalctl no devolvió eventos de sshd/ssh. Verificar acceso, retención y origen de los logs; no se puede concluir que no hubo intentos.")
    else:
        ips = sorted(set(failed) | set(invalid) | (set(accepted) - authorized), key=lambda ip: (-failed[ip], -accepted[ip], ip))
        accepted_aap = sum(accepted[ip] for ip in authorized)
        accepted_review = sum(count for ip, count in accepted.items() if ip not in authorized)
        lines.append("IPs para revisión: {} | fallos SSH explícitos: {} | accesos aceptados fuera de AAP: {}".format(
            len(ips), sum(failed.values()), accepted_review
        ))
        lines.append("Accesos aceptados desde AAP (detalle omitido): {}".format(accepted_aap))
        lines.append("IP | fallos | usuario inválido | aceptados | primer/último evento")
        for ip in ips:
            lines.append("{} | {} | {} | {} | {} / {}".format(
                ip, failed[ip], invalid[ip], accepted[ip], first[ip], last[ip]
            ))
        if not ips:
            lines.append("Sin IPs para revisión; comprobar disponibilidad del journal en la salida del job.")
    # Si la misma IP autorizada muestra fallos, dejar de ocultar sus sesiones.
    quiet_sources = authorized - set(failed) - set(invalid)
    session_lines = payload["sessions"].splitlines()
    session_review = [line for line in session_lines if not listed_source(line, quiet_sources)]
    lines.append("Sesiones visibles ahora (who -u; omitiendo AAP sin fallos):")
    lines.extend(session_review[:12] or ["Ninguna adicional visible en who."])
    lines.append("Sesiones de AAP omitidas: {}".format(len(session_lines) - len(session_review)))
    lines.append("Últimas sesiones en wtmp (last -i; no limitadas a {} h; omitiendo AAP sin fallos):".format(hours))
    history_lines = [line for line in payload["history"].splitlines() if line.strip() and not line.startswith("wtmp begins")]
    history_review = [line for line in history_lines if not listed_source(line, quiet_sources)]
    lines.extend(history_review[:10] or ["Sin sesiones adicionales entre las últimas entradas."])
    lines.append("Sesiones históricas de AAP omitidas: {}".format(len(history_lines) - len(history_review)))
    lines.append("Los fallos son eventos explícitos, no intentos únicos; 'usuario inválido' puede referirse al mismo intento. who/last dependen de utmp/wtmp. Revisar las IP antes de bloquear.")
    return "\n".join(lines)


def send(message):
    url = os.environ.get("LARK_WEBHOOK_URL", "")
    target = urllib.parse.urlsplit(url)
    if target.scheme != "https" or target.hostname != "open.larksuite.com" or not target.path.startswith("/open-apis/bot/v2/hook/"):
        raise ValueError("La credencial de Lark no contiene una URL válida del bot personalizado")
    if len(message) > 15000:
        message = message[:14500] + "\n... Mensaje recortado; consultar el reporte completo en la salida del job AAP."
    data = {"msg_type": "text", "content": {"text": message}}
    secret = os.environ.get("LARK_SIGNING_SECRET")
    if secret:
        timestamp = str(int(time.time()))
        sign = hmac.new((timestamp + "\n" + secret).encode(), digestmod=hashlib.sha256).digest()
        data.update(timestamp=timestamp, sign=base64.b64encode(sign).decode())
    request = urllib.request.Request(url, data=json.dumps(data, ensure_ascii=False).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=15) as response:
        result = json.load(response)
    if result.get("code") != 0:
        raise RuntimeError("Lark rechazó el mensaje: {}".format(result.get("msg", "error sin detalle")))
    print("Mensaje aceptado por Lark")


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["report"]:
            print(summarize(json.load(sys.stdin)))
        elif sys.argv[1:] == ["send"]:
            send(sys.stdin.read())
        else:
            raise ValueError("Usar report o send")
    except Exception as exc:
        print("Error en informe/entrega SSH: {}".format(exc), file=sys.stderr)
        sys.exit(1)
