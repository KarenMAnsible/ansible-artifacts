#!/bin/bash
set -euo pipefail
umask 077
exec 9>/run/lock/viko-remediation.lock
flock -n 9 || { echo ESTADO=BLOQUEADO; exit 1; }
reboot_status() {
 if [ -f /var/run/reboot-required ]; then echo SI; else echo NO_DETERMINADO; fi
}
echo REINICIO_PREVIO=$(reboot_status)
trap 'echo REINICIO_POSTERIOR=$(reboot_status)' EXIT

detected=0

if command -v rpm >/dev/null; then
    if rpm -qa | grep -i instana; then
        detected=1
    fi
fi

if command -v dpkg-query >/dev/null; then
    if dpkg-query -W '*instana*' 2>/dev/null; then
        detected=1
    fi
fi

if command -v systemctl >/dev/null; then
    units=$(systemctl list-unit-files --no-legend)
    if grep -i instana <<< "$units"; then
        detected=1
    fi
else
    echo ESTADO=DETECCION_INCOMPLETA
    exit 1
fi

if pgrep -f '[i]nstana-agent' >/dev/null; then
    detected=1
fi

for root in /opt /etc /var/lib /var/log /usr/local /run; do
    [ -d "$root" ] || continue
    paths=$(find "$root" -maxdepth 3 -iname '*instana*' -print)
    if [ -n "$paths" ]; then
        printf '%s\n' "$paths"
        detected=1
    fi
done

if [ "$detected" -eq 0 ]; then
    echo SERVICIOS_RESIDUALES=0
    echo PAQUETES_RESIDUALES=0
    echo CARPETAS_RESIDUALES=0
    echo PROCESOS_RESIDUALES=0
    echo ESTADO=AGENTE_NO_DETECTADO
    echo REMEDIACION_EJECUTADA=NO
    exit 0
fi

echo ESTADO=AGENTE_O_RESIDUOS_DETECTADOS
echo ACCION=PENDIENTE_VALIDAR_LIMPIEZA_LINUX
exit 1

if command -v rpm >/dev/null && rpm -q instana-agent; then
 echo MECANISMO=RPM
 rpm -e instana-agent
elif command -v dpkg-query >/dev/null && [ "$(dpkg-query -W -f='${Status}' instana-agent 2>/dev/null || true)" = 'install ok installed' ]; then
 echo MECANISMO=DEB
 dpkg --remove instana-agent
else
 echo ESTADO=PAQUETE_NO_DETECTADO_REVISAR_INSTALACION_MANUAL
fi
if command -v systemctl >/dev/null; then
 systemctl list-unit-files --no-legend | grep -i instana || true
 if systemctl is-active --quiet instana-agent; then echo ESTADO=SERVICIO_RESIDUAL; exit 1; fi
fi
if command -v pgrep >/dev/null && pgrep -f '[i]nstana-agent' >/dev/null; then echo ESTADO=PROCESO_RESIDUAL; exit 1; fi
if command -v rpm >/dev/null && rpm -q instana-agent >/dev/null 2>&1; then exit 1; fi
if command -v dpkg-query >/dev/null && [ "$(dpkg-query -W -f='${Status}' instana-agent 2>/dev/null || true)" = 'install ok installed' ]; then exit 1; fi
echo ESTADO=PAQUETE_AUSENTE_VERIFICAR_RESIDUOS
