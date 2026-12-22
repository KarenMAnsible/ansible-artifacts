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
echo ESTADO=REQUIERE_VALIDACION_SAP
command -v java || true
if command -v java >/dev/null; then java -version 2>&1 || true; readlink -f "$(command -v java)" || true; fi
if command -v rpm >/dev/null; then rpm -qa | grep -Ei 'java|jdk|jre|sapmachine' || true; fi
if command -v dpkg-query >/dev/null; then dpkg-query -W | grep -Ei 'java|jdk|jre|sapmachine' || true; fi
ps -eo pid,comm | grep -i java || true
for d in /usr/sap /sapmnt /opt /usr/lib/jvm; do
 [ ! -d "$d" ] || find "$d" -xdev -type f -name java -print 2>/dev/null || true
done
echo ACTUALIZACION=NO_EJECUTADA_SIN_MATRIZ_APROBADA
echo REINICIO_APLICACION=NO_DETERMINADO
