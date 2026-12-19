#!/bin/bash
export LC_ALL=C
set -o pipefail
for tool in base64 tr find ps head; do command -v "$tool" >/dev/null || exit 5; done
emit() { printf 'VIKO_SAP_LEGACY\t%s\t%s\n' "$1" "$(printf '%s' "$2" | base64 | tr -d '\n')"; }
ps -eo comm= | while read -r name; do
 case "$name" in disp+work|icman|gwrd|sapwebdisp|sapftp|sapxpg|saprouter|sapstartsrv|hdbindexserver|hdbnameserver|hdbdaemon|jstart|jcontrol|xscontroller|xsuaaserver|webiserver|wiqt|sap_bobj) emit PROCESS "$name";; esac
done
for root in /usr/sap /sapmnt /hana/shared /opt/sap /opt/SAP /opt/sapbusinessobjects "$@"; do
 case "$root" in /*) ;; *) continue;; esac
 [ -d "$root" ] && [ ! -L "$root" ] || continue
 [ "$(cd -P -- "$root" && pwd -P)" != / ] || continue
 emit ROOT "$root"
 find "$root" -xdev -maxdepth 6 \( -type d \( -iname data -o -iname log -o -iname logs -o -iname trace -o -iname backup -o -iname backups -o -iname work -o -iname trans \) -prune \) -o -type f \( -name 'disp+work' -o -name icman -o -name gwrd -o -name sapwebdisp -o -name saprouter -o -name sapftp -o -name sapxpg -o -name hdbindexserver -o -name hdbnameserver -o -name sapstartsrv \) -print0 2>/dev/null | while IFS= read -r -d '' path; do emit FILE "$path"; done
 done
