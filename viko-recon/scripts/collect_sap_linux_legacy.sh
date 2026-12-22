#!/bin/bash
export LC_ALL=C
set -o pipefail
for tool in base64 tr find ps head; do command -v "$tool" >/dev/null || exit 5; done
emit() { printf 'VIKO_SAP_LEGACY\t%s\t%s\n' "$1" "$(printf '%s' "$2" | base64 | tr -d '\n')"; }
query_versions="$1"
shift
if [ "$query_versions" = true ] && command -v timeout >/dev/null; then
 count=0
 for dir in /usr/sap/[A-Z][A-Z0-9][A-Z0-9]/*[0-9][0-9]; do
  [ -d "$dir" ] || continue
  sid=${dir%/*}; sid=${sid##*/}; inst=${dir##*/}; nr=${inst: -2}
  [[ "$inst" =~ ^(D|DVEBMGS|ASCS|SCS|ERS|J|JC|HDB|W)[0-9]{2}$ ]] || continue
  count=$((count+1)); [ "$count" -le 20 ] || break
  exe="$dir/exe/sapcontrol"
  [ -x "$exe" ] || exe=/usr/sap/hostctrl/exe/sapcontrol
  [ -x "$exe" ] || continue
  output=$(timeout 10 "$exe" -nr "$nr" -function GetVersionInfo 2>/dev/null | head -c 65537)
  [ "$?" -eq 0 ] && [ "${#output}" -le 65536 ] || continue
  grep -qx 'OK' <<< "$output" || continue
  while IFS= read -r line; do
   [[ "$line" == *,* ]] && emit VERSION "$sid|$nr|$line"
  done <<< "$output"
 done
fi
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

# Inventario adicional acotado; no ejecutar binarios encontrados.
for root in /usr/sap /sapmnt /hana/shared /opt/sap /opt/SAP /opt/sapbusinessobjects "$@"; do
 [ -d "$root" ] && [ ! -L "$root" ] || continue
 case "$root" in /*) ;; *) continue;; esac
 [ "$(cd -P -- "$root" && pwd -P)" != / ] || continue
 find "$root" -xdev -maxdepth 8 -type f \( -name java -o -iname 'log4j-core*.jar' -o -iname '*.war' -o -name release -o -iname RELEASE-NOTES \) -print0 2>/dev/null | (
 n=0
 while IFS= read -r -d '' path; do
 n=$((n+1)); [ "$n" -le 200 ] || break
 case "${path##*/}" in
 java) emit JAVA "$path";;
 release|RELEASE-NOTES|release-notes) emit META "$path"
 if [ -r "$path" ]; then
  while IFS= read -r line; do
   case "$line" in JAVA_VERSION=*|IMPLEMENTOR=*|SAPJVM_VERSION=*|Apache\ Tomcat\ Version*) emit METAV "$(printf '%s\n%s' "$path" "$line")";; esac
  done < <(head -c 16384 "$path")
 fi;;
 *) emit ARCHIVE "$path"
 if [[ "${path##*/}" == log4j-core*.jar ]] && command -v unzip >/dev/null && command -v timeout >/dev/null; then
  listing=$(timeout 5 unzip -Z -1 "$path" 2>/dev/null | head -c 1048577)
  if [ "$?" -eq 0 ] && [ "${#listing}" -lt 1048576 ]; then
   if grep -Fxq 'org/apache/logging/log4j/core/lookup/JndiLookup.class' <<< "$listing"; then v=SI; else v=NO; fi
   emit ZIPV "$(printf '%s\nJndiLookup=%s' "$path" "$v")"
  fi
 fi;;
 esac
 done
 )
done
