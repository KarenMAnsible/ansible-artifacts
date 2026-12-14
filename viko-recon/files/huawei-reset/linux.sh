#!/bin/bash
set -euo pipefail
export LC_ALL=C
main=/CloudrResetPwdAgent
alternate=/CloudResetPwdAgent
updater=/CloudResetPwdUpdateAgent
service=cloudResetPwdAgent
update_service=cloudResetPwdUpdateAgent
mode=$1

scan_jars() {
    local root
    for root in "$@"; do
        [[ ! -L "$root" ]] || { echo "Ruta de agente con enlace: $root" >&2; return 1; }
        if [[ -e "$root" ]]; then
            [[ -d "$root" ]] || return 1
            find -P "$root" -xdev -type f -iname '*log4j*.jar' -print
        fi
    done
}

report_services() {
    local unit
    for unit in "$service" "$update_service"; do
        printf '%s\n' "--- $unit ---"
        systemctl show "$unit" -p LoadState -p ActiveState -p SubState -p UnitFileState -p MainPID || true
    done
}

report_services
jars=$(scan_jars "$main" "$alternate" "$updater")
printf 'JAR Log4j antes:\n%s\n' "$jars"
[[ "$mode" == remediar ]] || exit 0

stage=$2
expected=$3
recover=$4
umask 077
exec 9>/run/viko-cloudresetpwd.lock
flock -n 9 || { echo 'Ya existe una remediación del agente en este servidor.' >&2; exit 1; }
trap 'echo "Falló la validación o el comando de la línea $LINENO." >&2; report_services' ERR

jars=$(scan_jars "$main" "$alternate" "$updater")
systemctl show --property=Version >/dev/null
actual=$(sha256sum "$stage/agent.zip")
[[ "$actual" == "$expected "* ]]
mkdir "$stage/extracted"
unzip -q "$stage/agent.zip" -d "$stage/extracted"
source_dir="$stage/extracted/CloudResetPwdAgent/CloudResetPwdAgent.Linux"
payload="$source_dir/CloudrResetPwdAgent"
[[ -f "$source_dir/setup.sh" && "$(cat "$source_dir/version")" == 3.1.31 ]]
package_jars=$(scan_jars "$source_dir")
[[ -z "$package_jars" ]]
approved_jar=$(sha256sum "$payload/lib/resetpwdagent.jar")
approved_digest=$(cut -d ' ' -f 1 <<< "$approved_jar")

matches_package() {
    [[ -f "$main/lib/resetpwdagent.jar" ]] &&
        [[ "$(sha256sum "$main/lib/resetpwdagent.jar")" == "$approved_digest "* ]]
}

wait_running() {
    local attempt
    for attempt in 1 2 3 4 5 6; do
        if systemctl is-active --quiet "$service" &&
           [[ "$(systemctl show -p MainPID --value "$service")" =~ ^[1-9][0-9]*$ ]] &&
           (cd "$main/bin" && timeout 15 ./cloudResetPwdAgent.script status); then
            return 0
        fi
        sleep 3
    done
    return 1
}

if [[ -n "$jars" || "$recover" == si ]]; then
    # Probar arquitectura y dependencias antes de bajar el agente.
    chmod u+x "$payload/depend/jre/bin/java"
    timeout 30 "$payload/depend/jre/bin/java" -version
    required_kib=$(du -sk "$payload" | awk '{ print $1 }')
    free_kib=$(df -Pk / | awk 'NR == 2 { print $4 }')
    [[ "$free_kib" -ge "$required_kib" ]]
    mounts=$(findmnt -rn -o TARGET)
    for root in "$main" "$alternate" "$updater"; do
        if awk -v root="$root" '$0 == root || index($0, root "/") == 1 { found=1 } END { exit !found }' <<< "$mounts"; then
            echo "Hay un punto de montaje dentro de $root." >&2
            exit 1
        fi
    done

    units=("$update_service" "$service")
    scripts=("$updater/bin/cloudResetPwdUpdateAgent.script" "$main/bin/cloudResetPwdAgent.script")
    if [[ ! -e "$main" && -e "$alternate" ]]; then
        scripts[1]="$alternate/bin/cloudResetPwdAgent.script"
    fi
    for i in 0 1; do
        unit="${units[i]}"
        script="${scripts[i]}"
        load_state=$(systemctl show -p LoadState --value "$unit" || true)
        if [[ "$load_state" != not-found ]]; then
            [[ "$load_state" == loaded && -x "$script" && ! -L "$script" ]]
            commands=$(systemctl show -p ExecStart --value "$unit")
            script_root=$(dirname "$script")
            [[ "$commands" == *"$script_root/"* ]] || { echo "Unidad con ruta inesperada: $unit" >&2; exit 1; }
        fi
    done

    echo CAMBIO=SI
    for i in 0 1; do
        unit="${units[i]}"
        if [[ "$(systemctl show -p LoadState --value "$unit" || true)" != not-found ]]; then
            timeout 90 systemctl stop "$unit"
            script="${scripts[i]}"
            (cd "$(dirname "$script")" && timeout 120 "$script" remove)
            systemctl daemon-reload
            [[ "$(systemctl show -p LoadState --value "$unit" || true)" == not-found ]]
        fi
    done

    rm -rf --one-file-system -- "$main" "$alternate" "$updater"
    install_rc=0
    (cd "$source_dir" && timeout 180 /bin/sh setup.sh) || install_rc=$?
    echo "Código del instalador: $install_rc"
    [[ "$install_rc" != 124 && "$install_rc" != 137 ]]
    matches_package
    [[ "$(systemctl show -p LoadState --value "$service" || true)" == loaded ]]
    chmod 700 "$main/bin/cloudResetPwdAgent.script" "$main/bin/wrapper"
    chmod 600 "$main"/lib/*
elif ! matches_package; then
    echo 'SIN_HALLAZGO_DEL_AGENTE: no se cambió el equipo.'
    exit 0
fi

if ! systemctl is-enabled --quiet "$service"; then
    echo CAMBIO=SI
    systemctl enable "$service"
fi
if ! systemctl is-active --quiet "$service"; then
    echo CAMBIO=SI
    for attempt in 1 2 3; do
        echo "Intento de arranque $attempt de 3."
        systemctl reset-failed "$service" || true
        if timeout 60 systemctl start "$service" && wait_running; then
            break
        fi
        sleep 3
    done
fi
wait_running
sleep 10
wait_running
systemctl is-enabled --quiet "$service"
[[ "$(systemctl show -p LoadState --value "$update_service" || true)" == not-found ]]
jars=$(scan_jars "$main" "$alternate" "$updater")
printf 'JAR Log4j después:\n%s\n' "$jars"
[[ -z "$jars" ]]
matches_package
report_services
echo 'SERVICIO_VERIFICADO: cloudResetPwdAgent activo y habilitado; sin JAR Log4j en rutas del agente.'
