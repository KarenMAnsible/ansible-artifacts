#!/bin/bash

export LC_ALL=C
set -o pipefail

emit() {
    printf 'VIKO_LEGACY\t%s\t%s\t%s\n' \
        "$1" \
        "$(printf '%s' "$2" | base64 | tr -d '\n')" \
        "$(printf '%s' "${3:-}" | base64 | tr -d '\n')"
}

for tool in timeout base64 head tr; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf 'VIKO_MISSING:%s\n' "$tool"
        exit 5
    fi
done

max_archives="$1"
max_bytes="$2"
shift 2

roots=()
excludes=()

while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do
    roots+=("$1")
    shift
done

[ "$#" -gt 0 ] && shift
excludes=("$@")

emit HOST "$(hostname)"
# Query only the runtime binaries resolved in PATH; no application startup.
if command -v php >/dev/null 2>&1; then
    v=$(timeout 5 php -n -v 2>/dev/null | head -n 1)
    [[ "$v" =~ ^PHP[[:space:]]+([0-9]+\.[0-9]+\.[0-9]+) ]] && emit PHP_RUNTIME "$(command -v php)" "${BASH_REMATCH[1]}"
fi
if command -v java >/dev/null 2>&1; then
    v=$(timeout 5 java -version 2>&1 | head -n 1)
    [ -n "$v" ] && emit JAVA_RUNTIME "$(command -v java)" "$v"
fi
if command -v rpm >/dev/null 2>&1; then
    timeout 15 rpm -qa --qf '%{NAME}\t%{VERSION}\n' 2>/dev/null | while IFS=$'\t' read -r name version; do
        case "$name" in php|php[0-9]*|php-*|java-*-openjdk*|jdk*|jre*) emit PACKAGE "$name" "$version";; esac
    done
elif command -v dpkg-query >/dev/null 2>&1; then
    timeout 15 dpkg-query -W -f='${Package}\t${Version}\t${Status}\n' 2>/dev/null | while IFS=$'\t' read -r name version status; do
        [ "$status" = 'install ok installed' ] || continue
        case "$name" in php|php[0-9]*|php-*|openjdk-*|default-jre*|default-jdk*) emit PACKAGE "$name" "$version";; esac
    done
fi

# Archive tooling is optional for runtime/package evidence.
for tool in find unzip grep awk stat; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf 'VIKO_MISSING:%s\n' "$tool"
        exit 5
    fi
done

scan_paths() {
    for root in "${roots[@]}"; do
        if [ -L "$root" ]; then
            printf 'E%s\0' "$root"
            continue
        fi

        if [ ! -d "$root" ]; then
            printf 'A%s\0' "$root"
            continue
        fi

        prune=()
        for ex in "${excludes[@]}"; do
            if [ "${#prune[@]}" -gt 0 ]; then
                prune+=("-o")
            fi
            prune+=("-path" "$ex" "-o" "-path" "$ex/*")
        done

        if [ "${#prune[@]}" -gt 0 ]; then
            find "$root" -xdev \
                \( "${prune[@]}" \) -prune -o \
                -type f \
                \( -iname '*.jar' -o -iname '*.war' \
                   -o -iname '*.ear' -o -iname '*.zip' \) \
                -printf 'F%p\0' 2>/dev/null
        else
            find "$root" -xdev -type f \
                \( -iname '*.jar' -o -iname '*.war' \
                   -o -iname '*.ear' -o -iname '*.zip' \) \
                -printf 'F%p\0' 2>/dev/null
        fi

        if [ "$?" -eq 0 ]; then
            printf 'C%s\0' "$root"
        else
            printf 'E%s\0' "$root"
        fi
    done
}

scan_paths | (
    count=0

    while IFS= read -r -d '' record; do
        kind="${record:0:1}"
        path="${record:1}"

        case "$kind" in
            A) emit ABSENT "$path"; continue ;;
            C) emit COMPLETED "$path"; continue ;;
            E) emit ERROR "$path" "ruta_no_recorrida"; continue ;;
        esac

        count=$((count + 1))

        if [ "$count" -gt "$max_archives" ]; then
            emit LIMIT "$path" "limite_archivos_comprimidos"
            break
        fi

        size=$(stat -c '%s' -- "$path" 2>/dev/null)

        if [ -z "$size" ] || [ "$size" -gt "$max_bytes" ]; then
            emit ERROR "$path" "archivo_no_legible_o_excede_tamano"
            continue
        fi

        entries=$(timeout 10 unzip -Z1 "$path" \
            </dev/null 2>/dev/null | head -c 1048577)

        if [ "$?" -ne 0 ] || [ "${#entries}" -gt 1048576 ]; then
            emit ERROR "$path" "zip_no_inspeccionado"
            continue
        fi

        emit SCANNED "$path"

        if grep -qE '(^|/)org/apache/logging/log4j/core/Logger\.class$' <<< "$entries"; then
            jndi=no
            if grep -qE '(^|/)org/apache/logging/log4j/core/lookup/JndiLookup\.class$' <<< "$entries"; then
                jndi=yes
            fi

            pom='META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties'
            version=""

            if grep -Fxq "$pom" <<< "$entries"; then
                props=$(timeout 5 unzip -p "$path" "$pom" \
                    </dev/null 2>/dev/null | head -c 16385)

                if [ "$?" -eq 0 ] && [ "${#props}" -le 16384 ] &&
                    grep -Fxq 'groupId=org.apache.logging.log4j' <<< "$props" &&
                    grep -Fxq 'artifactId=log4j-core' <<< "$props"; then
                    version=$(awk -F= '$1=="version"{print $2;exit}' <<< "$props")
                fi
            fi

            emit CORE "$path" "$jndi|$version"
        fi

        if grep -qE '(^|/)org/apache/log4j/Logger\.class$' <<< "$entries"; then
            emit LOG4J1 "$path"
        fi

        if grep -qE '(^|/)org/apache/struts2/dispatcher/Dispatcher\.class$' <<< "$entries"; then
            version=""
            pom='META-INF/maven/org.apache.struts/struts2-core/pom.properties'
            if grep -Fxq "$pom" <<< "$entries"; then
                props=$(timeout 5 unzip -p "$path" "$pom" </dev/null 2>/dev/null | head -c 16385)
                if [ "$?" -eq 0 ] && [ "${#props}" -le 16384 ] && grep -Fxq 'groupId=org.apache.struts' <<< "$props" && grep -Fxq 'artifactId=struts2-core' <<< "$props"; then
                    version=$(awk -F= '$1=="version"{print $2;exit}' <<< "$props")
                fi
            fi
            emit STRUTS "$path" "$version"
        fi
        if grep -qE '(^|/)org/apache/catalina/util/ServerInfo\.properties$' <<< "$entries"; then
            version=""
            props=$(timeout 5 unzip -p "$path" 'org/apache/catalina/util/ServerInfo.properties' </dev/null 2>/dev/null | head -c 16385)
            if [ "$?" -eq 0 ] && [ "${#props}" -le 16384 ]; then
                version=$(awk -F= '$1=="server.number"{print $2;exit}' <<< "$props")
            fi
            emit TOMCAT "$path" "$version"
        fi
        if grep -qiE '\.(jar|war|ear|zip)$' <<< "$entries"; then
            emit ERROR "$path" "contenido_anidado_pendiente"
        fi
    done
)
