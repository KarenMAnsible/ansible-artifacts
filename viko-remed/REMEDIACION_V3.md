# VIKO | Remediación universal V3 (piloto, 17-dic-2026)

Entrada nueva: `viko-remed/remediacion_universal_v3.yml`. Las plantillas anteriores
no cambian de entrada ni de defaults. No se modifica el Vault, inventario, ni
catálogo de assessment. Las tareas Huawei existentes reciben únicamente una
comprobación opcional de hash aprobado, desactivada si no se define la variable.

## Alcance real

| Familia | PLAN | APPLY |
|---|---|---|
| php | Reconocimiento del catálogo, plan de paquetes Linux por rama y candidatos locales | Debian/Ubuntu apt, solo paquetes concretos obtenidos del plan; RHEL/SUSE y Windows quedan en revisión |
| windows_update | Buscar KB concretos en Windows Update/WSUS y validar disco | Instalar los KB aprobados, reinicio del módulo solo con permiso |
| huawei_cloudreset | Diagnóstico de agente existente y referencia de ZIP/hash oficial | Reinstalación Huawei Windows/Linux, validación de hash antes de intervenir y nuevo assessment Log4j |
| log4j, struts | Reconocimiento por familia, versión y ruta, recomendación de proveedor | No habilitado para cambios genéricos de JAR |
| tomcat, java | Reconocimiento auxiliar de Log4j/Struts y requisitos de su producto | No habilitado; no identifica exhaustivamente Tomcat/JVM |
| sap | Referencia al Assessment SAP y notas SAP | No habilitado; requiere aprobación SAP y paquete específico |

No todas las vulnerabilidades se corrigen con Windows Update. Elegir el KB
exacto a partir del advisory Microsoft, producto, build y aplicabilidad.
No se mapea un CVE a un KB por similitud de nombre. Para SAP/Java/Struts/Log4j
embebido actualizar el producto propietario con el procedimiento que soporte su
fabricante, no sustituir indiscriminadamente bibliotecas. La ruta de Huawei
reutiliza el instalador regional ya probado. En Linux sus comprobaciones
internas siguen siendo limitadas; el nuevo reconocimiento posterior conserva
cobertura y versiones. Un servicio Huawei terminado normalmente (Stopped) no
equivale a Running permanente; se conserva el estado observado.

## Plantillas AAP

Crear dos nuevas plantillas (no cambiar las existentes antes del piloto):
* Remediación Universal V3 - Password: inventario Assessment-Servidores,
  proyecto Reconocimiento-Vulnerabilidades-VIKO, playbook indicado, credencial
  Vault VIKO - Vault Accesos; remed_access_mode: password.
* Remediación Universal V3 - Key: mismo inventario/proyecto/playbook,
  credencial Vault y Machine con la llave correspondiente a este alias;
  remed_access_mode: key. El usuario/puerto se obtienen del Vault. No se
  seleccionan credenciales Machine automáticamente por nombre.

Ambas: tipo Ejecutar, Forks 1, permitir concurrencia solo para **hosts distintos**,
sin fraccionamiento de tareas (1), nivel 0, mismo EE que las plantillas que
funcionan, timeout 3600 para plan; para Windows apply con reinicio reservar una
ventana y timeout acordes (por ejemplo, 7200). Preguntar al ejecutar **Límite**
y Extra variables si se necesita alternar familia. Mantener desactivadas las
preguntas de contraseña y las variables de conexión. No usar tags, skip-tags
ni --check. No habilitar modificación de vars internas o de rutas a operadores
no autorizados; Extra vars de AAP tienen máxima precedencia, por lo que los
controles YAML son una protección operacional y no una frontera RBAC.

Defaults seguros para ambas (cambiar solo remed_access_mode según plantilla):

    remed_mode: plan
    remed_family: php
    remed_access_mode: password
    remed_allow_service_restart: false
    remed_allow_reboot: false
    remed_scan_seconds: 180

Limit: **un alias exacto** presente en grupo elegible y en Vault. Se excluyen
AAP, BRULUART (guardia temporal hasta aclarar cuáles migran), aliases obsoletos
y grupos de pendientes/inactivos/sin conectividad/migración. No usar all ni
grupos en remediación; sí pueden hacerse campañas de reconocimiento separadas.
No lanzar dos trabajos de cambio al mismo host.

## Piloto y aplicación

1. Lanzar PLAN en un equipo de pruebas con la familia deseada.
2. Revisar logs, TXT, estado `plan_listo_para_revision` y
   `apply_supported: true`. PLAN no instala paquetes ni reinicia servicios.
   Puede crear temporales de Ansible, realizar consultas a repositorios o WUA.
3. Confirmar snapshot **de ese equipo**, cambio y ventana; revisar plan con la
   persona responsable. Referencias declaradas, no se verifican vía API de nube.
4. Solo para métodos habilitados, repetir con las mismas variables de alcance
   y candidatos, cambiando los siguientes campos. Sustituir todos los
   valores de ejemplo por los reales (no son autorizaciones):

    remed_mode: apply
    remed_approved_host: ALIAS_EXACTO
    remed_approved_family: php
    remed_approved_plan_sha256: HUELLA_DEL_PLAN_64_HEX
    remed_change_reference: REFERENCIA_CAMBIO_REAL
    remed_snapshot_reference: REFERENCIA_SNAPSHOT_REAL
    remed_allow_service_restart: true
    remed_allow_reboot: false

El plan se recalcula antes de modificar; si cambia la huella o no es elegible,
se bloquea. La huella no es firma ni comprobación externa de autorizaciones.
Mantener el mismo alias en Limit. No hay rollback automático; revisar
transacción parcial y coordinar restauración en caso de fallo.

### PHP

Mínimos del catálogo de diciembre (8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1).
El planificador deriva máximos de las reglas vigentes y falla si faltan esos
mínimos. No atribuye cobertura de octubre a backports de diciembre.
No migra de rama ni propone downgrade. PHP Windows, ramas heredadas o sin
candidato completo y RPM quedan bajo revisión. PLAN usa índices locales;
si no están actualizados, revisar/repositorios mediante procedimiento separado.
APPLY apt usa versiones exactas y evita downgrade/desinstalación; puede resolver
dependencias y ejecutar scripts del mantenedor (por esto se exige autorización
de impacto). La sonda CLI no es una prueba web. Revisar aplicaciones, workers
y correlación del nuevo assessment antes del cierre. No se retoca la V2, que
todavía contiene mínimos de octubre y no debe usarse para cerrar diciembre.

### Windows

En PLAN, añadir:

    remed_family: windows_update
    remed_kbs:
      - KB_REAL_APROBADO

Reemplazar por códigos KB numéricos reales; no se entrega un KB inventado.
El plan debe incluir todos los KB y al menos un candidato. Ausencia en WUA
puede significar instalado, supersedido, no aplicable o fuente incompleta.
No fuerza descargas ni cambia WSUS. No acepta comodines. Control piloto:
5 GiB libres en disco del sistema y menos del 95% de uso; verificar también
discos de aplicación y requisitos de cada KB. Si se autoriza reiniciar,
indicar remed_allow_reboot: true; de lo contrario se informa pendiente.
No instala todas las categorías como el parcheo universal anterior; filtra por
KB dentro de categorías de seguridad, críticas, rollups y updates.

### Huawei

En PLAN, añadir:

    remed_family: huawei_cloudreset
    huawei_cloudreset_zip_url: URL_REGIONAL_OFICIAL
    remed_huawei_sha256: SHA256_OFICIAL_REVISADO

El ZIP debe corresponder a Windows/Linux y arquitectura. Obtener hash oficial
del .sha256 publicado al lado del ZIP. Se coteja nuevamente antes de retirar
archivos/servicios en APPLY. No instalar en hosts sin agente detectado.
En Windows los módulos revisan JAR y clases embebidas; Linux tiene límites
de inspección del instalador. Antes de reiniciar o concluir, comprobar el
nuevo assessment y el servicio operativo según su comportamiento documentado.

## Evidencia

Estado, familia, modo, host, sistema, snapshot/cambio declarados, huella,
candidatos y hallazgos en JSON y TXT. Se reutiliza el publicador con ZIP
recuperable desde artifacts y, si se verifica el montaje:
`/viko-reportes/remediacion/job_<ID>/` y copia TXT en `/viko-reportes/TXT`
cuando existe. En ansible-viko el montaje corresponde a
`/home/cloud-user/aap/controller/data/projects/viko_reportes`.
Fallo de publicación no implica fallo de instalación; revisar job antes de
reintentar. Pérdida de conexión durante intervención puede impedir el TXT;
los eventos AAP serán evidencia de ese fallo. No copiar Vault ni hostvars.

Estados de PLAN no son estados de remediación. `pendiente_reassessment`,
`pendiente_reinicio` y `revision_requerida` no cierran vulnerabilidades.
No utilizar un job verde como único criterio de cierre.

## Verificación

    python3 -B -m unittest discover -s viko-recon/tests -v
    python3 -B -m unittest discover -s viko-remed/tests -v
    ansible-playbook -i localhost, viko-remed/remediacion_universal_v3.yml --syntax-check

El syntax check no expande todos los includes dinámicos. Primero hacer un
PLAN de PHP Linux y uno Windows (KB reales), probar bloqueo de hash incorrecto
en equipo de prueba, revisar artefactos y probar APPLY solo con respaldo y
autorización. No se realizaron conexiones reales desde el empaquetado.

Fuentes consultadas:
* https://www.php.net/ChangeLog-8.php
* https://docs.ansible.com/projects/ansible/latest/collections/ansible/windows/win_updates_module.html
* Catálogo versionado `viko-recon/scripts/rules.json`.
