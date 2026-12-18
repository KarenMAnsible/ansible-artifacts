# VIKO Assessment Universal V2.1 — 18 de diciembre de 2026

Base exacta del ZIP: 4419d310fd73928426f3a3eb73c6393887c0b950.
Reconocimiento de solo lectura; no instala, parchea, reinicia ni ejecuta Java.
No modifica Vault, inventario, credenciales, procedimientos SAP/IIS ni remediación V3.
Se mantiene una plantilla universal y guardas originales (hasta 20 aliases por Job,
no mezclar PASS/KEY en un Job, exclusiones de alcance; V2.1.4 actualiza estas últimas).

## Matriz revisada

| Familia | CVE únicos |
|---|---:|
| PHP | 30 |
| Log4j | 2 |
| Struts | 17 |
| Tomcat | 18 |
| Java Oracle SE | 13 |
| Total reconocimiento universal | 80 |

Los 49 anteriores se mantienen literalmente. SAP e IIS siguen siendo evaluaciones
separadas; no sumar filas por archivo como CVE únicos. La matriz no es un escáner
exhaustivo. No implica cierre de hallazgos. Los avisos originales de Ivonne no
aparecieron en la búsqueda de historial y archivos; se encontraron seguimientos
anteriores, no la comunicación original de diciembre. Los siete identificadores
Tomcat antes pendientes sí están confirmados por Apache, no atribuidos a Ivonne.
Solicitar el aviso o reenvío original para un cruce definitivo CVE por CVE.

### Apache Tomcat

https://tomcat.apache.org/security-9.html
https://tomcat.apache.org/security-10.html
https://tomcat.apache.org/security-11.html

Bloques de diciembre: 9.0.125, 10.1.63, 11.0.30. Los 18 CVE y rangos por rama
están en rules.json (tomcat_ranges). Cada rango incluye límites inclusivos,
release corregido de referencia y enlace específico por rama. Se contemplan
milestones (M1, M14 etc.) sin equipararlos a GA. Por ejemplo 133325 y 140028
afectan las versiones 9.0.124, 10.1.62, 11.0.28–29, no todas las versiones
anteriores. Tomcat 8/8.5/10.0 y variantes no incluidas requieren revisión del
proveedor. Fuera de rango solo significa fuera de ese CVE, no seguridad global.
No se verifica configuración WebDAV, HTTP/2, AJP, cluster, TLS o backports.
No se incluyen todos los boletines históricos ni EncryptInterceptor CVE-2026-95517,
que requiere revisión de configuración y medidas específicas, no un umbral de versión.

### Java

- https://www.oracle.com/security-alerts/alert-cve-2026-91403.html (21-oct)
- https://www.oracle.com/security-alerts/alert-cve-2026-114820.html (30-oct)
- https://www.oracle.com/security-alerts/cspunov2026.html (17-nov, rev. 4-dic)
- https://www.oracle.com/security-alerts/cspudec2026.html (15-dic, consultado;
  sin matriz independiente Oracle Java SE en ese CSPU)

Se implementan 2 alertas octubre y 11 entradas de la matriz Java SE noviembre.
Versiones soportadas afectadas listadas explícitamente (no rangos continuos);
coincidencia exacta de versión/variante/build cuando está disponible.
Oracle 8u se normaliza a 1.8.0_ sin perder revisión ni PERF.
No extrapolar a JavaFX separado, GraalVM, SAP JVM, Huawei/OpenJDK, IBM u otros
proveedores. No equiparar 8u311 a vulnerable para todos los CVE de versiones
soportadas actuales. Si no coincide exactamente, permanece revisión de proveedor
(no se afirma fuera de rango o corregido). La matriz no abarca CPU Java históricos.
Se requiere confirmar distribución, variante, build, parches y uso real.
El marcador release y el hash no prueban identidad firmada ni backports.

## Evidencia SAP JVM y Huawei

Se conserva versión Java release, runtime version, implementador, ProductVersion y
FileVersion de Windows, además de pista de directorio SAP JVM (ej. sapjvm_6.1.059).
La pista de ruta nunca se convierte en versión confirmada. No se ejecuta Java.
Se reporta atribución probable SAP/Huawei/Instana, ruta, PID cuando coincide y hash
de ejecutable, no de todo el JRE. Se mantienen resultados por ruta y grupos por SHA.
CloudReset: inventario acotado de directorios estándar y servicios; versión
exclusivamente desde marcador version con formato reconocido. Se añade el recorrido
Linux de tres rutas de agente en raíz y ruta Windows alternativa. No se infiere
versión del agente a partir del Java, wrapper o Log4j empotrado. Un agente detenido
no prueba fallo (puede finalizar tras su trabajo). No se certifica instalación,
funcionalidad o corrección del agente. Rutas no estándar quedan pendientes.
La remediación SAP se coordina con Fernando; no reemplazar librerías embebidas.

## Presupuesto y prueba piloto

Defaults 180/240 se mantienen por compatibilidad. Los nuevos eventos muestran
configuración efectiva del Job antes de la conexión de recolección y valores
recibidos/tiempo al finalizar. TXT, JSON y resumen CSV conservan esas cifras.
Windows wrapper = scan_seconds + 20; timeout tarea >= scan_seconds + 40.
La detección de unidades y consultas auxiliares consumen el mismo tiempo. Un
scan de 600 s puede acabar antes por otros límites (archivos, comprimidos,
hash, tamaño, permisos) o por límite de AAP/WinRM. No ocultar cobertura parcial.
En MACMA BWP anterior se observó ~180 s; no se acredita que el playbook haya
ignorado 600. Comparar evento efectivo, cobertura.limits y elapsed_seconds.
En caso de discrepancia verificar revision SCM, extra vars y variables de host.
No cambiar globalmente el presupuesto sin piloto.

Variables para un Job piloto de un Windows (solo lectura):
```yaml
vuln_access_mode: password
vuln_use_vault: true
vuln_checks: [php, log4j, struts, tomcat, java]
vuln_windows_discover_fixed_drives: true
vuln_scan_seconds: 600
vuln_task_timeout: 720
vuln_hash_components: true
vuln_max_total_hash_mb: 256
vuln_txt_dir: /viko-reportes/TXT
```
Forks 1, job timeout 1200 para **un host** o 0 si política local lo permite;
para lotes calcular el límite según forks y presupuesto, sin asumir 1200 basta.
Guardar solo en montaje persistente verificado. En un lanzamiento AAP, opcional:
```yaml
vuln_report_dir: "/viko-reportes/jobs/job_{{ awx_job_id }}"
```
Probar primero que awx_job_id se resuelve y que el montaje es realmente persistente.
No usar directorio compartido fijo entre Jobs, ni declarar éxito si no hay ZIP.
TXT conserva sufijo job<num> para corridas AAP con ID numérico. Si el ZIP base64
excede el límite de artifacts, se requiere conservar resultados.zip del montaje;
no elevar el límite indiscriminadamente. Proteger reportes como datos internos.

## Consolidación Excel (offline)

Python 3.8+, openpyxl (probado 3.1.5); PyYAML para el planificador. Instalar
dependencia en entorno de trabajo autorizado, no en servidores remotos.
Copiar los JSON/ZIP de los Jobs completos y ejecutar:

```bash
python3 -B viko-recon/scripts/consolidar_universal.py \
  --out "$HOME/Consolidado_VIKO_20261218.xlsx" \
  /ruta/job_123/resultados.zip /ruta/job_124/reporte.json \
  /ruta/sap/resultados.json /ruta/NemesIIS_equipo_job125.json
```
No usar globs indiscriminados sobre Vault, entradas privadas ni directorios de
credenciales. El programa acepta schema 2 universal (reporte.json) y schema 1
SAP/IIS. No acepta TXT ni archivos arbitrarios; no extrae ZIP al disco.
Selecciona la corrida más reciente por alias y familia incluidas, incluso si
falló o fue parcial. Historial conserva corridas previas; SHA de JSON identifica
la fuente, copias exactas se omiten; fecha empatada conflictiva se rechaza.
No fusiona por dirección IP. No inventa equipos nunca ejecutados.
Hojas Cobertura, Hallazgos, Componentes, Historial, Huawei, Cambios IP y Alcance.
No sobrescribe XLSX, no interpreta fórmulas desde evidencias. Mantener JSON como
fuente íntegra; valores demasiado largos se marcan truncados en Excel.
El consolidado no es una matriz de cierre y debe cruzarse luego con inventario
y cobertura de Seguridad. Prueba con datos sintéticos, no se entrega un Excel
con resultados reales ni accesos.

## Workflow AAP (preparación, no desplegado)

Una plantilla universal existente. Vault siempre; seleccionar credenciales y
Limit al ejecutar. Sin Survey ni secretos en variables extra. Cada lote KEY
debe usar una única Machine compatible y confirmar usuario y llave. PASS admite
Linux/Windows en una misma corrida; el plan los separa para facilitar cobertura.

Crear localmente key_labels.json = objeto alias -> nombre de credencial Machine
(solo nombre, nunca llave ni pass; confirmar cada mapeo en AAP). Generar plan:
```bash
python3 -B viko-tools/planificar_workflow_assessment.py \
  --inventory inventories/assessment/hosts.yml \
  --key-labels "$HOME/key_labels.json" --batch-size 20 > "$HOME/plan_workflow.json"
```
Si pending_key_mapping tiene valores, no ejecutar esos aliases. Revisar excluded.
El plan conserva guardas y grupos no elegibles; no modifica inventario ni conecta.
En Workflow Job Template crear nodos usando la misma plantilla, límites
explícitos y credenciales Vault/Machine de cada nodo (si la UI requiere
subplantillas de parámetros fijos por restricciones de AAP, conservarlas hasta
resolver). No adjuntar varias Machines al mismo Job. Concurrencia inicial
máximo 3 nodos disjuntos; configurar ramas en oleadas de tres y revisar
capacidad real. Asegurar recolección de evidencias incluso si algún nodo falla;
no disparar remediación automáticamente. SAP/IIS pueden ser nodos separados con
sus propios guards y grupos, tras validar sus pilotos. El planificador solo
genera nodos de reconocimiento universal; no configura workflow en AAP.
Desde V2.1.4, BRULUART queda elegible si cumple las guardas normales; las
excepciones por migración se registran por alias (RECONOCIMIENTO_V214.md). No borrar plantillas ni repositorios antiguos
antes de revisar programaciones, notificaciones, RBAC y dependencias.
