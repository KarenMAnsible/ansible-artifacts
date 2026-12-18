# VIKO – Reconocimiento universal V2 (piloto histórico)

> V2.1: consultar RECONOCIMIENTO_V21.md para reglas, consolidado y workflow vigentes.

Base exacta: b7114ab909077618eb1c3e3721bfef7b2947646f. No instala ni corrige software,
no ejecuta Java ni JAR, no modifica servicios, no cambia registros Vault ni inventario.
Se mantienen SAP, NemesIIS, parcheo y remediación V3 como procedimientos separados.

## Configurar una sola plantilla en AAP 2.6

Reutilizar una plantilla de reconocimiento (no borrar las restantes aún):
* Nombre: VIKO - Assessment Universal.
* Proyecto: Reconocimiento-Vulnerabilidades-VIKO. Playbook: viko-recon/reconocimiento_universal.yml.
* Inventario: Assessment-Servidores, fuente centralizada con los grupos assessment_*.
* EE: el mismo que ya ejecuta recolectores Linux/Windows.
* Credencial predeterminada: Vault VIKO - Vault Accesos (sin Machine predeterminada).
* Preguntar al ejecutar: credenciales y límite; extra vars sólo si se requiere elegir familias o ajustar límites.
* Survey deshabilitada; retirar variables de acceso ansible_password, ansible_ssh_pass,
  ansible_user, etc. del lanzamiento. No introducir contraseñas en extra vars.
* Job type Run; forks 1 inicial, timeout adecuado al número de objetivos y a task_timeout.
* Fraccionamiento 1. Habilitar concurrencia sólo en lotes disjuntos.
* No programar todavía. Validar pilotos antes de reemplazar plantillas.

Extra vars sugeridas (sin secretos):
```yaml
vuln_access_mode: auto
vuln_use_vault: true
vuln_checks: [php, log4j, struts, tomcat, java]
vuln_windows_discover_fixed_drives: true
vuln_hash_components: true
vuln_max_total_hash_mb: 256
vuln_scan_seconds: 180
vuln_task_timeout: 240
vuln_txt_dir: /viko-reportes/TXT
```

En cada ejecución elegir un límite explícito de 1 a 20 aliases elegibles:
* PASS: Linux o Windows por contraseña (pueden convivir). Vault únicamente.
* KEY: Linux por llave, todos los aliases del lote deben usar la misma Machine.
  Conservar Vault y agregar la Machine correspondiente en el prompt de credenciales.
  El Vault aporta usuario exacto, host y puerto; AAP aporta llave privada.
* El modo auto consulta el registro por alias. `password` o `key` permiten exigir un modo.
  No se mezcla KEY con PASS, no se elige una Machine por su nombre automáticamente.
* Plantillas existentes que no definen vuln_access_mode conservan la activación histórica de Vault
  vía vuln_use_vault. Ante fallo de preparación de acceso se detiene el job antes de recolectar.
  Las familias explícitas siguen funcionando, incluyendo php_inventory_only y legacy Log4j sin Python.
* V2.1.4 sustituye la exclusión fija de BRULUART: consultar RECONOCIMIENTO_V214.md. Se mantienen las guardas de controlador, aliases obsoletos y exclusiones operativas.
  No se amplía el máximo de 20. No usar all sin límite. El workflow futuro debe tener nodos
  por Machine, límites y Vault predeterminados; no se crea en este parche.

Documentación Red Hat:
https://docs.redhat.com/en/documentation/red_hat_ansible_automation_platform/2.6/get_started-con_gs_auto_dev_job_templates
https://docs.redhat.com/en/documentation/red_hat_ansible_automation_platform/2.6/develop-assembly_ug_controller_workflows

## Cobertura y evidencias

* Windows: descubre discos fijos accesibles con letra y replica las rutas de aplicación
  conocidas; agrega raíces completas en reconocimiento normal. Turnos por raíz, con prioridad
  de rutas explícitas al inicio. Nunca añade por descubrimiento volúmenes de red/removibles.
  Excluye Windows, System Volume Information y papelera en cada unidad; respeta exclusiones
  originales. No sigue reparse points/junctions. Las raíces explícitas del operador se conservan.
  En PHP inventory-only únicamente proyecta rutas PHP configuradas/descubiertas, no discos completos.
  Opt-out: vuln_windows_discover_fixed_drives: false. Volúmenes montados sin letra o rutas excluidas
  requieren revisión explícita. Una búsqueda parcial no significa servidor sin vulnerabilidades.
* Tomcat: catalina ServerInfo.properties dentro del JAR, incluso anidado; si no hay versión
  concluyente se informa versión desconocida. Java: metadatos release del JRE/JDK asociado al
  ejecutable, Windows ProductVersion/CompanyName como alternativa; no ejecuta Java.
  Correlaciona Java con ruta de ejecutable y PID observados, no con argumentos.
  Un archivo antiguo instalado puede no estar cargado, una versión de archivo puede no ser upstream.
* **Tomcat y Java son inventario técnico, no una matriz completa de CVE**. Revisión pendiente
  del fabricante por rama/variante, especialmente SAP JVM. Las reglas PHP/Log4j/Struts existentes
  no se modifican; no se extrapolan a otros productos. Catálogo Apache: https://tomcat.apache.org/security.html
* Atribución por rutas conocidas o implementador SAP: SAP, Huawei CloudReset, Instana,
  mixto por validar o por identificar. Es indicio operativo, no prueba de propiedad
  ni autorización para cambios. Componentes SAP requieren coordinación con el responsable SAP.
* SHA256 de los bytes del JAR/archivo comprimido inspeccionado (también interno) o ejecutable Java.
  Presupuesto total por host 256 MiB por defecto. Si se agota o no hay permiso, se conserva
  observación sin hash. No se deduplica por nombre ni versión. Hash no acredita firma,
  ausencia de vulnerabilidades, memoria cargada o integridad del proveedor.
* CSV existentes conservan sus columnas y se amplían. componentes.csv mantiene evidencia por
  ubicación; componentes_unicos.csv agrupa por servidor, componente, alcance de hash y SHA256,
  conserva todas las rutas/propietarios/versiones. Sin hash no se deduplica por contenido.
  Hallazgos CVE existentes mantienen filas por ubicación (no confundir filas con CVE únicos).
  TXT incluye discos, rutas, atribución y grupos. JSON conserva componentes y cobertura;
  HTML muestra procedencia probable y hash. Archivos CSV se abren en Excel.
* Límite de 180s compartido con consultas auxiliares, 100000 archivos, 1500 archivos comprimidos,
  y límites de tamaño/profundidad existentes. Ajustar gradualmente si queda parcial.
  El ZIP de resultados puede superar los 700000 bytes base64 de artifacts: usar almacenamiento
  persistente autorizado y directorios únicos por job, conservar TXT y resultados.zip.
  No cambiar ese límite a ciegas ni escribir distintas corridas al mismo vuln_report_dir.
* Sin Python moderno en Linux el fallback existente continúa solamente para [log4j].
  Windows requiere PowerShell 5.1. Contenedores y volúmenes no inspeccionados siguen pendientes.
  La evidencia no sustituye validación del fabricante ni autorización de remediación.

## Pilotos autorizados (no ejecutados por quien entrega este parche)

1. Ejecutar pruebas locales y syntax-check en ansible-viko (README del ZIP).
2. En equipo Windows de pruebas, ejecutar test_windows_v2.ps1 con PowerShell 5.1.
   Usa únicamente archivos ficticios temporales, sin ejecutar recolecta del equipo.
3. AAP: 1 Linux por PASS, 1 Windows por PASS con varios discos, 1 Linux por KEY
   con la Machine correspondiente. Usar la misma plantilla y revisar TXT/JSON.
4. Comprobar que un lote mezclado PASS+KEY se rechaza antes de conectar,
   y que un alias pendiente/migración se rechaza. Sólo en entorno de pruebas.
5. Comparar un archivo Catalina y Java de versión conocida, revisar que el hash coincida
   y que varias rutas se conservan. Confirmar atribución SAP con Fernando.
6. Conservar plantillas viejas hasta validar sustitución, programaciones y workflows.
   No ejecutar parcheo ni remediación en estos pilotos.
