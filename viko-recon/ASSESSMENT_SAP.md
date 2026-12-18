# VIKO — Assessment SAP v0.1 (piloto), 17-dic-2026

## Alcance y limitaciones
Inventario acotado y de solo lectura desde el sistema operativo; no modifica SAP, no instala paquetes, no actualiza, no reinicia, no consulta credenciales funcionales ni ejecuta transacciones ABAP, no realiza pruebas de explotación. Consulta procesos, servicios/registro Windows, ubicaciones de instalación y datos de versión de archivos; consulta local GetVersionInfo de sapcontrol si existe una instancia estándar, el ejecutable está en las rutas estándar y el servicio responde. Nunca se suministra contraseña a sapcontrol. No se eleva privilegios. Los datos de rutas, versiones y metadatos son información interna; no enviar al cliente un reporte de otro cliente.

El catálogo inicial cubre 11 notas y 12 CVE: las nueve notas críticas de noviembre indicadas en el plan, incluida la CVE relacionada de 3804858, y dos notas críticas de diciembre relevantes a HANA y Web Dispatcher. No incluye todo SAP, todas las publicaciones de diciembre, todas las CVE de SAP Business One, SAProuter ni software de terceros. Se inventarían indicios de B1/Host Agent/Router, sin atribuirles por eso CVE de NetWeaver. Los componentes funcionales SAP_BASIS, SAML2, S4CRM, KMC-CM o ENTERPRISE deben validarse con SAP; el reporte no infiere su versión desde el kernel. Los umbrales exactos de corrección de las notas individuales requieren revisión SAP autorizada. Los números CVSS que se registran son de la nota, no individuales en notas con varias CVE.

Fuentes oficiales (consultadas 17-dic-2026):
- https://support.sap.com/en/my-support/knowledge-base/security-notes-news/november-2026.html
- https://support.sap.com/en/my-support/knowledge-base/security-notes-news/december-2026.html
- https://community.sap.com/t5/technology-blog-posts-by-sap/7-methods-to-retrieve-the-version-of-sap-executables/ba-p/13539456

## Instalación en el repositorio
ZIP con nueve archivos nuevos bajo viko-recon. No sustituye archivos existentes. Antes de copiar, listar contenido y verificar que los nombres no existan; no restaurar cambios locales pendientes. Descomprimir con unzip -n desde una copia del ZIP en el servidor. Verificar que las rutas estén en Git antes de publicar. No incluir Vault, contraseñas, llaves, inventario ni reportes en el commit.

En /home/cloud-user/ansible-artifacts:
    python3 -m unittest discover -s viko-recon/tests -p 'test_sap_assessment.py' -v
    git status --short
    git diff --cached --stat

Si Ansible y las colecciones están disponibles en el entorno local:
    ansible-playbook --syntax-check viko-recon/assessment_sap_vault.yml

La prueba local de este paquete valida Python, estructura YAML y correlación/exportación simuladas; no valida la sintaxis del motor Ansible ni PowerShell en ejecución real cuando los intérpretes no están disponibles. Piloto obligatorio antes de la campaña. Revisar salida y evidencia, incluso si AAP reporta Successful: la cobertura puede ser parcial o no evaluada.

## Plantillas AAP
Crear por duplicación de las existentes de Reconocimiento, sin modificarlas:
- Assessment SAP - Password
- Assessment SAP - SSH Key (una por credencial Machine necesaria, hasta resolver unificación)

Proyecto: Reconocimiento-Vulnerabilidades-VIKO (sincronizar tras publicar).
Playbook: viko-recon/assessment_sap_vault.yml
Inventario: Assessment-Servidores.
Credenciales: Vault existente; en KEY, también la Machine con la llave correcta. Conservar protocolo, puertos y configuración de transporte del inventario. Sin Survey de acceso; no pasar contraseñas ni ansible_user/ansible_password por Extra vars. No habilitar escalada. Sin job slicing; forks 1 inicialmente (5 tras medir). Tareas concurrentes habilitadas.
Timeout global piloto: 900 segundos para 1-3 hosts.
Limit solicitado al lanzar. No usar all para este piloto; máximo 20, comenzar con uno. Desde V2.1.4, usar inventario con grupos assessment y la política central de alcance (RECONOCIMIENTO_V214.md); BRULUART no se excluye por cliente. AAP y localhost siguen excluidos.

Extra vars iniciales para PASS:
```yaml
sap_access_mode: password
sap_scan_seconds: 120
sap_query_versions: true
sap_report_root: /viko-reportes/TXT
```

Para KEY cambiar solamente sap_access_mode: key y usar Machine de llave correcta.
Para rutas adicionales conocidas, se pueden configurar sap_extra_linux_roots y sap_extra_windows_roots como listas de directorios de instalación específicos. No indicar volúmenes raíz o rutas de datos. Para desactivar la consulta local sapcontrol: sap_query_versions: false (cobertura parcial). No hace falta indicar vuln_use_vault: se carga el Vault automáticamente.

## Piloto
1. PASS Windows: huawei_macma_huawei_sap_erppro_drp (conectividad y credenciales confirmadas por el assessment de NemesIIS de hoy; confirmar ventana de reconocimiento si aplica).
2. Revisar TXT/CSV y niveles de versión; luego huawei_macma_huawei_sap_bwpro_drp y huawei_macma_huawei_saprouter por separado. SAPROUTER sirve como control negativo para CVE de Gateway/ABAP (no confundir SAProuter con Gateway).
3. Después seleccionar un Linux SAP con acceso listo, autorizado y confirmado. Probar KEY con la Machine correcta; no mezclar distintas llaves por ahora.
4. Bloquear por alias los equipos con migración confirmada en la política central; no bloquear a todo BRULUART.

## Evidencias
Dentro del EE: /viko-reportes/TXT/SAP/job_<ID>/
En ansible-viko: /home/cloud-user/aap/controller/data/projects/viko_reportes/TXT/SAP/job_<ID>/
(si el montaje existente se conserva; revisar que el directorio persista tras el job).

- por_servidor/SAP_<alias>_<hash>_job<ID>.txt
- resumen.csv: una fila por servidor y cobertura; incluye no evaluados
- hallazgos.csv: una fila por servidor/CVE, incluidas no detectadas o no evaluadas; no sumar filas como servidores afectados
- componentes.csv: una fila por observación, fuente y ruta; distintas observaciones del mismo componente no equivalen a distintas vulnerabilidades
- resultados.json: catálogo, evidencias y correlación completa para futura automatización

Estados de correlación:
- version_coincidente_validar_parche: release observado coincide con versiones publicadas, verificar parche; no confirma vulnerabilidad.
- requiere_validacion_sap: componente directo o relacionado detectado, pero falta versión, nivel de parche, aplicabilidad funcional o correspondencia inequívoca.
- no_detectado_en_alcance_os: no se encontraron indicadores en alcance acotado; no prueba ausencia.
- no_detectado_alcance_parcial: no se encontraron indicadores y hubo limitaciones.
- no_evaluado: error de acceso o recolección. Nunca se contabiliza como mitigado o libre de vulnerabilidades.

El job publica viko_sap_summary con número de objetivos, cobertura, coincidencias, servidores con coincidencias y ruta. El éxito de la automatización no equivale a éxito de la auditoría de todos los equipos. Las carpetas por job evitan colisiones por ejecuciones concurrentes; no hay límite global de concurrencia agregado ni bloqueo sobre equipos en parcheo. Evitar correr assessments sobre servidores en remediación, respaldo sensible o migración.

## Seguimiento
La consolidación global XLSX será un proceso separado: usar como clave alias/CVE/componente/instancia, conservar fecha/job y separar hallazgos de cobertura y no evaluados. Aplicar la salida estructurada a los assessments existentes antes de habilitar una campaña all. No se modificaron las plantillas existentes ni el cargador de accesos.
