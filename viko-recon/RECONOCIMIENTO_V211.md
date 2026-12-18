# VIKO Assessment Universal V2.1.1 — optimización Windows

Base: V2.1 reconstruida de VIKO_Assessment_V21_Base.zip (exportación indicada
del commit 4419d31) + parche VIKO_Assessment_V21.patch entregado previamente.
Se mantienen las reglas V2.1 (80 CVE: PHP 30, Log4j 2, Struts 17, Tomcat 18,
Java 13), Linux, playbook, guardas operativas PASS/KEY y Vault sin cambio.
No se actualizan reglas de proveedor en esta revisión.

## Diagnóstico a partir de las evidencias

| Indicador | Job 2331 | Job 2337 |
| --- | ---: | ---: |
| Presupuesto de segundos recibido | 600 | 1200 |
| Segundos usados | 600.08 | 739.25 |
| Archivos | 87922 | 200000 |
| Comprimidos (contador anterior) | 4566 | 7186 |
| Bytes hash | 1634256 | 1634256 |
| Filas componente/CVE | 288 | 288 |
| Cobertura | parcial | parcial |

El segundo job alcanzó exactamente el máximo de archivos; el anterior
contador de comprimidos aumentaba al entrar en Inspect-Archive aun cuando
rechazaba por cuota. Por ello 7186 no acredita 7186 inspecciones. La ausencia
de nuevas filas y el uso de recursos justifican cambiar el recorrido, no
concluir que no existen más componentes. Los TXT originales no se empaquetan.

## Cambios
- Proyección de raíces relevantes en discos locales fijos (SAP, SAPMNT,
  Tomcat, Java, Huawei y las originales). Las raíces específicas se encolan
  antes que la raíz completa. No se añaden unidades remotas automáticamente.
- Un conjunto de directorios visitados/encolados, insensible a mayúsculas;
  deduplicación de rutas superpuestas antes de enumerar. Se impide seguir
  reparse points y se comprueban ancestros de raíces/metadata. No equivale
  a eliminar duplicados por hardlink; los nombres distintos se conservan.
- Turnos por volumen de hasta 64 entradas mediante enumeradores .NET
  incrementales. Cuota restante de archivos repartida entre volúmenes
  pendientes, con reasignación. Máximo global de archivos únicos; el máximo
  configurado de archivos acota también, por separado, los directorios
  encolados. No hay reloj duro individual por disco: I/O bloqueante puede
  consumir más de un turno; se conserva el timeout externo de Ansible.
- Admisión de comprimidos con límite exacto global y cuota inicial por
  volumen (incluye anidados). JAR/WAR/EAR preferidos frente a ZIP genéricos;
  candidatos sin cuota inicial quedan diferidos y el saldo se redistribuye
  al final. Se priorizan nombres relevantes dentro de archivos anidados.
  No se abre fichero ni se descomprime anidado sin cuota. Los anidados
  ya omitidos por cuota no se reintentan; se registra la omisión.
- Metadatos SAP JVM: versión Java, pista de ruta, campo SAP_JVM_VERSION
  explícito si existe en release, ProductVersion de jvm.dll con CompanyName
  SAP si disponible; no convierte pistas en corrección acreditada.
  Contexto probable copia/instalador o ruta de producto no acredita uso.
- Huawei: rutas estándar en discos fijos y ruta de agente registrada
  bajo servicio (solo ejecutable local reconocido, sin argumentos).
  Marcador version y version.txt explícitamente rotulado; si hay conflicto
  queda sin confirmar. Marcadores no autenticados: no certifican la versión
  instalada ni un parche. Java/wrapper no son versión del agente.
- Exclusiones configuradas separadas de errores de cobertura. Reparse
  no seguido figura además como omisión porque no se ha comprobado
  el destino. No se ocultan permisos, límites, ZIP ilegibles o contenedores.
- TXT, JSON, CSV y Excel conservan evidencia, añaden motivos de presupuesto
  y hoja Volumenes. Esquemas base conservados; campos nuevos aditivos.

## Lectura de contadores Windows
- files_seen: rutas únicas de archivos admitidas en reconocimiento.
- archives_seen: candidatos vistos; incluye ZIP pendientes y anidados
  identificados. No es cantidad de archivos abiertos.
- archives_admitted: intentos con cuota reservada (incluye errores durante
  apertura/lectura y anidados). Siempre <= max_archives. Se cuenta una vez.
- archives_opened: ZipArchive construido (no acredita inspección completa).
- archives_omitted_budget: candidatos rechazados en admisión; no incluye
  los diferidos aún en cola. pending_archives es el saldo de cola por volumen.
- budget_reasons: recuento de eventos de presupuesto, no cantidad de CVE.
  problem_reasons: totales de omisiones no limitados a 100 ejemplos.
  exclusions_count: exclusiones de alcance. La telemetría de volúmenes
  recoge cuotas iniciales y finales, archivos, carpetas, duplicados,
  errores, pendientes y tiempo de turnos. No incluye trabajo auxiliar previo.
- Si un job antiguo no tiene estos datos se dejan en blanco, no se inventan.
- Los límites de tiempo son cooperativos y no garantizan agotar todos los
  discos ni hallar todos los productos. No se evalúa exposición pública,
  contenido de contenedores ni todas las vulnerabilidades de cada producto.

## Validación
Ejecutar pruebas Python y syntax-check del playbook antes de publicar.
Los fixtures PowerShell deben ejecutarse en equipo Windows aislado (no
servidor productivo), con copia de scripts/collect_windows.ps1 y tests/
test_windows_v2.ps1 y test_windows_v211.ps1. No ejecutan el recolector principal
ni Java; usan archivos temporales ficticios y consultas locales de solo lectura.
El parche se preparó en Linux, sin PowerShell 5.1 ni ansible-playbook instalados;
no se certifica el runtime Windows. No se reevalúan CVE ni se instala/remedia
ningún agente. Validación operativa pendiente tras pruebas aisladas.
