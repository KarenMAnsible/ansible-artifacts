# VIKO Assessment Universal V2.1.2 — consolidación offline

## Alcance
Base: V2.1.1 (d4bf976 en ansible-viko). Sólo cambia el generador Excel
`viko-recon/scripts/consolidar_universal.py`, agrega pruebas y esta documentación.
No cambia el catálogo de 80 CVE, Vault, inventario, guardas, plantillas ni
recolectores. No requiere ejecutar ni sincronizar AAP para consolidar informes existentes.
No se modifica un servidor. Los JSON/ZIP originales siguen siendo la evidencia primaria.

## Uso
Python 3.9+, openpyxl (dependencia ya existente); Pillow únicamente para logo PNG/JPG.
El destino debe ser un archivo .xlsx nuevo dentro de un directorio existente.
Se conserva el comportamiento de no reemplazar un archivo existente, escritura
atómica y permisos 0600. No se ingieren Excel antiguos como informes JSON.
Seleccionar de forma explícita las fuentes, sin globs generales de todos los jobs.

```bash
cd /home/cloud-user/ansible-artifacts
BASE=/home/cloud-user/aap/controller/data/projects/viko_reportes
OUT="$BASE/consolidados"
mkdir -p "$OUT"
python3 viko-recon/scripts/consolidar_universal.py \
  "$BASE/jobs/job_2349/reporte.json" \
  "$BASE/jobs/job_2352/reporte.json" \
  "$BASE/jobs/job_2355/reporte.json" \
  --out "$OUT/VIKO_Assessment_V212_$(date +%Y%m%d_%H%M%S).xlsx"
```

Para incluir el logo VIKO original, exportar el Illustrator
`/home/cloud-user/Viko con candado.ai` a PNG (fondo transparente si es posible),
por ejemplo `/home/cloud-user/viko_logo.png`. No renombrar la extensión de .ai
a .png. Exportar desde Illustrator o, si Inkscape ya existe y abre el AI correctamente,
guardar como PNG. No se instala software ni se incluye el logo sin su archivo de imagen.
Agregar al comando anterior `--logo /home/cloud-user/viko_logo.png`.
El logo queda dentro del encabezado de Resumen ejecutivo y no cubre datos.
Límites: 5 MiB, 16 megapíxeles. No modifica el archivo del logo.
Sin --logo se genera el mismo contenido técnico sin imagen.

## Lectura de resultados

- **Resumen ejecutivo**: alcance total y por familia, servidores únicos,
  filas de cobertura, filas originales/deduplicadas, pares alias/CVE y CVE distintos.
  Los CVE potenciales son una alerta por versión/evidencia, no explotación confirmada.
  Los recuentos por familia no se suman para calcular servidores únicos;
  tampoco se suman las asignaciones de responsables.
- **Servidores**: una fila por alias, fuentes seleccionadas por familia (fecha UTC,
  job, estado y cobertura), direcciones observadas, métricas.
- **Hallazgos**: clave alias/familia/CVE/componente/ruta/versión. Se normaliza
  únicamente la caja y separadores de ruta exterior Windows con unidad/UNC;
  Linux y entradas dentro de comprimidos conservan distinción de mayúsculas.
  No se resuelven enlaces ni rutas equivalentes. Las diferencias de estado o hash
  se marcan como conflicto; ninguna se descarta. Campos con valores discordantes
  aparecen como listas. Se mantiene el estado potencial en las métricas aunque
  otra evidencia tenga estado distinto.
- **Hallazgos originales**: todas las filas de las ejecuciones seleccionadas,
  identificadas H1, H2...; las listas de filas origen de Hallazgos remiten aquí.
  Además de la evidencia original visible en V2.1.1, se exportan metadatos
  técnicos disponibles en JSON (hash_scope, paquete, procedencia, owner_evidence,
  runtime, generación y evidencia del proveedor). Los campos excediendo el límite
  de una celda de Excel se marcan truncados: consultar siempre el JSON fuente.
- **Componentes**: observaciones de las ejecuciones seleccionadas, con IDs C1...
  **Componentes unicos**: grupos por alias/familia/componente/hash_scope/SHA256
  válido; se conservan rutas, versiones y observaciones. Un hash ausente o inválido
  deja una observación independiente; no se afirma identidad de contenido.
  No se fusionan equipos ni distintos alcances de hash.
- **Responsables**: sugerencias para afectación potencial, no tickets emitidos ni
  asignaciones confirmadas. SAP -> equipo SAP (Fernando); Huawei CloudReset ->
  Infraestructura; Instana -> Monitoreo; sin atribución -> aplicación + Seguridad.
  Posibles copias/instaladores requieren también Infraestructura. Las filas pueden
  aparecer en más de un responsable. No implica permiso de remediación.
- **Cobertura, Historial, Huawei, Volumenes, Cambios IP, Alcance** se conservan.
  Historial lista todas las ejecuciones de entrada con marca de selección,
  no contiene el detalle de hallazgos de ejecuciones históricas descartadas
  (consultar JSON original). Última fecha por alias/familia; un fallo nuevo
  no queda oculto por un éxito antiguo. Empate ambiguo sigue abortando.
  SAP/IIS se conservan separados; el resumen potencial cuenta el estado literal
  potencialmente_afectado del reconocimiento, no reclasifica estados SAP/IIS.
  Cobertura no completa incluye consultas acotadas y desconocidas.

## Uso observado vs copias
Una ruta de respaldo o medio de instalación es un indicio, no prueba de que el
archivo esté inactivo. Se conservan los CVE y su contexto; el indicador runtime
es independiente y puede coexistir con la etiqueta posible_respaldo.
Se exige PID positivo correlacionado con ruta/versión y el mismo reporte, o
evidencia explícita de proceso PHP/módulo PHP mapeado. Si ambos hashes están
presentes y no coinciden no se cruza la evidencia. Una JVM activa no prueba
que un JAR esté cargado. Un registro de servicio Huawei sólo relaciona la ruta
con el servicio, sin afirmar que la biblioteca fue cargada ni que el agente
está corregido. No se ejecutan binarios ni se prueban vulnerabilidades.

El libro es una fotografía estática calculada desde los reportes, no un modelo
Excel editable que recalcula resultados tras cambiar filas. Regenerar con JSON/ZIP
para nuevos resultados. No se editan a mano las métricas para cerrar hallazgos.

## Validación del piloto
El Excel V2.1.1 real adjunto (jobs 2349, 2352 y 2355) se leyó sin editarlo.
Aplicando la transformación a sus columnas exportadas: 590 filas originales,
530 deduplicadas, 60 repeticiones, 499 filas CVE y 31 informativas; 160 pares
CVE/servidor con fila (80 CVE distintos, incluso no detectados o parciales), 29 pares potenciales (27 PHP/2 Log4j),
66 filas potenciales, dos servidores, diez filas servidor/familia con cobertura
parcial. 41 observaciones de componentes -> 23 grupos, 20 con SHA256.
La referencia antigua carece de algunas columnas nuevas (p. ej. hash_scope y
runtime_state), por lo que recuento de runtime/grupos puede variar al regenerar
desde los JSON originales. No se incluyó el Excel real ni sus datos en el parche.
