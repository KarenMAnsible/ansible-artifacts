# VIKO Assessment Universal V2.1.3 — presentación corporativa

Base: V2.1.2 aplicada. Esta revisión añade exclusivamente una hoja inicial
`Resumen corporativo` al consolidado. Conserva las 13 hojas anteriores,
incluidos sus datos, identificadores, orden relativo y evidencia, y el logo
del Resumen ejecutivo técnico cuando se proporciona. El logo también se
inserta en el nuevo encabezado. No modifica catálogo, inventario, Vault,
playbooks, recolectores, guardas PASS/KEY ni servidores.

## Cómo leer la primera hoja

- Cuatro indicadores: servidores incluidos, servidores con posible afectación,
  pares servidor/CVE con coincidencia, servidores pendientes de revisión.
  Las categorías pueden solaparse. Se cuentan CVE distintos por servidor,
  no ocurrencias por ruta. Los coincidentes SAP se incluyen como coincidencias
  que requieren validación de parche, no como explotación confirmada.
- Una fila por servidor/familia (PHP, Log4j, Struts, Tomcat, Java); SAP e IIS
  aparecen sólo si se proporcionan informes independientes de esas familias.
  Si no hay informe para un par servidor/familia se muestra «Sin reporte de
  esta familia», no «No detectado».
- Rojo: afectación potencial o coincidencia SAP que requiere verificar parche.
  Ámbar: validación pendiente, cobertura parcial o desconocida; gris: no evaluado
  o sin reporte; verde: resultado limitado al alcance/boletín revisado.
  Un resultado verde nunca prueba ausencia global de vulnerabilidades.
- Una recolección fallida o evidencia indeterminada no se transforma en
  resultado negativo. Si existen indicios potenciales, no se ocultan por
  otra evidencia discrepante. El detalle original conserva estados y conflictos.
- En la columna CVE se muestran hasta tres identificadores y el número adicional.
  El vínculo en la columna Familia lleva a la primera fila relevante de Hallazgos;
  las filas restantes se consultan filtrando alias/familia. Versiones muestran
  hasta cuatro valores, el detalle permanece en Componentes/Hallazgos.
- Runtime y posibles copias son cantidades de filas CVE, no procesos, archivos
  únicos ni vulnerabilidades adicionales. Una biblioteca en respaldo no
  implica que está inactiva; no se elimina automáticamente.
- La acción es una recomendación resumida por familia basada en el estado
  existente, sin prescribir versiones o KB nuevos. Revisar acciones y fuentes
  específicas en Hallazgos. No sustituir JAR aislados ni instalar parches sin
  autorización, respaldo/ventana aplicable y validación de servicios.
- Responsables sugeridos, no tickets ni asignaciones automáticas.

## Instalación y generación

Aplicar únicamente sobre V2.1.2 con `git apply --check` antes de
`git apply`. Ver instrucciones del ZIP. El comando de consolidación no cambia:
`python3 viko-recon/scripts/consolidar_universal.py <reportes.json> --out <nuevo.xlsx> --logo "$HOME/viko_logo.png"`.
Pillow es necesario sólo para el logo (y sus pruebas); no se incorporan nuevas
dependencias respecto a V2.1.2.

El libro es una fotografía de los JSON/ZIP seleccionados; regenerar para
actualizar. No se utilizan los Excel generados previamente como fuente de
evaluación. No se altera ni reemite una evaluación de seguridad.

## Validación

La proyección del Excel V2.1.2 real del piloto confirma diez filas de alcance
para dos servidores, 29 pares CVE/servidor con coincidencia, dos filas rojas
(PHP y Log4j de un servidor), diez coberturas parciales y ninguna fila verde.
27 filas CVE con runtime observado y 8 filas CVE asociadas a posibles copias.
La prueba verifica proyección; las pruebas integrales usan JSON sintéticos.
No se incluyen reportes reales, IP, logo ni credenciales en el ZIP.
