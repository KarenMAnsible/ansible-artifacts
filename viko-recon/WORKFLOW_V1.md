# VIKO Workflow Assessment Universal V1

Extensión independiente de Assessment V2.1.4 (638a2a5). No cambia reglas,
recolectores, Vault, exclusiones, remediación ni motor corporativo V2.1.3.

## Arquitectura y controles

Entrada: el JSON generado por planificar_workflow_assessment.py. Se recalcula
desde el inventario y mapa Machine actuales y se exige coincidencia exacta.
No se distribuye el inventario ni los 155 aliases PASS del plan real, que
permanecen en ansible-viko. La herramienta recibe ese archivo local.

Un único job template de reconocimiento. Tres cadenas independientes:
Windows PASS, Linux PASS, Linux KEY (orden del plan). Cada nodo limita
explícitamente hasta 20 aliases, requiere Vault y, solo KEY, su Machine.
Sin slicings, máximo tres jobs concurrentes por instancia del workflow (AAP
puede ejecutar menos por capacidad); cada rama continúa por ALWAYS.
Consolidación tiene tres padres ALWAYS y all_parents_must_converge=true.
El workflow de piloto es separado del general. No ejecutar ambos a la vez,
ni junto con otros assessments: el límite de tres no es un semáforo global.
No usar schedules hasta completar el piloto.

La herramienta no contiene una operación de lanzamiento. El modo por defecto
hace GET/OPTIONS mediante API HTTPS del gateway, con validación TLS y paginación.
--apply permite crear recursos/relaciones faltantes; no modifica recursos
ajenos ni borra nodos. Un workflow existente se valida por nombre, organización,
huella del plan, nodos, credenciales y aristas. Una aplicación interrumpida
puede retomarse con los mismos parámetros; diferencias inesperadas detienen
la operación. Para cambios posteriores de plan crear un nombre nuevo con
--name (no reemplazar automáticamente un grafo ya utilizado). No lanzar un
grafo incompleto. No ejecutar el constructor simultáneamente desde dos hosts.
El control de alcance directo V2.1.4 vuelve a validar cada lote antes de conectar.

## Consolidación

Job template separado, VIKO - Consolidacion Universal, ejecuta únicamente
localhost en el EE. Credencial personalizada API de solo lectura, sin Vault
ni Machine. Usa awx_workflow_job_id y awx_job_id inyectados por Controller.
Verifica que su propio nodo pertenece al workflow, vincula cada nodo esperado
con su ID de job, requiere estados terminales y verifica template, inventario,
Limit, schema, ID de reporte, familias, aliases y ventana temporal del job
(tolerancia de 5 minutos para diferencias de reloj). No usa glob, últimos
archivos, búsqueda histórica ni artefactos heredados de nodos.

Ruta de entrada por job: /viko-reportes/jobs/job_ID/reporte.json (el nodo
la establece con awx_job_id). No modifica el recolector. Se copian los bytes
del JSON válido con su SHA256; un objetivo sin reporte se representa como
no_evaluado en las cinco familias, nunca como ausencia de vulnerabilidades.
La evidencia válida de un job fallido se conserva, señalando el fallo.

Salida por campaña y job de consolidación:
 /viko-reportes/consolidados/campanas/workflow_ID/consolidacion_job_ID/
   VIKO_Assessment_Workflow_ID.xlsx
   fuentes/ (copias validadas + JSON sintéticos de objetivos no evaluados)
   manifest.json (marcador de finalización, estados por nodo, faltantes, hash)

El Excel usa write_excel V2.1.3 sin modificar su implementación, conserva
Resumen corporativo y logo, añade hoja Campaña AAP (estatus, faltantes y
cobertura). Se comprueba en tests que el logo continúa en primera hoja.
Si existen fallos o evidencia ausente, se escribe el informe y la consolidación
termina fallida intencionadamente. Cobertura parcial no equivale a limpieza;
se refleja en Cobertura y Campaña AAP. REPORTES_RECIBIDOS no es certificación
de ausencia ni de cobertura completa. No se sobrescribe una campaña anterior.
Si se cancela el workflow completo, AAP puede no lanzar el último nodo;
no se garantiza informe automático de una campaña cancelada. No se añade
recuperación de campañas canceladas ni control de concurrencia global en V1.

## Dependencias y límites

Python 3.9+, PyYAML en admin host, openpyxl y Pillow en el EE (además del
Python ya usado por reconocimiento); el montaje /viko-reportes debe ser el
mismo, persistente y accesible para todos los jobs; CA TLS del gateway
confiable también dentro del EE. La credencial de lectura debe tener visibilidad
de workflow, nodos y jobs de VIKO sin permiso de escritura. El token de
administración se usa solo por entorno del proceso; el token de lectura
se configura como secreto cifrado AAP (no se guarda en Git ni en archivos
de la herramienta). Sin credencial inyectada no habrá consolidación automática.

Mantener fija la revisión SCM, inventario, credenciales y definición durante
el piloto/campaña; no disparar sincronizaciones simultáneas. Acceso al workflow
limitado con RBAC, sin solicitar variables globales ni Limit; los administradores
pueden alterar definiciones, por lo que revisar nuevamente el plan si cambian.
La herramienta no controla cron, proyectos/inventarios ajenos ni permisos de
usuarios. No consulta ni imprime las claves privadas ni contraseñas.

La compatibilidad de endpoints y campos se contrastó con documentación Red Hat
AAP 2.6 y referencia AWX, y se confirma en tiempo de ejecución con root,
relaciones anunciadas y OPTIONS. No se probó contra la API privada de VIKO:
la simulación real y el piloto son obligatorios antes de crear la campaña general.
