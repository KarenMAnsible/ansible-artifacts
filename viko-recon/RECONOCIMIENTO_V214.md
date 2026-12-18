# VIKO Assessment V2.1.4 — Control de alcance
18 de diciembre de 2026. Base operativa declarada: 8ccf016 (V2.1.3).

## Política

Los tres playbooks de reconocimiento (universal, SAP Vault, IIS/NemesIIS)
importan tasks/assessment_scope.yml en pre_tasks, con gather_facts desactivado.
Las comprobaciones son locales al controlador y fatales para el job entero;
no se accede al Vault ni al destino antes de ellas. Se exige Limit explícito,
hasta 20 hosts (SAP puede reducirlo), no check mode y pertenencia a alguno de
los tres grupos de acceso. No se cambia la autenticación existente.
En SAP ya no se rechaza por el nombre del cliente almacenado en Vault.

- BRULUART: elegible si tiene acceso listo, cumple las guardas y no está en
  excepciones. No se modifica su inventario ni se asume que ya migró.
- Exclusiones permanentes: alias Alibaba ECS-Ansible, ansible-viko (patrón
  existente), localhost, aliases gcp_sin_definir_* y gcp_vikor_fer_sap2.
  El inventario original conserva estos equipos; el plan y los tres guards no
  los autorizan. No usar un grupo entero que contenga uno de ellos como Limit.
- Exclusiones temporales por alias exacto en viko-tools/assessment_excepciones.yml:
  inactivos (TAG DEV, TAG PRO, ENABLE004), sin_conectividad (Rackware) y,
  cuando corresponda, migracion (lista opcional de aliases, no nombres de cliente).
- Se bloquean también los grupos assessment_pendientes, assessment_inactivos,
  assessment_sin_conectividad y assessment_migracion. Una excepción nueva
  bloquea incluso con grupos antiguos; para reincorporar un alias hay que
  retirar su excepción y actualizar/sincronizar los grupos.
- El planner valida el archivo central y los grupos, conserva el máximo 20,
  separa PASS Windows/Linux de KEY por nombre de Machine; no crea jobs.
  excluded contiene también los omitidos tras regeneración, y excluded_reasons
  indica el origen. pending_key_mapping sigue identificando llaves sin asignación.
- El generador valida estructura, aliases exactos y no repetidos, conserva
  grupos de nube/cliente/monitoreo y agrega el grupo gestionado assessment_migracion.
  Si existía un grupo manual migracion y falta su clave YAML, se detiene:
  trasladar los aliases explícitamente. migracion: [] autoriza vaciar dicho
  grupo al regenerar. Nunca se modifica Vault; solo se lee por stdin.

La política espera inventario completo, los grupos generados y el archivo YAML
versionado dentro del mismo proyecto. No usar extra vars que redefinan variables
internas de alcance, ni Skip Tags=always, ni Start At Task para esquivar guardas.
Esto es una guarda operativa, no un límite RBAC contra un administrador AAP.
Si AAP permite slicing, mantenerlo en 1 para que el máximo sea por job completo.
La exclusión se aplica al alias de inventario, no prueba identidad física ni
detecta alias alternos del mismo servidor. Los jobs que ya estén ejecutándose
no se cancelan retroactivamente. Los playbooks legacy fuera de los tres indicados
y las protecciones de remediación permanecen intactos.

## Validación

Ejecutar unit tests de reconocimiento y remediación, syntax-check de los tres
playbooks y prueba opcional real de guardas (solo inventario sintético, local):
VIKO_RUN_ANSIBLE_SCOPE_TEST=1 python3 -B -m unittest discover -s viko-recon/tests -p test_universal_v214.py -v

No hay cambios al catálogo 80 CVE, recolectores, reportes, Excel corporativo,
Vault, scripts de remediación ni playbooks de remediación. No se ejecutó en
servidores productivos. Las instrucciones de instalación acompañan al ZIP.
