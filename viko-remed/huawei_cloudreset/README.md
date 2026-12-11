# Huawei CloudResetPwdAgent en AAP

Copiar `viko-remed/` en la raíz de `ansible-artifacts/`, conservando
el playbook en `viko-remed/reinstalar_huawei_cloudreset.yml` y sus tasks en
`viko-remed/huawei_cloudreset/`.
Requiere el task existente `viko-recon/tasks/vault_accesos.yml` y el
`group_vars/all/vault.yml` del mismo repositorio.

## Preparación por host

Cada alias del inventario debe tener, además de sus variables de conexión:

```yaml
huawei_cloudreset_snapshot_confirmado: true
huawei_cloudreset_zip_url: 'https://REGION-cloud-reset-pwd.obs.REGION.myhuaweicloud.com/windows/reset_pwd_agent/CloudResetPwdAgent.zip'
```

Elegir la URL **exacta** de la tabla oficial Huawei según región, sistema y
arquitectura. Para Linux, el segmento es `linux/32`, `linux/64` o
`arm/linux/64`. No deducir una URL para una región que no figura en la tabla.
La variable de snapshot se marca por host solamente cuando Infra confirmó
un punto de recuperación vigente para esa intervención.

El ZIP y su `.sha256` se descargan en el propio host antes de desinstalar:
`C:\Windows\Temp\VIKO-CloudReset` o `/var/tmp/viko-cloudreset`.
Si el host no tiene salida a la URL, el job falla antes de retirar los agentes.
Se requiere SSH/WinRM funcional y privilegios de administración; Linux necesita
`become` sin contraseña o una credencial de escalada configurada en AAP.

## Dos plantillas AAP

| Campo | PASS (Vault) | KEY (SSH) |
| --- | --- | --- |
| Organización | VIKO | VIKO |
| Proyecto | El proyecto Git de `ansible-artifacts` | El mismo |
| Inventario | Assessment-Servidores | Assessment-Servidores |
| Playbook | `viko-remed/reinstalar_huawei_cloudreset.yml` | El mismo |
| Credenciales | Vault que descifra `group_vars/all/vault.yml` | Ese Vault **y** la Machine con llave SSH |
| Variables de plantilla | `huawei_cloudreset_auth_mode: password` | `huawei_cloudreset_auth_mode: key` |
| Limit | Solicitar al lanzamiento | Solicitar al lanzamiento |

No habilitar Survey de usuario o contraseña. El task de Vault selecciona por
`inventory_hostname` y exige `status: listo`; KEY aplica a Linux SSH.
El playbook rechaza ejecuciones sin `limit` y lotes mayores a 20 hosts.
Procesa un host a la vez. No usar `--check` para una reinstalación.

## Resultado

Las tareas `Windows | RESULTADO FINAL EN AAP` y `Linux | RESULTADO FINAL EN AAP`
publican alias, plataforma, SHA256, versión si el paquete la declara, estado
del servicio y comprobación de JAR en las carpetas del agente Huawei.
El script Windows intenta iniciar el servicio hasta tres veces si no registra
el flag exitoso. Linux intenta hasta tres veces cuando está detenido.

El paquete Windows verificado en ECS-C3 termina después de obtener el flag:
Huawei documenta `Stopped` como estado válido para el agente instalado.
El criterio por defecto acepta servicio `Running` o ejecución correcta
registrada; `huawei_cloudreset_exigir_running: true` exige `Running` literal y
hace fallar el job si no se cumple. No modifica el agente para mantenerlo
artificialmente en ejecución.

Antes del primer lote, ejecutar `ansible-playbook --syntax-check` en el proyecto
y un piloto por plataforma con snapshot. Este material no ha sido probado
todavía en el entorno de ejecución ni sobre un host Linux real.
