$ErrorActionPreference = 'Stop'
$m = New-Object System.Threading.Mutex($false, 'Global\VIKO_Remediation')
$held = $false
function RebootStatus {
 if ((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations) { 'SI' } else { 'NO_INDICIOS_EN_REGISTRO' }
}
try {
 $held = $m.WaitOne(0)
 if (-not $held) { throw 'BLOQUEADO' }
 "REINICIO_PREVIO=$(RebootStatus)"
 $roots = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
 $apps = @(Get-ItemProperty $roots -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match '^Instana (Host )?Agent$' })
 foreach ($app in $apps) {
   if ($app.WindowsInstaller -ne 1 -or $app.PSChildName -notmatch '^\{[0-9a-fA-F-]{36}\}$') { throw 'INSTALACION_NO_MSI_REQUIERE_REVISION' }
   $p = Start-Process msiexec.exe -ArgumentList @('/x',$app.PSChildName,'/qn','/norestart','REBOOT=ReallySuppress') -Wait -PassThru
   "MSI_RC=$($p.ExitCode)"
   if ($p.ExitCode -eq 3010) { 'REINICIO_REQUERIDO_POR_MSI=SI' } elseif ($p.ExitCode -ne 0) { throw 'ERROR_MSI' }
 }
 $remaining = @(Get-ItemProperty $roots -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match '^Instana (Host )?Agent$' })
 $services = @(Get-Service | Where-Object { $_.Name -match 'instana' -or $_.DisplayName -match 'instana' })
 $services | Select-Object Name,Status | Out-String
 if ($remaining.Count -or $services.Count) { throw 'RESIDUOS_DETECTADOS' }
 if ($apps.Count) { 'ESTADO=MSI_DESINSTALADO' } else { 'ESTADO=MSI_NO_DETECTADO_REVISAR_OTROS_METODOS' }
} finally {
 if ($held) { "REINICIO_POSTERIOR=$(RebootStatus)"; $m.ReleaseMutex() }
 $m.Dispose()
}
