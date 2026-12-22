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
 'ESTADO=REQUIERE_VALIDACION_SAP'
 Get-Command java.exe -All -ErrorAction SilentlyContinue | Select-Object Source | Out-String
 Get-ItemProperty @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'Java|JDK|JRE|SAPMachine' } | Select-Object DisplayName,DisplayVersion,Publisher,InstallLocation | Out-String
 Get-Process java,javaw -ErrorAction SilentlyContinue | Select-Object Id,Path | Out-String
 'ACTUALIZACION=NO_EJECUTADA_SIN_MATRIZ_APROBADA'
 'REINICIO_APLICACION=NO_DETERMINADO'
} finally {
 if ($held) { "REINICIO_POSTERIOR=$(RebootStatus)"; $m.ReleaseMutex() }
 $m.Dispose()
}
