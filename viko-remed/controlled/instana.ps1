$ErrorActionPreference = 'Stop'

$mutex = New-Object System.Threading.Mutex(
    $false, 'Global\VIKO_Remediation'
)
$held = $false
$rebootRequired = $false

$roots = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
)

$agentPaths = @(
    'C:\Program Files\Instana\instana-agent',
    'C:\Program Files (x86)\Instana\instana-agent',
    'C:\ProgramData\Instana\instana-agent'
)

function RebootStatus {
    try {
        if (
            (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
            (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
            (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
        ) {
            return 'SI'
        }
        return 'NO_INDICIOS_EN_REGISTRO'
    } catch {
        return 'DESCONOCIDO'
    }
}

function Get-InstanaApps {
    Get-ItemProperty $roots -ErrorAction SilentlyContinue |
        Where-Object {
            $_.DisplayName -match '^Instana (Host )?Agent(\s+\d[\w.\-]*)?$'
        }
}

function Invoke-Uninstaller {
    param(
        [string]$Executable,
        [string[]]$Arguments
    )

    $p = Start-Process -FilePath $Executable `
        -ArgumentList $Arguments -Wait -PassThru

    Write-Output "UNINSTALL_RC=$($p.ExitCode)"

    if ($p.ExitCode -eq 3010) {
        $script:rebootRequired = $true
    } elseif ($p.ExitCode -ne 0) {
        throw "ERROR_DESINSTALACION_RC_$($p.ExitCode)"
    }
}

try {
    $held = $mutex.WaitOne(0)

    if (-not $held) {
        throw 'BLOQUEADO_POR_OTRA_REMEDIACION'
    }

    "REINICIO_PREVIO=$(RebootStatus)"

    $hadResiduals = (
        $null -ne (Get-Service -Name 'instana-agent-service' -ErrorAction SilentlyContinue)
    ) -or (
        @($agentPaths | Where-Object {
            Test-Path -LiteralPath $_
        }).Count -gt 0
    )

    $apps = @(Get-InstanaApps)

    "PRODUCTOS_DETECTADOS=$($apps.Count)"

    foreach ($app in $apps) {
        "PRODUCTO=$($app.DisplayName)"
    }

    # Preferir el desinstalador Bootstrap registrado.
    $bundles = @(
        $apps | Where-Object {
            $_.QuietUninstallString -match 'AgentBootstrap\.exe'
        }
    )

    foreach ($bundle in $bundles) {
        $command = $bundle.QuietUninstallString

        if ($command -notmatch '^"([^"]+)"\s+/uninstall\s+/quiet\s*$') {
            throw 'BOOTSTRAP_ARGUMENTOS_NO_RECONOCIDOS'
        }

        $exe = $Matches[1]

        if ($exe -notmatch '^C:\\ProgramData\\Package Cache\\\{[0-9a-fA-F-]{36}\}\\AgentBootstrap\.exe$') {
            throw 'BOOTSTRAP_RUTA_NO_AUTORIZADA'
        }

        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
            throw 'BOOTSTRAP_NO_ENCONTRADO'
        }

        $signature = Get-AuthenticodeSignature -FilePath $exe

        if ($signature.Status -ne 'Valid') {
            throw 'BOOTSTRAP_FIRMA_NO_VALIDADA'
        }

        'METODO=BOOTSTRAP'

        Invoke-Uninstaller -Executable $exe `
            -Arguments @('/uninstall','/quiet','/norestart')
    }

    # Consultar nuevamente para evitar desinstalar dos veces.
    $remaining = @(Get-InstanaApps)

    foreach ($app in $remaining) {
        if ($app.UninstallString -match '^MsiExec\.exe\s+/[xXiI]\s*(\{[0-9a-fA-F-]{36}\})\s*$') {
            $guid = $Matches[1]

            'METODO=MSI'

            Invoke-Uninstaller -Executable 'msiexec.exe' `
                -Arguments @(
                    '/x',
                    $guid,
                    '/qn',
                    '/norestart',
                    'REBOOT=ReallySuppress'
                )
        } else {
            throw 'PRODUCTO_RESIDUAL_NO_RECONOCIDO'
        }
    }

    if (@(Get-InstanaApps).Count -gt 0) {
        throw 'PAQUETES_RESIDUALES'
    }

    if ($rebootRequired) {
        'ESTADO=DESINSTALACION_PENDIENTE_REINICIO'
        'LIMPIEZA_FINAL=PENDIENTE'
        throw 'REINICIO_REQUERIDO_ANTES_DE_LIMPIEZA'
    }

    # Si no existe un desinstalador reconocido, no borrar
    # una instalacion manual sin validarla previamente.
    $svc = Get-Service -Name 'instana-agent-service' `
        -ErrorAction SilentlyContinue

    if ($svc -and $apps.Count -eq 0) {
        if ($svc.Status -ne 'Stopped') {
            throw 'INSTALACION_MANUAL_ACTIVA_REQUIERE_REVISION'
        }
        'MODO=LIMPIEZA_RESIDUAL'
    }

    if ($svc) {
        $svcInfo = Get-CimInstance Win32_Service `
            -Filter "Name='instana-agent-service'"

        if ($svcInfo.PathName -notmatch '^"?C:\\Program Files( \(x86\))?\\Instana\\instana-agent\\instana-agent\.exe"?(\s|$)') {
            throw 'RUTA_SERVICIO_NO_RECONOCIDA'
        }

        if ($svc.Status -ne 'Stopped') {
            Stop-Service -Name 'instana-agent-service'

            $svc.WaitForStatus(
                'Stopped',
                [TimeSpan]::FromSeconds(60)
            )
        } else {
            'SERVICIO_PREVIAMENTE_DETENIDO=SI'
        }

        $svc.Dispose()
        $svc = $null

        & sc.exe delete instana-agent-service

        if ($LASTEXITCODE -ne 0) {
            throw 'ERROR_ELIMINANDO_SERVICIO'
        }
    }

    # Finalizar exclusivamente procesos ubicados
    # dentro de los directorios propios del agente.
    foreach ($proc in Get-CimInstance Win32_Process) {
        foreach ($path in $agentPaths) {
            if ($proc.ExecutablePath -and
                $proc.ExecutablePath.StartsWith(
                    "$path\",
                    [StringComparison]::OrdinalIgnoreCase
                )) {
                Stop-Process -Id $proc.ProcessId -Force
                "PROCESO_ELIMINADO=$($proc.Name)"
                break
            }
        }
    }

    # Eliminar directorios exclusivos del agente.
    foreach ($path in $agentPaths) {
        if (Test-Path -LiteralPath $path) {
            $item = Get-Item -LiteralPath $path -Force

            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw 'DIRECTORIO_REDIRECCIONADO_NO_ELIMINADO'
            }

            $links = @(
                Get-ChildItem -LiteralPath $path -Force -Recurse |
                    Where-Object {
                        $_.Attributes -band [IO.FileAttributes]::ReparsePoint
                    }
            )

            if ($links.Count -gt 0) {
                throw 'ENLACES_EN_DIRECTORIO_REQUIEREN_REVISION'
            }

            Remove-Item -LiteralPath $path -Recurse -Force
            "CARPETA_ELIMINADA=$path"
        }
    }

    # Eliminar carpetas padre solamente si estan vacias.
    $parents = @(
        'C:\Program Files\Instana',
        'C:\Program Files (x86)\Instana',
        'C:\ProgramData\Instana'
    )

    foreach ($path in $parents) {
        if (Test-Path -LiteralPath $path) {
            $item = Get-Item -LiteralPath $path -Force

            if (-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                if (@(Get-ChildItem -LiteralPath $path -Force).Count -eq 0) {
                    Remove-Item -LiteralPath $path -Force
                    "CARPETA_ELIMINADA=$path"
                }
            }
        }
    }

    # Verificacion final.
    $services = @(
        Get-Service | Where-Object {
            $_.Name -match 'instana' -or
            $_.DisplayName -match 'instana'
        }
    )

    $packages = @(Get-InstanaApps)

    $folders = @(
        ($agentPaths + $parents) | Where-Object {
            Test-Path -LiteralPath $_
        }
    )

    $processes = @(
        Get-CimInstance Win32_Process | Where-Object {
            $_.Name -match '^instana' -or
            $_.ExecutablePath -match '\\Instana\\instana-agent\\'
        }
    )

    "SERVICIOS_RESIDUALES=$($services.Count)"
    "PAQUETES_RESIDUALES=$($packages.Count)"
    "CARPETAS_RESIDUALES=$($folders.Count)"
    "PROCESOS_RESIDUALES=$($processes.Count)"

    foreach ($folder in $folders) {
        "CARPETA_RESIDUAL=$folder"
    }

    if ($services.Count -or $packages.Count -or
        $folders.Count -or $processes.Count) {
        throw 'RESIDUOS_DETECTADOS'
    }

    if ($apps.Count -gt 0 -or $hadResiduals) {
        'ESTADO=DESINSTALACION_COMPLETA'
    } else {
        'ESTADO=AGENTE_NO_DETECTADO'
    }

} finally {
    if ($held) {
        "REINICIO_POSTERIOR=$(RebootStatus)"
        "REINICIO_SOLICITADO_DESINSTALADOR=$rebootRequired"
        'REINICIO_EJECUTADO_POR_SCRIPT=NO'

        $mutex.ReleaseMutex()
    }

    $mutex.Dispose()
}
