[CmdletBinding()]
param(
    [ValidateSet('auditar', 'remediar')][string] $Mode,
    [string] $Stage,
    [string] $Sha256,
    [bool] $Recover = $false
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$main = 'C:\CloudResetPwdAgent'
$updater = 'C:\CloudResetPwdUpdateAgent'
$agent = 'cloudResetPwdAgent'
$updateAgent = 'cloudResetPwdUpdateAgent'

function Get-AgentJars([string[]] $Paths) {
    foreach ($path in $Paths) {
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $root = Get-Item -LiteralPath $path -Force
        if (-not $root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Ruta del agente no segura: $path"
        }
        $directories = New-Object 'System.Collections.Generic.Stack[string]'
        $directories.Push($root.FullName)
        while ($directories.Count -gt 0) {
            foreach ($entry in Get-ChildItem -LiteralPath ($directories.Pop()) -Force) {
                if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    throw "Punto de reanálisis dentro del agente: $($entry.FullName)"
                }
                if ($entry.PSIsContainer) {
                    $directories.Push($entry.FullName)
                } elseif ($entry.Name -like '*log4j*.jar') {
                    $entry.FullName
                }
            }
        }
    }
}

function Get-AgentService([string] $Name) {
    Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'"
}

function Write-AgentServices {
    foreach ($name in @($agent, $updateAgent)) {
        $service = Get-AgentService $name
        if ($null -eq $service) {
            Write-Output "$name ausente"
        } else {
            Write-Output "$name estado=$($service.State) inicio=$($service.StartMode) PID=$($service.ProcessId) ruta=$($service.PathName)"
        }
    }
}

function Invoke-VendorBatch([string] $Path, [string] $Tag, [switch] $AllowInstallExitCode) {
    $log = Join-Path $Stage "$Tag.out"
    $err = Join-Path $Stage "$Tag.err"
    $options = @{
        FilePath = 'C:\Windows\System32\cmd.exe'
        ArgumentList = '/d /c call "{0}" < NUL' -f [IO.Path]::GetFileName($Path)
        WorkingDirectory = Split-Path -Parent $Path
        RedirectStandardOutput = $log
        RedirectStandardError = $err
        PassThru = $true
        WindowStyle = 'Hidden'
    }
    $process = Start-Process @options
    $finished = $process.WaitForExit(120000)
    if (-not $finished) {
        $null = & 'C:\Windows\System32\taskkill.exe' /T /F /PID $process.Id
    }
    Get-Content -LiteralPath $log, $err | Write-Output
    Write-Output "$Tag código=$($process.ExitCode)"
    if (-not $finished -or ($process.ExitCode -ne 0 -and -not $AllowInstallExitCode)) {
        throw "Falló $Tag o superó 120 segundos."
    }
}

function Test-Running {
    $service = Get-AgentService $agent
    return ($null -ne $service -and $service.State -eq 'Running' -and $service.ProcessId -gt 0)
}

Write-AgentServices
$jars = @(Get-AgentJars @($main, $updater))
Write-Output 'JAR Log4j antes:'
Write-Output $jars
if ($Mode -ne 'remediar') { return }

$admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'La cuenta de Vault requiere privilegios de administrador para instalar servicios.'
}
$mutex = [System.Threading.Mutex]::new($false, 'Global\VikoCloudResetPwdRemediation')
$locked = $false
try {
    try { $locked = $mutex.WaitOne(0) }
    catch [System.Threading.AbandonedMutexException] { $locked = $true }
    if (-not $locked) { throw 'Ya existe una remediación del agente en este servidor.' }

    $jars = @(Get-AgentJars @($main, $updater))
    $zip = Join-Path $Stage 'agent.zip'
    if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $Sha256) {
        throw 'El ZIP recibido no coincide con el SHA-256 aprobado.'
    }
    $extract = Join-Path $Stage 'extracted'
    Expand-Archive -LiteralPath $zip -DestinationPath $extract
    $source = Join-Path $extract 'CloudResetPwdAgent\CloudResetPwdAgent.Windows'
    $setup = Join-Path $source 'setup.bat'
    if (-not (Test-Path -LiteralPath $setup -PathType Leaf) -or
        (Get-Content -LiteralPath (Join-Path $source 'version') -Raw).Trim() -ne '3.1.31' -or
        @(Get-AgentJars @($source)).Count -gt 0) {
        throw 'El ZIP no contiene el instalador 3.1.31 esperado o contiene JAR Log4j.'
    }
    $approvedJar = Join-Path $source 'cloudResetPwdAgent\lib\resetpwdagent.jar'
    $approvedHash = (Get-FileHash -LiteralPath $approvedJar -Algorithm SHA256).Hash
    $installedJar = Join-Path $main 'lib\resetpwdagent.jar'

    function Test-InstalledPackage {
        return ((Test-Path -LiteralPath $installedJar -PathType Leaf) -and
            (Get-FileHash -LiteralPath $installedJar -Algorithm SHA256).Hash -eq $approvedHash)
    }

    if ($jars.Count -gt 0 -or $Recover) {
        $requiredBytes = (Get-ChildItem -LiteralPath (Join-Path $source 'cloudResetPwdAgent') -File -Recurse |
            Measure-Object -Property Length -Sum).Sum
        if ((Get-PSDrive -Name C).Free -lt $requiredBytes) {
            throw 'Espacio insuficiente en C: para instalar el agente.'
        }

        $components = @(
            @{ Name = $updateAgent; Root = $updater },
            @{ Name = $agent; Root = $main }
        )
        foreach ($component in $components) {
            $service = Get-AgentService $component.Name
            if ($null -eq $service) { continue }

            $expectedRoot = [regex]::Escape($component.Root + '\')
            if ($service.PathName -notmatch ('^\s*"?'+ $expectedRoot)) {
                throw "Ruta del servicio inesperada: $($component.Name) $($service.PathName)"
            }

            $batch = Join-Path $component.Root 'bin\UninstallApp-NT.bat'
            if (-not (Test-Path -LiteralPath $batch -PathType Leaf) -and $component.Name -eq $updateAgent) {
                $batch = Join-Path $component.Root 'UninstallApp-NT.bat'
            }
            if (-not (Test-Path -LiteralPath $batch -PathType Leaf)) {
                throw "Falta el desinstalador de $($component.Name)."
            }
            $component.Batch = $batch
        }

        $Ansible.Changed = $true
        foreach ($component in $components) {
            if (-not $component.Batch) { continue }

            $service = Get-Service -Name $component.Name
            try {
                if ($service.Status -ne 'Stopped') {
                    Stop-Service -InputObject $service
                    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(35))
                }
            } finally {
                $service.Dispose()
            }
            Invoke-VendorBatch $component.Batch "quitar-$($component.Name)"
            for ($attempt = 1; $attempt -le 10 -and (Get-AgentService $component.Name); $attempt++) {
                Start-Sleep -Seconds 2
            }
            if (Get-AgentService $component.Name) {
                throw "Windows aún registra $($component.Name). Conservar el snapshot y revisar el servicio."
            }
        }

        foreach ($root in @($main, $updater)) {
            if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
        }
        New-Item -ItemType Directory -Path $main | Out-Null
        Invoke-VendorBatch $setup 'instalar' -AllowInstallExitCode
        if (-not (Test-InstalledPackage)) { throw 'El JAR instalado no coincide con el paquete aprobado.' }
    } elseif (-not (Test-InstalledPackage)) {
        Write-Output 'SIN_HALLAZGO_DEL_AGENTE: no se cambió el equipo.'
        return
    }

    $service = Get-AgentService $agent
    if ($null -eq $service) { throw 'CloudResetPwdAgent no aparece en el administrador de servicios.' }
    if ($service.PathName -notmatch '^\s*"?C:\\CloudResetPwdAgent\\') {
        throw 'CloudResetPwdAgent quedó registrado con una ruta inesperada.'
    }
    if ($service.StartMode -ne 'Auto') {
        $Ansible.Changed = $true
        Set-Service -Name $agent -StartupType Automatic
    }

    for ($attempt = 1; $attempt -le 3 -and -not (Test-Running); $attempt++) {
        $Ansible.Changed = $true
        $controller = $null
        Write-Output "Intento de arranque $attempt de 3."
        try {
            $controller = Get-Service -Name $agent
            if ($controller.Status -eq 'Paused') {
                Resume-Service -InputObject $controller
            } elseif ($controller.Status -eq 'Stopped') {
                Start-Service -InputObject $controller
            }
            $controller.WaitForStatus('Running', [TimeSpan]::FromSeconds(25))
        } catch {
            Write-Output $_.Exception.Message
        } finally {
            if ($controller) { $controller.Dispose() }
        }
        if (-not (Test-Running)) { Start-Sleep -Seconds 3 }
    }

    if (-not (Test-Running)) { throw 'CloudResetPwdAgent no inició después de los reintentos.' }
    Start-Sleep -Seconds 10
    if (-not (Test-Running) -or (Get-AgentService $agent).StartMode -ne 'Auto') {
        throw 'CloudResetPwdAgent dejó de estar en ejecución o perdió el arranque automático.'
    }
    if (Get-AgentService $updateAgent) { throw 'El servicio antiguo CloudResetPwdUpdateAgent sigue registrado.' }
    $jars = @(Get-AgentJars @($main, $updater))
    Write-Output 'JAR Log4j después:'
    Write-Output $jars
    if ($jars.Count -gt 0) { throw 'Persisten JAR Log4j en las rutas del agente.' }
    if (-not (Test-InstalledPackage)) { throw 'El JAR instalado cambió durante la validación.' }
    Write-AgentServices
    Write-Output 'SERVICIO_VERIFICADO: cloudResetPwdAgent en ejecución y automático; sin JAR Log4j en rutas del agente.'
} catch {
    Write-AgentServices
    throw
} finally {
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
