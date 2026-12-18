# Execute only in an isolated Windows PowerShell 5.1 environment.
# No network, admin or target server needed. All fixture files are dummy/local.
$ErrorActionPreference='Stop'
$collector=Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts\collect_windows.ps1'
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($collector,[ref]$tokens,[ref]$errors)
if ($errors.Count) {throw ($errors | Out-String)}
$config=[pscustomobject]@{checks=@('tomcat','java','log4j'); scan_seconds=60; max_observations=100; max_archives=4; max_entries=1000; archive_depth=2; max_total_nested_mb=8; max_nested_mb=2; max_archive_mb=8; hash_components=$true; max_total_hash_mb=8; max_files=100; windows_roots=@(); windows_excludes=@(); windows_discover_fixed_drives=$false}
foreach ($statement in $ast.EndBlock.Statements) {
    if ($statement -is [Management.Automation.Language.TryStatementAst]) {break}
    if ($statement -is [Management.Automation.Language.FunctionDefinitionAst] -or
        $statement -is [Management.Automation.Language.AssignmentStatementAst]) {
        . ([scriptblock]::Create($statement.Extent.Text))
    }
}
Add-Type -AssemblyName System.IO.Compression
function Assert-True($Value,[string]$Message) {if (-not $Value) {throw $Message}}
function Make-Catalina([string]$Path) {
    $f=[IO.File]::Open($Path,[IO.FileMode]::CreateNew)
    try {
        $z=[IO.Compression.ZipArchive]::new($f,[IO.Compression.ZipArchiveMode]::Create,$true)
        try {
            $e=$z.CreateEntry('org/apache/catalina/util/ServerInfo.properties')
            $w=[IO.StreamWriter]::new($e.Open())
            try {$w.WriteLine('server.info=Apache Tomcat/9.0.52')} finally {$w.Dispose()}
        } finally {$z.Dispose()}
    } finally {$f.Dispose()}
}
$temp=Join-Path ([IO.Path]::GetTempPath()) ('viko-v211-fixture-'+[Guid]::NewGuid().ToString('N'))
try {
    $root=Join-Path $temp 'app'
    $sub=Join-Path $root 'SAP'
    $excluded=Join-Path $root 'excluded'
    $null=New-Item -ItemType Directory -Path $sub,$excluded -Force
    Make-Catalina (Join-Path $sub 'catalina.jar')
    Make-Catalina (Join-Path $sub 'other.jar')
    Make-Catalina (Join-Path $excluded 'excluded.jar')
    [IO.File]::WriteAllText((Join-Path $root 'notes.txt'),'fixture')
    $config.windows_roots=@($root,$sub,$root)
    $config.windows_excludes=@($excluded)
    Walk-Roots
    Assert-True ($script:FileCount -eq 3) 'Recorrido duplicado o exclusión incorrecta'
    Assert-True ($script:ArchiveSeen -eq 2 -and $script:ArchiveCount -eq 2 -and $script:ArchiveOpened -eq 2) 'Contadores de archivo incorrectos'
    Assert-True ($script:ExclusionCount -eq 1 -and $script:ErrorCount -eq 0) 'Exclusión intencional no debe marcar error'
    $vol=@(Get-DriveTelemetry)[0]
    Assert-True ($vol.duplicate_dirs -ge 1 -and $vol.status -eq 'completado_en_rutas') 'No se deduplicaron raíces'
    Assert-True ($script:Observations.Count -eq 2) 'No se detectaron ambos Tomcat'
    # Simulate a distinct volume's independent admission share; no real extra disk needed.
    $script:CurrentDrive=New-DriveState 'SIM:'
    $script:CurrentDrive.archive_quota=1
    Assert-True (Reserve-Archive 'synthetic-1') 'Cuota válida rechazada'
    Assert-True (-not (Reserve-Archive 'synthetic-2')) 'Cuota por volumen excedida'
    $script:CurrentDrive=$null
    Assert-True (Reserve-Archive 'synthetic-3') 'Saldo global no admitido'
    Assert-True (-not (Reserve-Archive 'synthetic-4')) 'Límite global excedido'
    Assert-True ($script:ArchiveCount -eq 4 -and $script:ArchiveOmitted -eq 2) 'Límite debe ser exacto'
    Assert-True ($script:BudgetReasons.ContainsKey('comprimidos')) 'Falta causa de interrupción'
    # Exact file ceiling also covers standalone calls to Inspect-File.
    $config.max_files=$script:FileCount
    $extra=Join-Path $root 'extra.txt'
    [IO.File]::WriteAllText($extra,'not inspected')
    Inspect-File (Get-Item -LiteralPath $extra)
    Assert-True ($script:FileCount -eq 3 -and $script:BudgetReasons.ContainsKey('archivos')) 'Límite global de archivos excedido'
    $config.max_files=100
    # A nested ZIP is denied before decompression at the global archive cap.
    $script:ArchiveSeen=0; $script:ArchiveCount=0; $script:ArchiveOpened=0; $script:ArchiveOmitted=0; $script:NestedBytes=0
    $config.max_archives=1
    $mem=[IO.MemoryStream]::new()
    $outer=[IO.Compression.ZipArchive]::new($mem,[IO.Compression.ZipArchiveMode]::Create,$true)
    try {
        $entry=$outer.CreateEntry('lib/catalina.jar')
        $stream=$entry.Open()
        try {$bytes=[IO.File]::ReadAllBytes((Join-Path $sub 'catalina.jar'));$stream.Write($bytes,0,$bytes.Length)} finally {$stream.Dispose()}
    } finally {$outer.Dispose()}
    try {Inspect-Archive $mem 'synthetic.war'} finally {$mem.Dispose()}
    Assert-True ($script:ArchiveSeen -eq 2 -and $script:ArchiveCount -eq 1 -and $script:ArchiveOmitted -eq 1 -and $script:NestedBytes -eq 0) 'Anidado leído sin cuota'
    # SAP metadata never executes the dummy binary and never uses folder name as confirmed version.
    $javaRoot=Join-Path $temp 'sapjvm_6.1.129'
    $null=New-Item -ItemType Directory -Path (Join-Path $javaRoot 'bin') -Force
    $exe=Join-Path $javaRoot 'bin\java.exe'
    [IO.File]::WriteAllBytes($exe,[byte[]]@(1,2,3,4))
    [IO.File]::WriteAllText((Join-Path $javaRoot 'release'),('JAVA_VERSION="1.6.0_99"'+[Environment]::NewLine+'IMPLEMENTOR="SAP SE"'+[Environment]::NewLine+'SAP_JVM_VERSION="6.1.129"'))
    Inspect-Java (Get-Item -LiteralPath $exe)
    $java=@($script:Observations | Where-Object {$_.component -eq 'java'})[0]
    Assert-True ($java.version -eq '1.6.0_99' -and $java.java_sap_build -eq '6.1.129' -and $java.java_sap_build_source -eq 'release_SAP_JVM_VERSION') 'SAP JVM metadatos separados'
    $hua=Join-Path $temp 'CloudResetPwdAgent'
    $null=New-Item -ItemType Directory -Path $hua -Force
    [IO.File]::WriteAllText((Join-Path $hua 'version'),'2.3.4')
    [IO.File]::WriteAllText((Join-Path $hua 'version.txt'),'CloudResetPwdAgent version: 2.3.5')
    $h=Get-HuaweiInventory @() @($hua)
    Assert-True ($h.agents[0].marker_status -eq 'conflicto' -and -not $h.agents[0].version) 'Marcadores en conflicto no deben confirmar versión'
} finally {
    if (Test-Path -LiteralPath $temp) {Remove-Item -LiteralPath $temp -Recurse -Force}
}
'WINDOWS V2.1.1: fixtures locales correctos'
