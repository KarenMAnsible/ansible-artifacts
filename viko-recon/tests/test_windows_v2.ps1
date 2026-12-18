# Run on an isolated Windows PowerShell 5.1 test machine. No network, no admin.
$ErrorActionPreference='Stop'
$collector=Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts\collect_windows.ps1'
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($collector,[ref]$tokens,[ref]$errors)
if ($errors.Count) {throw ("Sintaxis PowerShell inválida: "+$errors[0].Extent.StartLineNumber)}
# Load helpers and initial state only, excluding the main scan and OS probes.
$config=[pscustomobject]@{checks=@('tomcat','java','log4j'); scan_seconds=30; max_observations=50; max_archives=50; max_entries=1000; archive_depth=2; max_total_nested_mb=8; max_nested_mb=2; max_archive_mb=8; hash_components=$true; max_total_hash_mb=8; max_files=500; windows_roots=@(); windows_excludes=@(); windows_discover_fixed_drives=$true}
foreach ($statement in $ast.EndBlock.Statements) {
    if ($statement -is [Management.Automation.Language.TryStatementAst]) {break}
    if ($statement -is [Management.Automation.Language.FunctionDefinitionAst] -or
        $statement -is [Management.Automation.Language.AssignmentStatementAst]) {
        . ([scriptblock]::Create($statement.Extent.Text))
    }
}
Add-Type -AssemblyName System.IO.Compression
$memory=[IO.MemoryStream]::new()
$zip=[IO.Compression.ZipArchive]::new($memory,[IO.Compression.ZipArchiveMode]::Create,$true)
$entry=$zip.CreateEntry('org/apache/catalina/util/ServerInfo.properties')
$writer=[IO.StreamWriter]::new($entry.Open())
$writer.WriteLine('server.info=Apache Tomcat/9.0.52')
$writer.Dispose()
$zip.Dispose()
$sha=[Security.Cryptography.SHA256]::Create()
$expected=[BitConverter]::ToString($sha.ComputeHash($memory.ToArray())).Replace('-','').ToLowerInvariant()
$sha.Dispose()
Inspect-Archive $memory 'D:\SAP\catalina.jar'
$memory.Dispose()
$o=$script:Observations[0]
if ($o.component -ne 'tomcat' -or $o.version -ne '9.0.52' -or $o.sha256 -ne $expected) {throw 'Falló Tomcat/hash'}
$temp=Join-Path ([IO.Path]::GetTempPath()) ('viko-fixture-'+[Guid]::NewGuid().ToString('N'))
try {
    $null=New-Item -ItemType Directory -Path (Join-Path $temp 'bin') -Force
    $binary=Join-Path $temp 'bin\java.exe'
    [IO.File]::WriteAllBytes($binary,[byte[]]@(1,2,3,4)) # dummy file; never execute
    [IO.File]::WriteAllText((Join-Path $temp 'release'),'JAVA_VERSION="1.8.0_311"'+[Environment]::NewLine+'IMPLEMENTOR="SAP SE"'+[Environment]::NewLine+'JAVA_RUNTIME_VERSION="1.8.0_311-b12"')
    Inspect-Java (Get-Item -LiteralPath $binary)
    $j=$script:Observations | Where-Object {$_.component -eq 'java'} | Select-Object -First 1
    if ($j.java_runtime_version -ne '1.8.0_311-b12') {throw 'Falló versión runtime Java'}
    [IO.File]::WriteAllText((Join-Path $temp 'version'),'2.3.4')
    $h=Get-HuaweiInventory @(@{name='cloudResetPwdAgent';state='Stopped'}) @($temp)
    if ($h.agents[0].version -ne '2.3.4' -or $h.services[0].state -ne 'Stopped') {throw 'Falló marcador Huawei'}
    if ($j.version -ne '1.8.0_311' -or $j.java_vendor -ne 'SAP SE' -or $j.sha256.Length -ne 64) {throw 'Falló evidencia Java'}
} finally {
    if (Test-Path -LiteralPath $temp) {Remove-Item -LiteralPath $temp -Recurse -Force}
}
'WINDOWS V2.1: sintaxis y fixtures Tomcat, Java, SHA256 correctos'
