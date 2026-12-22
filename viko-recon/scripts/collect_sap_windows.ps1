param($Config)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$clock = [Diagnostics.Stopwatch]::StartNew()
$budget = [Math]::Max(30,[Math]::Min(180,[int]$Config.seconds))
$names = @('disp+work','icman','gwrd','sapwebdisp','sapftp','sapxpg','saprouter','sapstartsrv','sapcontrol','hdbindexserver','hdbnameserver','hdbdaemon','jstart','jcontrol','xscontroller','xsuaaserver','cms','webiserver','wiqt','sap_bobj')
$skip = @('data','log','logs','trace','work','backup','backups','global','tmp','temp','trans')
$observations = New-Object System.Collections.ArrayList
$issues = New-Object System.Collections.ArrayList
$checked = New-Object System.Collections.ArrayList
$seen = @{}
function Add-Issue([string]$msg) {
    if ($issues.Count -lt 50 -and -not $issues.Contains($msg)) { [void]$issues.Add($msg) }
}
function Add-Observation([string]$name,[string]$path,[string]$source,[string]$version='', [string]$sid='', [string]$nr='') {
    $key = "$name|$path|$source|$version|$sid|$nr"
    if ($seen.ContainsKey($key)) { return }
    if ($observations.Count -ge 1500) { Add-Issue 'limite_observaciones'; return }
    $seen[$key] = $true
    if ($version.Length -gt 300) { $version = $version.Substring(0,300) }
    [void]$observations.Add(@{name=$name;path=$path;source=$source;version_text=$version;sid=$sid;instance=$nr})
}
try { Add-Type -AssemblyName System.IO.Compression.FileSystem } catch { Add-Issue 'zip_no_disponible' }
$script:archiveCount=0
function Inspect-Archive($f) {
    $script:archiveCount++
    if ($script:archiveCount -gt 100 -or $f.Length -gt 256MB) { Add-Issue 'limite_archivos_java'; return }
    $z=$null
    try {
        $z=[IO.Compression.ZipFile]::OpenRead($f.FullName)
        if ($z.Entries.Count -gt 30000) { Add-Issue 'limite_entradas_zip'; return }
        if ($f.Name -match '^log4j-core.*\.jar$') {
            $v=if ($z.GetEntry('org/apache/logging/log4j/core/lookup/JndiLookup.class')) {'SI'} else {'NO'}
            Add-Observation 'log4j_core' $f.FullName 'zip_inspeccion' "JndiLookup=$v"
        }
        foreach ($e in $z.Entries) {
            if ($clock.Elapsed.TotalSeconds -ge $budget) { Add-Issue 'limite_tiempo_zip'; break }
            if ($e.FullName -notmatch '(^|/)log4j-core[^/]*\.jar$') { continue }
            if ($e.Length -gt 32MB) { Add-Issue 'jar_anidado_grande'; continue }
            $stream=$e.Open(); $mem=New-Object IO.MemoryStream; $nested=$null
            try {
                $stream.CopyTo($mem); $mem.Position=0
                $nested=New-Object IO.Compression.ZipArchive($mem,[IO.Compression.ZipArchiveMode]::Read,$true)
                $v=if ($nested.GetEntry('org/apache/logging/log4j/core/lookup/JndiLookup.class')) {'SI'} else {'NO'}
                Add-Observation 'log4j_core' ($f.FullName+'!'+$e.FullName) 'zip_inspeccion' "JndiLookup=$v"
            } finally { if ($nested) {$nested.Dispose()}; $stream.Dispose(); $mem.Dispose() }
        }
    } catch { Add-Issue 'archivo_java_no_inspeccionado' } finally { if ($z) {$z.Dispose()} }
}
function Add-File($f,[string]$sid='', [string]$nr='') {
    $name = [IO.Path]::GetFileNameWithoutExtension($f.Name).ToLowerInvariant()
    if ($f.Name -match '^log4j-core.*\.jar$|\.war$') { Inspect-Archive $f; return }
    if ($f.Name -eq 'java.exe') { Add-Observation 'java_runtime' $f.FullName 'archivo_version' ([string]$f.VersionInfo.ProductVersion); return }
    if ($f.Name -in @('release','RELEASE-NOTES') -and $f.Length -le 64KB) {
        foreach ($line in (Get-Content -LiteralPath $f.FullName -TotalCount 100)) {
            if ($line -match '^(JAVA_VERSION|IMPLEMENTOR|SAPJVM_VERSION)=|^Apache Tomcat Version') { Add-Observation 'java_metadata' $f.FullName 'metadata_archivo' $line }
        }
        return
    }
    if ($name -notin $names) { return }
    $v = ''
    try { $v = [string]$f.VersionInfo.ProductVersion } catch { Add-Issue 'version_archivo_no_consultada' }
    Add-Observation $name $f.FullName 'archivo_version' $v $sid $nr
}
function Get-SapVersion([string]$exe,[string]$sid,[string]$nr) {
    if ($clock.Elapsed.TotalSeconds -ge ($budget - 2)) { Add-Issue 'limite_tiempo'; return }
    $p = New-Object Diagnostics.Process
    try {
        $p.StartInfo.FileName = $exe
        $p.StartInfo.Arguments = "-prot PIPE -nr $nr -function GetVersionInfo"
        $p.StartInfo.UseShellExecute = $false
        $p.StartInfo.RedirectStandardOutput = $true
        $p.StartInfo.RedirectStandardError = $true
        $p.StartInfo.CreateNoWindow = $true
        [void]$p.Start()
        $stdout = $p.StandardOutput.ReadToEndAsync()
        $stderr = $p.StandardError.ReadToEndAsync()
        $ms = [int]([Math]::Min(10, [Math]::Max(1,$budget-$clock.Elapsed.TotalSeconds))*1000)
        if (-not $p.WaitForExit($ms)) {
            $p.Kill()
            Add-Issue "GetVersionInfo_timeout:${sid}:$nr"
            return
        }
        $text = $stdout.GetAwaiter().GetResult()
        if ($p.ExitCode -ne 0 -or $text -notmatch '(?m)^OK\s*$') { Add-Issue "GetVersionInfo_no_disponible:${sid}:$nr"; return }
        $foundVersion = $false
        foreach ($line in ($text -split '\r?\n' | Select-Object -First 500)) {
            $fields = $line -split ',',2
            if ($fields.Count -ne 2) { continue }
            $path = $fields[0].Trim()
            $name = [IO.Path]::GetFileNameWithoutExtension($path).ToLowerInvariant()
            if ($name -in $names) { Add-Observation $name $path 'sapcontrol_GetVersionInfo' ($fields[1].Trim()) $sid $nr; $foundVersion = $true }
        }
        if (-not $foundVersion) { Add-Issue "GetVersionInfo_sin_versiones_reconocidas:${sid}:$nr" }
    } catch { Add-Issue "GetVersionInfo_error:${sid}:$nr" }
    finally { $p.Dispose() }
}
try {
    Get-Process -ErrorAction Stop | ForEach-Object {
        $n = $_.ProcessName.ToLowerInvariant()
        if ($n -in $names -and $n -notin @('sapcontrol','cms')) { Add-Observation $n '' 'proceso' }
    }
} catch { Add-Issue 'procesos_no_consultados' }
try {
    Get-Service -ErrorAction Stop | ForEach-Object {
        if ($_.Name -match '^SAP([A-Z0-9]{3})_([0-9]{2})$') {
            Add-Observation 'sap_instance' $_.Name 'servicio' '' $Matches[1] $Matches[2]
        } elseif ($_.Name -match '^SAPHostControl$|^SAPHostExec$|^BOE') {
            Add-Observation 'sap_service' $_.Name 'servicio'
        }
    }
} catch { Add-Issue 'servicios_no_consultados' }
# Only read product name/version from uninstall registry; never use Win32_Product.
foreach ($regRoot in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
    try {
        if (-not (Test-Path -LiteralPath $regRoot)) { continue }
        foreach ($key in (Get-ChildItem -LiteralPath $regRoot -ErrorAction Stop | Select-Object -First 3000)) {
            $name = [string]$key.GetValue('DisplayName','')
            $ver = [string]$key.GetValue('DisplayVersion','')
            $product = if ($name -match 'SAP Business One') { 'sap_b1' } elseif ($name -match 'SAP BusinessObjects|BusinessObjects BI') { 'businessobjects_product' } elseif ($name -match 'SAP HANA') { 'hana_product' } elseif ($name -match 'SAP NetWeaver') { 'netweaver_product' } elseif ($name -match 'SAP Host Agent') { 'sap_hostagent' } else { '' }
            if ($product) { Add-Observation $product $name 'registro_producto' $ver }
            if ($clock.Elapsed.TotalSeconds -ge $budget) { Add-Issue 'limite_tiempo_registro'; break }
        }
    } catch { Add-Issue 'registro_productos_no_consultado' }
}
$roots = New-Object System.Collections.ArrayList
$standard = New-Object System.Collections.ArrayList
try {
    foreach ($d in ([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady })) {
        foreach ($tail in @('usr\sap','sapmnt','SAP','Program Files\SAP','Program Files (x86)\SAP','Program Files\SAP BusinessObjects','Program Files (x86)\SAP BusinessObjects')) {
            $r = Join-Path $d.RootDirectory.FullName $tail
            [void]$roots.Add($r)
            if ($tail -eq 'usr\sap') { [void]$standard.Add($r) }
        }
    }
} catch { Add-Issue 'discos_no_consultados' }
foreach ($r in $Config.extra_roots) {
    if ($r -match '^[A-Za-z]:\\[^\\]') { [void]$roots.Add([string]$r) }
    else { Add-Issue 'raiz_adicional_invalida' }
}
$instanceCount=0
foreach ($base in $standard) {
    if ($clock.Elapsed.TotalSeconds -ge $budget) { Add-Issue 'limite_tiempo'; break }
    try {
        if (-not (Test-Path -LiteralPath $base -PathType Container -ErrorAction Stop)) { continue }
        foreach ($sd in (Get-ChildItem -LiteralPath $base -Directory -ErrorAction Stop | Select-Object -First 100)) {
            if ($sd.Name -notmatch '^[A-Z][A-Z0-9]{2}$') { continue }
            foreach ($id in (Get-ChildItem -LiteralPath $sd.FullName -Directory -ErrorAction Stop | Select-Object -First 100)) {
                if ($id.Name -notmatch '^(?:D|DVEBMGS|ASCS|SCS|J|JC|HDB|W|WDP|ERS)([0-9]{2})$') { continue }
                $nr = $Matches[1]; $sid = $sd.Name
                if ($clock.Elapsed.TotalSeconds -ge $budget) { Add-Issue 'limite_tiempo'; break }
                $instanceCount++
                Add-Observation 'sap_instance' $id.FullName 'directorio_instancia' '' $sid $nr
                if ($instanceCount -gt 20) { Add-Issue 'limite_instancias'; break }
                $exeDir = Join-Path $id.FullName 'exe'
                if (Test-Path -LiteralPath $exeDir -PathType Container) {
                    foreach ($f in (Get-ChildItem -LiteralPath $exeDir -File -ErrorAction Stop | Select-Object -First 1000)) { Add-File $f $sid $nr }
                }
                if ($Config.query_versions) {
                    $candidates = @((Join-Path $exeDir 'sapcontrol.exe'),(Join-Path $base 'hostctrl\exe\sapcontrol.exe'),(Join-Path $sd.FullName 'SYS\exe\run\sapcontrol.exe'))
                    $exe = $candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
                    if ($exe) { Get-SapVersion $exe $sid $nr } else { Add-Issue "sapcontrol_no_disponible:${sid}:$nr" }
                }
            }
        }
    } catch { Add-Issue ('instancias_no_consultadas:'+$base) }
}
if (-not $Config.query_versions) { Add-Issue 'consulta_versiones_desactivada' }
$q = New-Object 'System.Collections.Generic.Queue[object]'
foreach ($r in ($roots | Select-Object -Unique -First 40)) {
    try {
        if (Test-Path -LiteralPath $r -PathType Container -ErrorAction Stop) {
            [void]$checked.Add(@{path=$r;status='encontrado'})
            $q.Enqueue(@{path=$r;depth=0})
        } else { [void]$checked.Add(@{path=$r;status='no_encontrado'}) }
    } catch { [void]$checked.Add(@{path=$r;status='inaccesible'}); Add-Issue ('raiz_inaccesible:'+$r) }
}
$entries=0
while ($q.Count -gt 0) {
    if ($clock.Elapsed.TotalSeconds -ge $budget -or $entries -ge 12000) { Add-Issue 'limite_tiempo_o_entradas'; break }
    $node = $q.Dequeue()
    try {
        # Stream filesystem entries instead of expanding a recursive listing.
        foreach ($path in [IO.Directory]::EnumerateFileSystemEntries($node.path)) {
            $entries++
            if ($clock.Elapsed.TotalSeconds -ge $budget -or $entries -ge 12000) { Add-Issue 'limite_tiempo_o_entradas'; break }
            $f = Get-Item -LiteralPath $path -Force -ErrorAction Stop
            if ($f.PSIsContainer) {
                if ($node.depth -lt 5 -and $f.Name.ToLowerInvariant() -notin $skip -and -not ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    $q.Enqueue(@{path=$f.FullName;depth=($node.depth+1)})
                }
            } else { Add-File $f }
        }
    } catch { Add-Issue ('directorio_inaccesible:'+$node.path) }
}
$status = if ($issues.Count -gt 0) { 'parcial' } else { 'evaluado_alcance_os' }
$result = @{platform='windows';status=$status;reason='Inventario OS acotado; nivel de parche y componentes ABAP requieren contraste SAP';observations=@($observations.ToArray());errors=@($issues.ToArray());roots=@($checked.ToArray())}
[Console]::WriteLine('VIKO_SAP_JSON:'+($result | ConvertTo-Json -Depth 7 -Compress))
