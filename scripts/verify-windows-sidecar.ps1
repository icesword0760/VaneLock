$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$version = (Get-Content (Join-Path $root 'src-tauri/tauri.conf.json') -Raw | ConvertFrom-Json).version
$release = Join-Path $root 'target/x86_64-pc-windows-msvc/release'
$hashes = & python (Join-Path $PSScriptRoot 'verify-release.py') --windows-payload-hashes (Join-Path $release 'vanelock.exe')
if ($LASTEXITCODE -ne 0) { throw 'Cannot derive Tauri bundle payload hashes' }
$expected = $hashes | ConvertFrom-Json
$sevenZip = (Get-Command 7z.exe -ErrorAction Stop).Source
$temp = Join-Path ([System.IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $temp | Out-Null
function Extract-Archive([string]$archive, [string]$destination) {
    & $sevenZip x $archive "-o$destination" -y | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Installer extraction failed' }
}
function Get-SingleArtifact([string]$pattern) {
    $files = @(Get-ChildItem $pattern -File)
    if ($files.Count -ne 1) { throw 'Expected exactly one installer per format' }
    return $files[0].FullName
}
function Assert-NoSidecar([string]$directory) {
    $helpers = @(Get-ChildItem $directory -Recurse -File | Where-Object { $_.Name -match '^vanelock-service.*(?:\.exe)?$' })
    if ($helpers.Count -ne 0) { throw 'Windows installer must not contain a service sidecar' }
}
function Assert-Main([string]$path, [string]$expectedHash) {
    if ((Get-FileHash $path -Algorithm SHA256).Hash -ne $expectedHash) { throw 'Packaged main executable differs from release executable' }
    if ([System.Diagnostics.FileVersionInfo]::GetVersionInfo($path).ProductVersion -ne $version) {
        throw 'Packaged main executable version differs from source'
    }
}
try {
    $nsis = Get-SingleArtifact (Join-Path $release 'bundle/nsis/*.exe')
    if ([System.IO.Path]::GetFileName($nsis) -ne "VaneLock_${version}_x64-setup.exe") { throw 'NSIS filename differs from source version' }
    $nsisDir = Join-Path $temp 'nsis'
    Extract-Archive $nsis $nsisDir
    Assert-NoSidecar $nsisDir
    $mains = @(Get-ChildItem $nsisDir -Recurse -File -Filter 'VaneLock.exe')
    if ($mains.Count -ne 1) { throw 'NSIS must contain exactly one VaneLock.exe' }
    Assert-Main $mains[0].FullName $expected.nsis

    $msi = Get-SingleArtifact (Join-Path $release 'bundle/msi/*.msi')
    if ([System.IO.Path]::GetFileName($msi) -ne "VaneLock_${version}_x64_en-US.msi") { throw 'MSI filename differs from source version' }
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $installer.OpenDatabase($msi, 0)
    $view = $database.OpenView("SELECT ``Value`` FROM ``Property`` WHERE ``Property``='ProductVersion'")
    $view.Execute()
    $record = $view.Fetch()
    if (!$record -or $record.StringData(1) -ne $version) { throw 'MSI ProductVersion differs from source' }
    $view.Close()
    $view = $database.OpenView('SELECT `File`, `FileName` FROM `File`')
    $view.Execute()
    $mainIds = @()
    while ($record = $view.Fetch()) {
        $name = ($record.StringData(2) -split '\|')[-1]
        if ($name -match '^vanelock-service') { throw 'MSI File table must not contain a service sidecar' }
        if ($name -ieq 'VaneLock.exe') { $mainIds += $record.StringData(1) }
    }
    $view.Close()
    if ($mainIds.Count -ne 1) { throw 'MSI must contain exactly one VaneLock.exe' }
    $msiDir = Join-Path $temp 'msi'
    Extract-Archive $msi $msiDir
    Assert-NoSidecar $msiDir
    $payloads = @(Get-ChildItem $msiDir -Recurse -File | Where-Object { $_.Name -in @($mainIds[0], 'VaneLock.exe') })
    if ($payloads.Count -eq 0) {
        $cabinets = @(Get-ChildItem $msiDir -Recurse -File | Where-Object {
            if ($_.Length -lt 4) { return $false }
            $stream = [System.IO.File]::OpenRead($_.FullName)
            try {
                $signature = New-Object byte[] 4
                $null = $stream.Read($signature, 0, 4)
                [System.Text.Encoding]::ASCII.GetString($signature) -eq 'MSCF'
            } finally { $stream.Dispose() }
        })
        $index = 0
        foreach ($cabinet in $cabinets) {
            Extract-Archive $cabinet.FullName (Join-Path $msiDir "cabinet-$index")
            $index++
        }
        $payloads = @(Get-ChildItem $msiDir -Recurse -File | Where-Object { $_.Name -eq $mainIds[0] })
    }
    if ($payloads.Count -eq 0) {
        $msiAdmin = Join-Path $temp 'msi-admin'
        New-Item -ItemType Directory -Path $msiAdmin | Out-Null
        $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/a', "`"$msi`"", '/qn', "TARGETDIR=`"$msiAdmin`"") -Wait -PassThru
        if ($proc.ExitCode -ne 0) { throw 'MSI administrative unpack failed' }
        Assert-NoSidecar $msiAdmin
        $payloads = @(Get-ChildItem $msiAdmin -Recurse -File -Filter 'VaneLock.exe')
    }
    Assert-NoSidecar $msiDir
    if ($payloads.Count -ne 1) { throw 'MSI main executable payload missing or duplicated' }
    Assert-Main $payloads[0].FullName $expected.msi
    $commit = (& git -C $root rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Cannot resolve source commit' }
    $evidence = @{
        target = 'windows-x86_64'; version = $version; commit = $commit
        checks = @('nsis-main-hash', 'nsis-app-version', 'nsis-no-sidecar', 'msi-main-hash', 'msi-app-version', 'msi-no-sidecar')
        artifacts = @(@{ fileName = [System.IO.Path]::GetFileName($nsis); sha256 = (Get-FileHash $nsis -Algorithm SHA256).Hash.ToLowerInvariant() },
                      @{ fileName = [System.IO.Path]::GetFileName($msi); sha256 = (Get-FileHash $msi -Algorithm SHA256).Hash.ToLowerInvariant() })
    }
    $json = $evidence | ConvertTo-Json -Depth 5
    [System.IO.File]::WriteAllText((Join-Path $release 'bundle/verification-windows-x86_64.json'), $json, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host 'Verified NSIS and MSI: matching main executable, source version and no service sidecar'
} finally {
    Remove-Item $temp -Recurse -Force
}
