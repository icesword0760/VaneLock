$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$version = (Get-Content (Join-Path $root 'src-tauri/tauri.conf.json') -Raw | ConvertFrom-Json).version
$release = Join-Path $root 'target/x86_64-pc-windows-msvc/release'
$expected = (Get-FileHash (Join-Path $release 'vanelock-service.exe') -Algorithm SHA256).Hash
$sevenZip = (Get-Command 7z.exe -ErrorAction Stop).Source
$temp = Join-Path ([System.IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $temp | Out-Null
function Extract-Archive([string]$archive, [string]$destination) {
    & $sevenZip x $archive "-o$destination" -y | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Extraction failed: $archive" }
}
function Get-SingleArtifact([string]$pattern) {
    $files = @(Get-ChildItem $pattern -File)
    if ($files.Count -ne 1) { throw "Expected exactly one installer: $pattern" }
    return $files[0].FullName
}
try {
    $nsis = Get-SingleArtifact (Join-Path $release 'bundle/nsis/*.exe')
    $nsisDir = Join-Path $temp 'nsis'
    Extract-Archive $nsis $nsisDir
    $helpers = @(Get-ChildItem $nsisDir -Recurse -Filter 'vanelock-service.exe')
    if ($helpers.Count -ne 1) { throw 'NSIS must contain exactly one service executable' }
    $helper = $helpers[0]
    if (!(Test-Path (Join-Path $helper.DirectoryName 'VaneLock.exe'))) {
        throw 'NSIS service must be a sibling of VaneLock.exe'
    }
    $mainVersion = [System.Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $helper.DirectoryName 'VaneLock.exe')).ProductVersion
    if ($mainVersion -ne $version) { throw 'NSIS packaged app version differs from source' }
    if ([System.IO.Path]::GetFileName($nsis) -ne "VaneLock_${version}_x64-setup.exe") { throw 'NSIS filename differs from source version' }
    if ((Get-FileHash $helper.FullName -Algorithm SHA256).Hash -ne $expected) {
        throw 'NSIS service differs from the release executable'
    }

    $msi = Get-SingleArtifact (Join-Path $release 'bundle/msi/*.msi')
    # Read the MSI database without invoking an installer or executing payloads.
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $installer.OpenDatabase($msi, 0)
    $versionView = $database.OpenView("SELECT ``Value`` FROM ``Property`` WHERE ``Property``='ProductVersion'")
    $versionView.Execute()
    $versionRecord = $versionView.Fetch()
    if (!$versionRecord -or $versionRecord.StringData(1) -ne $version) { throw 'MSI ProductVersion differs from source' }
    $versionView.Close()
    if ([System.IO.Path]::GetFileName($msi) -ne "VaneLock_${version}_x64_en-US.msi") { throw 'MSI filename differs from source version' }
    $view = $database.OpenView('SELECT `File`, `FileName`, `Component_` FROM `File`')
    $view.Execute()
    $entries = @{}
    while ($record = $view.Fetch()) {
        $name = ($record.StringData(2) -split '\|')[-1]
        if ($name -in @('vanelock-service.exe', 'VaneLock.exe')) {
            $entries[$name] = @{ Id = $record.StringData(1); Component = $record.StringData(3) }
        }
    }
    $view.Close()
    if ($entries.Count -ne 2) { throw 'MSI must contain the main executable and service' }
    $directories = @()
    foreach ($entry in $entries.Values) {
        $component = $entry.Component.Replace("'", "''")
        $view = $database.OpenView("SELECT ``Directory_`` FROM ``Component`` WHERE ``Component``='$component'")
        $view.Execute()
        $record = $view.Fetch()
        if (!$record) { throw 'MSI file component has no directory' }
        $directories += $record.StringData(1)
        $view.Close()
    }
    if ($directories[0] -ne $directories[1]) { throw 'MSI service must install next to VaneLock.exe' }
    $msiDir = Join-Path $temp 'msi'
    Extract-Archive $msi $msiDir
    $id = $entries['vanelock-service.exe'].Id
    $payloads = @(Get-ChildItem $msiDir -Recurse -File | Where-Object { $_.Name -in @($id, 'vanelock-service.exe') })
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
        $payloads = @(Get-ChildItem $msiDir -Recurse -File | Where-Object { $_.Name -eq $id })
    }
    if ($payloads.Count -eq 0) {
        # Fallback to Windows built-in administrative unpack (extracts payload tree without installing).
        $msiAdmin = Join-Path $temp 'msi-admin'
        New-Item -ItemType Directory -Path $msiAdmin | Out-Null
        $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/a', "`"$msi`"", '/qn', "TARGETDIR=`"$msiAdmin`"") -Wait -PassThru
        if ($proc.ExitCode -ne 0) { throw "msiexec administrative unpack failed with exit code $($proc.ExitCode)" }
        $payloads = @(Get-ChildItem $msiAdmin -Recurse -File -Filter 'vanelock-service.exe')
        if ($payloads.Count -eq 1 -and !(Test-Path (Join-Path $payloads[0].DirectoryName 'VaneLock.exe'))) {
            throw 'MSI administrative unpack service is not a sibling of VaneLock.exe'
        }
    }
    if ($payloads.Count -ne 1 -or (Get-FileHash $payloads[0].FullName -Algorithm SHA256).Hash -ne $expected) {
        throw 'MSI payload service is missing or differs from the release executable'
    }
    Write-Host 'Verified NSIS and MSI payloads: real service, matching hash, sibling installation directory'
} finally {
    Remove-Item $temp -Recurse -Force
}
