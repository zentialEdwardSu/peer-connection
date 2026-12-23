param([switch]$Rollback)
$ErrorActionPreference = 'Stop'
$destination = Join-Path $env:LOCALAPPDATA 'Programs\Mercury'
$names = @('Mercury.exe','peer_connection_windows.dll','vcruntime140.dll')
if (Get-Process Mercury -ErrorAction SilentlyContinue) {
    throw 'Close Mercury before updating or rolling back.'
}
if ($Rollback) {
    $backup = Get-ChildItem -LiteralPath $destination -Directory -ErrorAction SilentlyContinue |
        Where-Object Name -like 'backup-*' | Sort-Object Name -Descending | Select-Object -First 1
    if (-not $backup) { throw 'No prior Mercury installation backup is available.' }
    foreach ($name in $names) {
        $source = Join-Path $backup.FullName $name
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "The backup is incomplete: $name" }
    }
    foreach ($name in $names) {
        Copy-Item -LiteralPath (Join-Path $backup.FullName $name) -Destination (Join-Path $destination $name) -Force
    }
} else {
    New-Item -ItemType Directory -Force -Path $destination | Out-Null
    if (Test-Path -LiteralPath (Join-Path $destination 'Mercury.exe')) {
        $backupPath = Join-Path $destination ('backup-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
        New-Item -ItemType Directory -Path $backupPath | Out-Null
        foreach ($name in $names) {
            $old = Join-Path $destination $name
            if (Test-Path -LiteralPath $old) { Copy-Item -LiteralPath $old -Destination $backupPath }
        }
    }
    foreach ($name in $names) {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination (Join-Path $destination $name) -Force
    }
}
$shell = New-Object -ComObject WScript.Shell
$programs = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
New-Item -ItemType Directory -Force -Path $programs | Out-Null
$shortcut = $shell.CreateShortcut((Join-Path $programs 'Mercury.lnk'))
$shortcut.TargetPath = Join-Path $destination 'Mercury.exe'
$shortcut.WorkingDirectory = $destination
$shortcut.IconLocation = $shortcut.TargetPath
$shortcut.Save()
Write-Output "Mercury: $destination"
