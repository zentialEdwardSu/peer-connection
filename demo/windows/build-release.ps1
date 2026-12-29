param(
    [switch]$RebuildNative,
    [ValidatePattern('^Mercury-Windows-x64-[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*$')]
    [string]$PackageName = 'Mercury-Windows-x64-1.0.0'
)
$ErrorActionPreference = 'Stop'
$demo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$repo = (Resolve-Path (Join-Path $demo '..')).Path
$target = Join-Path $demo 'target'
$folder = Join-Path $target $PackageName
$dll = Join-Path $target 'mercury-native/win32-x86-64/peer_connection_windows.dll'
# The Bluetooth hint decoder lives in the DLL. An older DLL can still load
# successfully while silently filtering the current advertisements.
$cached = Get-Item -LiteralPath $dll -ErrorAction SilentlyContinue
$native = Join-Path $repo 'native/windows'
$changed = Get-ChildItem -LiteralPath $native -File -Recurse |
    Where-Object { $_.Name -match '\.(cpp|h|hpp|cmake)$|^CMakeLists\.txt$' -and $_.LastWriteTimeUtc -gt $cached.LastWriteTimeUtc } |
    Select-Object -First 1
if ($RebuildNative -or -not $cached -or $changed) {
    & (Join-Path $repo 'native/windows/build-native.ps1') -OutputDirectory (Join-Path $target 'mercury-native') -BuildDirectory (Join-Path $target 'mercury-native-build') -RunTests
}
& cargo build --locked --offline --release --manifest-path (Join-Path $PSScriptRoot 'Cargo.toml')
if ($LASTEXITCODE -ne 0) { throw 'Mercury release compilation failed.' }
New-Item -ItemType Directory -Force -Path $folder | Out-Null
Copy-Item -LiteralPath (Join-Path $target 'release/peer-demo.exe') -Destination (Join-Path $folder 'Mercury.exe') -Force
Copy-Item -LiteralPath $dll -Destination (Join-Path $folder 'peer_connection_windows.dll') -Force
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -format json | ConvertFrom-Json
$redist = Get-ChildItem -LiteralPath (Join-Path $vs.installationPath 'VC/Redist/MSVC') -Filter vcruntime140.dll -File -Recurse |
    Where-Object { $_.FullName -match '\\x64\\Microsoft\.VC\d+\.CRT\\vcruntime140.dll$' -and $_.FullName -notmatch '\\onecore\\' } |
    Sort-Object FullName -Descending | Select-Object -First 1
if (-not $redist) { throw 'x64 Visual C++ redistributable runtime was not found.' }
Copy-Item -LiteralPath $redist.FullName -Destination (Join-Path $folder 'vcruntime140.dll') -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Install.ps1') -Destination (Join-Path $folder 'Install.ps1') -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'README.release.md') -Destination (Join-Path $folder 'README.md') -Force
$names = @('Mercury.exe','peer_connection_windows.dll','vcruntime140.dll','README.md','Install.ps1')
$names | ForEach-Object {
    $digest = Get-FileHash -LiteralPath (Join-Path $folder $_) -Algorithm SHA256
    '{0}  {1}' -f $digest.Hash.ToLower(),$_
} | Set-Content -Encoding ascii (Join-Path $folder 'SHA256SUMS.txt')
$archive = "$folder.zip"
$all = @($names + 'SHA256SUMS.txt') | ForEach-Object { Join-Path $folder $_ }
Compress-Archive -LiteralPath $all -DestinationPath $archive -Force
Get-FileHash -LiteralPath $archive -Algorithm SHA256
