param(
    [string]$ProjectDirectory = $PSScriptRoot,
    [string]$OutputDirectory = (Join-Path $PSScriptRoot '..\..\target\native'),
    [string]$BuildDirectory = '',
    [switch]$RunTests
)

$ErrorActionPreference = 'Stop'
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path -LiteralPath $vswhere)) {
    throw 'Visual Studio Installer (vswhere.exe) was not found.'
}
$instance = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -format json | ConvertFrom-Json
if (-not $instance) {
    throw 'Visual Studio with the x64 C++ toolchain is required.'
}
$major = ([version]$instance.installationVersion).Major
$generator = (& cmake -E capabilities | ConvertFrom-Json).generators.name |
    Where-Object { $_ -like "Visual Studio $major *" } | Select-Object -First 1
if (-not $generator) { throw "CMake has no generator for Visual Studio $major." }

$source = $ProjectDirectory
$build = if ([string]::IsNullOrWhiteSpace($BuildDirectory)) {
    Join-Path $ProjectDirectory '..\..\target\native-msvc'
} else {
    $BuildDirectory
}
$testOption = if ($RunTests) { 'ON' } else { 'OFF' }
& cmake -S $source -B $build -G $generator -A x64 "-DCMAKE_GENERATOR_INSTANCE=$($instance.installationPath)" "-DBUILD_TESTING=$testOption"
if ($LASTEXITCODE -ne 0) { throw 'Native configuration failed.' }
& cmake --build $build --config Release
if ($LASTEXITCODE -ne 0) { throw 'Native compilation failed.' }
if ($RunTests) {
    & ctest --test-dir $build -C Release --output-on-failure
    if ($LASTEXITCODE -ne 0) { throw 'Native CTest failed.' }
}

$destination = Join-Path $OutputDirectory 'win32-x86-64'
New-Item -ItemType Directory -Force -Path $destination | Out-Null
Copy-Item -LiteralPath (Join-Path $build 'Release\peer_connection_windows.dll') -Destination (Join-Path $destination 'peer_connection_windows.dll') -Force
