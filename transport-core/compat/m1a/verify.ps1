param(
  [Parameter(Mandatory = $true)][string]$BaselineJar,
  [Parameter(Mandatory = $true)][string]$CandidateJar,
  [Parameter(Mandatory = $true)][string]$OutputDirectory,
  [string]$FrozenFixture,
  [string]$CheckpointJar,
  [string]$AdditionalAbi
)

$ErrorActionPreference = 'Stop'
$BaselineJar = (Resolve-Path -LiteralPath $BaselineJar).Path
$CandidateJar = (Resolve-Path -LiteralPath $CandidateJar).Path
$output = (New-Item -ItemType Directory -Force -Path $OutputDirectory).FullName
$cache = Join-Path $env:USERPROFILE '.gradle/caches/modules-2/files-2.1'
$java = Join-Path $env:JAVA_HOME 'bin/java.exe'
$javac = Join-Path $env:JAVA_HOME 'bin/javac.exe'
$jar = Join-Path $env:JAVA_HOME 'bin/jar.exe'
$javap = Join-Path $env:JAVA_HOME 'bin/javap.exe'

function Find-Jar($Group, $Artifact, $Version) {
  $path = Join-Path $cache "$Group/$Artifact/$Version"
  (Get-ChildItem -LiteralPath $path -Recurse -Filter "$Artifact-$Version.jar" | Select-Object -First 1).FullName
}

$stdlib = Find-Jar org.jetbrains.kotlin kotlin-stdlib 2.4.10
$reflect = Find-Jar org.jetbrains.kotlin kotlin-reflect 2.4.10
$coroutines = Find-Jar org.jetbrains.kotlinx kotlinx-coroutines-core-jvm 1.11.0
$annotations = Find-Jar org.jetbrains annotations 23.0.0
$compilerJars = @($stdlib, $reflect, $coroutines, $annotations)
foreach ($name in @('kotlin-compiler-embeddable', 'kotlin-daemon-embeddable', 'kotlin-script-runtime')) {
  $compilerJars += Find-Jar org.jetbrains.kotlin $name 2.4.10
}
$dependencies = @($stdlib, $reflect, $coroutines, $annotations) -join ';'

function Compile-Fixture($Core, $Name) {
  $classes = (New-Item -ItemType Directory -Force -Path (Join-Path $output "$Name-classes")).FullName
  $classpath = "$classes;$Core;$dependencies"
  & $javac --release 17 -encoding UTF-8 -cp $classpath -d $classes (Join-Path $PSScriptRoot 'LegacyJava.java')
  if ($LASTEXITCODE -ne 0) { throw "javac failed for $Name" }
  $sources = @('LegacyConsumer.kt', 'AbiSurface.kt') | ForEach-Object { Join-Path $PSScriptRoot $_ }
  $compilerArgs = @('-jvm-target', '17', '-classpath', $classpath, '-d', $classes) + $sources
  & $java -cp ($compilerJars -join ';') org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -no-stdlib -no-reflect @compilerArgs
  if ($LASTEXITCODE -ne 0) { throw "Kotlin compilation failed for $Name" }
  $fixture = Join-Path $output "$Name.jar"
  & $jar --create --file $fixture -C $classes .
  if ($LASTEXITCODE -ne 0) { throw "jar failed for $Name" }
  $fixture
}

function Run-Fixture($Core, $Fixture, $Main, $Log, [string[]]$Arguments) {
  $destination = Join-Path $output $Log
  & $java -cp "$Fixture;$Core;$dependencies" $Main @Arguments > $destination
  if ($LASTEXITCODE -ne 0) { throw "$Main failed writing $Log" }
  Get-Content -LiteralPath $destination
}

$frozen = if ($FrozenFixture) { (Resolve-Path -LiteralPath $FrozenFixture).Path }
else { Compile-Fixture $BaselineJar 'frozen-consumer' }
$frozenHash = (Get-FileHash -LiteralPath $frozen).Hash
"frozen-sha256=$frozenHash"
$old = Run-Fixture $BaselineJar $frozen AbiSurfaceKt 'abi-baseline.txt' @($BaselineJar)
$new = Run-Fixture $CandidateJar $frozen AbiSurfaceKt 'abi-candidate.txt' @($CandidateJar)
$diff = Compare-Object -CaseSensitive ($old | Sort-Object -CaseSensitive) ($new | Sort-Object -CaseSensitive)
$removed = @($diff | Where-Object SideIndicator -eq '<=' | Select-Object -ExpandProperty InputObject)
$added = @($diff | Where-Object SideIndicator -eq '=>' | Select-Object -ExpandProperty InputObject)
[System.IO.File]::WriteAllLines((Join-Path $output 'abi-removed.txt'), [string[]]$removed)
[System.IO.File]::WriteAllLines((Join-Path $output 'abi-added.txt'), [string[]]$added)
if ($removed.Count -gt 0) { $removed; throw "A6 missing or changed ABI entries: $($removed.Count)" }
$allowed = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'abi-additions.txt')
if ($CheckpointJar -or $AdditionalAbi) {
  if (!$CheckpointJar -or !$AdditionalAbi) { throw 'Checkpoint verification needs both inputs' }
  $checkpoint = (Resolve-Path -LiteralPath $CheckpointJar).Path
  $checkpointSurface = Run-Fixture $checkpoint $frozen AbiSurfaceKt 'abi-checkpoint.txt' @($checkpoint)
  $orderedCheckpoint = $checkpointSurface | Sort-Object -CaseSensitive
  $checkpointDiff = Compare-Object -CaseSensitive $orderedCheckpoint ($new | Sort-Object -CaseSensitive)
  $checkpointRemoved = @($checkpointDiff | Where-Object SideIndicator -eq '<=')
  if ($checkpointRemoved.Count) { $checkpointRemoved; throw 'Checkpoint ABI entries changed' }
  $checkpointAdded = @($checkpointDiff | Where-Object SideIndicator -eq '=>' | Select-Object -ExpandProperty InputObject)
  $extra = @(Get-Content -LiteralPath $AdditionalAbi)
  if (Compare-Object -CaseSensitive ($extra | Sort-Object -CaseSensitive) ($checkpointAdded | Sort-Object -CaseSensitive)) {
    throw 'Checkpoint ABI additions differ from the exact signature allowlist'
  }
  $allowed = @($allowed) + $extra
  "Checkpoint ABI PASS entries=$($checkpointSurface.Count), removed=0, added=$($checkpointAdded.Count)"
}
$unexpected = Compare-Object -CaseSensitive ($allowed | Sort-Object -CaseSensitive) ($added | Sort-Object -CaseSensitive)
if ($unexpected) { $unexpected; throw 'A6 ABI additions differ from the exact signature allowlist' }
$javaSurface = @{ Javac = $javac; Classpath = "$CandidateJar;$dependencies"; Directory = Join-Path $output 'java-surface' }
& (Join-Path $PSScriptRoot 'verify-java-surface.ps1') @javaSurface
$surfaceClasses = @(
  'core.TransportConfig', 'core.session.TransportClient', 'core.session.TransportServer',
  'core.session.ProtocolSession', 'core.session.PeerConnection', 'core.wire.WireCodec', 'core.session.TransportHost',
  'core.session.ClientHandshake', 'core.session.ServerHandshake', 'core.session.ClientSession',
  'core.session.ServerSession'
) | ForEach-Object { "com.betterhv.transport.$_" }
foreach ($set in @(@($BaselineJar, 'baseline'), @($CandidateJar, 'candidate'))) {
  & $javap -p -s -v -classpath $set[0] @surfaceClasses > (Join-Path $output "javap-$($set[1]).txt")
  if ($LASTEXITCODE -ne 0) { throw 'javap failed' }
}
"A6 PASS old entries=$($old.Count), removed=0, added=$($added.Count)"

Run-Fixture $BaselineJar $frozen LegacyConsumerKt 'consumer-baseline.txt' @('consumer')
Run-Fixture $CandidateJar $frozen LegacyConsumerKt 'consumer-frozen-on-candidate.txt' @('consumer')
if ((Get-FileHash -LiteralPath $frozen).Hash -ne $frozenHash) { throw 'A7 frozen fixture changed' }
$recompiled = Compile-Fixture $CandidateJar 'recompiled-consumer'
Run-Fixture $CandidateJar $recompiled LegacyConsumerKt 'consumer-recompiled.txt' @('consumer')
"A7 PASS frozen and recompiled consumers"

$goldOld = Run-Fixture $BaselineJar $frozen LegacyConsumerKt 'golden-baseline.txt' @('golden')
$goldNew = Run-Fixture $CandidateJar $frozen LegacyConsumerKt 'golden-candidate.txt' @('golden')
$expected = @($goldOld | Where-Object { $_ -like 'golden*' })
$actual = @($goldNew | Where-Object { $_ -like 'golden*' })
if ($expected.Count -ne 6 -or (Compare-Object -CaseSensitive $expected $actual)) { throw 'A8 golden mismatch' }

function Trace-Mixed($ServerCore, $ClientCore, $ServerKind, $ClientKind) {
  $stem = "$ServerKind-server-$ClientKind-client"
  $carrier = (New-Item -ItemType Directory -Path (Join-Path $output "$stem-$([Guid]::NewGuid().ToString('N'))")).FullName
  $classpath = "$frozen;$ServerCore;$dependencies"
  $stdout = Join-Path $output "$stem-server.txt"
  $stderr = Join-Path $output "$stem-server.err"
  $command = @('-cp', ('"' + $classpath + '"'), 'LegacyConsumerKt', 'server', ('"' + $carrier + '"'), $ServerKind)
  $processArgs = @{
    FilePath = $java
    ArgumentList = $command
    WindowStyle = 'Hidden'
    PassThru = $true
    RedirectStandardOutput = $stdout
    RedirectStandardError = $stderr
  }
  $server = Start-Process @processArgs
  try {
    $clientTrace = Run-Fixture $ClientCore $frozen LegacyConsumerKt "$stem-client.txt" @('client', $carrier, $ClientKind)
    if (!$server.WaitForExit(30000) -or $server.ExitCode -ne 0) { throw "$stem server failed" }
    $serverTrace = Get-Content -LiteralPath $stdout
    if (!($serverTrace -like 'trace=PASS*') -or !($clientTrace -like 'trace=PASS*')) {
      throw "$stem missing wire trace"
    }
    $serverTrace
    $clientTrace
  } finally {
    if (!$server.HasExited) { Stop-Process -Id $server.Id }
    if (Test-Path -LiteralPath $stderr) { Get-Content -LiteralPath $stderr }
  }
}

Trace-Mixed $BaselineJar $CandidateJar 'old' 'new'
Trace-Mixed $CandidateJar $BaselineJar 'new' 'old'
'A8 PASS golden comparison and both mixed directions'
