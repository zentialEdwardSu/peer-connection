param(
    [Parameter(Mandatory = $true)]
    [string]$LlvmBin,
    [string]$OutputDirectory = (Join-Path $PSScriptRoot "../../target/ble-m2a2")
)

$ErrorActionPreference = "Stop"
$llvm = (Resolve-Path -LiteralPath $LlvmBin).Path
$output = (Resolve-Path -LiteralPath $OutputDirectory).Path
$helper = Join-Path $output "peer-kindle-ble-helper"
$probe = Join-Path $output "abi_stubs.o"
$beacon = Join-Path $output "beacon.o"
$readelf = Join-Path $llvm "llvm-readelf.exe"
$objdump = Join-Path $llvm "llvm-objdump.exe"

function Save-ToolOutput {
    param([string]$Tool, [string]$Log, [string[]]$Arguments)
    $lines = & $Tool @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Tool failed with exit code $LASTEXITCODE"
    }
    $lines | Set-Content -Encoding ascii -LiteralPath (Join-Path $output $Log)
    return $lines -join "`n"
}

$elf = Save-ToolOutput $readelf "helper-readelf.log" @(
    "--file-header", "--program-headers", "--dynamic-table", "--version-info",
    "--arch-specific", "--symbols", "--wide", $helper
)
$helperCode = Save-ToolOutput $objdump "helper-disassembly.log" @("-d", $helper)
$probeElf = Save-ToolOutput $readelf "abi-stubs-readelf.log" @(
    "--file-header", "--arch-specific", $probe
)
$beaconElf = Save-ToolOutput $readelf "beacon-readelf.log" @(
    "--file-header", "--arch-specific", $beacon
)
$probeCode = Save-ToolOutput $objdump "abi-stubs-disassembly.log" @("-dr", $probe)

foreach ($file in @($elf, $probeElf, $beaconElf)) {
    if ($file -notmatch '(?m)^\s*Class:\s+ELF32\s*$' -or
        $file -notmatch '(?m)^\s*Machine:\s+ARM\s*$' -or
        $file -notmatch 'TagName:\s+CPU_arch\s+Description:\s+ARM v7\b' -or
        $file -notmatch '(?m)^\s*Flags:\s+0x5000400\s*$') {
        throw "Expected ELF32 ARMv7 with EABI5 hard-float flags"
    }
}
if ($elf -notmatch '(?m)^\s*Type:\s+(DYN|EXEC)\b' -or
    $elf -notmatch '/lib/ld-linux-armhf\.so\.3' -or
    $probeElf -notmatch '(?m)^\s*Type:\s+REL\b' -or
    $beaconElf -notmatch '(?m)^\s*Type:\s+REL\b' -or
    $probeElf -notmatch 'TagName:\s+ABI_VFP_args\s+Description:\s+AAPCS VFP\b' -or
    $probeElf -notmatch 'TagName:\s+THUMB_ISA_use\s+Description:\s+Thumb-2\b') {
    throw "Expected a dynamic hard-float executable and a relocatable hard-float Thumb-2 ABI object"
}

$needed = @([regex]::Matches($elf, '\(NEEDED\).*?\[([^]]+)\]') |
    ForEach-Object { $_.Groups[1].Value })
if ($needed -notcontains "libc.so.6" -or
    ($needed | Where-Object { $_ -notin @("libc.so.6", "libdl.so.2", "ld-linux-armhf.so.3") }) -or
    $elf -match '\((?:RPATH|RUNPATH)\)') {
    throw "Unexpected dynamic dependency or library search path"
}

$versions = @([regex]::Matches($elf, '\bGLIBC_([A-Za-z0-9_.]+)') |
    ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
if ($versions.Count -eq 0) {
    throw "No glibc symbol versions found"
}
foreach ($version in $versions) {
    if ($version -notmatch '^\d+\.\d+(?:\.\d+)?$' -or
        [version]$version -gt [version]"2.35.0") {
        throw "Unexpected glibc symbol version $version"
    }
}
if ($elf -match '\bace(?:BT|Bt)_' -or
    $helperCode -match '<(?:ace(?:BT|Bt)_|abi_(?:mock|probe)_)') {
    throw "Found an ACE symbol or ABI probe in the executable"
}
foreach ($name in @("discover_uuid", "set_notification", "write_characteristics",
        "notify_char", "write_char", "write_desc")) {
    if ($probeCode -notmatch "<abi_probe_${name}>") {
        throw "Missing ABI call-site probe $name"
    }
}

$probeFunctions = @{}
foreach ($entry in [regex]::Matches($probeCode,
        '(?ms)^[\da-f]+ <abi_probe_(\w+)>:\s*\n(.*?)(?=^[\da-f]+ <|\z)')) {
    $probeFunctions[$entry.Groups[1].Value] = $entry.Groups[2].Value
}
foreach ($name in @("open_session", "close_session", "get_radio_state",
        "ble_register", "ble_deregister")) {
    $call = $probeFunctions[$name]
    if ($call -notmatch "(?m)R_ARM_THM_CALL\s+abi_mock_${name}\s*$") {
        throw "Missing Thumb call to abi_mock_$name"
    }
}
if ($probeFunctions["open_session"] -notmatch
    '(?s)\bmov\s+r2, r1\s+.*?\bmov\s+r1, r0\s+.*?\bmovs?\s+r0, #(?:0x)?0\s+.*?\bbl\s') {
    throw "Expected openSession type, callback table, and output pointer in r0, r1, and r2"
}
if ($probeFunctions["session_state"] -notmatch
    '(?s)\bldr(?:\.w)?\s+(?<target>r\d+), \[r0, #(?:0x)?4\]\s+.*?\bmov\s+r0, r1\s+.*?\bmov\s+r1, r2\s+.*?\bblx\s+\k<target>\b') {
    throw "Expected callback at offset 4 with the session handle and state in r0 and r1"
}

$digest = (Get-FileHash -Algorithm SHA256 -LiteralPath $helper).Hash.ToLowerInvariant()
[IO.File]::WriteAllText(
    (Join-Path $output "peer-kindle-ble-helper.sha256"),
    "$digest  peer-kindle-ble-helper`n",
    [Text.Encoding]::ASCII
)
"Verified ARMv7 hard-float ELF. Dependencies are $($needed -join ', ')."
"glibc symbol versions are $($versions -join ', ')."
"SHA-256 $digest"
"Verified the session ABI Thumb-2 call sites. Inspect abi-stubs-disassembly.log for the register and stack arguments."
