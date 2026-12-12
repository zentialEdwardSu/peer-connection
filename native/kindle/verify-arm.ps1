param(
    [Parameter(Mandatory = $true)]
    [string]$LlvmBin,
    [string]$OutputDirectory = (Join-Path $PSScriptRoot "../../target/ble-m2ax")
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
    "--file-header", "--arch-specific", "--symbols", "--wide", $probe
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
if ($elf -match '\b(?:ace(?:BT|Bt)_|abi_(?:mock|probe)_)' -or
    $helperCode -match '<(?:ace(?:BT|Bt)_|abi_(?:mock|probe)_)') {
    throw "Found an ACE symbol or ABI probe in the executable"
}
$probeFunctions = @{}
foreach ($entry in [regex]::Matches($probeCode,
        '(?ms)^[\da-f]+ <abi_probe_(\w+)>:\s*\n(.*?)(?=^[\da-f]+ <|\z)')) {
    $probeFunctions[$entry.Groups[1].Value] = $entry.Groups[2].Value
}
$apiNames = @("open_session", "close_session", "get_radio_state", "ble_register",
    "ble_deregister", "beacon_register", "beacon_deregister", "start_scan", "stop_scan",
    "gatt_register", "gatt_deregister", "connect", "disconnect", "request_mtu", "get_mtu",
    "discover_uuid", "get_service", "clone_service", "cleanup_service", "set_notification",
    "write_characteristics")
foreach ($name in $apiNames) {
    $call = $probeFunctions[$name]
    if ($call -notmatch "(?m)R_ARM_THM_CALL\s+abi_mock_${name}\s*$") {
        throw "Missing Thumb call to abi_mock_$name"
    }
}
$discoverAll = $probeFunctions["discover_all"]
if ($discoverAll -notmatch '(?m)R_ARM_THM_CALL\s+abi_mock_discover_all\s*$') {
    throw "Missing Thumb call to optional abi_mock_discover_all"
}
$discoverAllCall = ($discoverAll -split '\bbl\s', 2)[0]
if ($discoverAllCall -match '\br[01]\b' -or $discoverAllCall -match '\[sp') {
    throw "Expected discover-all session and connection forwarded unchanged in r0 and r1"
}
$setConnParam = $probeFunctions["set_conn_param"]
if ($setConnParam -notmatch '(?m)R_ARM_THM_CALL\s+abi_mock_set_conn_param\s*$') {
    throw "Missing Thumb call to optional abi_mock_set_conn_param"
}
$setConnParamCall = ($setConnParam -split '\bbl\s', 2)[0]
if ($setConnParamCall -match '\br[012]\b' -or $setConnParamCall -match '\[sp') {
    throw "Expected set-connection-parameter session, address pointer, and mode forwarded unchanged in r0-r2"
}

$callbackOffsets = @{
    session_state = 4; adapter_state = 8; ble_registered = 20; connection = 24;
    mtu_updated = 28; conn_priority = 32; beacon_registered = 16; scan_state = 8; scan_result = 12;
    gatt_registered = 4; service_discovered = 8; read_char = 12; write_char = 16;
    notify_char = 20; write_desc = 24; read_desc = 28; get_gatt_db = 32; execute_write = 36
}
foreach ($slot in $callbackOffsets.GetEnumerator()) {
    $offset = $slot.Value
    $hex = '0x{0:x}' -f $offset
    $pattern = '(?s)\bldr(?:\.w)?\s+(?<target>r\d+|lr), \[(?:r\d+|lr), #(?:' +
        "$offset|$hex" + ')\].*?\bblx\s+\k<target>\b'
    if ($probeFunctions[$slot.Key] -notmatch $pattern) {
        throw "Missing indirect Thumb call to callback slot $($slot.Key) at offset $offset"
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
$priorityCallback = ($probeFunctions["conn_priority"] -split '\bblx\s', 2)[0]
if ($priorityCallback -notmatch '\[r0, #0x20\]' -or
    $priorityCallback -notmatch '(?s)\bmov\s+r0, r1\s+.*?\bmov\s+r1, r2\b' -or
    ($priorityCallback -notmatch '\bmov\s+r2, r3\b' -and
     $priorityCallback -notmatch '(?s)\bmov\s+(?<value>r\d+|lr), r3\s+.*?\bmov\s+r2, \k<value>\b')) {
    throw "Expected connection priority callback status, address pointer, and priority in r0-r2"
}

if ($probeFunctions["connect"] -notmatch
    '(?s)\bmovs?\s+r3, #(?:0x)?0\s+.*?\bmov\.w\s+(?<priority>r\d+), #(?:0xa|10)\s+.*?\bstrd\s+r3, \k<priority>, \[sp\].*?\bbl\s') {
    throw "Expected connect role in r3 and automatic/priority words at sp and sp+4"
}
foreach ($name in @("discover_uuid", "get_service")) {
    if ($probeFunctions[$name] -notmatch
        '(?s)\bldr\s+r2, \[r1, #0x4\].*?\bldr\s+r3, \[r1, #0x8\].*?\bstrd\s+\w+, \w+, \[sp\].*?\bmov\s+r1, r\d+.*?\bbl\s') {
        throw "Expected the five-word UUID in r1-r3 and two words at sp in $name"
    }
}
if ($probeFunctions["set_notification"] -notmatch
    '(?s)\bstr\s+r3, \[sp, #0x54\].*?\bldrd\s+r2, r3, \[r2\].*?\bmovw\s+\w+, #0x54.*?\bbl\s') {
    throw "Expected notification value in r2-r3 and 84 bytes at sp, followed by enable"
}
$writeCall = ($probeFunctions["write_characteristics"] -split '\bbl\s', 2)[0]
if ($writeCall -match '\br[23]\b' -or $writeCall -match '\[sp') {
    throw "Expected characteristic pointer and request type forwarded unchanged in r2 and r3"
}
foreach ($name in @("read_char", "write_char", "notify_char", "write_desc", "read_desc")) {
    $call = $probeFunctions[$name] -split '\bblx\s', 2
    if ($call[0] -notmatch '\bldrd\s+r1, r2, \[r2\]' -or
        $call[0] -notmatch '\bldr\s+r3, \[\w+, #0x8\]' -or
        $call[0] -notmatch '\bmovs\s+r\d+, #0x50') {
        throw "Expected characteristic value in r1-r3 and 80 bytes at sp in $name"
    }
    if (($call[0] -match '\bstr(?:\.w)?\s+\w+, \[sp, #0x50\]') -ne
        ($name -ne "notify_char")) {
        throw "Unexpected characteristic callback status slot at sp+80 in $name"
    }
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
"Verified $($apiNames.Count) ACE entry points and $($callbackOffsets.Count) callback slots in the separate Thumb-2 object."
"Verified 2 optional ACE entry points, discover-all and set-connection-parameter."
"Verified connect, UUID, characteristic pointer, and by-value characteristic arguments."
