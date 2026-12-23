# M1.2-C4-B 真机验收

> Historical procedure for `e8135d6`. The diagnostic tools used here have been retired. See the [transfer demo](../demo/README.md) for the current workflow.

> Set the [archived diagnostic names](ble-m11.md#archived-diagnostic-names) in PowerShell before running these commands.

先用本轮构建的 Windows EXE/DLL、Kindle ARMv7 daemon/helper 和 Android Debug APK。Android Release APK 用于检查分发包。停掉占用同一份状态目录或无线角色的旧 daemon、demo host 或手工 GO。三条链路均由 Peripheral 创建 GO，Central 加入 GO。链路 1、3 保留每端的原始上联。链路 2 使用文末 Candidate B，单网卡切换必须显式授权。确认 Windows 防火墙允许所选端口在 GO 接口入站。Kindle 使用已支持的 Scribe 2024 / 5.20.3、原有 WLAN 和现有的受信 SSH 连接。

运行 Pair 时，在两个端点私下输入同一个新六位邀请码。先启动 Peripheral，等到 `advertising=Ready mode=pair network=p2p`，再启动 Central。双方出现 `pair=complete exporter_proof=true pins_confirmed=true` 后，记录各端公开的 PeerId。之后 Resume 仅传对端的公开 PeerId。邀请码、PSK 和组密码均通过私有输入或加密通道传递。

## Windows Peripheral

在 PowerShell 7 里设置路径和适配器 GUID。用 `Get-NetAdapter -Physical | Select-Object Name, InterfaceGuid, Status` 辨认运行中的物理 Wi-Fi 适配器。将下列函数保存在当前终端。环境变量 `PEER_WFD_*` 和手工 daemon 的 `group.wifi` 不参与这条路径。

```powershell
$Artifacts = (Resolve-Path '.\target\ble-c4').Path
$Daemon = Join-Path $Artifacts 'peer-connectiond.exe'
$Dll = Join-Path $Artifacts $diagnosticDll
$WinState = 'C:\peer-connection-acceptance\c4'
$Adapter = '<Wi-Fi interface GUID>'

function Start-WindowsPair {
    param([int]$MiB = 8, [int]$TimeoutMs = 90000)
    $invite = Read-Host -MaskInput 'First BLE invitation'
    try {
        $invite | & $Daemon ble-handoff --network p2p --mode pair --role peripheral `
            --state-dir $WinState --dll $Dll --adapter $Adapter --port 18080 --mib $MiB --timeout-ms $TimeoutMs
    } finally { Remove-Variable invite }
}

function Start-WindowsResume {
    param([string]$PeerId, [int]$MiB = 8, [int]$TimeoutMs = 90000, [switch]$WithoutUdp, [int]$PreferredMhz = 0)
    $extra = @()
    if ($WithoutUdp) { $extra += @('--udp-unavailable', 'true') }
    if ($PreferredMhz) { $extra += @('--frequency-mhz', "$PreferredMhz") }
    & $Daemon ble-handoff --network p2p --mode resume --role peripheral `
        --state-dir $WinState --dll $Dll --adapter $Adapter --port 18080 --mib $MiB --timeout-ms $TimeoutMs `
        --peer $PeerId @extra
}
```

Windows 通过 GO 虚拟接口查询当前信道。 `--frequency-mhz` 记录调用方偏好，当前 WinRT GO API 由系统选择工作信道。查询不到 GO 信道时本次交接失败。若偏好为 5220 MHz 而系统报告 ch149，预期输出 `operating_frequency_mhz=5745 band=Ghz5 channel=149`。 [Microsoft WLAN 接口查询文档](https://learn.microsoft.com/en-us/windows/win32/api/wlanapi/nf-wlanapi-wlanqueryinterface)

## Kindle Central

在 Kindle 的私有 shell 设置路径。首次配对时函数从终端关掉回显读取邀请码，以私有 stdin 送入 daemon。

```sh
DAEMON=/mnt/us/peer-connection/peer-connectiond
HELPER=/mnt/us/peer-connection/peer-kindle-ble-helper

kindle_pair() {
    state=$1
    shift
    stty -echo
    IFS= read -r invite
    stty echo
    printf '\n'
    printf '%s\n' "$invite" | "$DAEMON" ble-handoff --mode pair --network p2p --role central \
        --state-dir "$state" --helper "$HELPER" "$@"
    status=$?
    unset invite
    return "$status"
}

kindle_resume() {
    state=$1
    peer=$2
    shift 2
    "$DAEMON" ble-handoff --mode resume --network p2p --role central \
        --state-dir "$state" --helper "$HELPER" --peer "$peer" "$@"
}

KINDLE_WINDOWS_STATE=/pdata/peer-connection-c4/windows
KINDLE_ANDROID_STATE=/pdata/peer-connection-c4/android
```

同信道可直接使用以上函数。跨信道时用原有 WLAN 上的 SSH 私有管道和 `--heartbeat true`。Pair 的输入第一行为邀请码，随后是心跳；Resume 从第一行开始收心跳。每秒发送 `beat\n`，每次收到 `beat` 后再发送下一次。关闭这个输入会触发失租清理。以下脚本从工作站运行。把参数改成相应的公开 SSH 主机、状态目录和 PeerId。去掉末尾的 0 并填入正数，可在第 N 次心跳后专门触发断流负例。

```bash
python3 - "$KINDLE_WLAN_SSH" pair /pdata/peer-connection-c4/windows - 8 0 <<'PY'
import getpass
import shlex
import subprocess
import sys
import time

host, mode, state, peer, size, drop_at = sys.argv[1:]
remote = ["/mnt/us/peer-connection/peer-connectiond", "ble-handoff",
          "--mode", mode, "--network", "p2p", "--role", "central",
          "--state-dir", state, "--helper", "/mnt/us/peer-connection/peer-kindle-ble-helper",
          "--heartbeat", "true", "--mib", size, "--timeout-ms", "90000"]
if mode == "resume":
    remote += ["--peer", peer]

with subprocess.Popen(["ssh", "-T", "-o", "StrictHostKeyChecking=yes", "--", host, shlex.join(remote)],
                      stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
    if mode == "pair":
        invite = getpass.getpass("First BLE invitation: ")
        proc.stdin.write(invite.encode("ascii") + b"\n")
        del invite
    count = 0
    try:
        while proc.poll() is None:
            proc.stdin.write(b"beat\n")
            proc.stdin.flush()
            for line in proc.stdout:
                if line == b"beat\n":
                    break
                sys.stdout.buffer.write(line)
                sys.stdout.buffer.flush()
            else:
                break
            count += 1
            if count == int(drop_at):
                break
            time.sleep(1)
    except BrokenPipeError:
        pass
    try:
        proc.stdin.close()
    except BrokenPipeError:
        pass
    for line in proc.stdout:
        sys.stdout.buffer.write(line)
    sys.exit(proc.wait())
PY
```

验收时记录 `ip -4 addr show dev wlan0` 和 `ip -4 route show default` 的前后快照。尝试期间 `p2p0` 只获得组件管理的 IPv4 /32 地址及 GO /32 主机路由。结束后确认这些资源释放，同时原 SSH、`wlan0` 和默认路由保持可用。

## Android Central 或 Peripheral

在工作站 PowerShell 7 运行。Debug Activity 由 `android.permission.DUMP` 保护，使用授权 ADB shell 启动。首次运行按系统提示授予对应的 BLE、精准定位和附近 Wi-Fi 权限，打开系统定位。Android P2P Central 使用 `--es client_mode auto` 时仅选择原生 Group Client，缺少该能力时直接拒绝。也可在启动命令末尾加 `--es client_mode native_gc` 或 `--es client_mode specifier` 固定角色。Specifier 仅供显式诊断，在系统支持并发本地专用 Wi-Fi 时可用，提交连接后不会重试另一角色。按系统 Wi-Fi 连接确认界面操作。 [Android WifiNetworkSpecifier 文档](https://developer.android.com/reference/android/net/wifi/WifiNetworkSpecifier)

```powershell
$Artifacts = (Resolve-Path '.\target\ble-c4').Path
$Serial = '<Android ADB serial>'
$Package = $diagnosticId
$Activity = "$Package/.BleEchoDiagnosticActivity"
adb -s $Serial install -r "$Artifacts\wifi-direct-demo-debug.apk"

function Start-AndroidPair {
    param([ValidateSet('central','peripheral')][string]$Role, [int]$MiB = 8, [int]$TimeoutMs = 90000)
    $invite = Read-Host -MaskInput 'First BLE invitation'
    try {
        $invite | adb -s $Serial shell -T "run-as $Package sh -c 'umask 077; mkdir -p no_backup && test ! -e no_backup/c4_pair_code.tmp && test ! -L no_backup/c4_pair_code.tmp && cat > no_backup/c4_pair_code.tmp'"
        if ($LASTEXITCODE) { throw 'Could not stage the one-time invitation' }
    } finally { Remove-Variable invite }
    $port = @()
    if ($Role -eq 'peripheral') { $port = @('--ei', 'port', '18080') }
    adb -s $Serial shell am start -S -n $Activity --es protocol ble-handoff --es network p2p `
        --es handoff_mode pair --es role $Role --ei mib $MiB --ei timeout_ms $TimeoutMs --ez auto_start true @port
}

function Start-AndroidResume {
    param([ValidateSet('central','peripheral')][string]$Role, [string]$PeerId, [int]$MiB = 8,
        [int]$TimeoutMs = 90000, [switch]$WithoutUdp)
    $extra = @()
    if ($Role -eq 'peripheral') { $extra += @('--ei', 'port', '18080') }
    if ($WithoutUdp) { $extra += @('--ez', 'udp_unavailable', 'true') }
    adb -s $Serial shell am start -S -n $Activity --es protocol ble-handoff --es network p2p `
        --es handoff_mode resume --es role $Role --es peer_id $PeerId --ei mib $MiB `
        --ei timeout_ms $TimeoutMs --ez auto_start true @extra
}

adb -s $Serial logcat -s PeerBleEcho:I
```

Android 在使用后删除应用私有的邀请码文件。Android GO 和原生 Group Client 通过 `WifiP2pGroup.getFrequency()` 取得频率。Specifier 使用回调中的 `WifiInfo`。Android 端在确认无线租约释放以及原 Wi-Fi STA 和默认网络保持后输出 `sta_preserved=true`。 [Android WifiP2pGroup 文档](https://developer.android.com/reference/android/net/wifi/p2p/WifiP2pGroup)

从包含此选项的当前源码构建的 Debug APK，可以在 P2P Peripheral Pair 或 Resume 的 Activity 启动参数中加 `--es network_name PeerConnect`。既有 APK 可能不识别该参数。标签接受 1 至 13 个 ASCII 字母、数字、下划线或连字符。标签会出现在附近设备可见的 SSID 中，请勿放入身份信息或其他隐私内容。省略参数时使用默认随机组名。

如果 Pair 在调试应用读取邀请码前退出，请先核对 [C4-A 的清理条件](ble-c4a-acceptance.md#cleaning-up-a-staged-android-invitation)。在本节的 PowerShell 窗口中执行该步骤时，用 `$Package` 替换命令中的 `$pkg`。确认清理成功后再暂存新邀请码。

## 三条主链路

| 链路 | 启动 Peripheral | 看到 advertising Ready 后启动 Central |
| --- | --- | --- |
| Kindle ↔ Windows · Pair | `Start-WindowsPair` | `kindle_pair "$KINDLE_WINDOWS_STATE" --mib 8` |
| Kindle ↔ Windows · Resume | `Start-WindowsResume -PeerId $KindleId` | `kindle_resume "$KINDLE_WINDOWS_STATE" "$WINDOWS_PUBLIC_PEER_ID" --mib 8` |
| Android ↔ Windows · Pair | `Start-AndroidPair -Role peripheral -TimeoutMs 120000` | 见文末 WA-01 |
| Android ↔ Windows · Resume | `Start-AndroidResume -Role peripheral -PeerId $WindowsId -TimeoutMs 120000` | 见文末 WA-02 |
| Kindle ↔ Android · Pair | `Start-AndroidPair -Role peripheral` | `kindle_pair "$KINDLE_ANDROID_STATE" --mib 8` |
| Kindle ↔ Android · Resume | `Start-AndroidResume -Role peripheral -PeerId $KindleId` | `kindle_resume "$KINDLE_ANDROID_STATE" "$ANDROID_PUBLIC_PEER_ID" --mib 8` |

## Kindle 两条链路的原验收场景

| # | 场景 | 参数和预期 |
| --- | --- | --- |
| 1 | 首次 Pair，8 MiB | 每条主链路按表运行。双方完成 Exporter 证明和持久化，`carrier=Tcp`，`pipe_bytes=8388608`。 |
| 2 | 免邀请码 Resume，8 MiB | 每条主链路再次运行。使用公开 PeerId。`carrier=Quic`，两个前缀在端点间一致。 |
| 3 | 双向 100 MiB | 在两端使用 `-MiB 100` 或 `--mib 100`，预算紧张时同时指定 120000 ms。核验 `pipe_bytes=104857600`、SHA-256 和 FIN。 |
| 4 | UDP 不可用 | Resume 时 GO 使用 `-WithoutUdp` 或 `--udp-unavailable true`，Central 保持默认 Auto。预期有界降级到 `carrier=Tcp`，路由仍为 P2P。 |
| 5 | GO 实测频率与偏好不同 | Windows GO 使用 `-PreferredMhz 5220`。系统选择 ch149 时，双方报告 5745 MHz / ch149。Windows WLAN 不提供 GO 频率时，预期无法发出 Offer。 |
| 6 | Kindle 同信道 | 保持原 WLAN 在 GO 实测信道，使用普通 Kindle 命令。核验 `wlan0_preserved=true`、仅两个 /32 资源和结束后的清理。 |
| 7 | Kindle 跨信道 | 先用无心跳的 Kindle 命令确认申请被拒绝，再用原 WLAN 私有 SSH 心跳脚本运行。同一次会话必须持续收到原链路 ACK。 |
| 8 | 撤销后 Resume | 停止该端诊断后撤销双方中的一个 pin，重跑 Resume。预期拒绝，且没有另一路径成功。 |
| 9 | 错邀请码及错 Wi-Fi 凭据 | 用两个不同邀请码做 Pair，预期认证失败且未创建 GO。随后用之前成功配对的 Kindle Resume，并在 Kindle 加 `--wrong-credentials true`；预期在 BLE 确认停止后，Wi-Fi 加入失败，GO 释放。 |
| 10 | 截止时间与失租 | 用 2000 ms 短预算触发超时。另以跨信道脚本在 `stage=wireless_ready` 后中断心跳，或测试机上断开 P2P 链路，确认 RPC/Pipe 结束并释放租约。 |

每次成功结果都核对 `cold_start_ms`、`end_to_end_ready_ms`、`operating_frequency_mhz`、`band`、`channel`、`ble_stopped`、上联保留状态、`carrier`、`pipe_bytes`、`pipe_ms`、`sha256_verified`、`fin_verified`、`handoff_id_prefix` 和 `transcript_prefix`。首次或恢复连接均需看到 `rpc_bidi_verified=true`。保留脱敏日志，不采集私有输入。

如果首次 Pair 中断，两端仓库可能分别处在不同提交点。按 [C4-A 的恢复步骤](ble-c4a-acceptance.md#recovering-an-interrupted-pair) 查询并撤销对应的公开 PeerId，再用新邀请码测试。普通 LAN 入口仍使用 `--network lan --interface IPv4 --prefix N`，Android 的 `network` extra 默认 `lan`。 [LAN 验收手册](ble-c3-lan-handoff.md)

### 撤销测试用 pin

关闭当前诊断后，启动常规 daemon，使用相同状态目录，让 `peerctl` 操作本地控制面。完成撤销后关闭常规 daemon，再重跑 Resume。下列 PeerId 是要从本地存储移除的远端公开身份。

```powershell
# Windows，前台启动 daemon，在另一个终端运行 peerctl。
& $Daemon --state-dir $WinState --tcp-only
& .\target\release\peerctl.exe --state-dir $WinState unpair $KindleId
& .\target\release\peerctl.exe --state-dir $WinState shutdown
```

```sh
# Kindle，使用随静态构建生成的 peerctl。
"$DAEMON" --profile kindle --state-dir "$KINDLE_WINDOWS_STATE" --tcp-only &
/mnt/us/peer-connection/peerctl --state-dir "$KINDLE_WINDOWS_STATE" unpair "$WINDOWS_PUBLIC_PEER_ID"
/mnt/us/peer-connection/peerctl --state-dir "$KINDLE_WINDOWS_STATE" shutdown
```

```powershell
# Android，沿用 Debug Activity 的本地撤销入口。填入 Android 当前原 WLAN IPv4。
$AndroidLanIpv4 = '<Android original WLAN IPv4>'
adb -s $Serial shell am start -S -n $Activity --es protocol ble-handoff --es network lan `
    --es handoff_mode revoke --es role central --es peer_id $WindowsId --es interface $AndroidLanIpv4 --ez auto_start true
```

## C4-B-Fix3 链路 2 · Candidate B

Android 作为 BLE Peripheral 和 `UpgradeGo` 组主。Windows 作为 BLE Central，通过 `joinSta` 使用内存临时配置接入该组。这里的“零弹窗”指权限已就绪后，手机无需确认每次 Wi-Fi 加组。首次授权系统权限和私下输入邀请码仍是必要步骤。凡需点击手机 Wi-Fi 连接确认的正例都不通过。

两端沿用加密的 `BootstrapOffer`。Windows 只接受经认证的 GO 地址、端口、SSID、口令、频段、信道、交接 ID、有效期和首配身份。无需 AEP、P2P MAC 或手工网络参数。Windows EXE 和 DLL 须来自同一轮构建。新控制请求仅在本机 DLL 边界使用。普通 STA 不获得直连租约。保留的 `--client-mode native_gc` 仅用于独立诊断，允许配合私有的 `--aep-file`，其结果不计入 WA 验收。

### 准备与命令

先加载前文的 Windows 路径变量和 Android 助手函数。确认 Debug APK 的授权、定位和系统 Wi-Fi 已就绪。选定物理 Wi-Fi GUID，确认 Windows 运行终端不依赖即将切换的网络。使用 USB ADB 或独立控制链路。用专用的 `$WaState` 隔离冻结链路。仅在确认允许短暂中断时添加 `-AllowUplinkChange`。省略时保持默认拒绝切换。若使用独立空闲适配器，整个测试都可省略该开关。

```powershell
$WaState = 'C:\peer-connection-acceptance\wa-b'
Get-NetAdapter -Physical | Select-Object Name,InterfaceGuid,ifIndex,Status
$Adapter = '<selected Wi-Fi interface GUID>'

function Start-WAWindows {
    param([Parameter(Mandatory)][ValidateSet('pair','resume')][string]$Mode,
          [string]$PeerId, [ValidateSet(8,100)][int]$MiB = 8, [int]$TimeoutMs = 120000,
          [switch]$AllowUplinkChange, [switch]$WrongCredentials)
    $allow = if ($AllowUplinkChange) { 'true' } else { 'false' }
    $flags = @('--network','p2p','--role','central','--mode',$Mode,
               '--client-mode','legacy_sta','--allow-uplink-change',$allow,
               '--adapter',$Adapter,'--dll',$Dll,'--state-dir',$WaState,
               '--mtu','247','--mib',"$MiB",'--timeout-ms',"$TimeoutMs")
    if ($WrongCredentials) { $flags += @('--wrong-credentials','true') }
    if ($Mode -eq 'resume') {
        if (!$PeerId) { throw 'Missing Android PeerId' }
        & $Daemon ble-handoff @flags --peer $PeerId
    } else {
        $invite = Read-Host -MaskInput 'First BLE invitation'
        try { $invite | & $Daemon ble-handoff @flags }
        finally { Remove-Variable invite }
    }
}

function Invoke-WARecovery {
    & $Daemon ble-handoff --mode recover --network p2p --role central `
        --adapter $Adapter --dll $Dll --timeout-ms 60000
}
```

每轮先启动 Android，在日志中看到 `advertising=Ready` 后再运行 Windows。WA-01 两端使用同一新邀请码，完成后记录公开的 `$WindowsId` 和 `$AndroidId`。每轮 Resume 都重新启动两端。单网卡命令示例如下。

```powershell
# WA-01
Start-AndroidPair -Role peripheral -TimeoutMs 120000
Start-WAWindows -Mode pair -AllowUplinkChange

# WA-02
Start-AndroidResume -Role peripheral -PeerId $WindowsId -TimeoutMs 120000
Start-WAWindows -Mode resume -PeerId $AndroidId -AllowUplinkChange
```

开始前、传输中、清理后分别在本机核对所选接口的关联、地址和默认路由。可用 `Get-NetIPConfiguration`、`Get-NetRoute -DestinationPrefix '0.0.0.0/0'`、`netsh wlan show interfaces` 及 `netsh wlan show profiles` 私下比对。不得将原始 WLAN 输出、配置文件名、邀请码、口令或密钥写入验收日志。独立适配器场景另用原上联做源地址绑定的心跳。检查 Android 原 STA 与默认网络未变，并确认没有残留 GO、临时保存的 Profile 或 BLE 操作。

### 统一真机验收 WA-01 至 WA-13

`8822295` 的 C4-A 和 C4-B 合计通过 36/36 个适用的真机用例。Candidate B 在已测小米机型上没有出现 Wi-Fi 加组确认弹窗，WA-09 因缺少第二张空闲网卡暂缓。可选组名标签在该轮验收后加入，需另测。

复测时先做 WA-01 至 WA-06，再做 WA-08 至 WA-13，最后做会撤销信任的 WA-07。负例以预期拒绝和正确清理为通过条件，不能出现传输成功。

| 编号 | 操作 | 必查结果 |
| --- | --- | --- |
| WA-01 | 以上 Pair 命令，双向 8 MiB | SPAKE2，确认停波后关联，PCV5 第二版 TCP mTLS 与 Exporter 证明，双方 `pair=complete exporter_proof=true pins_confirmed=true`。 |
| WA-02 | 以上 Resume 命令，双向 8 MiB | Noise PSK 恢复，同一 P2P 租约上 `carrier=Quic`，无需再输入邀请码。 |
| WA-03 | WA-02 两端都加 `-MiB 100` | QUIC 双向各 104857600 字节，核对 SHA-256 与 FIN。 |
| WA-04 | WA-02 仅 Android 加 `-WithoutUdp` | 在截止时间内降级为 TCP，无 LAN 重试、重新关联或第二次 BLE 握手。 |
| WA-05 | WA-01 改用两个不同的新邀请码 | BLE 认证拒绝，未启动新 GO、Windows WLAN 关联或 V5，未写入新 pin。 |
| WA-06 | Windows Pair 用 `-TimeoutMs 2000`，有意延迟 Android 广播。另在 WA-03 关联后按 Ctrl+C | 分别验证握手超时和主动取消。停止 watcher、GATT 和广播，已切换时恢复，无资源残留。 |
| WA-07 | 用前文 Android 撤销命令删除 Windows pin，再跑 WA-02 | Resume 拒绝，不能静默重配或回退 LAN。恢复测试环境时使用新邀请码。 |
| WA-08 | 选择已关联的网卡，运行 `Start-WAWindows -Mode resume -PeerId $AndroidId`。另测无可靠原 Profile 时显式授权 | 预检即拒绝，原关联不变，不能换网卡。遇到无关恢复记录或身份变化同样拒绝。 |
| WA-09 | 用独立空闲网卡执行 WA-02，去掉 `-AllowUplinkChange` | 原上联心跳和默认路由保持，所选网卡最终恢复空闲。若只有一张网卡，记录此项未验。 |
| WA-10 | 已关联且允许切换，WA-02 的 Windows 命令加 `-WrongCredentials` | 停波后在本机破坏加组口令，WPA2 认证失败，无 V5 拨号，原 WLAN 保持或恢复。 |
| WA-11 | WA-03 看到 `stage=wireless_ready` 后先停止 Android GO，可用 `adb -s $Serial shell am force-stop $Package` | Windows 失租并终止传输。即使已经 disconnected，也主动恢复可核实的原 Profile。 |
| WA-12 | WA-03 传输中在 Windows 手动关联另一 Wi-Fi | 失租终止，`windows_restore_status=user_override`，保持用户选择，后续恢复调用也不得覆盖。 |
| WA-13 | WA-03 关联后在任务管理器按 PID 仅强制结束该次 Windows 客户端。待 GO 消失后以同一账户、同一 GUID 运行 `Invoke-WARecovery`。另一次直接重启 WA-02 | 前者单独恢复且不启动 BLE，后者先恢复再预检。核实原 WLAN、清理记录、再次恢复无副作用。若期间用户已改连，保留用户选择。 |

### 判定与记录

当前 Windows 实现要求所选接口报告的 DHCPv4 服务器地址与 Offer 中的 GO 地址一致。驱动缺少该信息或无法提供实测频点时，记录为未通过，不得用 Offer 回填。WA-12 要切到另一网络并确认关联。若用户仅断开且 Windows 没有报告其他网络的连接事件，系统无法区分此操作和 GO 消失，会按 WA-11 尝试恢复原 Profile。

成功顺序为 `stage=ble_stopped`、`stage=wireless_ready route=p2p client=legacy_sta`、V5 和最终清理。不得在停波确认前发起本轮关联或 V5 连接。就绪前必须匹配所选 GUID/LUID、临时 Profile、SSID、WPA2、实测频率、新 DHCP IPv4、GO 地址和直连路由，且 TCP/UDP 都能绑定指定源地址和接口。频率缺失、不匹配或存在歧义路由时应失败并清理。两端核对实测频率、频段、信道、交接和 transcript 前缀、`ble_authenticated=true ble_stopped=true route=p2p`、`rpc_bidi_verified=true`、字节数、`sha256_verified=true fin_verified=true` 和最终退出码。记录手机系统弹窗次数。

| Windows 场景 | 预期最终字段 |
| --- | --- |
| 已授权的单网卡切换 | `client=legacy_sta windows_sta_preserved=false windows_uplink_changed=true windows_sta_restored=true recovery_pending=false windows_restore_status=restored` |
| 独立空闲网卡 | `client=legacy_sta windows_sta_preserved=true windows_uplink_changed=false windows_sta_restored=not_required recovery_pending=false windows_restore_status=previously_disconnected` |

`user_override` 只满足用户切换负例。`recovery_pending`、`restore_failed` 或缺少所需证据都不能签为成功。保留恢复记录，用相同账户、同一适配器核实原配置后运行 `Invoke-WARecovery`，不得手改记录或猜测 Profile。发生首配中断时仍按前文 C4-A 步骤检查两端 pin。
