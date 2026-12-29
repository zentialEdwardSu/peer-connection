# 高速蓝牙接入与实测

Windows 与 Android 可以只用蓝牙，从发现、确认身份一直到双向传输和断线恢复。业务使用经典蓝牙 BR/EDR 上经 SDK 双向认证和 TLS 保护的 RFCOMM 字节流。传统 BLE 广播只提示附近有设备，GATT 只交换配对和建连信息。两端也可以单独用经典蓝牙查询和 SDP 完成发现。没有无连接业务广播、扩展广播、BLE 业务管道或 BLE 回退。

## 高速蓝牙技术取舍

| 方案 | 取舍依据 |
| --- | --- |
| 经典蓝牙 BR/EDR 与 RFCOMM | [Windows 的蓝牙套接字](https://learn.microsoft.com/en-us/windows/win32/bluetooth/bluetooth-and-socket)支持 RFCOMM 流，[Android 的安全套接字](https://developer.android.com/develop/connectivity/bluetooth/connect-bluetooth-devices)可用相同服务 UUID 互通。系统负责协商无线参数。测试测量应用有效吞吐，未测出控制器实际使用的空口调制方式。 |
| 直接使用 L2CAP | Windows 的上述 Winsock 接口只提供 RFCOMM。[Android 的公开 L2CAP CoC 接口](https://developer.android.com/reference/android/bluetooth/BluetoothDevice#createL2capChannel(int))用于 LE。本版没有引入独立的 L2CAP 业务通道。 |
| LE 2M 与蓝牙 HDT | [HDT](https://www.bluetooth.com/learn-about-bluetooth/feature-enhancements/bluetooth-high-data-throughput/) 属于低功耗蓝牙物理层。本项目限定 BLE 仅做传统广播和 GATT 引导，因此这些物理层速率不计入 RFCOMM 吞吐。 |
| Bluetooth 3.0 + HS 的 AMP | 需要额外的 802.11 承载，蓝牙联盟在[核心规范 5.3 中移除了 AMP](https://www.bluetooth.com/wp-content/uploads/2021/01/Bluetooth_5.3_Feature_Enhancements_Update.pdf#page=7)。Wi-Fi Direct 仍是可单独选择的 IP 介质。 |
| 蓝牙 PAN | 本项目的 TCP 或 QUIC 业务即使走 PAN 仍需要 IP 配置。纯蓝牙模式直接使用 RFCOMM 流，不启用 PAN。 |

## 选择配对方式

**实测结论**　在这台 Windows 11 电脑和 Android 17 手机上，双方都没有系统配对记录时，应用独立配对可以完成首连、免输码重连、全双工传输和断线续传。两端仍使用操作系统的蓝牙协议栈。手机曾短暂报告 `BOND_BONDING`，随后回到 `BOND_NONE`。完成的测试没有收到系统配对确认请求，连接与传输检查点均为未绑定。详见[实测记录](#无系统配对记录的应用独立配对)。

| 选择 | 系统配对（默认） | 应用独立配对（双方显式选择） |
| --- | --- | --- |
| 服务 UUID | `88b1e85f-4636-4d45-8bf1-148827e9440e` 或调用方原有的自定义服务 | 仅使用 `c3a52106-0991-40d1-9e4c-0c049e7c7d35` |
| 操作系统 | 需要系统认证及链路加密，首次可能需要用户确认 | 不要求预先绑定，不注册 Windows 配对确认回调。系统策略仍可能拒绝连接或要求确认 |
| 应用认证 | 一次性应用码经 SPAKE2 验证，双向 TLS，保存对端应用身份 | 同样执行全部应用认证，将独立服务标识绑定到会话认证中 |
| 自动恢复 | 每次自动拨号都要核实 Classic 绑定 | 仅可自动拨回本会话中已通过 RFCOMM 认证的同一端点。仍须验证固定身份和原会话 |
| 首次连接失败 | 返回调用方 | 返回调用方。不会改用系统配对 |

应用模式下，Windows 使用 [Winsock 公开接口](https://learn.microsoft.com/en-us/windows/win32/bluetooth/bluetooth-and-socket-options)，不主动请求系统认证。Android 使用 [createInsecureRfcommSocketToServiceRecord](https://developer.android.com/reference/android/bluetooth/BluetoothDevice#createInsecureRfcommSocketToServiceRecord(java.util.UUID)) 和 [listenUsingInsecureRfcommWithServiceRecord](https://developer.android.com/reference/android/bluetooth/BluetoothAdapter#listenUsingInsecureRfcommWithServiceRecord(java.lang.String,java.util.UUID))。应用把底层字节流视为不可信，只通过 SDK 已认证的会话收发业务数据。操作系统可能临时协商链路密钥，设备兼容性取决于双方的蓝牙栈。无需也不会由 SDK 删除任何现有系统配对。如果目标是保持未绑定，遇到系统确认请求应取消。

Rust 提供方和 Kotlin 配置分别按下例选择。已有显式 `SessionPaths` 时，使用相同提供方和 `mode.default_service()`。若会话与选择器显式指定相反模式，蓝牙路径不可用。发现列表和传统广播不携带模式授权，任一远端都不能改变本地选择。

```rust
use peer_platform_windows::WindowsRfcomm;
use peer_runtime::{BluetoothPairingMode, PeerSdk};
use std::sync::Arc;

let mode = BluetoothPairingMode::Application;
let radio = Arc::new(WindowsRfcomm::default().with_pairing_mode(mode));
let sdk = PeerSdk::bluetooth(runtime, radio);
```

```kotlin
val bluetooth = AndroidNearbyBluetooth(AndroidBluetoothPairingMode.APPLICATION)
```

把 `bluetooth` 传给 `startNearbyDiscovery` 或 `publishClassic`。两端继续配置发现来源和邀请回调，见 [Rust 调用示例](session-mobility.md)及 [Kotlin 接入](../bindings/android/README.md)。如果只用经典蓝牙，使用 Inquiry 和 SDP。如果需要 BLE 发现，仍需提供 GATT 驱动。

## 如何试用

1. 在 Windows 解压当前预览包，将 `Mercury.exe` 与随附的两个 DLL 放在同一目录。Android 使用同批次的调试签名主应用，授予附近设备权限并保持应用在前台。构建与命令见 [Mercury 示例](../demo/README.md)。
2. 使用应用独立配对时，在 Windows 待命页右下角选择「蓝牙 · 系统配对 → 应用独立配对（双方需选择）」，再点「仅用蓝牙查找」。在手机「设备与设置」选择「仅用蓝牙查找（应用配对）」。Windows 命令行等价入口为 `Mercury.exe connect --network bluetooth --pairing application`。
3. 使用默认系统配对时，两端选择「仅用蓝牙查找」。若系统弹出数字确认，请先核实两端数字。只有手机弹窗时，可打开 Windows「设置 → 蓝牙和设备」检查状态。Windows 命令行可省略配对选项或指定 `--pairing system`。
4. 在手机选择电脑，确认电脑收到的请求。根据界面提示在另一端输入一次性应用配对码。再次连接已信任的同一身份可以免输码。
5. 如需同时发现局域网和蓝牙，Windows 先选配对模式再点「配对设备」或「选择设备」，Android 选择「自动发现（蓝牙应用配对）」或「自动发现（默认）」。Android 会保留上次选择。两端首次连接时仍由用户选链路。
6. 确认活动链路显示为经典蓝牙或 RFCOMM，选择文件并在另一端接受。要在之后切换到局域网，先使用混合模式连接，等两端都允许局域网且候选出现，再手动选择。纯蓝牙会话不会改走 IP。

### 仅用经典蓝牙发现

在手机选择「等待经典蓝牙连接」，在电脑上运行下列第二条命令。也可以让电脑运行第一条命令，在手机上启用经典蓝牙查询。陌生设备需要通过系统界面允许被发现。已绑定的设备可直接接受 SDP 查询。应用不会代为打开系统可发现模式。

```powershell
.\Mercury.exe connect --network bluetooth --mode listen
.\Mercury.exe connect --network bluetooth --discovery classic
```

若使用应用独立配对，在上述命令加入 `--pairing application`，手机监听时选择「等待经典蓝牙连接（应用配对）」。仅有 SDP 记录时，服务名和设备名无法确认身份。Windows CLI 重连时可在查询命令上加 `--peer <已保存的对端ID>`。混合模式可使用 `connect --network auto --discovery ble,udp,classic --fallback bluetooth,lan`。连接后用 `links` 查看可用路径，输入 `upgrade lan tcp` 或 `upgrade bluetooth rfcomm` 手动切换。

## 各端能力和接入方式

| 功能 | Windows | Android | Kindle Scribe 2024 |
| --- | --- | --- | --- |
| 传统 BLE 和 GATT | 可发布、扫描和引导，取决于适配器 | 可扫描和引导，发布需要系统支持 | 当前 ACE 适配器支持扫描和 GATT 客户端 |
| Inquiry、SDP 与 RFCOMM | 监听和主动连接均实测 | 监听和主动连接均实测 | 本版没有可供应用使用的 RFCOMM 适配器 |
| 蓝牙业务流 | RFCOMM，双向 | RFCOMM，双向 | 标记为不可用，业务需要 IP |
| 纯蓝牙重连 | 已验证保留应用信任的重连 | 已验证保留应用信任的重连 | 不开放 |

Windows 通过 [Winsock 蓝牙套接字](https://learn.microsoft.com/en-us/windows/win32/bluetooth/bluetooth-and-socket) 提供 RFCOMM。系统配对模式的前台应用可在首次连接时短暂注册 [Windows 数字确认回调](https://learn.microsoft.com/en-us/windows/win32/api/bluetoothapis/nf-bluetoothapis-bluetoothregisterforauthenticationex)，已知经典蓝牙地址时限定到该设备。示例的确认框默认拒绝，过期的请求不予确认。

Android 在系统配对模式使用 [安全 BluetoothSocket](https://developer.android.com/develop/connectivity/bluetooth/connect-bluetooth-devices)。按系统版本和启用的发现方式申请[蓝牙权限](https://developer.android.com/develop/connectivity/bluetooth/bt-permissions)。系统可能隐藏本机的经典蓝牙地址。此时手机可以通过 GATT 获取电脑的已认证端点，也可以发布 SDP 服务供电脑连接。只有独立核实本机 Classic 地址后才通过 GATT 通告手机的 RFCOMM 端点。禁止用 BLE 扫描地址推断 Classic 地址。

系统模式下，自动回退对配对记录的要求更严格。Android API 37 及以上可单独核对 BR/EDR 绑定状态。在旧版 Android 上，本 SDK 只对明确为 Classic 且已绑定的设备自动拨号。双模设备的通用绑定标志无法说明绑定了哪种传输，此时需手动指定已获准的端点或由对端发起恢复。

两端优先对系统已配对的设备做服务查询。若有查询待完成，先给它约 500 毫秒再主动搜索新设备。Android API 37 及以上使用 [`fetchUuids(TRANSPORT_BREDR)`](https://developer.android.com/reference/android/bluetooth/BluetoothDevice#fetchUuids(int))，旧版调用 `fetchUuidsWithSdp()`。Android 一次只提交一项 SDP 查询，匹配后暂停新的查询 1.5 秒，便于立即拨号。系统可能返回缓存的 UUID，实际连接仍要验证服务和对端身份。选择后停止本轮查询，减少[主动搜索对数据通道的影响](https://developer.android.com/reference/android/bluetooth/BluetoothAdapter#startDiscovery())。

Scribe 的[既有实机记录](windows-kindle-live-2026-12-17.zh-CN.md)覆盖固件 5.20.3 上的 BLE 引导和 IP 数据。此次验证了 ARMv7 构建、包生命周期、GTK 选择器和发现协议。没有连接 Scribe 实机。固件中的蓝牙服务进程和符号不足以证明第三方应用能用 Classic 套接字。探针分别报告拨号和监听能力，当前均为不可用。[Kindle 接入说明](../demo/kindle/README.md)

### 发现与业务分开配置

| 调用方的目标 | Rust | Android |
| --- | --- | --- |
| 严格限定纯蓝牙会话 | `PeerSdk::bluetooth` | `AndroidPeerSdk.openBluetoothOnly` 和 `AndroidSessionOptions(bluetoothOnly = true)` |
| 允许今后增加 IP 路径 | `PeerSdk::bluetooth_first`，或 LAN 选择器加 `with_rfcomm` | 普通 SDK，设置获准的接口和会话选项 |
| 独立启停传统 BLE、经典查询、UDP | `DiscoverySources`、`discover_with_sources`、`set_sources` | `AndroidDiscoveryOptions`、`setSources`、`sourceStatuses` |
| 列出候选及传入请求 | `Device::links`、`incoming_links`、`bluetooth_status` | `device.links`、`incomingLinks`、`bluetoothStatus` |
| 显式选择首条业务链路 | `connect_via` 配合 `LinkSelection::new` 或 `exact` | `picker.connect(device, link)`，可只给介质或再指定协议 |
| 直接发布或连接经典服务 | `publish_classic`、`accept_classic`、`connect_classic_pinned` | `publishClassic`、`host.accept`、`picker.reconnectClassic` |

D4 是传统 BLE 广播内的发现提示。`NeedsBootstrap` 表示需要用 GATT 核实端点，`ServiceDiscovered` 表示通过 SDP 找到服务，`NoLocalProvider` 表示本端无法使用该业务后端。只看到提示不能证明对端可连接。首次应用配对通过一次性邀请认证，重连核对已保存身份。多来源列表根据有效证据合并，关闭一个来源会撤回仅由该来源提供的选项。关闭发现不影响已建会话。

### 换路与恢复

- **首连失败直接返回。** 只选介质时允许在介质内协商。精确指定承载时只尝试该承载。IP 首次配对需要 TCP。经典蓝牙业务只支持 RFCOMM。
- **新候选只通知。** 由应用授权本地接口或刷新路径，双方通过现有认证会话交换候选，不要求附近扫描保持开启。局域网、Wi-Fi Direct、热点、USB 和蓝牙统一由调用方手动升级。介质能否使用仍取决于平台是否提供对应的可用接口。原路径恢复也不会自动切回。
- **只有已建链路不可用才自动恢复。** 默认重试原介质和协议。双方配置 `SessionPaths::with_fallbacks` 或 `AndroidSessionOptions.fallbacks` 后才允许走额外路径。系统模式自动拨号检查 Classic 系统配对，应用模式检查本会话已认证的蓝牙端点。任一端均可发起，重复提案只提交一次。身份验证失败、撤销信任和显式关闭不会触发绕行。
- **保留原连接和数据流。** 继续持有 `Connection` 与 `Pipe`。换路时读写可以短暂停顿，双方核对已确认偏移，只补发未确认的数据。进程退出后的新会话需由应用另行保存进度。老版本未协商动态能力时不提供手动切换。
- **独立计时。** 默认空闲心跳 2 秒，读写停滞 15 秒，确认断线后允许恢复 30 秒，三项均可配置。恢复暂停 SDK 默认业务计时，显式时限、取消和恢复总期限继续有效。

参阅 [Rust 可编译示例](session-mobility.md)、[Kotlin 接入](../bindings/android/README.md)、[发现与多介质协议](multi-medium.md) 和 [V5 协议](protocol-v5.md)。

## Windows 与 Android 真机记录

2026-12-28 的测试组合为 Windows 11 x64（内核 10.0.26300）与小米 2407FRK8EC（Android 17、API 37）。这些结果仅代表这对设备和当时的无线环境。使用 [Windows 测试端](../tests/v5/examples/bluetooth_one/windows.rs) 与[独立 Android 测试包](../demo/android/bluetooth-smoke/README.md)。手机端加载 release AAR，清单去掉了互联网、Wi-Fi 与局域网权限。测试程序检查会话路径和业务流均为 RFCOMM。测试期间未关闭系统 Wi-Fi。

### 无系统配对记录的应用独立配对

先按手机本机 Classic 地址及设备名核对唯一目标，解除开发电脑与该手机之间的配对。手机端的系统记录需另行取消。测试前，Windows 查询目标的 `fAuthenticated`，Android 通过系统已配对列表检查这台电脑。双端均确认未绑定。每组首轮创建新应用身份且信任库为空。第二轮在两端关闭并重开 SDK，校验刚保存的对端身份，不再传入应用码。

**测试边界**　Windows 监听时，Android 经传统 BLE 广播发现电脑，实际拨号地址和服务经认证的 GATT 通道交换。Android 监听时，Windows 预先指定这台手机的 Classic 地址，再通过 SDP 解析服务，未测未配对状态下的盲查发现。USB 调试只做测试控制、私下传递一次性邀请码与检查地址、读取测试结果。两个方向的业务数据及恢复协商全部走 RFCOMM。系统 Wi-Fi 未关闭，测试包没有网络权限。这里测的是 SDK、专用收发测试程序和真实无线连接，主示例的文件选择界面未参与。

**完成情况**　最终构建共 6 组、12 轮，含 6 次全新应用配对和 6 次免输码重连，合计校验 24 MiB。每个监听方向各做一组顺序传输、一组同时收发和一组双向中断恢复。交付版 AAR 的 SHA-256 以 `d75d03d63365` 开头，测试 APK 以 `3dc3315530df` 开头。测试包和主示例中两种 ABI 的原生库与 AAR 一致。实测表中 `delivery` 对应这一版，`integration` 是前一版的 12 轮联调记录，二者不合并计算性能。

**如何判定**　每轮发送两个不同的确定性字节序列，两端分别按内容校验 1,048,576 字节，并完成 `PASS`、`DONE`、顺序半关闭和正常断开。恢复组在约 320 KiB 时仅关闭第一个测试套接字。首轮中断 Android 上传，重连轮中断 Windows 下行。保留原 `Connection` 和同一条 `Pipe`，检查替代套接字、RFCOMM 载体及会话路径代数从 0 变为 1。没有关闭整机蓝牙、重启操作系统或模拟射频遮挡。

| 最终构建的恢复组 | 首轮首连 | 第一次替代连接 | 免输码重连 | 第二次替代连接 |
| --- | ---: | ---: | ---: | ---: |
| Windows 监听，Android 拨号 | 5,228 ms | 178 ms | 7,954 ms | 628 ms |
| Android 监听，Windows 拨号 | 1,852 ms | 210 ms | 299 ms | 554 ms |

首连和免输码重连由拨号端从选中目标起计时，含应用认证与会话协商。Android 拨号包含 GATT 引导，Windows 拨号使用预选地址，两组耗时不能直接当作操作系统性能差异。替代连接只计到 Windows 重新接入或拨通物理套接字，随后还需双方校验身份和恢复进度。四次均在原数据流上完成余下数据校验。

**无中断顺序传输**　有效吞吐以 Windows 收齐上行数据和收到手机的下行校验成功响应为准，排除发现、建连和本地写队列的影响。单位为十进制 Mbit/s。

| 监听方 | 首连手机 → 电脑 | 首连电脑 → 手机 | 重连手机 → 电脑 | 重连电脑 → 手机 |
| --- | ---: | ---: | ---: | ---: |
| Windows | 1.213 | 1.215 | 1.227 | 1.223 |
| Android | 1.259 | 1.233 | 1.282 | 1.259 |

**无中断双工**　最终构建在 Windows 监听时首轮和重连轮双向合计分别为 1.474、1.414 Mbit/s，Android 监听时为 1.377、1.402 Mbit/s。两个方向共享从开始到 Windows 收到 `PASS` 的时间。每轮双向各 1 MiB，合计按 2 MiB 计。各轮的顺序、同时收发和中断数据见[去除地址和身份的实测表](bluetooth-application-pairing-2026-12-28.csv)。`connect_ms` 按拨号端计，`discovery_ms` 只用于 BLE，`socket_replacement_ms` 只用于中断组。中断轮的吞吐包含恢复等待。

**系统状态**　初版观察程序把 `BOND_BONDING` 误判成系统确认请求，因此主动终止了第一轮。修正后分别观测 `ACTION_PAIRING_REQUEST` 与绑定状态变更。实测出现短暂的 `BOND_BONDING → BOND_NONE`，没有收到配对确认请求或 `BOND_BONDED`。两端在建连前、连接后、传输结束时均报告未绑定。这里验证了无既存系统配对记录、无需人工确认系统配对、没有持久绑定。系统蓝牙栈仍会参与底层协商。测试结束后独立复核了 Android 未绑定、Windows 未绑定且未记住该设备。已卸载测试程序并清理两端的测试身份。

### 保留系统配对记录的对照测试

以下为早期系统模式测试。USB 调试只负责启动测试、传递测试专用的一次性应用码或筛选标记，以及读取结果。原生对照还通过测试包私有文件获得监听端地址。业务数据均经蓝牙传输。较早的一次 GATT 应用验证已经完成，随后只有手机弹出系统提示，安全 RFCOMM 等待约 32 秒后超时。打开 Windows 蓝牙设置后也遇到过超时。下面各节的系统模式数据均在保留系统配对的条件下取得。「首连」指新的应用身份和空的 SDK 信任记录，「重连」指关闭再重开 SDK，使用刚保存的身份。后续独立配对实测已解除双方的系统绑定，未再创建系统配对。

### 有效吞吐

每轮每方向恰好 1 MiB（1,048,576 字节），两端分别核对完整的确定性二进制序列。顺序收发时，手机到电脑计到 Windows 收齐，电脑到手机计到 Windows 收到手机校验成功的 `PASS`。不使用本地写入队列的时间估算带宽。计时不含设备发现、配对和建连。单位为十进制 Mbit/s。

| 顺序收发 | Android → Windows | Windows → Android |
| --- | ---: | ---: |
| SDK 应用首连，三次中位数 | 0.978 | 0.950 |
| SDK 免输码重连，三次中位数 | 1.254 | 1.168 |
| 原生安全 RFCOMM，三次中位数 | 1.190 | 1.279 |

SDK 样本使用 BLE 引导和 Windows 监听。三次首连分别为 0.939 / 0.934、0.978 / 0.950、0.978 / 0.996。重连分别为 1.254 / 1.214、1.262 / 1.168、0.933 / 0.977。对应的原生对照为 1.177 / 1.273、1.190 / 1.279、1.225 / 1.305。以上对照在最后一轮 Android 读缓冲复用及关闭时序改进之前完成。无线波动会影响不同轮次的中位数，不宜从单次差值推算协议开销或硬件极限。

同一条管道同时收发时，两个方向共享从开始到收到 `PASS` 的时间。合计速率按 2 MiB 计算。每行是一轮，不能作为单向速率。原生对照使用相同数据和校验步骤，直接读写系统安全套接字。

| 同时收发 | 总耗时 | 每方向 | 双向合计 |
| --- | ---: | ---: | ---: |
| SDK 应用首连，第一组 | 15.196 秒 | 0.552 | 1.104 |
| SDK 免输码重连，第一组 | 13.129 秒 | 0.639 | 1.278 |
| SDK 应用首连，最终复测 | 15.104 秒 | 0.555 | 1.111 |
| SDK 免输码重连，最终复测 | 12.112 秒 | 0.693 | 1.385 |
| 原生安全 RFCOMM | 12.352 秒 | 0.679 | 1.358 |

### 发现、建连与恢复

第一组三次 BLE 引导测试中，Android 从开始扫描到出现可选目标用了 82～170 毫秒，选择后到认证完成用了 4.809～5.279 秒。重连时对应范围为 0.595～5.531 秒和 4.577～6.979 秒。这些样本没有包含用户手动输码时间。

下表为更新后同一测试包的复测结果。Windows 监听，Android 选中电脑。`发现` 从手机启动选择器计至目标可选。`认证` 和 `业务流` 均从选中目标计时，后者包括对端接受第一条业务流的时间。三列均以毫秒为单位，认证时间已包含在业务流时间内。

| 发现方式与阶段 | 发现 | 认证 | 业务流 | 手机 → 电脑 Mbit/s | 电脑 → 手机 Mbit/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| BLE 引导首连 | 195 | 5,401 | 5,429 | 1.294 | 1.222 |
| BLE 引导重连 | 5,794 | 5,596 | 5,641 | 1.259 | 1.235 |
| 仅经典蓝牙首连，第一组 | 6,111 | 1,814 | 1,835 | 1.195 | 1.218 |
| 仅经典蓝牙重连，第一组 | 6,140 | 1,591 | 1,612 | 1.161 | 1.206 |
| 仅经典蓝牙首连，第二组 | 6,068 | 1,381 | 1,438 | 1.161 | 1.244 |
| 仅经典蓝牙重连，第二组 | 6,058 | 2,296 | 2,361 | 1.248 | 1.212 |

一次中间版本同时向 Android 提交多项 SDP 请求，选中后的等待曾达到 23.198 秒和 49.216 秒。改为逐项提交后，以上四次为 1.381～2.296 秒。服务发现本身仍约需 6.1 秒。样本有限，尚不能断定系统查询排队是长延迟的唯一原因。

反向建连也已验证。Android 发布自定义 SDP 服务，Windows 在没有 BLE 或 UDP 发现的情况下主动连接。两组应用首连的服务发现分别为 6.362 和 6.631 秒，从开始查询到会话可用共 7.326 和 7.503 秒。两组重连分别在 87 和 55 毫秒找到服务，共用 586 和 327 毫秒连接。复测时首连两个方向为 1.161 / 1.213 Mbit/s，重连为 1.064 / 1.225 Mbit/s。

[故障注入测试](../tests/v5/examples/bluetooth_one/windows/cut.rs)在传输进行到约 320 KiB 时关闭测试套接字。首轮中断手机发送方向，重连轮中断电脑发送方向。三组完整测试中，Windows 接到替代连接的时间依次为 498 / 628、530 / 719、475 / 686 毫秒。这只计到新套接字接入，完整恢复还要重新认证和同步进度。两端均沿用原会话和原业务管道，双向各 1 MiB 校验及半关闭均通过。

另一次测试第一轮恢复后，手机立即重开 SDK 遇到一次通用 I/O 错误，未能判定具体原因。回归测试复现了会导致同类错误的异步关停与独占锁冲突。修复只在旧实例已经关闭、同一进程内仍在释放同目录锁时等待，最多一秒，释放后重新获取一次锁。活动实例、其他进程及其他错误均不放宽限制。随后两组真机测试的中断和重开都通过。

跨介质手动升级、原路径恢复后保持当前路径、双方同时恢复和受策略限制的自动回退已通过[本机 IP 回环与模拟 RFCOMM 测试](../crates/peer-runtime/tests/mobile.rs)。其中一项让同一条业务流依次手动切到 USB、热点、Wi-Fi Direct、局域网，每次撤销接口后回退到蓝牙，四次往返共切换八次。这里的接口类型由测试驱动提供。本次真机故障恢复覆盖 RFCOMM 到 RFCOMM，跨介质换路仍待两台设备联合实测。

### 复测入口

从仓库根目录构建 Windows 测试端，使用新的私有目录，避免与使用中的应用共享身份库。手机端构建与启动方式见 [Smoke 测试说明](../demo/android/bluetooth-smoke/README.md)。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File native/windows/build-native.ps1 -RunTests
cargo build --locked --release -p peer-testkit --example bluetooth_one
$test = (Resolve-Path target/release/examples/bluetooth_one.exe).Path
$dll = (Resolve-Path target/native/win32-x86-64/peer_connection_windows.dll).Path
$state = Join-Path $env:TEMP ("peer-bt-" + [guid]::NewGuid())
& $test probe $dll
& $test sdk $state $dll 2
```

独立配对时，先在全新私有目录 `STATE` 中放入仅供本轮使用的 `phone-address` 文件，按 [Smoke 说明](../demo/android/bluetooth-smoke/README.md#application-pairing-without-a-system-bond) 配置 Android 的观察地址和邀请输入。Windows 监听分别运行 `app-sdk STATE DLL 2`、`app-duplex STATE DLL 2`、`app-recover STATE DLL 2`。Windows 拨号使用 `app-classic-dial STATE`、`app-classic-duplex STATE`、`app-classic-recover STATE`。不同组使用不同的测试目录。

系统配对模式下，`sdk` 对应顺序传输，`duplex` 对应并发，`recover` 依次打断两个方向。纯经典模式用 `classic-host STATE` 或 `classic-dial STATE`。原生基准用 `native STATE` 或 `native-duplex STATE`。每组测试使用独立目录，测试后清理私有状态。应用码和地址文件只提供给参与测试的另一端，避免写入命令行、截屏或持久日志。
