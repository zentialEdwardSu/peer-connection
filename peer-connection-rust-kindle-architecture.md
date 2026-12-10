# Peer Connection：Rust 重写与 Kindle 支持架构设计

> **状态：** RFC / Proposed，待实现与真机验证  
> **日期：** 2026-12-10  
> **仓库：** [zentialEdwardSu/peer-connection](https://github.com/zentialEdwardSu/peer-connection)  
> **迁移基线：** [`e08d877050ad7ddb8f875db5d9cbb7355677c121`](https://github.com/zentialEdwardSu/peer-connection/commit/e08d877050ad7ddb8f875db5d9cbb7355677c121)，2026-12-07，`feat(transport-core): implement M3b-Core QUIC native multi-stream stack and engine SPI`  
> **首要硬件目标：** Kindle Scribe 2024（KS2）；Scribe 2022（KS1）作为第二验证设备。  
> **核心目标：** 以 Rust 实现共享通信协议和原生运行时，优先解决跨设备 Wi-Fi 直连，并保留 Android、Windows 及既有 V4 协议的兼容性。

## 目录

- [1. 背景与目标](#1-背景与目标)
- [2. 当前仓库与迁移边界](#2-当前仓库与迁移边界)
- [3. 新架构与 Cargo Workspace](#3-新架构与-cargo-workspace)
- [4. 核心协议、会话和数据流](#4-核心协议会话和数据流)
- [5. Wi-Fi P2P：主要功能与平台策略](#5-wi-fi-p2p主要功能与平台策略)
- [6. 发现、首次配对和离线连接流程](#6-发现首次配对和离线连接流程)
- [7. QUIC、多链路和恢复](#7-quic多链路和恢复)
- [8. Kindle 平台实现](#8-kindle-平台实现)
- [9. Android、Windows、Linux 与语言接口](#9-androidwindowslinux-与语言接口)
- [10. 安全、资源和可观测性](#10-安全资源和可观测性)
- [11. 构建、发布与社区应用集成](#11-构建发布与社区应用集成)
- [12. 测试与验收](#12-测试与验收)
- [13. 实施路线与风险](#13-实施路线与风险)
- [14. 设计决策与参考资料](#14-设计决策与参考资料)

## 1. 背景与目标

### 1.1 背景

Peer Connection 是一个供上层应用复用的点对点通信库，已经具备设备身份、配对、认证、命令、通知、可靠数据流和多链路管理。现有实现以 Kotlin/JVM 为核心，Android 使用系统无线 API，Windows 使用 Kotlin 与原生 DLL。继续支持 Kindle 等嵌入式 Linux 设备时，Java 运行时、平台专有无线接口以及电源管理会带来额外成本。

Kindle Scribe 是一个值得支持的目标平台：其电子墨水屏和手写笔适合文档阅读、手写笔记及跨设备笔迹协作。社区已有 SSH、文件同步、蓝牙控制及原生应用等项目，说明网络程序具有可运行的基础。但 Kindle 的无线驱动、Amazon 私有系统服务和休眠策略与通用 Linux 发行版不同，尤其需要单独验证 Wi-Fi Direct。

本设计采用 Rust 原生编译，将共享协议、通信状态机及安全逻辑集中在一个核心实现中。Android、Windows、Linux 和 Kindle 只负责调用本地操作系统接口及提供网络资源。上层应用继续使用语言适配层或本地进程通信接口。

### 1.2 功能目标

| 优先级 | 功能 | 要求 |
| --- | --- | --- |
| P0 | Wi-Fi 设备直连 | 无外部路由器、无互联网时，Kindle 与 Android、Windows 至少通过一种已验证的直接无线模式完成连接 |
| P0 | Rust 原生运行 | Kindle 无需额外安装 JVM；Core 可以编译为原生库或可执行程序 |
| P0 | V4 兼容 | Rust 与迁移基线 Kotlin 客户端互通；已有配对数据可安全迁移或有明确重新配对路径 |
| P0 | 可靠加密通信 | 设备发现、SRP 配对、认证握手、命令、通知、双向 Data Pipe、TCP 数据传输 |
| P0 | 无线生命周期 | 连接授权、网络切换、故障回滚、原网络恢复、休眠后重连 |
| P1 | 原生 Wi-Fi Direct | 验证并实现 Kindle P2P Client；条件允许时实现 GO 及设备发现 |
| P1 | QUIC | 保留现有 QUIC 协议与多流语义；提供真正可运行的原生 Engine |
| P1 | BLE | 发现、低功耗控制、配对与无线连接协商；按设备分别发布 Client/Server 能力 |
| P1 | 应用集成 | Android/Windows SDK、Kindle daemon + CLI、本地 IPC，接入 KOReader 或自研笔记应用 |
| P2 | 更多设备及场景 | Kindle-to-Kindle、USB 网络、更多 Linux 设备、可选跨网中继及公网直连 |

P0 的无路由器功能可以先使用 Android 创建 Wi-Fi Direct Group、Kindle 作为普通 STA 加入的方式实现。完整 Wi-Fi Direct 协议（双方均具备 P2P 角色、设备发现和协商）是独立的技术目标；不能把普通 STA 接入宣传为 Kindle 已实现原生 P2P。若原生驱动测试可行，应将 P2P Client 提前到 P0。

### 1.3 非目标及设计原则

- 不开发另一套与现有应用绑定的专用文件同步协议；文件、笔迹、文档、消息是 Core 之上的应用服务。
- 首个版本不要求 Kindle 替换整个系统、修改无线固件、刷写内核或常驻唤醒。越狱是运行第三方程序的部署前置条件，不是产品通信协议的一部分。
- 不为 Rust 重写而任意修改线上的 V4 格式、密码算法或公开的应用语义。确需新增能力时使用显式协商和版本演进。
- 不把 Wi-Fi Direct、TCP、QUIC 混为同一种抽象：前者负责建网，后两者负责在 IP 路径上承载数据。
- 能力声明必须来自平台探测与真机验证，不能仅凭 API 存在、驱动声称支持或编译成功开启。

## 2. 当前仓库与迁移边界

### 2.1 基线源码审查

本 RFC 按上述提交的源码结构设计，保留目前已有的无线升级和 QUIC 工作。早期讨论中，`RecordLink` 是主要传输抽象；当前基线还包含 `MultiplexedLink`、`WirelessDriver`、`WirelessBinding`、`QuicEngineProvider` 及完整的升级控制结构，故不应重新设计一套重叠的接口。

| 模块 | 现有能力 / 证据 | Rust 迁移策略 |
| --- | --- | --- |
| `transport-core` | `TransportRuntime`、`TransportClient`、`TransportServer`、`TransportHost` | 提取统一 Runtime、Host、Client API |
| `codec/`、`wire/` | Record framing、消息 ID 窗口、`WireCodec`、默认二进制格式 | 独立协议 crate，逐字节复现并增加 golden vectors |
| `pairing/`、`crypto/` | SRP、PSK、ECDH/AES-GCM/HKDF 等基础能力；会话密钥派生 | 独立安全实现，保留协议细节与验证顺序 |
| `lan/` | UDP 广播发现、TCP Control、TCP Attach、Ticket 认证 | 原生 Socket + Tokio，保留帧格式与 Ticket 校验 |
| `session/PeerConnection.kt`、`DataPipe.kt` | 长生命周期会话、命令、通知、Record Link 与数据流 | 单一会话所有者和有界异步队列 |
| `session/*Upgrade*`、`spi/WirelessDriver.kt` | V4.1 升级协商、平台授权、无线资源租约、并发仲裁与恢复 | 迁移现有状态机；补充 Kindle backend |
| `session/Quic*`、`spi/QuicEngine.kt` | QUIC 原生多流 Core、TLS 信任模型、接收预算、Engine SPI | 保留线上协议，引入 Rust QUIC Engine |
| `transport-android` | BLE、Wi-Fi Direct、Specifier Lease、Android Wireless Sockets | 保留 Android 专用 Kotlin/Java 调用代码，改为 Rust adapter |
| `transport-windows` | BLE 原生 DLL、`pt_wfd.*`、Windows WFD 会话、C ABI 及测试 | 优先复用原生 C++ 实现；之后评估 `windows` crate 替换 |
| `compat/` 和各模块测试 | JVM API/ABI 验证、旧消费者、无线和 QUIC 测试、故障注入 | 转为双实现互通、FFI 兼容和硬件测试资产 |

**当前事实边界：** 基线的 QUIC 多流 Core 与 Engine SPI 已存在，不代表所有平台都已有可用、通过资格测试的 QUIC Engine；Windows 已存在 WFD 相关实现，也不代表任意网卡和系统版本均通过验证。迁移需检查具体 `verifiedModes` 和能力注册条件。本文未执行仓库测试。

### 2.2 已有 V4 行为必须保留的内容

- `TransportConfig` 的 magic、协议版本、KDF 域、端口和应用定制项；默认 TCP 端口 `39817`，UDP discovery 端口 `39818`。
- `TransportRuntime` 的 4.0/4.1 版本范围，以及 service/codec identity 的协商语义；旧端不支持扩展时保留原有通信路径。
- SRP transcript 的原始序列化字节，PSK 派生顺序，Hello、Ticket、Replay、LinkCipher、消息 ID 和错误码规则。
- `WireCodec<F>` 的可扩展性：默认 `BinaryFrame` 只是默认应用编码，宿主可以拥有自己的业务编码。
- 已有 TCP Control 能通过 LAN 独立完成配对与认证，不需要 BLE；这为 Kindle 的早期互通提供现成路径。
- Data Pipe 的命名、双向读写、半关闭、链路绑定和失败传播；重连后恢复属于独立的应用/传输状态。
- V4.1 的 `FEATURE_LINK_UPGRADE`、Upgrade Codec V1、已有模式编号、无线租约和 QUIC attach/transcript。

具体字节值必须以固定提交的源文件和测试向量为准，不能从本文的示意类型推导 wire format。

## 3. 新架构与 Cargo Workspace

### 3.1 总体结构

```mermaid
flowchart TB
    subgraph Apps[应用与集成]
        A[Android / Kotlin API]
        W[Windows / Kotlin API / C ABI]
        K[Kindle CLI / KOReader / Native UI]
        L[Linux Rust API]
    end
    A --> F[JNI / FFI Adapter]
    W --> F
    K --> D[peer-connectiond / Local IPC]
    F --> R[Peer Runtime]
    D --> R
    L --> R
    R --> S[Session / Command / Data Pipe / Upgrade]
    S --> P[Wire V4 / Pairing / Crypto / Ticket]
    S --> T[Carrier: BLE Record / TCP Record / QUIC Streams]
    R --> N[Network Controller / Capability / Lease]
    N --> AN[Android Backend]
    N --> WI[Windows Backend]
    N --> LI[Linux Backend]
    LI --> KI[Kindle Backend: LIPC / WLAN / Power]
    T --> N
    KI --> HW[Wi-Fi / Bluetooth / USB]
```

架构采用四个逻辑层。协议层决定如何编码、认证和建立会话；Runtime 管理设备连接、链路选择、升级与恢复；平台层获取真实的无线接口与 Socket；应用层通过 Rust API、FFI 或 daemon IPC 接入。协议与 Runtime 不直接依赖 Amazon、Android 或 WinRT API。

### 3.2 Workspace 组织

以下为建议目录。为控制维护成本，第一阶段可以合并小 crate，待接口稳定后再拆分。`legacy` 的实际位置应结合现有 Gradle 消费方式确定，在兼容阶段保留原模块路径。

```text
peer-connection/
├── Cargo.toml                        # Rust workspace
├── Cargo.lock
├── rust-toolchain.toml
├── .cargo/config.toml
├── crates/
│   ├── peer-protocol/                # V4 wire、framing、模型、错误码
│   ├── peer-crypto/                  # SRP、KDF、AEAD、Ticket、TLS 信任
│   ├── peer-core/                    # Runtime、会话、路由、命令、Pipe
│   ├── peer-platform/                # 平台 traits、租约、取消、事件
│   ├── peer-carrier/                 # BLE/TCP Record、流接口、发现
│   ├── peer-quic/                    # Quinn 等 engine、QUIC V4.1 适配
│   ├── peer-linux/                   # netlink、Socket、wpa 控制、文件存储
│   ├── peer-kindle/                  # LIPC、kindlehf、BLE、休眠、恢复
│   ├── peer-android/                 # JNI、网络句柄及 Android 回调
│   ├── peer-windows/                 # WFD/BLE adapter、Windows Socket
│   ├── peer-ffi/                     # 稳定 C ABI
│   ├── peer-ipc/                     # daemon 本地协议
│   └── peer-testkit/                 # mock、互通、golden、fault injection
├── apps/
│   ├── peer-connectiond/             # Kindle/Linux 原生 daemon
│   └── peerctl/                      # CLI 与诊断
├── bindings/
│   ├── kotlin/                       # Kotlin facade、Android AAR
│   ├── c/                            # C Header
│   └── lua/                          # KOReader 本地 IPC client（可选）
├── transport-core/                   # 旧 Kotlin 实现，迁移期间保留
├── transport-android/
├── transport-windows/
├── packaging/kindle/                 # KPM、启动、停止及卸载脚本
├── tests/interop/                    # Kotlin ↔ Rust、QUIC、无线矩阵
└── docs/
    ├── architecture.md
    ├── protocol-v4.md
    ├── kindle-wifi.md
    └── migration.md
```

### 3.3 三个正交抽象

| 抽象 | 示例 | 负责的问题 |
| --- | --- | --- |
| Medium / Network | BLE、LAN、WFD、USB | 数据在哪种物理或逻辑网络上运行 |
| Carrier | BLE Record、TCP Record、QUIC | 数据可靠性、帧/流语义、背压 |
| Session | Peer identity、session ID、Pipe、Command | 对端身份、业务调用、跨链路生命周期 |

Wi-Fi P2P 是一种建网方式；一个 P2P 网络可以承载 TCP 和 QUIC。Legacy STA 加入 GO、原生 P2P Client、SoftAP 等是平台角色。不要将这些概念塞入单一 `TransferMode` 后继续增加混合枚举。内部路由元数据应分别描述 `medium`、`carrier`、`role`、`interface lease` 和 `generation`。已有 V4/V4.1 枚举的序列化仍保持原值。

## 4. 核心协议、会话和数据流

### 4.1 对外 API

Rust 原生 API 应与现有 Client/Server 模型对应，提供 `Runtime`、`Host`、`ConnectedPeer`、命令注册、通知、连接状态流、Pipe 和 Link Upgrade。以下接口为设计示意，并非已编译的 API：

```rust
pub struct PeerRuntime { /* shared runtime state */ }
pub struct ConnectedPeer { /* authenticated peer/session handle */ }

pub trait AppCodec: Send + Sync {
    fn encode(&self, frame: &AppFrame) -> Result<Vec<u8>, CodecError>;
    fn decode(&self, bytes: &[u8]) -> Result<AppFrame, CodecError>;
}

impl ConnectedPeer {
    pub async fn call(&self, request: AppFrame) -> Result<AppFrame, PeerError> { /* ... */ }
    pub async fn notify(&self, frame: AppFrame) -> Result<(), PeerError> { /* ... */ }
    pub async fn open_pipe(&self, name: &str, route: RoutePreference)
        -> Result<DataPipe, PeerError> { /* ... */ }
    pub async fn request_upgrade(&self, policy: UpgradePolicy)
        -> Result<LinkHandle, PeerError> { /* ... */ }
}
```

`peer-protocol` 还需要单独定义完整的 `WireCodec` 适配接口，处理 Pairing、Hello、Ticket、Discovery 等传输层消息和原始 transcript 字节。上面的 `AppCodec` 仅示意业务层帧接口，不能用它替代当前 `WireCodec<F>` 的完整职责。

### 4.2 Record 与 Stream 分开

```rust
#[async_trait::async_trait]
pub trait RecordLink: Send + Sync {
    fn route(&self) -> &LinkRoute;
    fn max_record_bytes(&self) -> usize;
    async fn send_record(&self, record: &[u8]) -> Result<(), LinkError>;
    async fn recv_record(&self) -> Result<Option<bytes::Bytes>, LinkError>;
    async fn close(&self);
}

#[async_trait::async_trait]
pub trait MultiplexedLink: Send + Sync {
    fn route(&self) -> &LinkRoute;
    async fn open_bi(&self) -> Result<Box<dyn PeerStream>, LinkError>;
    async fn accept_bi(&self) -> Result<Option<Box<dyn PeerStream>>, LinkError>;
    async fn close(&self, code: u64);
}
```

RecordLink 面向有序可靠记录，包括 GATT 分片和 TCP 帧。发送器必须保持当前协议需要的记录顺序与消息分片约束。MultiplexedLink 面向真正的多流传输，例如 QUIC。DataPipe 对上层暴露统一接口，但在不同 carrier 内部保留各自语义。

- BLE：通过特征值写入、通知及分片形成 RecordLink；通常用于控制与小消息。
- TCP：保留当前 record framing、TCP control magic、attach ticket 和 LinkCipher。
- QUIC：迁移现有 `QuicControl`、`QuicExchange`、`QuicDataPipe`，独立逻辑流对应物理 QUIC 流；不再额外引入新的 TCP 式全连接串行封装。

### 4.3 会话所有权与并发

每个已认证的对端会话由单一 Session Actor 拥有。平台、网络 I/O、应用请求通过有限容量 channel 提交事件；异步 I/O 任务不直接修改核心会话状态。需要区分稳定的设备身份、一次握手生成的 Session、一个链路实例、一次无线升级 Attempt 和一个资源租约。异步回调携带 generation，过期回调只能释放自己的资源。

建议状态：

```mermaid
stateDiagram-v2
    [*] --> Discovered
    Discovered --> Pairing: 未配对
    Discovered --> Authenticating: 已配对
    Pairing --> Authenticating: 配对完成
    Authenticating --> Active: 认证通过
    Active --> Armed: 协商无线升级
    Armed --> Suspended: 原路径必须断开
    Armed --> Active: 新路径确认 / 失败回滚
    Suspended --> Active: 新路径附加 / 旧路径恢复
    Active --> Reconnecting: 路径丢失
    Reconnecting --> Active: 重新握手
    Reconnecting --> Closed: 取消或超时
    Active --> Closed: 关闭
    Closed --> [*]
```

该图为生命周期概览，具体 Upgrade V1 消息、合法转换和关闭规则必须照现有协调器实现。挂起的是通信会话状态，并不等于 Kindle 系统休眠。若会话身份已失效，重新建立会话后只能恢复显式支持恢复的应用操作。

### 4.4 持久化与断点续传

配对记录需使用事务写入，保存设备 ID、密钥标识、协议配置、PSK、权限、最近连接信息及存储 schema version。Android 使用 KeyStore 保护的存储，Windows 使用 DPAPI 或合适的系统凭据库，Kindle 使用权限受限且非 MTP 公开的私有目录。迁移旧记录时校验原始密钥、标识和 KDF 域，不能兼容则要求重新配对。

Data Pipe 的半关闭表示发送端 EOF，接收端仍然可读取；取消、RST 和正常 FIN 必须区分。文件同步等可恢复服务使用 Transfer ID、分块 offset、内容哈希、持久 checkpoint 和幂等请求。底层连接重建不自动重放任意命令，避免重复执行文件删除、写入等有副作用的动作。

## 5. Wi-Fi P2P：主要功能与平台策略

### 5.1 无路由器直连的三种实现

| 模式 | Kindle 角色 | 对端角色 | 真正的 P2P 角色 | 使用场景及限制 |
| --- | --- | --- | --- | --- |
| Native Wi-Fi Direct | P2P Client 或 GO | GO 或 P2P Client | 双方参与 | 完整 P2P 发现、角色协商，依赖无线驱动 |
| Autonomous GO + Legacy STA | 普通 STA | Android/Windows P2P GO | 对端 GO | 使用 SSID/密码加入 GO，首选 P0 路径 |
| Legacy AP + STA | 普通 STA 或 AP（需验证） | SoftAP 或 STA | 无 | 仍能无路由器通信，适用于 Windows AP、热点等场景 |

这三种模式均可承载相同的 TCP/QUIC 服务。用户可以选择必须使用原生 Wi-Fi Direct，或允许由 GO/AP 提供的直接 Wi-Fi 网络作为兼容路径。

**首选交付路径**是 Android GO + Kindle STA，与当前 V4.1 无线升级架构吻合；Windows 侧可优先验证已有的 Legacy AP + Kindle STA。并行研究 Kindle 原生 P2P，优先实现 Kindle Group Client。GO 自主建组、完整 GO negotiation 和 Kindle-to-Kindle 直连可以在实际驱动支持确认后实施。

### 5.2 复用已有无线模式

固定提交的 `TcpUpgradeMode` 已定义 `AUTONOMOUS_GO`（wire 2，listener bit 2 / dialer bit 4）和 `LEGACY_AP`（wire 3，listener bit 8 / dialer bit 16）。当前 Windows backend 已区分 JOIN_STA、START_AP、JOIN_GC；Android backend 已包含 GO host 和 Specifier station 路线。已有 localDriver 编号属于平台内部约定，不能直接当作通用无线角色编号。

Rust 内部使用更清晰的 `WifiRole`，通过 adapter 映射到现有 wire mode、listener/dialer 能力位和平台驱动选择。对于 Kindle：

- 作为 Android GO 的 Legacy STA：使用 wire 2 的 dialer 能力，前提是旧端协议及实际 GO 接入允许此模式。
- 作为 Windows Legacy AP 的 STA：使用 wire 3 的 dialer 能力，前提是现有 AP backend 与 Kindle 实测互通。
- 作为原生 P2P Client：尽可能复用现有可表达角色，但必须匹配现有认证、目标选择和接口语义；必要时通过协商新增扩展。
- 作为 GO/AP：分别探测并验证，独立注册能力。

角色能力与协议功能位分别管理，避免 `WIFI_DIRECT` 标记被当成所有无线方式均已支持。

### 5.3 平台能力和资源租约

```rust
pub enum WifiRole { P2pGo, P2pClient, LegacySta, SoftAp }

pub struct WifiCapabilities {
    pub supported_roles: Vec<WifiRole>,
    pub can_keep_uplink: bool,
    pub bands: Vec<WifiBand>,
    pub can_discover_p2p: bool,
    pub verified: bool,
}

pub struct WirelessAttempt {
    pub session_id: SessionId,
    pub upgrade_id: UpgradeId,
    pub generation: u64,
    pub deadline: std::time::Instant,
    // cancellation + one-shot authorization guard
}

#[async_trait::async_trait]
pub trait WirelessDriver: Send + Sync {
    async fn capabilities(&self) -> Result<WifiCapabilities, PlatformError>;
    async fn preflight(&self, plan: &WirelessPlan) -> Result<WirelessImpact, PlatformError>;
    async fn prepare(&self, attempt: WirelessAttempt, plan: WirelessPlan)
        -> Result<Box<dyn WirelessLease>, PlatformError>;
}
```

`WirelessLease` 代表由一次升级独占或引用计数持有的真实网络资源，包含本地地址、接口索引、必要的 OS 网络句柄及粘性的 `lost` 状态。它应提供经过验证的 TCP socket、TCP listener 和 UDP socket 工厂，而不是只返回一个 IP 字符串。Windows 使用接口标识/LUID，Android 使用 `Network` 及 socket 绑定，Linux/Kindle 使用本地地址和适用的接口/路由绑定。QUIC 同样必须使用正确的 UDP socket，不能在默认路由上误发。

现有 `WirelessDriver` 的前置检查、用户同意、`authorizeSideEffect()`、迟到的 loss 事件和资源归属规则继续适用。每次实际修改网络前重新检查授权与 generation；未完成准备时平台负责清理，租约返回后 Runtime 负责其生命周期。Rust 的 Drop 只做安全的本地回收；需要异步关闭的设备操作通过显式 close/cancel 和 actor cleanup 完成。

### 5.4 无线升级事务

沿用已有 Upgrade V1/TcpUpgradeCoordinator，将无线准备与新 carrier 的 attach 解耦。以下流程仅为逻辑示意，消息具体编号、顺序、digest 与证书数据使用基线实现。

```mermaid
sequenceDiagram
    participant K as Kindle
    participant H as Android / Windows
    K->>H: 已认证控制会话上的升级请求
    H-->>K: 能力与角色选择 / 接入影响
    Note over K,H: 授权并交换连接所需信息
    H->>H: 创建 GO 或 AP，获得监听租约
    H-->>K: READY（地址、端口、凭据等）
    K-->>H: 已认证确认及切换准备
    K->>K: STA / P2P 连接、DHCP、绑定接口
    K->>H: TCP Ticket Attach 或 QUIC Attach
    H-->>K: 确认新链路并完成提交
    Note over K,H: 业务使用新链路；原路径按策略保留或释放
```

若无线硬件只能维持一个网络，升级前先交换足够的信息，并允许已认证会话进入有限期的 suspended/armed 状态，随后在新接口完成 attach。不要在凭据、授权和恢复方案尚不完整时断开原有 Wi-Fi。控制路径仍有效时可做 make-before-break；只有单网络时执行明确的 break-before-make 和回滚。

断开后优先恢复切换前的用户网络配置，不删除用户已有网络。每次 Attempt 保存自己的临时资源清单，避免清理其他应用拥有的 GO/AP、网络 profile 或路由。不能建立或恢复时向用户报告失败原因，不静默长期保持隔离网络。

### 5.5 Wi-Fi 连接策略

- `DirectRequired`：只允许验证过的设备直连网络，不自动使用普通 LAN 或云服务。
- `NativeP2pRequired`：要求指定的原生 Wi-Fi Direct 角色，不自动退化到普通 STA 或 SoftAP。
- `PreferDirect`：优先选择 P2P/GO/AP，授权后允许 LAN fallback。
- `LanOnly`：限制在已有局域网，保持原 Wi-Fi。
- `ControlOnly`：允许 BLE 控制及小数据，不自动建立高速链路。

选择策略考虑是否已存在可复用租约、可用角色、是否中断上行网络、能源、实测 RTT、吞吐和错误历史。不能只按理论带宽排序；传输开始后也不应频繁更换物理网络。

## 6. 发现、首次配对和离线连接流程

### 6.1 Discovery 与 Bootstrap

直接通信不等于能够直接发现设备。特别是 Kindle 作为普通 STA 时，在加入对端网络前，双方没有共同 IP 路径。第一版必须定义不用现有 LAN、不依赖 BLE 的人工 bootstrap，后续再提供自动连接。

| 方法 | 适用情况 | 内容 |
| --- | --- | --- |
| UDP Discovery | 已处于同一 LAN 或 GO/AP 网络 | 复用 V4 UDP probe/announce；结果仅作为候选地址 |
| 手动连接 | 无路由器、无 BLE 的首次配对 | 对端创建临时 GO/AP，显示 SSID、密码及连接地址；Kindle 输入或由本地 UI 选择 |
| BLE Discovery | 已验证 BLE 能力 | 服务 UUID/广播匹配，获得候选控制连接 |
| QR / 短码 | 辅助人工输入 | 可由对端展示；Kindle 无摄像头时通过手机扫描 Kindle 显示的码或手动输入 |
| 原生 P2P Discovery | 双方支持完整 P2P | 设备发现、GO negotiation/邀请；仅作候选发现与建网 |

### 6.2 首次离线配对（P0，BLE 非必需）

1. 用户在 Android 或 Windows 启动直接连接模式；对端建立有临时随机密码的 GO/AP。
2. 用户确认 Kindle 加入该网络；由 Kindle 原生 Wi-Fi UI 或经授权的无线 helper 执行。
3. Kindle 通过 UDP discovery 或手工 IP/端口发现对端，打开当前 `TcpAttach.dialControl` 对应的连接。
4. 双方进行 V4 SRP 短码配对、身份确认与 PSK 保存；配对后根据兼容路径建立认证会话。
5. 完成 TCP Data Pipe 测试。只有在双方已支持并协商 QUIC 时才升级至 QUIC。
6. 结束后释放临时网络，恢复原 Wi-Fi。再次连接可使用保存的配对记录和经过认证的网络凭据派生策略。

首次加入网络的密码仅提供 Wi-Fi 层访问控制，不能替代 Peer Connection 的端到端认证。对端不能仅因 STA 接入成功或 SSID 相同就获得访问笔记、文件的权限。

### 6.3 已配对后的自动连接

基线 `P2pGroupPolicy` 已有基于配对密钥派生 SSID 和密码的逻辑。迁移时保持原派生算法、域及字节编码，以供旧端互通。对于支持新的临时网络凭据方案的双方，可在认证会话内交换本次租约的凭据；新方案须显式协商、支持撤销并限制存活期。

若设备尚未共享任何可达控制路径，可通过预先约定的派生凭据和用户触发的 GO/AP 创建完成重连，或由 BLE 进行协商。只有已经验证可连接且用户授权时才自动切换。多个已配对设备同时请求连接时，由 Runtime 仲裁无线租约，避免多个流程争抢同一无线接口。

## 7. QUIC、多链路和恢复

### 7.1 原生 QUIC Engine

Rust 首选评估 [Quinn](https://github.com/quinn-rs/quinn) 与 rustls，必要时选择适合目标 ABI 的密码后端。Quinn 采用异步 QUIC API，可直接将真实的双向流和背压映射到现有 Core 语义。Kindle 的 ARM32 用户态、旧 Linux 内核、UDP socket 特性及 TLS 后端仍需编译和运行验证。QUIC 无需专用内核协议驱动，但并不意味着任意旧内核或依赖库必然兼容。

迁移原则：保留现有 `MultiplexedLink` 语义与 QUIC V4.1 wire，而不是重复构建新协议。基线具有 `QuicEngineProvider`、`QuicEnginePort`、`QuicFlowControlledPort`、`QuicAttach`、`QuicWire` 等实现。Rust 可在进程内直接使用 Engine trait，无需为了复刻 Kotlin/native 边界而保留全部二进制事件 SPI；若需要旧 Kotlin 调用 Rust Engine，则在适配层实现该 SPI。

### 7.2 Stream 与 Data Pipe

```mermaid
flowchart TB
    P[Authenticated Peer Session] --> B[BLE RecordLink]
    P --> T[TCP RecordLink]
    P --> Q[QUIC MultiplexedLink]
    Q --> C[Control Stream]
    Q --> E1[Exchange Stream 1]
    Q --> E2[Exchange Stream 2]
    Q --> D1[Named Data Pipe A]
    Q --> D2[Named Data Pipe B]
```

QUIC 控制流负责现有 attach、控制与协调消息；命令交换和 Data Pipe 使用相应的独立流类型。保留 V4.1 `QUIC_CONTROL`、`QUIC_EXCHANGE`、`QUIC_PIPE` 的协议值和原有 framing/流序号约束。未获 admission 的 Pipe 不接收应用数据；保留当前 atomic Accept、防越权 early payload、FIN/reset 处理和内存预算。

默认 ALPN `peer-transport/1`、attempt-specific 私有信任锚、SPKI pin、双方证书验证、transcript 绑定及现有 attach commit 流程必须通过互通测试。基线明确拒绝 resumed / early data 的 attach；Rust 版本继续拒绝，除非将来有独立的安全协议演进。绝不能为了让测试通过而关闭证书验证。

### 7.3 多链路调度和连接迁移

| 机制 | 设计 |
| --- | --- |
| Command/Notification | 优先可用且 RTT 较低的控制/业务链路；保留顺序和投递语义 |
| Bulk Data Pipe | 优先经过验证的高速链路，允许调用者指定 route |
| QUIC 多流 | 并发传输多个文档、笔记或 RPC，减轻单一 TCP 流的队头阻塞 |
| Path migration | 只有当 QUIC 连接、对端和实际 Socket/路由均支持时才尝试；不能假定 Wi-Fi 切换总可迁移 |
| Link loss | 关闭绑定在故障链路的 Pipe，保留仍健康的会话/链路；恢复型服务按 checkpoint 重建 |
| Fallback | QUIC 不可用或 UDP 被阻断时使用已认证 TCP，遵守用户选择的网络策略 |

QUIC 不自动提供多条网络并行聚合，也不保证应用恰好一次执行。多物理路径属于 Peer Runtime 的路由问题；本设计暂不引入 Multipath QUIC 扩展。对于跨链路无缝文件恢复，先迁移已有 `StreamCheckpoint`、`StreamTransfer`，再评估是否新增 Pipe resume 协议。

## 8. Kindle 平台实现

### 8.1 硬件、系统与部署前提

| 项目 | 当前认识 | 实施要求 |
| --- | --- | --- |
| 目标设备 | KS2（2024）、KS1（2022） | 分别记录型号、固件及测试结果 |
| CPU/ABI | 社区在 KS1 5.19.5 报告 armv7l、hard-float | 通过 KS2 真机确认；不得仅凭 CPU 支持 AArch64 选择 ARM64 |
| Kernel/glibc | 上述 KS1 报告 Linux 4.9、glibc 2.35 | 选择兼容的 Rust 和 sysroot，审计所有运行依赖 |
| 交叉工具链 | kindlehf / koxtoolchain / Kindle SDK | 使用实际固件 ABI，特别是调用 Amazon 私有库时 |
| 系统访问 | 需已越狱且可执行第三方 ELF | 验证对应固件支持，不要求升级到某个假设的版本 |
| Wi-Fi Direct | 尚无本 RFC 核实的 KS2 原生 P2P 成功记录 | 最高优先级硬件验证 |
| BLE | 社区 kindlebt 已在 KS1 5.17.2 测试 GATT Client | KS2 与新固件独立验证，双角色不能预设支持 |

旧版 Rust 平台文档与新版工具链的内核/glibc 最低要求可能不同。锁定实际使用的编译器版本及依赖版本，并在真机检查 `GLIBC_*` 符号和系统调用；Rust target 存在不等于产物在 Kindle 上可运行。

### 8.2 Wi-Fi 原生 P2P 验证（P0）

采用独立的 `peer-wifi-probe`/`peerctl probe` 工具先验证建网，再集成 Core。不要只测试 LAN 来替代 P2P 验收。

第一步执行只读诊断（命令是否存在取决于固件，必要时使用社区工具交叉编译）：

```sh
uname -a
uname -m
cat /proc/cpuinfo
cat /proc/meminfo
file /bin/busybox
ldd --version
ip addr
ip route
iw list
iw dev
lsmod
ls -l /sys/class/net
readlink -f /sys/class/net/wlan0/device/driver
wpa_supplicant -v
wpa_cli -i wlan0 help
ls -l /dev/stpbt /dev/net/tun
lipc-probe -a -v
```

需记录 `Supported interface modes`、`valid interface combinations`、实际无线驱动和固件、P2P 控制接口支持范围。Amazon 的用户手册不提供原生 P2P 连接功能；驱动有 P2P capability bit 也不能证明能创建 Group。此前社区在 Paperwhite 上研究 P2P 时遇到驱动拒绝接口/建组的报告，需要在 Scribe 独立复现，不能从另一设备直接下结论。

第二步验证 P0 兼容路径：Android 建 GO，Kindle 通过普通 Wi-Fi STA 连接；Windows 现有 AP 模式与 Kindle 类似测试。必须确认真实的无路由器环境、SSID/认证、DHCP、本地 IP、双向 TCP/UDP、断开后的原 Wi-Fi 恢复。记录 2.4 GHz/5 GHz、安全类型及实际网卡/系统配置，不能假设默认 GO 地址一定为 `192.168.49.1`。

第三步验证 Native P2P：若原厂 `wpa_supplicant` 未编译 P2P，使用独立实验二进制和匹配驱动的配置测试。参考编译项如下，实际还需相应 TLS、WPS 和驱动依赖：

```makefile
CONFIG_DRIVER_NL80211=y
CONFIG_CTRL_IFACE=y
CONFIG_P2P=y
CONFIG_AP=y
CONFIG_WPS=y
```

通过维护连接（USB 调试等已经验证的独立控制路径）测试 `p2p_find`、P2P peer 列表、`p2p_group_add`/邀请或连接、实际关联、DHCP、双向数据流、重连及资源释放。命令返回 OK 不等于成功；必须由另一台真实设备确认连接。若返回 `EOPNOTSUPP`（通常为 -95），进一步区分是用户态、nl80211 虚拟接口、驱动 cfg80211 操作还是无线固件不支持。

所有实验优先使用可撤销的用户态程序与隔离配置；不要覆盖原厂 `wpa_supplicant`、强行改写系统网络配置或关闭系统完整性保护。若需要接管无线接口，先记录并通过独立维护连接恢复系统状态。无法安全恢复时停止实验。

### 8.3 Kindle Wifi Backend

Kindle 平台优先使用原厂 Wi-Fi 管理服务提供的能力，例如经真机确认的 LIPC 属性、事件、连接管理接口。第二选择是可控地使用既有 supplicant 控制接口。完整 P2P 实验才使用独立 supplicant/hostapd；不可同时启动两套控制同一接口的管理进程。

```mermaid
flowchart TB
    RT[Peer Runtime] --> KW[KindleWirelessDriver]
    KW --> WL[WirelessLease / Bound Sockets]
    KW --> MG[Network Service Adapter]
    MG --> LP[LIPC / System Wi-Fi Manager]
    MG --> WP[wpa_supplicant control / experimental hostapd]
    WP --> NL[nl80211 / cfg80211]
    LP --> NL
    NL --> CHIP[Wi-Fi Driver / Chip Firmware]
    WL --> IP[TCP / UDP sockets]
```

Linux adapter 提供通用 netlink 事件、地址/接口枚举、Socket 绑定和 DHCP 状态读取。Kindle adapter 补充固件专有的网络控制、授权流程、临时 profile 清理和恢复。将危险的无线系统调用限制在最小权限 helper；主 daemon 不必拥有所有系统修改权限。若特定固件无法创建低权限进程，至少使用进程边界、严格输入验证和限定可执行操作减小风险。

### 8.4 BLE Backend

较新的 Kindle 使用 Amazon 私有 `ace_bt` 与 `btmanagerd`，底层与 Bluedroid 相关；不能假定 BlueZ D-Bus API 存在。建议先评估社区 [kindlebt](https://github.com/Sighery/kindlebt)，通过 Rust FFI 调用 C API。已公开的功能以 GATT Client 为主：连接、服务发现、特征值读写和 Notification。是否支持自定义扫描、广播、GATT Server、连接角色及 MTU 回调，需要按目标固件测试。

| 后端 | 用途 | 限制 |
| --- | --- | --- |
| `kindlebt` C FFI | 优先 GATT Client，尽量保留系统蓝牙管理 | API 覆盖及新固件 ABI 未确认 |
| Amazon 私有库适配 | 在公开包装不足时扩展能力 | 固件兼容性、授权、符号变化 |
| Google Bumble 用户态 Host | 实验自定义 BLE 广播及双角色 | 需要实际 HCI/芯片接口；可能与原厂蓝牙音频冲突，Python 运行时额外开销 |
| 通用 Linux BlueZ | 标准 Linux 设备可选 | Kindle 不能直接套用 |

BLE 不阻塞 P0 Wi-Fi 直连。自动发现和配对是后续 BLE 交付目标；首版可以使用人工 bootstrap + TCP Control。仅发布真机验证过的 Client/Server 能力，避免出现对端以为可广播但实际无法配对的情况。

### 8.5 电源管理与原系统共存

Kindle 休眠与手机后台常驻模型不同。`KindlePowerManager` 监听经验证的系统休眠/唤醒事件，通知 Runtime 将链路进入 draining、suspended 或 closed，并持久化可恢复的传输状态。若 Wi-Fi/进程已被挂起，唤醒后重新探测地址、重建安全会话，清理失效 generation。休眠期间的超时不能仅依赖不计入挂起时间的时钟。

只在用户明确发起、且确有数据传输时申请有限时长的防休眠能力，完成或失败后释放。默认不阻止 Kindle 休眠，不常驻高频广播和轮询。优先使用事件通知、按需启动 daemon、指数退避和有限连接数。

原生阅读器、Workspace、Send to Kindle 等 Amazon 功能不应被通信模块替换。无线切换可能暂时中断云同步，必须告知用户、在会话结束后恢复上行网络。蓝牙实验后端、越狱、固件升级和私有 API 本身均可能影响原厂功能；是否能共存以实际固件测试为准。

### 8.6 Daemon 与应用集成

```mermaid
flowchart LR
    UI[Kindle Native UI] --> IPC[Local authenticated IPC]
    KO[KOReader Lua Plugin] --> IPC
    CLI[peerctl] --> IPC
    IPC --> D[peer-connectiond]
    D --> CORE[peer-core]
    CORE --> WLAN[Kindle Wireless Backend]
    CORE --> BLE[BLE Backend]
    CORE --> NET[TCP / QUIC]
```

Daemon 提供生命周期、发现、配对、连接、命令和 Pipe；GUI 或插件注册文件、笔记等应用服务。建议使用 Unix Domain Socket（可用时）及长度前缀的本地消息，结合 Unix 文件权限和 peer credential 校验。若只能使用 loopback TCP，需要独立的本地认证 token 和访问限制，不能监听所有网络接口。

`peerctl` 建议子命令：

```text
peerctl probe                 # 设备和运行时能力、无线角色
peerctl status                # 会话/链路/资源状态
peerctl discover              # 当前可达设备
peerctl pair <endpoint>       # 交互确认配对
peerctl connect <peer-id>     # 已配对设备连接
peerctl direct <peer-id>      # 发起直接 Wi-Fi 网络协商
peerctl pipe <peer-id> <name> # 流调试
peerctl disconnect <peer-id>
peerctl unpair <peer-id>
peerctl diagnostics           # 脱敏日志与接口诊断
```

应用层示例：文件发送/接收、目录增量同步、剪贴板同步、实时手写笔迹传输、远程白板、Zotero 文档导入、KOReader 阅读进度同步。每项应用功能单独授权，并定义自己的内容模型；不承诺能够直接访问 Amazon 私有笔记数据库或同步 DRM 受保护内容。

## 9. Android、Windows、Linux 与语言接口

### 9.1 Android

保留 Kotlin 层实现的 `WifiP2pManager`、`ConnectivityManager`、`WifiNetworkSpecifier`、权限请求、用户同意、BLE GATT 回调及 Android 生命周期。Rust 负责协议和 Runtime，由 JNI 传递平台事件与租约。UI 授权异步回调必须绑定 request ID/generation，取消或超时后拒绝迟到结果。

针对连接在非默认网络上的 Socket，继续使用现有 AndroidWirelessSockets 的语义。优先按 FD/网络句柄方式将已绑定网络的 TCP/UDP socket 提供给 Rust；避免全进程切换默认网络。实际 Socket 交接必须明确 FD ownership、重复关闭规则、IPv6 scope、回调线程及本地网络权限。

### 9.2 Windows

基线已提供 C++ WFD 原生实现（`pt_wfd.*`）、BLE DLL、JNA 绑定与恢复测试。第一阶段通过 C ABI 直接复用这些实现，继续支持 JOIN_STA、START_AP、JOIN_GC、用户授权及网卡能力白名单。待 Rust Runtime 稳定后，才逐模块评估 `windows` crate 与 Rust FFI 实现。不能因语言重写丢失 WinRT 回调、WLAN 通知、网卡 LUID、无线租约 journal 或已有故障恢复。

Windows Wi-Fi P2P / Legacy AP 的测试必须按物理网卡、驱动及系统版本记录。以适配器验证结果为 `verifiedModes` 依据，不能全局默认开启。

### 9.3 通用 Linux

`peer-linux` 负责 POSIX Socket、netlink、接口/路由、wpa_supplicant、hostapd、权限与存储等共通逻辑。Linux 桌面可选择 NetworkManager 和 BlueZ adapter。Kindle 继承通用网络设施，但由独立 backend 控制 Amazon 系统接口。未来 Kobo、reMarkable 或其他 ARM Linux 设备可以新增 adapter，而不用修改 wire/session。

### 9.4 C ABI 与 Kotlin facade

C ABI 建议使用 opaque handle、固定宽度整数、长度明确的 buffer、请求 ID 和事件队列。不要把 Rust trait、String、Vec 或 Future 直接暴露给 C/JVM。API 示例：

```c
/* Proposed ABI — exact signatures to be finalized */
typedef struct pc_runtime pc_runtime;
typedef uint64_t pc_handle;

uint32_t pc_abi_version(void);
int32_t pc_runtime_new(const uint8_t *config, size_t len, pc_runtime **out);
int32_t pc_submit(pc_runtime *rt, uint64_t request_id,
                  uint32_t op, pc_handle target,
                  const uint8_t *data, size_t len);
int32_t pc_next_event(pc_runtime *rt, uint8_t *out,
                      size_t capacity, size_t *written, uint32_t timeout_ms);
int32_t pc_pipe_read(pc_runtime *rt, pc_handle pipe, uint8_t *out,
                     size_t capacity, size_t *read);
int32_t pc_cancel(pc_runtime *rt, uint64_t request_id);
void pc_runtime_free(pc_runtime *rt);
```

所有操作的参数边界、返回值、队列满、EOF、部分读写、取消、超时与终结事件应有明确文档。Rust panic 不跨 FFI，调用方提供的缓冲区不在有效期外引用，回调不得在持锁时进入业务代码。版本以 ABI major/minor 与 feature negotiation 管理，独立于 wire protocol version。

Kotlin facade 应尽量保留既有公开类、`suspend`/Flow 语义和应用 codec 扩展点。JNI 或 JNA 二选一作为维护主接口；Android 优先 JNI，Windows JVM 可以继续沿用 JNA 或统一 JNI。迁移期间通过现有 `compat` consumer 测试明确 API/ABI 兼容范围。

## 10. 安全、资源和可观测性

### 10.1 认证与密码学

将 SRP、ECDH、HKDF、AEAD、HMAC、Ticket 与 TLS 作为协议兼容资产处理。Rust 可以选用成熟的 RustCrypto/rustls 等实现，但必须验证当前算法、参数、padding、序列化和错误处理完全一致；不得直接选择另一个 SRP library 默认 group 后宣称兼容。对 secret 使用受限生命周期及清零策略，随机数来自系统 CSPRNG。不要在日志中输出 PSK、Wi-Fi passphrase、完整 ticket 或 TLS 私钥。

需要防御假冒设备、伪造发现包、恶意 GO/AP、重放 attach ticket、错误证书、未授权命令、超长消息、过量并发流、恶意断点偏移和本地 IPC 访问。发现结果、SSID、MAC、IP 地址都不能单独作为可信身份。应用服务按已认证 peer 的授权能力执行；配对撤销应关闭现有会话并清理属于该配对的临时凭据。

### 10.2 资源预算

Rust 不需要独立 JVM，但仍有 Tokio、分配器、TLS、QUIC 和其他库的运行时开销。对于 Kindle 采用单线程 async runtime 或受限的 worker 配置，避免无限任务及队列。建议先设下列工程预算，随后用真机基准调整，不视为已有性能数据。

| 项目 | 初始建议 |
| --- | --- |
| daemon idle RSS | ≤ 24 MiB（目标） |
| 单设备传输 RSS | ≤ 64 MiB（目标，含 QUIC/TLS） |
| 初始并发 peer session | 2 |
| 初始活动 Pipe 上限 | 8 / peer；不超过协议协商允许值 |
| 文件读写 buffer | 16–64 KiB，按 I/O benchmark 选择 |
| 网络接收/发送预算 | 每 session 8 MiB 起，包含 native copy、parser、channel 与 pending I/O；保留基线更严格的控制流上限 |
| 空闲策略 | 无活动任务时停止高频扫描，按需释放高速网络 |

上述预算不得直接改变 V4.1 wire 上限或 QUIC 接收信用算法。`QuicBudget` 中已有的 control header、stream、pending copy 和 Accept 原子准入规则须保持；分配失败应返回结构化 resource exhausted 错误并释放资源。

### 10.3 日志与观测

建议延续当前 `LinkTimeline` 与错误模型。结构化事件包含 attempt ID、匿名化 peer ID、session/link generation、medium、carrier、role、阶段、RTT、字节数、重连次数、失败域及原生错误码。将发现失败、权限失败、无线关联失败、DHCP、路由、Ticket、TLS 和业务错误分开记录。CLI 输出可供问题报告使用的脱敏诊断，不默认收集书籍/笔记数据或向公网发送遥测。

## 11. 构建、发布与社区应用集成

### 11.1 目标平台及依赖选择

| 平台 | 建议 target / 产物 | 备注 |
| --- | --- | --- |
| Kindle KS1/KS2 | `armv7-unknown-linux-gnueabihf`，原生 ELF | 以实测 hard-float ABI 为前提，使用 kindlehf sysroot |
| Kindle 可选 | `armv7-unknown-linux-musleabihf`，静态或自带依赖 ELF | 验证旧内核；调用 Amazon glibc 私有库时优先使用匹配的 glibc helper 或独立 IPC |
| Android | `aarch64-linux-android` / `armv7-linux-androideabi` 等 | NDK `.so`，按应用 ABI 支持范围 |
| Windows | `x86_64-pc-windows-msvc` | DLL、C header、现有 native WFD 组件 |
| Linux | `x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu` | SDK、daemon、测试与其他嵌入式平台 |

可选依赖：`tokio`、`bytes`、`tracing`、`socket2`、`quinn`、`rustls`、`libc`/`nix`、`jni`、`windows`、`cbindgen`。具体版本、MSRV、crypto provider、许可证和交叉编译支持在 P0 spike 后锁定。需要对旧内核环境的 UDP GSO/ECN 等优化做能力检测或禁用，避免 QUIC 因新 Socket 特性不可用而启动失败。

示例构建（需先安装并配置实际交叉编译 linker/sysroot；包名按 workspace 实施后确定）：

```sh
rustup target add armv7-unknown-linux-gnueabihf
cargo build --locked --release --target armv7-unknown-linux-gnueabihf \
  -p peer-connectiond -p peerctl
file target/armv7-unknown-linux-gnueabihf/release/peer-connectiond
readelf -h target/armv7-unknown-linux-gnueabihf/release/peer-connectiond
readelf -A target/armv7-unknown-linux-gnueabihf/release/peer-connectiond
readelf -d target/armv7-unknown-linux-gnueabihf/release/peer-connectiond
readelf --version-info target/armv7-unknown-linux-gnueabihf/release/peer-connectiond
```

### 11.2 Kindle 发布包

建议以社区 KPM 作为安装/升级入口之一，并提供可撤销的手工部署方式；不要假定新固件仍支持 KUAL。发布包按设备/ABI 选择，内容包括二进制、必要动态库、默认配置、启动/停止脚本、CLI、版本与校验值、README、卸载脚本及权限声明。

Daemon 的公共文件和可执行程序可放在验证支持执行的用户目录中；配对密钥、IPC socket、运行锁及临时无线 journal 应放在经真机确认的私有位置。不要默认将密钥置于 MTP/USB 可访问的 `/mnt/us`。FAT 用户分区不提供可信的 POSIX 权限语义。自动启动、系统服务注册、软件升级、卸载应以各固件能力为准；卸载后释放无线资源，保留或删除配对记录由用户选择。

### 11.3 社区实现可借鉴之处

| 项目 | 可借鉴的技术 | 与本项目关系 |
| --- | --- | --- |
| [Kindle SDK](https://github.com/KindleModding/kindle-sdk) / [koxtoolchain](https://github.com/koreader/koxtoolchain) | 交叉编译、目标 sysroot | Kindle ABI 与私有动态库适配 |
| [kindle-userspace](https://github.com/lancekrogers/kindle-userspace) | KS1 原生 userspace、SSH 部署 | 开发环境与运行测试 |
| [kindlebt](https://github.com/Sighery/kindlebt) | `ace_bt` BLE 包装 | BLE FFI adapter |
| [KOReader](https://github.com/koreader/koreader) | Lua 插件、设备管理、网络应用 | 最早的 Kindle 上层集成之一 |
| [Syncthing](https://github.com/syncthing/syncthing) / [Kindle File Managers](https://github.com/kbarni/kindlefilemanagers) | 文件同步、用户态后台服务 | 应用接口及 daemon 生命周期参考 |
| [Tailscale for Kindle](https://github.com/mitanshu7/tailscale_kual) | 用户态加密网络 | 可选跨网场景参考，不是 P0 直连依赖 |
| [Google Bumble](https://github.com/google/bumble) | 用户态 Bluetooth Host | 实验性 BLE backend |

这些项目并不证明 KS2 的全部接口都已可用。尤其 Syncthing 或 Tailscale 能运行，不能作为 Wi-Fi Direct 原生角色支持的证据。

## 12. 测试与验收

### 12.1 软件互通和协议一致性

保留 Kotlin 实现作为迁移期的参考实现。CI 先从基线测试中导出稳定 golden vectors，再实现 Rust；测试通过后逐步切换消费者。

| 类别 | 测试内容 | 通过条件 |
| --- | --- | --- |
| Wire golden | Record、Discovery、Pairing、Hello、Ticket、Upgrade、QUIC 控制 | 相同输入下 deterministic 编码逐字节一致；随机字段使用固定测试向量 |
| Crypto | SRP transcript、PSK、KDF、ECDH 公钥编码、AES-GCM、nonce、Ticket | 交叉验证一致，错误输入被拒绝 |
| V4.0 | Rust client → Kotlin server；反向；Rust ↔ Rust | 发现/配对/认证、命令、通知、Pipe、TCP Attach 正常 |
| V4.1 | 支持/不支持升级能力的端点组合 | 旧端 fallback；升级仲裁、资源租约、错误码一致 |
| QUIC | Kotlin Core 测试 port / Rust Engine，Rust ↔ Rust 实际 QUIC | TLS、attach、stream type、RPC、Pipe、FIN、reset、预算及负向用例通过 |
| FFI | JVM/C consumer、并发、取消、释放、错误映射 | 既有兼容测试通过或列出明确 breaking change |
| Fault injection | 丢包、断网、迟到回调、并发升级、进程退出、磁盘不足 | 无泄漏、无错误资源释放、无越权执行 |
| Fuzz | wire/codec/upgrade parser、IPC、ticket、长度字段 | 无 panic、越界、无限分配或未授权状态转换 |

基线相关测试包括 `WireCompatibilityTest`、`DefaultBinaryEndToEndTest`、`TcpUpgradeLoopbackTest`、`TcpUpgradeRaceTest`、`UpgradeReworkLifecycleTest`、`QuicCoreTest`、`QuicNativePortTest`、`FaultInjectionTest`、`CrashConsistencyTest` 和 `compat/m1a`、`compat/m1b` fixtures。不要以纯 Rust 单元测试替代跨语言互通。

### 12.2 真机无线互通矩阵

每一项均记录 Kindle 型号与固件、Android/Windows 版本、网卡/驱动、连接角色、频段、安全模式、是否保留原 Wi-Fi 及是否禁用外部路由器。状态初始均为待验证，不能从已有源码直接判定通过。

| 组合 | 场景 | 目标 | 级别 |
| --- | --- | --- | --- |
| KS2 ↔ Android | Android GO + Kindle STA，首次无网配对 | 建网、TCP Control、双向 Pipe | P0 |
| KS2 ↔ Windows | Windows Legacy AP + Kindle STA，首次无网配对 | 建网、TCP Control、双向 Pipe | P0 |
| KS1 ↔ Android/Windows | 相同兼容路径 | 确认老款可用及差异 | P1 |
| KS2 ↔ Android | Kindle 原生 P2P Client + Android GO | 实际关联和 IP 通信，验证 P2P 角色 | P1 / 可行时 P0 |
| KS2 ↔ Windows | 原生 P2P Client/GO（按可用角色） | 真实 P2P 连接与协议互通 | P1 |
| KS2 ↔ Android/Windows | 直接 Wi-Fi 网络上的 QUIC | 多流、双向数据、TLS、故障 fallback | P1 |
| KS2 ↔ Android/Windows | BLE bootstrap 与自动切换 | GATT、认证、无线协商 | P1 |
| KS2 ↔ KS1 | 一端 GO/AP，另一端 Client | 无第三方设备直连 | P2 |

### 12.3 建议工程验收指标

以下数值是可调整的设计目标，尚无真机基准，不作为 Kindle 的已知性能。P0 首先通过功能正确性和无外部网络依赖测试，再评估性能门槛。

| 指标 | 建议目标 | 测量方法 |
| --- | --- | --- |
| 无路由器首次连接 | 不依赖互联网、外部 AP、Amazon 云；人工 bootstrap 可用 | 关闭移动数据和其他网络，确认流量只经过直接接口 |
| 热连接建立 | 已配对、组已准备时 p95 ≤ 5 s | 从连接请求到 authenticated ready；30 次以上 |
| 冷连接建立 | 不含用户输入时间，p95 ≤ 30 s | 从已授权建组到 authenticated ready；30 次以上 |
| 文件可靠性 | 双向 100 MiB 文件 SHA-256 一致 | 每种已支持模式至少 10 次；含网络中断恢复 |
| Wi-Fi 吞吐 | 稳定吞吐 ≥ 5 MiB/s 作为初始优化目标 | 确认实际磁盘/无线瓶颈；TCP 与 QUIC 分别测量 |
| 并发 Data Pipe | 至少 4 条双向 Pipe 独立进行 | 文件 + echo + 命令混合，检查控制延迟及公平性 |
| 资源回收 | 50 次连接/断开后无持续增长的 FD、租约、任务 | 比较稳定状态；监测失败/取消路径 |
| 网络恢复 | 10 次正常断开与 10 次失败/进程重启后恢复原网络或可明确人工恢复 | 核对网络 profile 与实际连通性 |
| 休眠行为 | 默认允许正常休眠，唤醒可重连；不出现无限 keepalive | 休眠/唤醒、锁屏、传输中断场景 |
| 安全 | 无配对访问、伪造 Ticket、错误证书、重放、未授权网络切换均被拒绝 | 负向用例与日志检查 |

建议额外记录 idle/active RSS、CPU 使用率、电池变化、后台耗电、流量和重连次数。电池指标在固定亮度、无线条件及测量时长下做原系统基准比较，不预设未经验证的百分比。

## 13. 实施路线与风险

### 13.1 里程碑与交付物

| 阶段 | 核心任务 | 交付物 / 完成门槛 |
| --- | --- | --- |
| M0：冻结基线与真机探测 | 固定提交、导出 vectors；KS2 ABI、Wi-Fi 角色/驱动探测；Android GO 与 Windows AP 实际建网 | `kindle-wifi.md`、probe 日志、支持矩阵；确认至少一条无路由器路径 |
| M1：Rust V4 Core | Wire、密码、SRP、TCP、UDP、Command、DataPipe、存储 | Rust ↔ Kotlin V4.0 双向互通；可运行 ARM ELF |
| M2：无线优先交付 | 移植现有 V4.1 coordinator/lease；Android/Windows adapter；Kindle STA、断网恢复 | KS2 ↔ Android 与 Windows 无路由器 TCP 通信；发布 P0 CLI/daemon |
| M3：QUIC 原生 Engine | Quinn/TLS 资格测试；迁移当前 QUIC 协议、多流、预算、错误与 attach | 真机 TCP/QUIC 双路径；通过安全与负向测试 |
| M4：原生 P2P 与 BLE | 根据 M0 结果实现 P2P Client/GO；BLE Client/Server；自动 bootstrap | 实测角色白名单；自动发现、配对、升级；未支持能力不声明 |
| M5：SDK 与发布 | Kotlin facade、FFI ABI、KPM、KOReader 或自研应用、稳定性测试 | 文档、跨平台 release、安装卸载验证、旧实现迁移方案 |

M0 的无线硬件研究必须与 Core 重写并行，不能推迟到所有 Rust 功能完成之后。若 M0 证明 Kindle Native P2P Client 可行，将该角色提前纳入 M2。若只能运行 Legacy STA 路径，则 P0 可以交付无路由器通信，但完整 Native P2P 仍保持未完成状态。若两种直接接入路径均失败，先解决无线问题并暂停宣称 Kindle 直连支持；LAN 只能作为协议开发和兼容验证路径。

### 13.2 Kotlin → Rust 迁移顺序

1. 保留原 `transport-core`、`transport-android`、`transport-windows` 发布与测试。新建 Cargo workspace，固定兼容参考提交。
2. 优先交付 `peer-protocol`/`peer-crypto` 与互通 testkit，再迁移 Runtime。禁止同时重写 wire 和实现。
3. 移植当前无线升级、租约和 QUIC 协议，不重新定义已分配的消息/模式值。
4. Rust 原生 Kindle daemon 与现有 Kotlin 端互通；复用 Android GO、Windows AP/WFD 后端。
5. 用 JNI/C ABI 替换 Kotlin Core 内部实现，逐个消费者进行集成测试。
6. 待兼容性、性能、错误处理和硬件支持均满足后，决定旧 Kotlin Core 的弃用周期。继续维护平台专有 Kotlin/C++ bridge，直到有通过同等测试的替代实现。

### 13.3 风险与决策门槛

| 风险 | 影响 | 处理方式 |
| --- | --- | --- |
| KS2 驱动/固件无法创建原生 P2P | 完整 Wi-Fi Direct 无法交付 | Android GO/Windows AP + Kindle STA；保留 native P2P 实验任务，不虚报支持 |
| STA 不能加入 GO/AP 或无法获得 IP | P0 无路由器目标失败 | 逐步验证认证类型、频段、DHCP、接口/防火墙；使用实际设备矩阵 |
| 单无线接口导致原网络断开 | 原厂云同步短时不可用 | 前置同意、已认证凭据、有限 grace、回滚与恢复 journal |
| Rust 最新依赖不兼容 ARM32/旧内核 | 原生部署受阻 | 锁定兼容工具链/sysroot；精简 feature；分离私有库 helper；必要时更换 Engine |
| SRP/密码序列化差异 | 老客户端无法配对或存在安全漏洞 | golden vectors、双向互通、负向测试、安全审查 |
| QUIC 真实 Engine 与现有 SPI 语义不符 | attach、接收预算或多流失败 | 资格测试、强制 TLS 验证、流准入；保留 TCP |
| BLE Client/Server 能力不全 | 自动发现或配对受限 | 人工 bootstrap；按角色发布；优先 kindlebt，实验 Bumble 需独立验证 |
| Android/Windows 权限或 OEM 差异 | Wi-Fi 升级不稳定 | 保留现有平台 adapter、硬件白名单、明确用户同意 |
| Kindle 休眠/升级造成状态丢失 | 连接中断、系统功能受影响 | 按需启动、checkpoint、清理临时资源、固件适配白名单 |
| 本地持久化及 FFI 内存安全 | 密钥泄露、崩溃 | 私有存储、权限校验、固定所有权、有限缓冲区、fuzz 测试 |

## 14. 设计决策与参考资料

### 14.1 已确定与待确认的设计决策

| 决策 | 状态 | 理由 |
| --- | --- | --- |
| Rust 作为共享原生 Core | 本 RFC 采用 | 消除 Kindle 的独立 JVM 部署需求；统一跨平台逻辑 |
| Wi-Fi 直连优先 | 用户需求 | 无路由器场景是主要用途 |
| 保留 V4/V4.1 wire 与现有功能 | 建议采用 | 避免既有 Windows/Android 应用被迫同步升级 |
| 首先验证 Android GO / Windows AP + Kindle STA | 建议采用 | 提前交付无路由器路径，独立检验真正的 native P2P |
| 原生 P2P Client/GO | 待真机验证 | Kindle 驱动、固件和用户态接口尚未确定 |
| Quinn + rustls | 初选 | Rust 异步多流生态；ARM32/旧内核与 V4.1 资格测试为前置条件 |
| Kindle daemon + IPC | 建议采用 | 多个本地应用共享通信服务，便于资源和电源管理 |
| Cargo crate 粒度、FFI API、性能预算 | 可调整建议 | 需结合实际仓库演进及基准测试确定 |

### 14.2 仓库源码（固定提交）

以下链接为本 RFC 使用的具体源码入口，均固定于迁移基线，便于复核。

- [README / 既有 API 和 Pipe 行为](https://github.com/zentialEdwardSu/peer-connection/blob/e08d877050ad7ddb8f875db5d9cbb7355677c121/README.md)
- [TransportRuntime](https://github.com/zentialEdwardSu/peer-connection/blob/e08d877050ad7ddb8f875db5d9cbb7355677c121/transport-core/src/main/kotlin/com/betterhv/transport/core/TransportRuntime.kt)
- [WirelessDriver SPI](https://github.com/zentialEdwardSu/peer-connection/blob/e08d877050ad7ddb8f875db5d9cbb7355677c121/transport-core/src/main/kotlin/com/betterhv/transport/core/spi/WirelessDriver.kt)
- [Upgrade Codec V1](https://github.com/zentialEdwardSu/peer-connection/blob/e08d877050ad7ddb8f875db5d9cbb7355677c121/transport-core/src/main/kotlin/com/betterhv/transport/core/session/UpgradeCodecV1.kt)
- [TcpUpgradeDriver](https://github.com/zentialEdwardSu/peer-connection/blob/e08d877050ad7ddb8f875db5d9cbb7355677c121/transport-core/src/main/kotlin/com/betterhv/transport/core/session/TcpUpgradeDriver.kt)
- [TcpLinks](https://github.com/zentialEdwardSu/peer-connection/blob/e08d877050ad7ddb8f875db5d9cbb7355677c121/transport-core/src/main/kotlin/com/betterhv/transport/core/lan/TcpLinks.kt)
- [QuicEngine SPI](https://github.com/zentialEdwardSu/peer-connection/blob/e08d877050ad7ddb8f875db5d9cbb7355677c121/transport-core/src/main/kotlin/com/betterhv/transport/core/spi/QuicEngine.kt)
- [MultiplexedLink](https://github.com/zentialEdwardSu/peer-connection/blob/e08d877050ad7ddb8f875db5d9cbb7355677c121/transport-core/src/main/kotlin/com/betterhv/transport/core/session/MultiplexedLink.kt)
- [QuicAttach](https://github.com/zentialEdwardSu/peer-connection/blob/e08d877050ad7ddb8f875db5d9cbb7355677c121/transport-core/src/main/kotlin/com/betterhv/transport/core/session/QuicAttach.kt)
- [AndroidPeerTransport](https://github.com/zentialEdwardSu/peer-connection/blob/e08d877050ad7ddb8f875db5d9cbb7355677c121/transport-android/src/main/java/com/betterhv/transport/android/AndroidPeerTransport.kt)
- [WindowsPeerTransport](https://github.com/zentialEdwardSu/peer-connection/blob/e08d877050ad7ddb8f875db5d9cbb7355677c121/transport-windows/src/main/kotlin/com/betterhv/transport/windows/WindowsPeerTransport.kt)
- [Core tests](https://github.com/zentialEdwardSu/peer-connection/tree/e08d877050ad7ddb8f875db5d9cbb7355677c121/transport-core/src/test)

### 14.3 外部技术资料

- [Rust Compiler Platform Support](https://doc.rust-lang.org/rustc/platform-support.html)：核对 ARM32 目标和所选工具链最低系统要求。
- [KindleModding Kindle SDK](https://kindlemodding.org/kindle-dev/kindle-sdk.html)：kindlehf 工具链和 SDK 的使用方式。
- [Kindle userspace guide](https://github.com/lancekrogers/kindle-userspace/blob/main/docs/guide.md)：KS1 5.19.5 的 armv7l、kernel 4.9、glibc 2.35 社区实测环境，不能直接替代 KS2 实测。
- [kindlebt limitations](https://github.com/Sighery/kindlebt/blob/master/manual/limitations.md)、[public API header](https://github.com/Sighery/kindlebt/blob/master/include/kindlebt/kindlebt.h)：Kindle BLE 适配范围与 GATT Client API。
- [Kindle Scribe 2024 用户手册](https://d1ergij2b6wmg5.cloudfront.net/kug/kindle_scribe_2024/v1/en-US/html/kug.html)：原厂网络连接限制。
- [Android WifiP2pGroup](https://developer.android.com/reference/android/net/wifi/p2p/WifiP2pGroup)：GO 的 SSID/passphrase 与 Legacy Client 接入方式。
- [Windows WiFiDirectLegacySettings](https://learn.microsoft.com/en-us/uwp/api/windows.devices.wifidirect.wifidirectlegacysettings)：Windows Legacy Wi-Fi Direct 接口资料。
- [wpa_supplicant / hostapd](https://w1.fi/)：Linux 无线控制和 P2P 实验工具。
- [MobileRead P2P exploration discussion](https://www.mobileread.com/forums/showthread.php?t=370470)：先前讨论引用的 Paperwhite P2P 实验；本次无法重新读取该帖全文，相关现象仅作为待复现的线索。
- [Quinn](https://github.com/quinn-rs/quinn)、[rustls](https://github.com/rustls/rustls)：Rust QUIC 与 TLS 实现候选。
- [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html)、[RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html)：QUIC 传输及 TLS 安全模型。

---

**验证说明：** 本文依据当前对话的需求、固定提交的仓库树与关键源码、社区及官方开发资料编写。本文是架构设计而非实现结果；代码段为拟定接口或操作示例，未进行编译、测试或真机无线验证。Kindle 的实际固件兼容性、原生 P2P、BLE 双角色、QUIC Engine ARM32 运行情况及性能预算仍待确认。架构分层、crate 划分、发布路径和验收数值是本 RFC 提出的设计建议，可在实施中调整。
