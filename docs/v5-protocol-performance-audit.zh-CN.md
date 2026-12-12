# V5 LAN / Wi-Fi Direct 协议审计与提速方案

2026-12-11 第二轮裁决。范围为 `feat/rs` 的 `5868fdc` 工作树及当时未提交的三端实现。产品前提为三端同仓同步发布、没有外部存量 V5 客户端、允许断路后建立新会话。gpt-6.2-sol 复核了锁定依赖、跨平台调用点和历史记录，gpt-6.2-astra 对五项异议逐项复核。下文的原始行号、旧程序参数与实机结果对应审计时的快照。

## P0 / P1 实施后的实机复测入口

三端同步构建后，首配走 TCP PAKE，已配对的新连接默认优先 Direct QUIC。SDK 默认请求 1 MiB 流窗口，连接收、发窗口各为 2 MiB。默认原生 QUIC 每流生效接收信用为 864 KiB。两条未读取的流用满各自信用后，连接仍有 320 KiB 可用，其中 256 KiB 对应 Quinn 的连接信用更新阈值，另留 64 KiB。接收连接窗调到 4 MiB 时可获得完整的 1 MiB 每流信用。Linux 和 Android 的 UDP RX 读回目标为 2 MiB，其他平台为 1 MiB，各平台 TX 目标为 1 MiB。`PEER_UDP_RECV_BUFFER_KIB` 和 `PEER_UDP_SEND_BUFFER_KIB` 分别覆盖旧的 `PEER_UDP_BUFFER_KIB`，0 表示保留 OS 缓冲。ARM32 默认优先 ChaCha20，服务端也按本机顺序选择。新默认仍需实机 A/B，记录后端、实际 fd 容量、传输峰值 RSS、吞吐和慢 reader 并发进度。[当前协议](protocol-v5.md) · [运行参数](../README.md)

1. 用同一工作树为两端构建 release `direct_one`，分别用 `direct_one id STATE` 读取公有身份。建立 LAN / P2P 后给两端指定实际源地址，KS 指定测试接口，只有 KS 开 compact。host 和 client 各自校验预期 peer ID。首次通过私有通道传递一次性邀请码，以后复用测试 pin。构建、双端命令和环境变量见[单向基准入口](../tests/v5/examples/direct_one/main.rs)。
2. Windows ↔ Android、Android ↔ KS、Windows ↔ KS 分别跑双向。每个可用拓扑分别记录同信道与跨信道的实际信道、组角色及主 WLAN 心跳。在相同路由和时间段测同向 raw TCP，再交错运行显式 `tcp` 和 `quic`。先用一条 Pipe，以 8 MiB 业务载荷、SHA-256 回执及 FIN 为完成条件，再用四条 Pipe 检查总吞吐和每流完成情况。
3. 固定其他参数，先独立对照 native/plain、RX 与 TX 的 OS 默认/1/2 MiB fd 目标，再扫描 128/256/512/1024 KiB 流窗与 1/2/4 MiB 连接窗。用 `PEER_BENCH_READ_MODE=chunk|into64|into128` 交错比较读取 API，默认 `into64`。最后交换 KS 的 TLS 角色，分别对照 baseline/architecture。每次保留双端构建摘要、backend、实际 fd 收发容量及 FORCE errno、RTT、MTU、丢包增量、CPU 和峰值 RSS。记录请求和生效流窗、连接窗、读取模式、读取次数及平均读取字节数。用 fd inode 对齐 KS 的 socket 记录，全机 SNMP 只作同期旁证。`QUIC` 行的 `rx_ios` 统计 Quinn 为该连接处理 QUIC 包的次数。`QUIC_ENDPOINT_RX` 的套接字批次、条目和 GRO 计数为传输期间的 endpoint 增量，系统调用次数需独立采样。
4. 每格至少做五组配对测量。以同方向、同信道的中位数计算 QUIC/V5 TCP 与 QUIC/raw TCP 两个比值，分别要求大于 1、达到 0.70，0.85 为进阶目标。KS 单独验收 64 MiB transfer 峰值目标。以下历史测量继续用作对照。

`QUIC_ENDPOINT_KERNEL` 的队列字节数为传输前后两个采样点。Android 等环境无法读取对应的 `/proc/net/udp{,6}` 条目时，`drops_delta=None` 表示缺少观测数据。

### 历史同信道 44 单向对照

下表记录早期 `chunk` 读取、成对调整 UDP RX/TX 目标的手工实验，负载为 8 MiB，校验 SHA-256 与 FIN，单位 Mbit/s。新二进制的性能尚待实机复测。

| 方向 | Raw TCP | V5 TCP | QUIC 1 MiB fd 目标 | QUIC 2 MiB fd 目标 |
| --- | ---: | ---: | ---: | --- |
| KS → Windows | 94.19 | 67.72 | 84.07 | 88.92 |
| Windows → KS（MCS0） | 3.65 | 3.52 | 3.52 | — |
| Android → Windows | 227.54 | 122.00 | 213.38 | — |
| Windows → Android | — | 73.79 | 218.15 | 217.26，三次未观察到 SNMP 接收缓冲错误 |
| KS → Android | 124.51 | 68.48 | 116.43 | — |
| Android → KS | — | 69.24 | 119.64、102.73（两批） | 中位数 124.86，范围 60.74–136.67 |

Android → KS 在 2 MiB 组的全机 `RcvbufErrors` 增量为 50、24、0，1 MiB 组为 149、12、422、430、265。复测应独立改变 RX 与 TX 并对齐每 fd 丢包，区分 socket 设置、无线波动和读路径的影响。

## 原审计快照

以下决策、源码行号、配置与测量对应原审计时的实现。

## 决策摘要

1. **P0 优先测 KS 的 UDP socket 实际容量，并把 compact 配额与 UDP 后端解耦。** 保留历史配置为对照，先调实际业务 fd，再扩大 QUIC 信用窗。原生 Quinn 优先验证；撤回先开发自有批量接收的建议。
2. **P0 做 TLS 1.3 套件 A/B，P0/P1 移除 Attach。** 普通请求复用符合要求的活会话；已配对且需新建时首选 Direct QUIC，不可用才有界回退 pinned TCP。允许新会话意味着整套跨载体附着成本已无足够产品收益。首配仍用 TCP PAKE+mTLS。
3. **单流高速目标同时满足 QUIC 超过同链路 V5 TCP、达到同向 raw TCP 的 70%，85% 及以上为进阶目标。** TCP 继续作为有性能要求的回退通道。保留单向基准两端 `open_compact()`、单线程、TCP 固定先测的发现，后续实验将这些因素解开。[单向测量](kindle-wifi-driver-investigation.md#one-way-wi-fi-direct-payload-to-the-scribe)

## 1. 建连路径与逐项裁决

| 初版线索 | 源码核实与裁决 |
| --- | --- |
| TCP → announce → grant → attach | 普通 daemon `connect_to` 走 pinned TCP 后等待应用 RPC；`pair` 也 announce。普通 connect 本身不会自动 attach，显式 `direct` 才触发。SDK 中 TCP、Direct QUIC、attach 是不同入口。首次配对用 PAKE、临时 pin、mTLS 及提交确认 7/8，普通 pinned TCP 才等 16 B Pong。64 B 是 Grant **载荷**，含 opcode、carrier、UDP port、TTL 共 8 B，加 16 B ID、8 B generation、32 B token；另有帧头。Attach 前导 57 B，Direct 前导 1 B。参见 `apps/peer-connectiond/src/main.rs:289–386`、`crates/peer-runtime/src/transport.rs:619–709`、`docs/protocol-v5.md:119–184`。 |
| inbound 再拨 outbound | 普通 `connect` 即使有可用会话也调用 `connect_to`；普通 `direct` 遇仅有 inbound TCP 会重拨 TCP 再 attach。当前只有 TCP 发起方能申请 grant。普通业务直接复用 inbound；要求 QUIC 时直接新建 QUIC，经准入后切给新业务并处理旧会话，不再为获取 grant 新建 TCP。见 `apps/peer-connectiond/src/main.rs:359–372,428–441`、`crates/peer-runtime/src/transport/multipath.rs:147–154`。 |
| announce、发现和持久化 | UDP discovery 只公布未认证的 TCP 地址和端口，nonce 用于匹配探测；`host_quic` 在同地址同端口另绑 UDP，但 TCP-only host 也能被发现。网关发现通常耗满 350 ms，缓存地址的普通重连无需承担此项。另一个 announce 是认证会话上的 JSON RPC，便于对端日后反拨，超时上限 2 s，非固定成本。daemon 已先注册会话，但命令返回和 mutation 锁仍等 RPC；对端地址未变时不会落盘，改变时会在同步状态锁下写文件并同步。让 RPC 在会话注册后异步、去重地发送；保留首次/地址变化通知、失败重试及重启后反拨能力。见 `crates/peer-runtime/src/discovery.rs:26–66`、`transport.rs:176–207`、`apps/peer-connectiond/src/local.rs:145–180`、`session.rs:41–69`、`state.rs:205–225,401–413`。 |
| 就绪 Pong 与每 Pipe 1 RTT | pinned TCP 的 Pong 在 server `admit` 后发送，是单向认证就绪通知；不能一律计为一次额外请求/应答 RTT。QUIC 的 Control preface/Pong 及 PipeOpen/PipeAccept 各有请求/应答依赖。Pong 还确认 Direct 被准入或 grant 已兑换。Pipe 名称、应用拒绝、配额、截止时间均在 Pipe 首字节前生效。V5 保留；重复短业务可在应用明确边界时复用已准入的长 Pipe，或并发打开独立 Pipe。首次建连、首个 Pipe 和已开 Pipe 三种延迟单列。见 `peer-runtime/src/transport.rs:637–647,816–823`（crate 位于 `crates/`）、`crates/peer-quic/src/lib.rs:331–349,591–640`。 |
| spawn、双 oneshot、空控制流 | 现有 pending Control/Pipe 各建任务与两条 oneshot，承担 deadline、撤销、拒绝、提前字节/FIN、应用丢弃 offer 和资源回收；它们发生在 mTLS 后。每连接另有 8 个并行 admission worker 避免慢 preface 阻塞。删除 attached control；Direct 控制流仍承载 RPC。将 pending 监控合并为连接级有界管理器，保留准入时序，详见下表。见 `crates/peer-quic/src/lib.rs:361–405,468–485,643–696`、`crates/peer-runtime/src/transport/multipath.rs:318–384`。 |
| 重建 endpoint、TLS 和 provider | 每次 direct/attach client 重新取绑定 socket、造 endpoint、client config 和 provider；正常 TCP 服务端每次握手造 server config，QUIC 服务端按监听 endpoint 构造。先共享不可变 provider 和同身份的 server config，再按本地身份、期望 peer、信任类型及存储作用域缓存 client config；pending pairing 凭据单独处理。client endpoint 按运行时、租约及其 generation、本地源地址、地址族、profile 复用；失租即停，单一 socket reader，关闭一条连接不得关闭其他连接。拒绝跨接口或跨运行时全局池化。见 `crates/peer-runtime/src/transport/multipath.rs:389–416`、`transport.rs:194–200,627–641,811–820`、`crates/peer-security/src/tls.rs:63–85`。 |

### 目标状态机与迁移顺序

| 状态或事件 | 动作与可见结果 |
| --- | --- |
| 收到连接请求 | 同时匹配 peer、仍有效的 pin/lease、所要求的介质/网关、carrier 和会话存活性。普通请求命中即复用，包括 inbound。显式换网、首配、强制指定 carrier 继续遵守各自请求。 |
| 尚未配对 | 使用单次邀请、TCP PAKE、pending RPK mTLS、双端提交协议。提交前不发布业务会话。 |
| 已配对，无合适活会话 | 从当前租约、授权 offer、已知同端口 host 或近期成功记录选候选，默认 `connect_quic → mTLS/ALPN → Control/Pong → admitted`。明确选择 TCP 或能力已知为 TCP-only 时直接 pinned TCP。UDP 无响应时在同一总期限内给 TCP 留预算；能力负缓存绑定地址、租约代次，短期失效。 |
| 并发拨号或入站 | 每 peer/路由共用一个在途拨号；先采用顺序候选，确需错峰竞速再添加。双方同时主动拨号时，用双方均能计算的 peer ID 顺序确定首选发起方。须协调两端发布/去重，先确认赢家，再排空或关闭输家。只用本地“谁先返回”可能各自关闭对方保留的一条。现有 `state.rs:235–307` 的 incoming/outgoing 两槽、exclusive 关闭和 generation 防旧清理须一起迁移。已交付业务的连接不得因迟到候选被替换。 |
| 认证或链路失败 | pin/ALPN/持钥认证失败、撤销、失租、取消或应用拒绝，终止对应操作；传输不可用才回退，并验证同一身份及路由。连接断开终止该会话，未决操作向调用者报错；应用按已验证的持久前缀恢复文件，结果未知的 open/call/write 不自动重放。 |
| 已有 TCP 且业务要求切到 QUIC | 直接建立同一 peer 的独立认证会话；原子发布当前代次后，新 Pipe 使用 QUIC。已在途操作留在原会话排空，或按调用约定明确结束。QUIC 建立失败时，已有合规 TCP 会话仍可继续。 |

**Attach 的产品裁决为删除。** 唯一独有收益是 QUIC 失败后，同一 TCP 控制流、未完 RPC 和旧 TCP Pipe 可继续存活。给定产品接受新会话，此收益不足以支付第二次握手、跨载体证明、双重生命周期及测试成本。删除时整套移除；只删 token 或仅凭同一 PeerId 把新流接回旧会话会丢失会话绑定。

**迁移清单。** P0 在 `apps/peer-connectiond/src/{main,session,state,p2p}.rs` 统一热复用、候选选择、去重与发布，announce 移出 mutation 锁。P1 同步删除 `crates/peer-runtime/src/attach.rs` 和 `transport.rs` 的 registry/revoke 支路、`transport/multipath.rs` 的 grant/reserve/attachment_control、`session.rs` 的 `attach_quic` 与 Upgrade 请求分发、`crates/peer-proto/src/{lib,quic}.rs` 的 Upgrade 与 Attach 编解码、`crates/peer-core/src/session.rs` 的 Upgrade 分发。保留 direct_session、Direct 控制、独立业务流和 route loss。同步修改 daemon/CLI、JNI/Kotlin、demo、host-JNI smoke、进程用例及 V5 规范/线向量；C 现有 `pc_v5_connect` 是 TCP 入口，需接入新的普通拨号策略，未查到 C attach 导出。保留现有无关帧号，退役标识不复用。用“新会话重连、在途不重放、撤销两种载体、UDP 失败走 TCP”替代只验证 grant 的用例。TCP-only 构建作为当前产品配置继续验收。

### 校验、资源边界与平台代码

| 模块 | 可删除或合并 | 必须保留的行为 |
| --- | --- | --- |
| `crates/peer-proto/src/lib.rs:83–126,155–170,374–383`；`peer-core/src/session.rs:818–1003` | 私有字段的 `Frame` 已校验静态 ID、长度、UTF-8、非零 credit/status。收帧侧可合并 Notify ID、Accept/FIN 空体、Data 非空等判断；credit/status/Upgrade 解析归一到可信字段访问器。把拥有所有权的 PipeData 以 `into_payload()` 交给事件，删除 `payload.to_vec()`。 | 本地 `submit_command` 接收的是独立的公开命令，入队/改变配额前仍须校验。保留远端 ID 所属方及高水位、请求关联、方向与状态、累计 credit、配额、FIN/reset 竞态、控制公平性；合法帧仍可出现在错误会话或错误阶段。 |
| `crates/peer-security/src/{tls,pairing}.rs`；`peer-quic/src/lib.rs:245–261,314–330,408–426`；`peer-runtime/src/transport.rs:263–306,637,689` | 从封闭的 TLS 配置工厂统一禁 resumption、early/half-RTT、tickets 和 server storage，移掉 QUIC wrapper 的重复赋值和不必要的 config 深克隆。可把“该 client config 绑定 expected peer 且握手已证实”做成内部类型，收敛客户端重复 SPKI hash/等值检查。 | ALPN、规范 Ed25519 RPK、持钥签名、服务端实际身份提取、配对 proof 与提交、活 pin 和撤销 epoch 的最终准入各有不同用途。保留正在建连时的撤销竞态防护。共享 verifier 上不能放“最近验证的 peer”供并发连接读取。 |
| `crates/peer-core/src/session.rs:431–535,616–625`；`crates/peer-runtime/src/wireless.rs:213–240` | **P0 直接删除** `last_tick/ClockRegression/check_clock`、仅为它传入的 `now`、生产零调用的 `handle_link/StaleLink`，同步改公开导出及 tests；无需弃用期。 | `LinkRoute/LinkIdentity` 由运行时填充、供 `control_route()` 使用；保留租约/代次、失租、发布时防旧清理、真实握手/offer 截止时间。删除测试专用事件入口不能删除 runtime 的失租屏障。 |
| `crates/peer-runtime/src/session.rs:413–487,559–564,1116–1145,1278–1316` | **P1 用有界存储替换逐帧 `pipe_budget`**。让 session actor 持有每 Pipe 的有界字节环或可合并 slab；reader 只持 ID/代次和有界读请求。credit 对应实际可承接的字节；限制总活跃及待 drain 的 Pipe 数、每 Pipe backlog 和在途块。reset 时由所有者主动清空 backlog、唤醒 reader，并释放槽。建立上界后删 `BufferedData` 的每帧 semaphore permit。 | Tokio mpsc 关闭 sender/receiver 不会自动清空已排队的数据；actor 不能在满队列上 `send().await` 阻塞整条控制链。只限消息数可能被合法小块填满、仍有未用的字节 credit；合并小块或按字节预留。正常 FIN 须 drain 后 EOF；reset 的已排队数据可以按新契约丢弃，已交付调用者的字节无法回收。覆盖旧 reader 长期存活、FIN 未读、reset/open 循环、慢流与并行 RPC。 |
| `apps/peer-connectiond/src/{wifi,p2p,hotspot,local}.rs`；`platform/kindle/src/group.sh` | **本次三端必需路径可裁掉 `wifi.rs` 的专用协商功能。** 它确有调用者：`peerctl direct --wifi`、daemon `main.rs:331–337,457,508–518,640,707`、`session.rs:71` 的已认证 RPC、`state.rs` 及模块测试。Linux 三个 `PEER_LINUX_WIFI_*` 启用，Windows `PEER_WFD_VERIFIED_ROLE=ap/sta` 配 pinned peer 启用；`gc/go` 显式旁路。裁减时同步撤 CLI 选项、offer 服务、状态探测和 env 配置；其唯一功能损失是经已有认证会话远程切特定专用网卡到 SoftAP/LegacySta。若仍要交付此项，可放独立可选构建。 | 当前组链路依赖 `p2p` 的 OS 配对/AEP、hotspot/GO 生命周期、`local` 地址与接口绑定、Android GO 地址就绪、KS 第二 STA/supplicant、DHCP、心跳与释放。保留这些职能及普通 RPC 的未知服务拒绝。 |
| `platform/android/src/{jni_api,android}.rs`；`bindings/android`；`platform/kindle/src/ace.rs` | LAN/P2P-only 构建可选裁剪 BLE 实现，先迁移/保留 JNI 导出、Kotlin 调用与 ABI 兼容测试。 | Android 有真实的 BLE driver、central/peripheral、回调代次与事件队列。KS 的 `ace_gatt_exports=false` 仅为该固件该库的符号探测结果。无证据表明 BLE 是 IP Pipe 热路径。 |
| `crates/peer-ipc/src/{lib,wire}.rs` | 每条命令建连接，hello、server challenge/proof、client proof 后给请求/响应做流式 HMAC。频繁控制命令可另测按角色复用连接；复用需新消息序号/方向绑定、超时、重连语义。 | Unix 私有 UDS；Windows 是 loopback TCP，ACL 保护凭据文件。Read/Manage/Data 分钥及服务端身份验证仍有效。daemon echo 上限 256 KiB，IPC body 上限 1 MiB；8 MiB 原生 SDK 基准绕过 IPC。删除 HMAC 无法改善这组数字。 |

**入站准入怎么减。** `peer-quic/src/lib.rs:386–404,468–485,643–696,746–764` 的当前契约包括应用无限期持有 offer 时仍自动超时、观测到的提前数据/FIN 被拒绝、两个流半部都释放后才归还槽。仅在 `PendingPipe::accept()` 中查一次时间和缓存，应用永不调用它时不会回收；一次即时读取也不能替代整个等待期的监听。建议每连接一个有界 pending 表和并发 future 集合（每流仍有少量状态），统一驱动 stream readiness、绝对 deadline、应用决策和连接关闭。offer 带代次 ID，通过一个有界决策队列通知管理器，至多一条完成通道在答复写成功后交回 stream。队列满可即时拒绝，drop 与 deadline 由管理器处理，保留每流半关闭及 active/pending 总名额。可先简化 peer 可见语义为“接纳前不向 handler 交付”，但那会改变对提前发送者的处理，应和保持原语义的实现分别验收。

**每次创建 socket 的平台开销。** Linux 普通 `BoundInterface` 成功路径有两次 `getifaddrs()`：内层 `Binding::socket` 取一次快照同时检查接口/源地址及绑定失败时的唯一源地址条件，外层创建后 `binding.present()` 再取一次；无线工厂也有同型复查。Windows 无线 `Lease::socket` 在 bind 前后各查一次，`tcp_listener` 在 listen 后再查一次，普通 LAN 工厂每次仅一次前置检查。这是每次建 socket 的成本。P1 可把 Windows listener 的中间全量检查合并至 listen 后，同时保留轻量丢租标志；Linux 在可靠的接口代次通知、强设备绑定验证及发布前最终验证可用时，才折叠全量枚举。保留弱主机路由回退时的地址歧义检查。回归包括建连中改地址、失租、同 IP 多接口、IPv6 scope 和 bind/listen 期间发生变化。[Linux 工厂](../platform/linux/src/network.rs#L178) · [Linux 外层](../platform/linux/src/network.rs#L467) · [Windows 无线](../platform/windows/src/network.rs#L81) · [Windows LAN](../platform/windows/src/local.rs#L110)

**首配 KDF 裁决为保留 100,000 次。** `pairing.rs:13,76–95` 将双方有序 nonce 与身份并入盐，在两端做 PBKDF2-HMAC-SHA512 得出 SPAKE2 密码标量。按正确实现的 SPAKE2 威胁模型，单纯录下握手不提供逐个验证六位码的离线判据；均匀六位码、单次邀请和每次仅一次在线猜测使单邀请的猜中概率约为百万分之一。100k 并非这个在线界限的来源，也不能保护已泄漏的明文邀请码。2.37 s 计的是整次首次配对，包含往返、双端 KDF/曲线运算、mTLS 及持久化。KDF 在 blocking worker，仅首配承担，普通重连和 bulk 的收益为零。先分别记录两端 KDF CPU/墙钟、曲线、mTLS、落盘。若另立首配延迟目标且 KDF 主导，再以新旧参数做端到端测量并评审密码标量推导和测试向量；本轮不凭总时间削减工作因子。保留单次消费、邀请有效期、显式重开和持钥证明。[配对协议](protocol-v5.md#pairing-and-transport-authentication) · [RFC 9382](https://www.rfc-editor.org/rfc/rfc9382.html)

## 2. 持续吞吐的证据与诊断

**实验栈。** 本地留存的 `target/direct-one-v5/src/main.rs:5–47` 及 `run.py:50–63` 对应单向试验流程。两端 `open_compact()`，两端 current-thread；发送端每次写 32 KiB，两种 carrier 总是 TCP 在先。双方在 ready 前准备 8 MiB 数据和预期摘要；发送方在收到 1 B ready 后计时，直到收到接收方在线 SHA-256 结果和 FIN。JNI、IPC、daemon echo、配对和 attach 均未进入这个计时。早期同信道双工用另一程序 `target/ks-quic-lab/src/main.rs`，两端同时写和校验。以上为本地临时产物，历史设备二进制没有逐次可追溯哈希；下一轮应固定基准源码、依赖锁和双端构建摘要。[实测方法](kindle-wifi-driver-investigation.md#same-channel-tcp-to-quic-upgrade-and-duplex-throughput)

### 实机数据如何改变排期

**UDP buffer 提到 P0.1。** 用户本轮提供的 KS 4.9.77 快照为 `rmem_max=wmem_max=163840`（160 KiB），TCP 接收自动调节范围为 4096/87380/5733312 B，发送上限 4 MiB；UDP 的 InDatagrams/RcvbufErrors/SndbufErrors 分别为 392169/5049/178。Android 6.1.138 的两个上限均为 8388608 B。KS 当时可用内存 358 MiB、双核 2 GHz，原 WLAN 报 433 Mbit/s、−29 dBm。这些数据证实 KS 曾发生 UDP 队列丢包，也给出了立即测试的理由。5049/392169 约 1.29%，分母是已交付 datagram；这些是网络命名空间累计计数，不能解读成某条 QUIC Pipe 的丢包率。TCP 自动调节上限和 UDP 用户请求上限也不是同一口径。历史 LAN 慢态试验中错误计数没有增长，与这次累计值可以同时成立。

**撤回根据旧 512 KiB 试验给大窗口降级的裁决。** 旧结果 11.05 Mbit/s，另两次 128 KiB 为 12.86/13.58，缺同期逐 socket drop、实际队列、cwnd 及完全匹配的 RF 状态。QUIC stream window 控制对端可发送的未消费流数据，内核 UDP 队列存等待用户态取走的数据报；两者容量不能一一对齐。大信用可能增大突发并放大排队，但旧数据不足以认定因果。先做“默认/扩大 fd buffer × 128/512 KiB 流窗”的交叉试验，再扫 256 KiB、1 MiB 流窗及 2/4 MiB 连接窗，发送窗口单独记录；同步看批收、每 fd drop、cwnd/loss/PTO 和组口 RX。

**每 fd 的实作条件。** 在 client 和 host 获得已按租约绑定的业务 UDP fd 后、交给 Quinn 前，读取当前 `SO_RCVBUF/SO_SNDBUF`，分别测试接收和发送；建议明确用**读回值** 1 MiB、2 MiB 作目标。Linux 对普通设置和 FORCE 的请求均会作内核记账翻倍；先用相应请求值设普通选项并读回，仍低于目标时才用有 `CAP_NET_ADMIN` 的 `SO_RCVBUFFORCE/SO_SNDBUFFORCE`。无权限或不支持则记录实际结果、保留可用值。root UID、160 KiB sysctl 及 358 MiB 当时空闲均不能替代 fd 读回。采集同一时段 `/proc/net/snmp` 增量、按 inode/本地端口关联的 `/proc/net/udp{,6}` drops 或 `ss -u -m`（视设备支持）、队列、CPU 和进程 HWM；核算并发 endpoint 数及内核 socket 内存，内核占用不会全部体现在进程 RSS。无需改设备全局 sysctl。[Linux socket 选项](https://man7.org/linux/man-pages/man7/socket.7.html)

**窗口试验需要实际改到配置入口。** `peer-quic/src/lib.rs:209–249` 的 SDK 构造器给出 1 MiB 硬上限，实际值还取 `stream_window × (2 × max_pipes + 1)` 与上限的较小者。compact 的 4 Pipe、128 KiB 单流即使把上限改到 4 MiB，也只能得到 1.125 MiB。做独立变量实验时应直接设置并记录生效的连接接收窗和发送上限。不要把在途信用、Quinn 用户态接收区及内核 fd 队列记作一项内存。

### 旧 Linux 的原生 UDP 裁决

**P0.2 解除 `compact || legacy_kernel()`。** 配额、流窗、握手名额独立于 socket backend。增加实验可选的 native/plain 和产品 auto；auto 对 4.9 优先尝试锁定版本的原生后端。自有批收实现排在 native 确实不能使用之后。删除 SDK 按 `/proc/sys/kernel/osrelease < 4.18` 对整个后端的预判；依赖自身按版本和 socket 探测约束单项 GSO 能力仍然合理。

| quinn-udp 0.5.15 路径 | 在 KS 上可以与不可以推出的结论 |
| --- | --- |
| `src/unix.rs:109–149,174–190,816–846,1020–1033` | `IP_RECVTOS` 失败忽略，`UDP_GRO` 尽力启用，GSO 版本/探测不满足则 max segments=1。IPv4 的 `IP_PKTINFO` 和 IPv6 的 `IPV6_RECVPKTINFO/RECVTCLASS` 失败会向上传播。IPv4 `IP_MTU_DISCOVER`、IPv6 `IPV6_MTU_DISCOVER/DONTFRAG` 遇 ENOPROTOOPT/EOPNOTSUPP 会标记可能分片，其余错误可使初始化失败。AF、dual-stack 和真实租约 socket 都会影响结果。 |
| `src/unix.rs:198–225,300–378,464–502,599–625,789–795` | Linux 原生接收可用最多 32 槽的 `recvmmsg`，每次实际返回取决于排队数。发送仍是 sendmsg；首次 EINVAL 会重建辅助数据重试，IPv4 后续可省略 IP_TOS；EIO/EINVAL 可降 GSO。Tokio 调的 send 包装会记录并吞掉多数非 WouldBlock 错误。构造成功不足以证明首包、回包或 bulk 可用。Quinn 默认 DPLPMTUD 探测上界 1452，路径及双方参数决定实发；IPv4 MTU 1500 的 1472 是理论上限，要探到它需核对/提高配置上界。 |
| 历史与本轮实机边界 | 旧记录证明 4.9.77 **PlainUdp** 成功，没有 native 失败 syscall/errno。已记载的 EINVAL 对应创建无线接口；跨信道 TimedOut 发生于 attach 后组路径停滞。此次直接 IP 的非交互 SSH 未通过身份验证，没有取得新的 KS native 握手/传输结果。 |

**回退和验收。** 在相同 lease、源地址、端口及地址族上测试 native 的构造、双端 mTLS/Pong、双向各 8 MiB、校验/FIN、主 WLAN 心跳、关闭后端口释放；分别覆盖可用 IPv4/IPv6。记录具体 errno、socket 选项、首个成功收发、批大小和实发包长。初始化因已知 socket 能力不满足时，释放已消费/已改选项的 fd，再经同一 lease 工厂重新绑定作 PlainUdp，核验身份/路由/代次。dup/try_clone 共享选项，不能当干净 fd。认证、pin、失租或端口已被占不能用 backend 回退掩盖。构造后失败只在建连期限内鉴别，记录原因，并允许未交付业务的新连接回退；已交付数据绝不静默重放。

### 密码套件裁决与已完成的对照

用户在 KS 的 OpenSSL GCM/ChaCha 实测如下，单位 MB/s，勿与链路 Mbit/s 混用。它给出可利用的硬件能力和替换 provider 的研究价值；当前 SDK 使用 ring，无法把 OpenSSL 数字直接带入 QUIC goodput。

| KS OpenSSL 算法 | 1024 B | 16 KiB |
| --- | ---: | ---: |
| AES-128-GCM | 689 | 768 |
| AES-256-GCM | 599 | 662 |
| ChaCha20-Poly1305 | 280 | 296 |

**P0.3 做架构偏好 A/B。** A 用当前顺序 AES-256、AES-128、ChaCha；B 在 ARM32 先 ChaCha、再 AES-128、AES-256，在 x86_64/aarch64 先 AES-128、再 ChaCha、AES-256。ring 在 Linux ARM32 只检测 NEON，AES/GHASH 可使用向量实现，缺少这里所讨论的 AES-CE/PMULL 路径。不能从 OpenSSL 的排序直接断言 B 对 ring 必胜。QUIC v1 Initial 固定使用 AES-128-GCM；Quinn 的 `initial_suite_from_provider` 遍历查找支持 QUIC 的 AES-128 套件，顺序无关。rustls 的服务器默认遵循客户端偏好，KS 作 server 时，仅改变 KS 的列表不会保证协商到 ChaCha。[RFC 9001 §5](https://www.rfc-editor.org/rfc/rfc9001.html#section-5)

本轮在 Windows 的隔离副本用 rustls 0.23.48、ring 0.17.14、quinn-proto 0.11.16 实际构造 Quinn client/server crypto 配置，并跑内存 TLS 和 QUIC TLS 双向 RPK 握手。四种配置在两套握手中得到一致结果；这里测的是协商和身份，不包含 UDP I/O 或 ARM 加密速度。

| Client 首选 | Server 首选 | 顺序策略 | 实际应用数据套件 |
| --- | --- | --- | --- |
| 库默认 | 库默认 | 遵循 client | AES-256-GCM |
| ChaCha | AES-128 | 遵循 client | ChaCha20-Poly1305 |
| AES-128 | ChaCha | 遵循 client | AES-128-GCM |
| AES-128 | ChaCha | 显式遵循 server | ChaCha20-Poly1305 |

实机 A/B 时在 KS 同时承担 client/server 的两组里确认协商值；若目标是 KS 两种角色都优先 ChaCha，可实验 KS 服务端的 server preference。不要把所有桌面服务端也设成无条件覆盖客户端。分别看 1 KiB、典型 QUIC 包和 16 KiB 的 ring seal/open、header protection、双向 cycles/byte、CPU 和 goodput，再决定产品默认。第二步才评估 aws-lc-rs 的 ARMv7 静态 musl 构建、实际 32-bit AES/PMULL 实现、二进制/RSS、RPK/QUIC 互通和实测速率；OpenSSL 的 689 MB/s 不保证另一 provider 可取得。

| 待审假设 | 结论及判定方法 |
| --- | --- |
| 旧内核每包 syscall 是首因 | `crates/peer-quic/src/lib.rs:273–282` 对 compact 或旧/未知 Linux 使用 PlainUdp。`plain_udp.rs:29–75` 接收只用一个槽，发送单报文，忽略 ECN、目的 IP 元数据；可写 future 在一次 pending 期间复用，完成后下次等待再分配。工作树锁定 Quinn 0.11.11 / proto 0.11.16 / udp 0.5.15。正常 Linux Quinn 可批收和按支持情况分段；Windows 的批次、UDP 合并/分段与 Linux 实现不同。硬件记录没有分核 CPU、syscall/包或双端包长分布，不能从吞吐倒推 CPU 饱和。 |
| `recvmmsg/sendmmsg` 与 GSO | 优先使用上文 quinn-udp 原有的非阻塞批收。仅循环 `recv_from` 减少部分唤醒，不能降低接收 syscall 次数。TX 的 `try_send(&Transmit)` 与 RX 多槽不是同种接口，`sendmmsg(n=1)` 无收益；若上行 profile 证明 TX syscall 主导，再评估真实多包来源、部分发送、背压和 pacing。 |
| MTU 损失约 18% | 1232 是 endpoint 的 UDP **接收/通告上限**；实际发送量还由发送端起始 MTU、对端参数和路径决定。Quinn transport 默认配置了 MTU discovery，但 `PlainUdp` 继承 `may_fragment() = true`，Quinn endpoint 禁用该 socket 上的主动探测。只放宽上限不会同时改变两个方向。若路径 IP MTU 确为 1500，IPv4/IPv6 无额外封装时 UDP 上限为 1472/1452。以 1232 作比较，单报文容量大约多 18–19%，相同字节所需包数约少 15–16%；端到端 goodput 的增幅取决于包率是否受限。仅在已正确设置且验证 DF/等效语义的 socket 启用探测，保留小路径、黑洞回退和 v4/v6 覆盖。 [RFC 9000 §14](https://www.rfc-editor.org/rfc/rfc9000.html#section-14) |
| 32 KiB 小窗口限制当前 SDK | `Endpoint::new(Config::default())` 才默认 32 KiB。运行时从 `transport.rs:80` 进 `peer-quic/src/lib.rs:209–249`，普通与 compact 都是 128 KiB/流、1 MiB/连接接收总额及 1 MiB 发送上限，Pipe 配额分别 16/4。用 128 KiB × 8 / RTT 粗估单流在 20/30/50/100 ms 的信用周转量为 52.4/35.0/21.0/10.5 Mbit/s。以 42 Mbit/s × 30 ms 计算约需 154 KiB 在途。更新信用的时机、接收方 drain、拥塞窗口和 RF 均能改变实值。按阻塞时长与方向定位；512 KiB 实验只有 11.05 Mbit/s 双工，现配置两次为 12.86/13.58。 |
| socket buffer、拥塞控制和 ACK | socket 读回和独立扩容列 P0.1；内核丢包与 RF 丢包分别归因。Quinn 默认 CUBIC、333 ms 起始 RTT，未启用 ACK_FREQUENCY 配置。CC、初始 cwnd、pacing、ACK 扩展在 buffer/后端/窗口对照后分别试验；旧跨信道 BBR 12.46 Mbit/s 不能定因。 |
| QUIC 小块复制与调度 | `crates/peer-runtime/src/session.rs:429–438,809–823` 每次 read 分配并清零最多 16,368 B，clone 三个 watch 接收器并 select，读后再检查 lifetime。Quinn Stream 可合并或拆分可用字节，实际返回量与 UDP 包没有一一对应关系。原生 QUIC Pipe 在准入后没有 V5 PipeData 每帧 16 KiB 限制。先统计读块直方图、分配字节/MiB；提供复用缓冲的 read-into 或有序 Quinn chunk/Bytes，保留旧 Vec API、FIN/reset/drop 和撤销屏障，不为凑满大块阻塞首字节。 |
| 单线程与加密 | daemon `main.rs:772` 是 current-thread；Android JNI `jni_api.rs:145–154` 已有共享 multi-thread executor。两核并不保证一条 QUIC 连接自动并行。KS 硬件探针报告 NEON、AES、PMULL；`scripts/build-kindle.sh:33,42–47` 的 cortex_a7 作用在 Zig C/链接器，Rust 只显式设置静态链接参数；仓库无显式跨 crate LTO。ring 0.17.14 的 Linux ARM32 分支读 HWCAP_NEON，可用 NEON AES/GHASH，AES/PMULL 扩展检测在 aarch64 分支。两份本地已 strip 的 ARMv7 静态 ELF 声明 NEON；反汇编未匹配 ARMv8 AES 和 64 位 PMULL 指令。rustls 0.23.48 ring provider 的 TLS 1.3 默认顺序为 AES-256-GCM、AES-128-GCM、ChaCha20-Poly1305，实际历史会话套件无记录。记录双方选中套件，测 AEAD 与 SHA 各自 cycles/byte；再 A/B 两个 worker、将 hash/存储移至有界 worker、ThinLTO。不要用编译参数或 ELF 属性推断运行时加速。[硬件探测](kindle-wifi.md#hardware-and-storage) |
| TCP 每帧固定四拷贝、停等 | 16 KiB 帧、4 KiB decode 读入、writer 每块 `to_vec` + oneshot、出队 encode 分配、每帧 flush、出队通道深度 2 均属实。接收还有 decoder 缓冲、产出 payload Vec、core PipeData 再复制；次数依发送/接收、分段和 TLS 而异。oneshot 等本地 actor 取得信用并入队，正常有 64 KiB 窗口可在途，并非每块等远端 ACK。窗口不足时先复制后 truncate 还会丢掉需在下一轮重拷的后缀。Rust flush 次数也不等于内核包数。每次消费发本地 Consume；core 已能合并尚未发出的 credit，当前缺显式阈值。见 `crates/peer-runtime/src/session.rs:474–488,536–545,862–889,1079–1104,1156–1171`、`crates/peer-core/src/session.rs:716–744,975–982`、`crates/peer-proto/src/lib.rs:194–216,378–383`。 |
| JNI 每次 16 KiB | 读取沿用 SDK chunk，再复制到 Java byte[]，调用侧同步 block_on；一次写入可传至 1 MiB，再由底层 carrier 分块。Kotlin 的 IO dispatcher 和 JNI 的共享 executor 不能免掉跨边界/复制成本。先 A/B 原生 Rust 与真实 Kotlin/Java 消费者，计 JNI calls/MiB、分配、GC 与阻塞；再加 readInto/direct buffer 或批量接口并明确 native 内存生命周期。见 `platform/android/src/jni_api.rs:264–278,309,880–912`、`bindings/android/src/main/java/com/betterhv/peer/android/AndroidPeerSdk.kt:199–231`。 |

**锁定依赖的复核位置。** 对照 `Cargo.lock` 中的版本查看 Quinn 0.11.11 的 `src/runtime.rs:54–87`（单个 transmit、segment 数、fragmentation 默认值）与 `src/endpoint.rs:140,781–794`（是否允许 MTU discovery、接收槽）；quinn-udp 0.5.15 的 `src/unix.rs:300–354,464–501`（Linux 发送与批收）及 `src/windows.rs`（平台后端）；quinn-proto 0.11.16 的 `src/config/transport.rs:373–391,739`（默认 RTT、CUBIC、ACK、探测上界 1452）。ring 0.17.14 的 `src/cpu/arm/linux.rs:77–105` 和 `src/aead/aes_gcm.rs:112–138` 区分 ARM32 NEON 与 ARMv8 密码扩展，rustls 0.23.48 的 `src/crypto/ring/mod.rs:70–78` 列出套件顺序。后续数据应把“编入实现”“协商到套件”“传输过程中执行了该代码”作为三个独立观测。[依赖锁](../Cargo.lock)

## 3. 按收益与改动成本排序

以下阶段以解决依赖关系排序。P0 包含可当轮开始的测量和三端同步源码清理；P1 改变会话或 API 契约；P2 仅保留确实需要后续研发的工作。

| 顺序 | 改动、位置与成本 | 可验证收益及发布条件 |
| --- | --- | --- |
| P0.1 | 将 fd 缓冲读回和上调放在首项，client/host、RX/TX 分别对照；同步固化基准与统计口径。保留历史 compact/PlainUdp/128 KiB 参考。成本低。 | 按本次传输取每 fd drops、SNMP 增量、kernel buffer、RTT/PTO、CPU 和 goodput；先验证可把目标 1/2 MiB 真正设到业务 fd。 |
| P0.2 | 解耦 compact 与后端。优先测试 native Quinn 的 4.9.77 兼容性，再跑实际路由上的 native/plain 与扩大缓冲的交叉对照。成功后去掉 SDK 整后端的版本判断。成本低至中。 | 设备矩阵、失败/回收条件见上节。仅在 native 有可复现问题且值得维护时另做自有批收；兼容问题按能力处理。 |
| P0.3 | 按 ARM32/现代 CPU 试两组套件偏好；验证双方角色和实际协商。成本低。 | 握手可行性本地已验；KS 和另一端必须实测 CPU/MiB 与 verified-goodput 才定产品默认。 |
| P0.4 | 在扩大 fd buffer 后扫流窗 128/256/512/1024 KiB、连接窗 1/2/4 MiB；若发送窗与接收窗耦合，记录并独立控制。产品 profile、native 后端、每 fd buffer 和线程数独立开关。 | 每次只改一项或做完整交叉对照；记录信用受限时长、cwnd、读取延迟、内核 drops、峰值总内存。兼顾四条 Pipe 公平性。 |
| P0.5（可并行） | `peer-core` 直接删除无消费者的时钟/过期事件入口；交还 PipeData 所有权，统一 TLS 工厂重复字段；daemon 复用合规活会话，announce 改异步。 | 热重连、短 RPC p95、撤销和路由 generation 验收；这些不用等待无线试验。 |
| P1.1 | 三端同步改为 Direct QUIC 优先、有界 pinned TCP 回退，删除 Attach 全链及 CLI/JNI/测试中的依赖；按租约复用 endpoint。当前三端配置裁减专用 SoftAP RPC，保留 P2P/GO/KS 组接入。 | 两端同时拨号、认证失败不降级、失租取消、切换中明确在途结果、掉线重建、TCP-only 构建。 |
| P1.2 | 引入 QUIC read_into/有序 Bytes、复用取消订阅，Android JNI 批量读写；实测单/双 worker 及独立有界 SHA worker。TCP 先合并 flush、批量 encode、4→16/32 KiB read buffer、按信用流水提交、聚合 credit 并及时唤醒；再三端同步提高 64 KiB 初始信用，按 16/32/64 KiB **线帧**做增量试验，调整 decoder 上限与有界字节预算。 | 区分 TLS record、TCP segment、V5 帧；数据不随服务结果不明自动重发。大帧不得挤饿小 RPC；对照同向 raw、控制延迟、RSS、FIN、慢 reader 与跨 Pipe 公平性。 |
| P1.3 | TCP 队列有界化与 reset 主动回收后删每帧 permit；QUIC pending 表统一驱动截止时间与决策；平台重复枚举按上文合并。 | 忽略 offer 仍会到期，reset 后旧 reader 不持队列，FIN 可 drain；失租和同 IP 多接口回归通过。 |
| P2 | 评估不同 crypto provider、需要大幅改变短流首字节语义的提前提交、必要时独立 bulk 服务或 TX 批发。 | 仅在 P0/P1 指标定位到残余瓶颈时实施；套件/应用认证、资源上限与同步发布均需验证。 |

## 4. 分平台收益尺度与实验设计

**两个同时满足的指标**：同场同方向的 QUIC verified-goodput 超过当前 V5 TCP 基线，并达到同链路 raw TCP 的至少 70%；85% 及以上为进阶目标。另报优化后的 TCP 回退与 QUIC 的对照，避免冻结低基线。raw TCP 统一 payload、端点、源路由、方向、实际信道、负载和计时口径；另跑相同 SHA/FIN 回执的 raw 基准及纯内存网络上限，不能混用。下面的历史追平差距衡量工作量；35.8 Mbit/s 和“收回一半差距”已退出验收。省掉握手主要影响短请求，本表 8 MiB 均从 Pipe 就绪后计时。

| 设备、路径、方向 | 已有实测 | 主导因素的证据、可检验幅度与首个对照 |
| --- | --- | --- |
| Android → KS，GO 44、上行 WLAN 44 | TCP 42.41/41.27，QUIC 30.52/28.95 Mbit/s。另次双工 QUIC 合计 21.88。 | 均值 41.84/29.74，QUIC 距历史 TCP 约需 +41%；发布时须超当场 V5 TCP 且达到当场 raw 的 70%/85% 目标。优先 KS fd buffer、原生 RX、双方套件和流控；反向另测 TX。 |
| Android → KS，GO 149、上行 WLAN 44 | TCP 20.58/16.05，QUIC 10.61/13.27；另一次 GO 6 双工合计 6.82。 | 均值 18.32/11.94，追平历史均值约需 +53%。同 GO 内轮换方向、carrier 和扫描策略；采集 per-fd drops 与 RF 停收时段。GO 6 独立建基线。 |
| Windows → KS，GO 149、上行 WLAN 44 | TCP 14.48/14.46，QUIC 9.27/9.76。另两次双工 QUIC 合计 12.86/13.58。 | 均值 14.47/9.52，追平历史均值约需 +52%。记录 Windows UDP 后端、KS 丢包/驻留/p99 停顿。单列关联、DHCP、握手及传输失败率，并补 KS → Windows 单向样本。 |
| Windows ↔ KS，同信道 | 现有 Realtek GO 两次选 149，限制 KS 仅 44 时未关联。LAN 慢态 raw TCP Windows → KS 3.49、反向 80.83，属于基础设施路径。 | 同信道 P2P 的幅度未定。记录实际信道，可在支持的配置上让 uplink 与已形成的 GO 同频后重测，并单列拓扑变化。现有 Windows 基础设施 QUIC 双工曾 43.71，后同组比较二进制仅 5.62；把 LAN 快/慢状态分层，与同一时刻的 raw 对照配对。 |
| Windows ↔ Android，GO 与原 WLAN 同信道 | P2P 两 carrier 已验 4 KiB echo 和重连；LAN raw TCP Windows → Android 79.17，反向 214.21–232.56。 | 产品 profile 下补双向 native raw/V5 TCP/Direct QUIC，再接入真实 JNI 比较。对两个方向分别应用 raw 的 70%/85% 门槛。 |
| Windows ↔ Android，跨信道 | 当前 demo 优先同频，没有同条件的跨信道 bulk 样本。 | 能形成组时记录双方实际频率并重测；缺样本时标明待测。相同门槛，单独估算射频、CPU 与调度代价。 |

上述 P2P 单向数只覆盖到 KS 的方向。LAN 慢态还有独立 Android iperf3 → KS 3.38/3.40、反向 74.70，KS 到网关的 ping 在负载下 257–319 ms、空闲约 2 ms，采样下行 PHY 为 MCS0。它解释了为何必须先用普通 TCP 校准当天链路；不能用 LAN 慢态替代 P2P 跨信道 RF 归因。早期 Windows 跨信道双工从约 6.3–6.4 提升到 12.86–13.58 时，窗口与扫描策略同时变化；单独缩短扫描休眠曾降到 5.84。[KS 分信道实测](kindle-wifi-driver-investigation.md#automatic-group-frequency-and-windows-throughput) · [慢态与对照](kindle-wifi-driver-investigation.md#one-way-controls-on-the-original-infrastructure-wlan) · [Windows–Android 实机验收](windows-android-wifi-direct.md#hardware-observations)

### 基准执行与验收

1. **固定拓扑和构建。** 保存修订、工作树差异摘要、双端二进制哈希、profile、socket 后端/读回值、线程数、suite、地址族、源地址/接口、GO 和双方上行实际频率。同组交替跑 raw TCP、V5 TCP、Direct QUIC；首轮历史 attached-only 二进制可作诊断对照。先测旧基线，随机化先后，分开设备角色，重复新组/时段以分离漂移。
2. **拆开四个时钟。** 分别记录无线组建连/获址、已配对拨号到 admitted、PipeOpen 到首个可用字节、已开流的 verified-goodput。另报从调用到最后回执的总时长。热连接对照冷连接，4 KiB 短业务对照 8 MiB 历史负载及足够长的流，分别测单向两个方向、双向同时、1 和 4 Pipe、慢 reader 加并行短 RPC。双工报告每方向和合计，使用较长端的计时；吞吐以有效接收字节计算，核对 SHA、FIN 和失败前进度。
3. **同步采样定位瓶颈。** 两端取每核 user/system/softirq、CPU 时间或 cycles/MiB、频率/温度、RSS/HWM、分配量、read 长度和唤醒、UDP 包/系统调用、实际收发 buffer 与丢弃。取 Quinn RTT、cwnd、loss、PTO、实发包长及流/连接信用耗尽时间，必要时为锁定依赖添加实验计数。无线侧取 BSSID/频率、PHY、重试、RX/TX 增量、scan 时间及原链 heartbeat。将 KS 停收时段与 TCP 和 QUIC 对照。标记 SHA-256/存储的 CPU 开销，另跑内存 sink 作拆分，正式验收仍验证完整载荷。
4. **按原因选择下一改动。** 批大小长期约 1 就降低 RX 批收优先级。系统 CPU/包和 syscalls/MiB 降、吞吐随升才归功于 UDP 后端。流控阻塞时间明显且 cwnd 有余量才加窗口；用户 CPU 集中在 AEAD/SHA 才更换套件优先级或拆 worker；TCP/QUIC/网关 RTT 同时恶化且组口 RX 停滞时，先处理 RF/扫描/路由。提高 sockbuf 若只增加排队延迟便回退。
5. **发布门槛。** 每个有效单元至少 5 组配对 A/B，在独立组或时段重复；给出中位数、配对差/比、范围或置信区间。比值达到 0.70 才算达标，0.85 为进阶；QUIC/V5 TCP 同时超过 1。误差跨过门槛就增加样本；p95/p99 使用足够多的短请求。保留原无线链心跳、成功率、内核 socket 用量及 KS 进程内存（历史目标 idle 24 MiB / transfer 64 MiB）。无线条件使两项指标不能同时取得时，报告受限组合与瓶颈，不下调目标。[KS 资源记录](kindle-wifi.md#windows--scribe-over-the-existing-wlan)

### 本次验证与后续回归

首轮在 Windows 工作树以锁定依赖执行了以下三组测试，退出码均为零。第二轮额外执行了上文的四组套件协商对照，生产代码未改动。这些测试覆盖软件语义，未产生新的设备吞吐数据。

```powershell
cargo test --offline --locked -p peer-proto -p peer-core -p peer-testkit
cargo test --offline --locked -p peer-quic -p peer-runtime -p peer-ipc -p peer-connectiond
cargo test --offline --locked --no-default-features -p peer-runtime -p peer-testkit -p peer-connectiond
```

现有保障包括 `peer-proto` 固定线向量、core 双向 credit/公平性、`peer-quic/src/tests.rs` 慢 reader、准入到期、compact IPv6、半关闭和释放、`peer-runtime/tests/{attach_proof,process,wireless}.rs` 附着/重连/撤销/失租、`tests/v5/tests/software.rs` 四条全双工 Pipe 及持久前缀恢复。CI 还配置了 Windows/Linux default 和 TCP-only、双 daemon/CLI、Linux compact、KS supervisor、C 消费者及 Android AAR/JNI smoke。本次没有重新执行这些平台的全部 CI 或实机任务。[CI 配置](../.github/workflows/rust.yml)

迁移专项回归包括 TCP-only 对端/UDP 静默的总期限、两端同时重连、改端口/失租/代次竞态、缓存配置后的撤销、正常 FIN 排空与 reset 立即丢弃的差别、忽略 offer 的超时释放、MTU 降低及 UDP 初始化部分成功的资源回收。**目前待实机回答的三个问题**是：该固件按绑定接口与地址族能否稳定运行 native Quinn，扩大 fd 后该 Pipe 的 drops 是否下降，以及哪种实际协商套件给 ARM32 留出最多 CPU。它们决定实现的默认参数；五项工程排期与吞吐门槛已经修订。
